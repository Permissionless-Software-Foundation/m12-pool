import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { binToHex, decodeCashAddress, hash160, hexToBin } from '@bitauth/libauth'
import { GEN0_LOOP, GEN5_CONTRACT_TYPE, makeLoopConfig, p2pkhAddress } from '../src/loop/config.ts'
import { REAL_PUBKEYS } from '../src/lib/pool.ts'
import { aggregateScores, loadAttestationsFile, planFromJson } from '../src/loop/aggregate.ts'
import { buildSettlement } from '../src/loop/build.ts'
import { validateSettlementTx } from '../src/loop/tx.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import {
  DEFAULT_FULCRUM_API_BASE,
  fetchFulcrumUtxos,
  parseFulcrumUtxosResponse,
  sumUtxoValues,
} from '../src/loop/utxos.ts'

// ---------------------------------------------------------------------------
// Gen-5 direct-to-contract gather settlement builder (PARAMETERIZED)
//
// Gen-5 pays user pin fees straight to the shared M12Pool32 P2SH32 address
// (hash256 self-reference), so the pool holds N covenant UTXOs at settlement
// time and the announced pool address is the mainnet P2SH32 form the
// pin-service pool-registry adapter requires. This script:
//   (a) fetches ALL UTXOs at the given pool address (fulcrum, or --utxos file)
//   (b) aggregates the epoch 80% operators / 20% treasury (2000 bps)
//   (c) builds ONE gather settlement tx spending every pool UTXO
//   (d) hard-asserts derived scriptHash + pool address (gen3 pattern)
//   (e) validates the written tx offline and NEVER broadcasts
//
// Usage:
//   tsx scripts-ops/build-gen5-pool.mjs <plan.json|attestations.json> [out-dir] \
//       --params <gen5-params.json> --pool-address <cashaddr> --script-hash <hex> \
//       [--operators op1,op2,op3] [--fee 1000] [--treasury-share-bps 2000] \
//       [--epoch gen5-gather] [--api <url>] [--utxos <file>] [--window-open-height <n>]
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/build-gen5-pool.mjs <plan.json|attestations.json> [out-dir] [options]

Required:
  --params <file>              Gen-5 contract params JSON (see docs/loop/gen5-pool.TEMPLATE.json)
  --pool-address <cashaddr>    expected Gen-5 pool P2SH32 address (hard-asserted)
  --script-hash <hex>          expected Gen-5 pool scriptHash, 64 hex (hash256 of the
                               redeem script, hard-asserted)

Options:
  --operators <list>           comma-separated ops when the legs file does not declare them
                               (default op1,op2; Gen-4/5 3-op: op1,op2,op3)
  --fee <sats>                 fee budget, default 1000
  --treasury-share-bps <bps>   treasury share of distributable, default 2000 (80/20)
  --epoch <name>               round label, default gen5-gather
  --api <url>                  fulcrum API base, default ${DEFAULT_FULCRUM_API_BASE}
  --utxos <file>               read a cached UTXO list (fulcrum JSON) instead of fetching
  --window-open-height <n>     optional extra assertion on derived windowStart+window
  --help

Writes <out-dir>/unsigned-tx.hex + plan.json (default out/gen5) and validates
the written tx offline. NOTHING IS BROADCAST.`

const DEFAULT_OUT_DIR = resolve(process.cwd(), 'out/gen5')
const EXPECTED_TREASURY_HASH160 = GEN0_LOOP.treasuryHash160

function fail(message) {
  console.error(`\nERROR: ${message}\n\n${USAGE}\n`)
  process.exit(1)
}

function parseArgs(argv) {
  const positionals = []
  const flags = {}
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (!arg.startsWith('--')) {
      positionals.push(arg)
      continue
    }
    const body = arg.slice(2)
    const eq = body.indexOf('=')
    const name = eq === -1 ? body : body.slice(0, eq)
    if (name === 'help') {
      flags.help = true
      continue
    }
    const value = eq === -1 ? argv[i + 1] : body.slice(eq + 1)
    if (value === undefined || value.startsWith('--')) fail(`missing value for --${name}`)
    if (eq === -1) i += 1
    flags[name] = value
  }
  return { positionals, flags }
}

function parseParams(file) {
  const doc = JSON.parse(readFileSync(file, 'utf8'))
  const raw = doc.params ?? doc
  const treasury = (raw.treasury ?? EXPECTED_TREASURY_HASH160).toLowerCase()
  if (treasury !== EXPECTED_TREASURY_HASH160) {
    throw new Error(
      `ASSERTION FAILED: params treasury ${treasury} != documented Gen-5 treasury ` +
        `${EXPECTED_TREASURY_HASH160}`,
    )
  }
  const pubkey = (value, label) => {
    if (typeof value !== 'string' || !/^0[23][0-9a-fA-F]{64}$/.test(value)) {
      throw new Error(`params.${label} must be a 33-byte compressed pubkey hex, got ${String(value)}`)
    }
    return hexToBin(value.toLowerCase())
  }
  const int = (value, label) => {
    if (value === undefined || value === null) throw new Error(`params.${label} is required`)
    return BigInt(value)
  }
  return {
    op1: pubkey(raw.op1 ?? REAL_PUBKEYS.op1, 'op1'),
    op2: pubkey(raw.op2 ?? REAL_PUBKEYS.op2, 'op2'),
    op3: pubkey(raw.op3 ?? REAL_PUBKEYS.op3, 'op3'),
    treasury: hexToBin(treasury),
    windowStart: int(raw.windowStart, 'windowStart'),
    window: int(raw.window, 'window'),
    feeCeiling: BigInt(raw.feeCeiling ?? 10_000n),
    expectedPoolAddress: raw.expectedPoolAddress ?? raw.poolAddress,
    expectedScriptHash: raw.expectedScriptHash ?? raw.scriptHash,
  }
}

/** Accept either a fulcrum response, a bare fulcrum array, or our own JSON list. */
function readUtxosFile(file) {
  const parsed = JSON.parse(readFileSync(file, 'utf8'))
  const list = Array.isArray(parsed) ? parsed : parsed?.utxos
  if (Array.isArray(list) && list.some((entry) => entry && typeof entry === 'object' && 'tx_hash' in entry)) {
    return parseFulcrumUtxosResponse(parsed)
  }
  // Internal shape: [{ txid, vout, valueSatoshis }]
  return parseFulcrumUtxosResponse({
    utxos: (list ?? []).map((entry) => ({
      tx_hash: entry.txid,
      tx_pos: entry.vout,
      value: entry.valueSatoshis ?? entry.value,
      height: entry.height,
    })),
  })
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  const inputArg = positionals[0]
  const outDir = positionals[1] ?? flags['out-dir'] ?? DEFAULT_OUT_DIR
  if (!inputArg) fail('missing <plan.json|attestations.json> argument')
  if (typeof flags.params !== 'string') fail('--params <gen5-params.json> is required')

  const paramsFile = resolve(flags.params)
  const paramsConfig = parseParams(paramsFile)
  const EXPECTED_POOL_ADDRESS = flags['pool-address'] ?? paramsConfig.expectedPoolAddress
  const EXPECTED_SCRIPT_HASH = flags['script-hash'] ?? paramsConfig.expectedScriptHash
  if (!EXPECTED_POOL_ADDRESS) fail('--pool-address <cashaddr> is required')
  if (!EXPECTED_SCRIPT_HASH) fail('--script-hash <hex> is required')
  if (!/^[0-9a-f]{64}$/.test(EXPECTED_SCRIPT_HASH.toLowerCase())) {
    fail(
      `--script-hash must be 64 lowercase hex chars (P2SH32 hash256 of the redeem script), ` +
        `got ${EXPECTED_SCRIPT_HASH}`,
    )
  }

  // The pool's P2SH32 script hash is committed in its address: assert the
  // address is mainnet P2SH32 (32-byte payload) and agrees with --script-hash
  // before doing any network work (catches a copy/paste mix-up early).
  {
    const decoded = decodeCashAddress(EXPECTED_POOL_ADDRESS)
    if (typeof decoded === 'string') fail(`--pool-address is invalid: ${decoded}`)
    if (decoded.prefix !== 'bitcoincash') fail(`--pool-address must be a mainnet (bitcoincash:) address`)
    if (decoded.type !== 'p2sh') fail('--pool-address must be a P2SH address')
    if (decoded.payload.length !== 32) {
      fail(
        `--pool-address must be P2SH32 (32-byte payload), got ${decoded.payload.length} bytes ` +
          '(P2SH20 is not accepted by the pin-service pool registry)',
      )
    }
    const addressHash = binToHex(decoded.payload)
    if (addressHash !== EXPECTED_SCRIPT_HASH.toLowerCase()) {
      fail(`ASSERTION FAILED: pool address hash ${addressHash} != --script-hash ${EXPECTED_SCRIPT_HASH}`)
    }
  }

  // (a) Fetch ALL UTXOs at the pool address.
  let poolUtxos
  if (typeof flags.utxos === 'string') {
    poolUtxos = readUtxosFile(resolve(flags.utxos))
    console.log('utxos loaded from file:', resolve(flags.utxos))
  } else {
    poolUtxos = await fetchFulcrumUtxos(EXPECTED_POOL_ADDRESS, {
      apiBase: typeof flags.api === 'string' ? flags.api : undefined,
    })
    console.log('utxos fetched from fulcrum:', poolUtxos.length)
  }
  if (poolUtxos.length === 0) {
    throw new Error(`ASSERTION FAILED: no UTXOs at Gen-5 pool address ${EXPECTED_POOL_ADDRESS}`)
  }
  const totalIn = sumUtxoValues(poolUtxos)
  console.log(`pool UTXOs: ${poolUtxos.length}, sumIn: ${totalIn} sats`)
  for (const utxo of poolUtxos) {
    console.log(`  ${utxo.txid}:${utxo.vout}  ${utxo.valueSatoshis} sats`)
  }

  // (c) Build config from params + the full gather set, then hard-assert.
  const payoutTarget = (role, hash160Hex) => ({
    role,
    hash160Hex,
    cashAddress: p2pkhAddress(hash160Hex),
  })
  const config = makeLoopConfig({
    label: typeof flags.label === 'string' ? flags.label : 'gen5-gather',
    contractType: GEN5_CONTRACT_TYPE,
    params: {
      op1: paramsConfig.op1,
      op2: paramsConfig.op2,
      op3: paramsConfig.op3,
      treasury: paramsConfig.treasury,
      windowStart: paramsConfig.windowStart,
      window: paramsConfig.window,
      feeCeiling: paramsConfig.feeCeiling,
    },
    utxo: poolUtxos[0],
    utxos: poolUtxos,
    payout: {
      sam: payoutTarget('op1', binToHex(hash160(paramsConfig.op1))),
      devops: payoutTarget('op2', binToHex(hash160(paramsConfig.op2))),
      treasury: payoutTarget('treasury', binToHex(paramsConfig.treasury)),
    },
    ...(typeof flags.operators === 'string'
      ? { operators: flags.operators.split(',').map((op) => op.trim()).filter(Boolean) }
      : {}),
  })

  // Hard assertions (same pattern as build-gen3-982587.mjs): if the derived
  // scriptHash / pool address differs from the expected values, params are
  // wrong — DO NOT proceed.
  if (config.scriptHash !== EXPECTED_SCRIPT_HASH.toLowerCase()) {
    throw new Error(
      `ASSERTION FAILED: derived scriptHash ${config.scriptHash} != expected ` +
        `${EXPECTED_SCRIPT_HASH.toLowerCase()} (params are wrong — DO NOT proceed)`,
    )
  }
  if (config.poolAddress !== EXPECTED_POOL_ADDRESS) {
    throw new Error(
      `ASSERTION FAILED: derived pool address ${config.poolAddress} != expected ${EXPECTED_POOL_ADDRESS}`,
    )
  }
  if (config.contractType !== 'p2sh32') {
    throw new Error(`ASSERTION FAILED: derived contractType ${config.contractType} != p2sh32`)
  }
  if (config.lockingBytecodeHex !== `aa20${EXPECTED_SCRIPT_HASH.toLowerCase()}87`) {
    throw new Error(
      `ASSERTION FAILED: derived locking bytecode ${config.lockingBytecodeHex} != ` +
        `aa20${EXPECTED_SCRIPT_HASH.toLowerCase()}87 (expected P2SH32 form)`,
    )
  }
  if (typeof flags['window-open-height'] === 'string') {
    const expectedOpen = BigInt(flags['window-open-height'])
    if (config.windowOpenHeight !== expectedOpen) {
      throw new Error(
        `ASSERTION FAILED: derived windowOpenHeight ${config.windowOpenHeight} != expected ` +
          `${expectedOpen} (params are wrong — DO NOT proceed)`,
      )
    }
  }
  console.log('pool address:', config.poolAddress, '(P2SH32 mainnet)')
  console.log('scriptHash:', config.scriptHash, '(hash256)')
  console.log('windowOpenHeight:', config.windowOpenHeight)

  // Plan: a plan JSON or an attestations/legs file.
  const feeBudgetSats = typeof flags.fee === 'string' ? BigInt(flags.fee) : 1_000n
  const treasuryShareBps =
    typeof flags['treasury-share-bps'] === 'string' ? Number(flags['treasury-share-bps']) : 2000
  const epoch = typeof flags.epoch === 'string' ? flags.epoch : 'gen5-gather'
  const flagOperators =
    typeof flags.operators === 'string'
      ? flags.operators.split(',').map((op) => op.trim()).filter(Boolean)
      : undefined
  let plan
  if (inputArg.endsWith('.json')) {
    const parsed = JSON.parse(readFileSync(inputArg, 'utf8'))
    if (parsed && typeof parsed === 'object' && Array.isArray(parsed.attestations)) {
      plan = aggregateScores({
        attestations: parsed.attestations,
        ...(Array.isArray(parsed.operators)
          ? { operators: parsed.operators }
          : flagOperators
            ? { operators: flagOperators }
            : {}),
        epoch,
        feeBudgetSats,
        poolValueSats: totalIn,
        treasuryShareBps,
      })
      console.log('plan aggregated from attestations:', inputArg)
    } else {
      plan = planFromJson(parsed)
      console.log('plan loaded from:', inputArg)
    }
  } else {
    const loaded = loadAttestationsFile(inputArg)
    plan = aggregateScores({
      attestations: loaded.attestations,
      ...(loaded.operators ? { operators: loaded.operators } : flagOperators ? { operators: flagOperators } : {}),
      epoch,
      feeBudgetSats,
      poolValueSats: totalIn,
      treasuryShareBps,
    })
    console.log('plan aggregated from attestations:', inputArg)
  }

  // (b)/(c) Build the gather settlement.
  const built = buildSettlement(config, plan)
  const settlement = built.planDocument.settlement
  console.log('unsigned tx hex:', built.unsignedTxHex.slice(0, 40) + '…' + built.unsignedTxHex.slice(-12))
  console.log(
    'locktime:', settlement.locktime,
    '| inputs:', settlement.inputCount,
    '| outputs:', JSON.stringify(settlement.outputs),
  )
  console.log(
    `payouts: sam=${plan.samSats} devops=${plan.devopsSats} ` +
      (plan.operators.includes('op3') ? `op3=${plan.op3Sats} ` : '') +
      `treasury=${plan.treasurySats} fee=${plan.feeSats} (treasuryShareBps ${plan.treasuryShareBps ?? 0})`,
  )

  mkdirSync(outDir, { recursive: true })
  writeFileSync(`${outDir}/unsigned-tx.hex`, built.unsignedTxHex + '\n')
  writeFileSync(`${outDir}/plan.json`, JSON.stringify(built.planDocument, null, 2) + '\n')

  // (d) Post-write check: re-read the written hex and validate it offline.
  const writtenHex = readFileSync(`${outDir}/unsigned-tx.hex`, 'utf8').trim()
  const validation = validateSettlementTx(writtenHex, config, plan)
  console.log('post-write validateSettlementTx: PASS')
  for (const output of validation.outputs) {
    console.log(`  output ${output.index}  ${output.valueSats} sats  ${output.scriptType}  ${output.address}`)
  }
  console.log(`sumIn ${validation.sumInSats} sats | sumOut ${validation.sumOutSats} sats | fee ${validation.feeSats} sats (ceiling ${config.feeCeilingSats})`)

  console.log('WRITTEN:', `${outDir}/unsigned-tx.hex + plan.json`)
  console.log('NOT BROADCAST. Next: each operator signs every input with scripts-ops/sign-gen5-pool.mjs')
  console.log(
    `SUMMARY: gen5 gather settlement built (scriptHash ${config.scriptHash}, inputs ${poolUtxos.length}, ` +
      `locktime ${config.windowOpenHeight}, fee ${validation.feeSats}) — NOT BROADCAST`,
  )
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
