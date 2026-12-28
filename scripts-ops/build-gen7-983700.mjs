import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { decodeCashAddress, binToHex } from '@bitauth/libauth'
import {
  GEN7_EPOCH,
  GEN7_FUNDING_UTXO,
  GEN7_PAYOUT_ADDRESSES,
  GEN7_POOL_ADDRESS,
  GEN7_SCRIPT_HASH,
  GEN7_TREASURY_SHARE_BPS,
  GEN7_WINDOW_OPEN_HEIGHT,
  assertGen7Config,
  buildExactFeeSettlement,
  makeGen7LoopConfig,
  mergeUtxos,
  parseExtraUtxoSpec,
  parseGen7Params,
} from '../src/loop/gen7.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import { validateSettlementTx } from '../src/loop/tx.ts'
import {
  DEFAULT_FULCRUM_API_BASE,
  fetchFulcrumUtxos,
  parseFulcrumUtxosResponse,
  sumUtxoValues,
} from '../src/loop/utxos.ts'

// ---------------------------------------------------------------------------
// Gen-7 epoch settle builder (M12Pool33 / p2sh32-gen6, unlock 983700).
//
//   tsx scripts-ops/build-gen7-983700.mjs \
//       --params docs/loop/m12pool33-gen7.json \
//       --pool-address bitcoincash:pvgwrxah5cftxj0upwp04py5qzwqy9hj0xy89svmjw8s9zr90r9tu4xdjnl82 \
//       --script-hash 10e19bb7a612b349fc0b82fa8494009c0216f2798872c19b938f02886578cabe \
//       [--utxos <file|fetch>] [--extra-utxo <txid:vout:valueSats>] \
//       [--out <file-or-dir>] [--api <fulcrum-url>]
//
// Facts enforced by hard assertions:
//   - contract M12Pool33 (p2sh32-gen6), NO feeCeiling constructor arg
//   - windowStart 983124 + window 576 -> locktime / CLTV floor 983700
//   - derived P2SH32 scriptHash / pool address / locking bytecode match
//   - payout targets: op1 (sam-ops), op2 (devops), treasury (hash160 whitelist)
//   - fee = EXACT serialized final tx size AND fee <= 600*nInputs + 2000
//   - equal op1/op2 split of the 80% operator pool + 20% treasury (2000 bps)
//
// Funding set: the embedded 50 000-sat funding UTXO plus any canary-payment
// UTXOs added with --extra-utxo or --utxos (merged, deduplicated).
//
// DRY RUN BY DEFAULT: writes unsigned-tx.hex + plan.json and validates offline
// with the BCH 2026 VM layout checks. This step never broadcasts (the
// unsigned tx cannot be submitted; use combine-gen7-983700.mjs --broadcast).
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/build-gen7-983700.mjs --params <json> --pool-address <addr> --script-hash <hex> [options]

Required:
  --params <file>            M12Pool33 Gen-7 params JSON (e.g. docs/loop/m12pool33-gen7.json)
  --pool-address <cashaddr>  expected Gen-7 pool P2SH32 address (hard-asserted)
  --script-hash <hex>        expected Gen-7 pool scriptHash, 64 hex (hard-asserted)

Options:
  --utxos <file|fetch>       UTXO list file (fulcrum JSON or our internal shape), or
                             "fetch" to query fulcrum at the pool address. Merged with
                             the embedded funding UTXO (deduplicated).
  --no-embedded-funding      do NOT force-add the embedded 50 000-sat funding UTXO
                             (GEN7_FUNDING_UTXO). Required when the funding outpoint has
                             ALREADY been consumed by an earlier consolidation/settle
                             (e.g. unlock-day flow: consolidate ALL pool UTXOs first, then
                             settle from the single carry-over UTXO) — including a spent
                             prevout makes the tx invalid at broadcast. UTXOs still come
                             from --utxos/--extra-utxo as usual.
  --extra-utxo <txid:vout:valueSats>  add a canary-payment UTXO (repeatable)
  --out <file-or-dir>        output target (default out/gen7). A directory gets
                             unsigned-tx.hex + plan.json; a .hex file writes the tx
                             there; a .json file writes the plan there.
  --api <url>                fulcrum API base (for --utxos fetch), default ${DEFAULT_FULCRUM_API_BASE}
  --broadcast                NOT SUPPORTED on the unsigned build step (combine broadcasts)
  --help

Writes the unsigned settle tx + plan and runs offline validation. NOTHING IS BROADCAST.`

const DEFAULT_OUT_DIR = resolve(process.cwd(), 'out/gen7')

function fail(message) {
  console.error(`\nERROR: ${message}\n\n${USAGE}\n`)
  process.exit(1)
}

function parseArgs(argv) {
  const positionals = []
  const flags = {}
  const extraUtxos = []
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (!arg.startsWith('--')) {
      positionals.push(arg)
      continue
    }
    const body = arg.slice(2)
    const eq = body.indexOf('=')
    const name = eq === -1 ? body : body.slice(0, eq)
    if (name === 'help' || name === 'broadcast' || name === 'no-embedded-funding') {
      flags[name] = true
      continue
    }
    const value = eq === -1 ? argv[i + 1] : body.slice(eq + 1)
    if (value === undefined || value.startsWith('--')) fail(`missing value for --${name}`)
    if (eq === -1) i += 1
    if (name === 'extra-utxo') extraUtxos.push(value)
    else flags[name] = value
  }
  return { positionals, flags, extraUtxos }
}

function readUtxosFile(file) {
  const parsed = JSON.parse(readFileSync(file, 'utf8'))
  const list = Array.isArray(parsed) ? parsed : parsed?.utxos
  if (!Array.isArray(list)) {
    // Single internal UTXO object e.g. { txid, vout, valueSatoshis }
    if (parsed && typeof parsed === 'object' && typeof parsed.txid === 'string' && 'vout' in parsed) {
      return parseFulcrumUtxosResponse({
        utxos: [{ tx_hash: parsed.txid, tx_pos: parsed.vout, value: parsed.valueSatoshis ?? parsed.value, height: parsed.height }],
      })
    }
    throw new Error(`UTXO file ${file} must be an array or { utxos: [...] }`)
  }
  if (list.some((entry) => entry && typeof entry === 'object' && 'tx_hash' in entry)) {
    return parseFulcrumUtxosResponse(parsed)
  }
  return parseFulcrumUtxosResponse({
    utxos: list.map((entry) => ({
      tx_hash: entry.txid,
      tx_pos: entry.vout,
      value: entry.valueSatoshis ?? entry.value,
      height: entry.height,
    })),
  })
}

function resolveOutPaths(outArg) {
  if (outArg === undefined) {
    const dir = DEFAULT_OUT_DIR
    return { dir, txPath: join(dir, 'unsigned-tx.hex'), planPath: join(dir, 'plan.json') }
  }
  const target = resolve(outArg)
  if (target.endsWith('.hex')) {
    const dir = dirname(target)
    return { dir, txPath: target, planPath: join(dir, 'plan.json') }
  }
  if (target.endsWith('.json')) {
    const dir = dirname(target)
    return { dir, txPath: join(dir, 'unsigned-tx.hex'), planPath: target }
  }
  return { dir: target, txPath: join(target, 'unsigned-tx.hex'), planPath: join(target, 'plan.json') }
}

async function main() {
  const { flags, extraUtxos } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  if (flags.broadcast === true) {
    fail('build-gen7-983700.mjs produces an UNSIGNED tx and cannot broadcast; it is dry-run only. Use combine-gen7-983700.mjs --broadcast.')
  }
  if (typeof flags.params !== 'string') fail('--params <json> is required')
  if (typeof flags['pool-address'] !== 'string') fail('--pool-address <addr> is required')
  if (typeof flags['script-hash'] !== 'string') fail('--script-hash <hex> is required')

  const expectedPoolAddress = flags['pool-address']
  const expectedScriptHash = flags['script-hash'].toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(expectedScriptHash)) {
    fail(`--script-hash must be 64 lowercase hex chars (P2SH32 hash256), got ${flags['script-hash']}`)
  }
  {
    const decoded = decodeCashAddress(expectedPoolAddress)
    if (typeof decoded === 'string') fail(`--pool-address is invalid: ${decoded}`)
    if (decoded.prefix !== 'bitcoincash') fail('--pool-address must be a mainnet (bitcoincash:) address')
    if (decoded.type !== 'p2sh' || decoded.payload.length !== 32) {
      fail('--pool-address must be P2SH32 (mainnet p2sh, 32-byte payload)')
    }
    if (binToHex(decoded.payload) !== expectedScriptHash) {
      fail(`ASSERTION FAILED: pool address hash ${binToHex(decoded.payload)} != --script-hash ${expectedScriptHash}`)
    }
  }

  const paramsDoc = JSON.parse(readFileSync(resolve(flags.params), 'utf8'))
  const params = parseGen7Params(paramsDoc)
  if (params.windowStart !== 983124n || params.window !== 576n) {
    throw new Error(
      `ASSERTION FAILED: Gen-7 params windowStart+window are ${params.windowStart}+${params.window}, ` +
        `expected 983124+576 (unlock ${GEN7_WINDOW_OPEN_HEIGHT})`,
    )
  }

  // (a) Gather the UTXO set: embedded funding UTXO + optional file/fetch + extra CLI specs.
  const collected = []
  if (typeof flags.utxos === 'string') {
    if (flags.utxos === 'fetch' || flags.utxos === 'fulcrum') {
      const fetched = await fetchFulcrumUtxos(expectedPoolAddress, {
        apiBase: typeof flags.api === 'string' ? flags.api : undefined,
      })
      console.log(`utxos fetched from fulcrum: ${fetched.length}`)
      collected.push(...fetched)
    } else {
      const file = resolve(flags.utxos)
      if (!existsSync(file)) fail(`--utxos file not found: ${file}`)
      const loaded = readUtxosFile(file)
      console.log(`utxos loaded from file: ${file} (${loaded.length})`)
      collected.push(...loaded)
    }
  }
  const extras = extraUtxos.map(parseExtraUtxoSpec)
  const noEmbeddedFunding = flags['no-embedded-funding'] === 'true' || flags['no-embedded-funding'] === true
  const baseUtxos = noEmbeddedFunding ? [] : [GEN7_FUNDING_UTXO]
  if (noEmbeddedFunding) {
    console.log('embedded funding UTXO EXCLUDED (--no-embedded-funding): settling from carry-over UTXO(s) only')
  }
  const utxos = mergeUtxos(baseUtxos, [...collected, ...extras])
  if (utxos.length === 0) throw new Error('ASSERTION FAILED: no pool UTXOs')
  const sumIn = sumUtxoValues(utxos)
  console.log(`pool UTXOs: ${utxos.length}, sumIn: ${sumIn} sats`)
  for (const utxo of utxos) {
    console.log(`  ${utxo.txid}:${utxo.vout}  ${utxo.valueSatoshis} sats`)
  }

  // (b) Derive config + hard-assert the exact Gen-7 M12Pool33 instance.
  const config = makeGen7LoopConfig(params, utxos, GEN7_EPOCH)
  assertGen7Config(config, {
    poolAddress: expectedPoolAddress,
    scriptHash: expectedScriptHash,
    windowOpenHeight: GEN7_WINDOW_OPEN_HEIGHT,
  })
  if (
    config.payout.sam.cashAddress !== GEN7_PAYOUT_ADDRESSES.sam ||
    config.payout.devops.cashAddress !== GEN7_PAYOUT_ADDRESSES.devops ||
    config.payout.treasury.cashAddress !== GEN7_PAYOUT_ADDRESSES.treasury
  ) {
    throw new Error(
      'ASSERTION FAILED: derived payout addresses differ from the documented Gen-7 destinations ' +
        `(sam=${config.payout.sam.cashAddress}, devops=${config.payout.devops.cashAddress}, treasury=${config.payout.treasury.cashAddress})`,
    )
  }
  console.log('contract:', 'M12Pool33 (p2sh32-gen6, no feeCeiling arg)')
  console.log('pool address:', config.poolAddress, '(P2SH32 mainnet)')
  console.log('scriptHash:', config.scriptHash, '(hash256)')
  console.log('windowOpenHeight:', config.windowOpenHeight)

  // (c) Build with fee == exact serialized final size; equal 80/20 split.
  const built = buildExactFeeSettlement(config, {
    epoch: GEN7_EPOCH,
    treasuryShareBps: GEN7_TREASURY_SHARE_BPS,
  })
  if (built.feeSats > built.feeBoundSats) {
    throw new Error(
      `ASSERTION FAILED: fee ${built.feeSats} > M12Pool33 bound ${built.feeBoundSats} ` +
        `(600 * ${built.inputCount} + 2000)`,
    )
  }
  const settlement = built.built.planDocument.settlement
  console.log('unsigned tx hex:', built.built.unsignedTxHex.slice(0, 40) + '…' + built.built.unsignedTxHex.slice(-12))
  console.log('locktime:', settlement.locktime, '| inputs:', settlement.inputCount ?? 1, '| outputs:', JSON.stringify(settlement.outputs))
  console.log(
    `payouts: sam=${built.plan.samSats} devops=${built.plan.devopsSats} ` +
      `treasury=${built.plan.treasurySats} fee=${built.plan.feeSats} (treasuryShareBps ${built.plan.treasuryShareBps ?? 0})`,
  )
  console.log(`fee bound: ${built.feeSats} <= ${built.feeBoundSats} (600 * ${built.inputCount} + 2000)`)

  const { dir, txPath, planPath } = resolveOutPaths(flags.out)
  mkdirSync(dir, { recursive: true })
  writeFileSync(txPath, built.built.unsignedTxHex + '\n')
  writeFileSync(planPath, JSON.stringify(built.built.planDocument, null, 2) + '\n')

  // (d) Post-write: re-read the written hex and validate offline.
  const writtenHex = readFileSync(txPath, 'utf8').trim()
  const validation = validateSettlementTx(writtenHex, config, built.plan)
  console.log('post-write validateSettlementTx: PASS')
  for (const output of validation.outputs) {
    console.log(`  output ${output.index}  ${output.valueSats} sats  ${output.scriptType}  ${output.address}`)
  }
  console.log(
    `sumIn ${validation.sumInSats} sats | sumOut ${validation.sumOutSats} sats | fee ${validation.feeSats} sats ` +
      `(exact final size ${built.finalSizeBytes} B, bound ${built.feeBoundSats})`,
  )
  console.log('WRITTEN:', `${txPath} + ${planPath}`)
  console.log('NOT BROADCAST. Next: sign-gen7-983700.mjs with op1 and op2 wallets.')
  console.log(
    `SUMMARY: gen7 settlement built (scriptHash ${config.scriptHash}, inputs ${utxos.length}, ` +
      `locktime ${config.windowOpenHeight}, fee ${validation.feeSats}) — NOT BROADCAST`,
  )
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
