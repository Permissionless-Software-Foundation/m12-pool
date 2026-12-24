import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { binToHex, decodeCashAddress, hash160, hexToBin } from '@bitauth/libauth'
import {
  GEN0_LOOP,
  GEN5_CONTRACT_TYPE,
  GEN6_CONTRACT_TYPE,
  makeLoopConfig,
  p2pkhAddress,
} from '../src/loop/config.ts'
import { REAL_PUBKEYS } from '../src/lib/pool.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import {
  DEFAULT_CONSOLIDATION_COUNT,
  buildConsolidation,
  selectConsolidationUtxos,
} from '../src/loop/consolidate.ts'
import {
  DEFAULT_FULCRUM_API_BASE,
  fetchFulcrumUtxos,
  parseFulcrumUtxosResponse,
  sumUtxoValues,
} from '../src/loop/utxos.ts'

// ---------------------------------------------------------------------------
// M12Pool32 (Gen-5) / M12Pool33 (Gen-6) carry-over consolidation builder
//
// TRIGGER (docs/verification.md §4.2): run a carry-over consolidation whenever
// the pool UTXOs cross 12 — do NOT wait until a settle is due. At 18+ inputs a
// gather within the 10 000-sat feeCeiling is impossible at 1 sat/B (19 inputs
// would need ~10 733 B = 10 733 sats > 10 000), so an unconsolidated pool
// blocks the next weekly settle — this happened to Gen-6 on 2026-12-23.
//
// A single gather settlement of 19 pool UTXOs costs ~10 733 B at 1 sat/B,
// above the contract's 10 000-sat feeCeiling (docs/verification.md §4.2).
// This script consolidates k pool UTXOs into ONE pool UTXO via the contract's
// carryOver path:
//   - fetches ALL pool UTXOs from fulcrum (or a cached --utxos file)
//   - selects the k LARGEST by value (ties: txid, then vout; deterministic)
//   - spends them in ONE tx with carryOver=true unlock selection
//     (a1=true, a2=true, a3=false, carryOver=true)
//   - ONE output back to the SAME pool address: value = sumIn - fee
//   - locktime = windowStart + window (CLTV floor), non-final sequences
//   - fee defaults to the serialized final tx size at 1 sat/B (built with
//     65-byte signature placeholders = exact signed size); HARD-REFUSES
//     if fee > feeCeiling (10000) or below the 1 sat/B minimum
//   - validates offline, asserts conservation and runs the BCH 2026 VM
//     carryOver self-check
//   - writes <out>/unsigned-tx.hex + consolidation.json
//
// --permissionless (M12Pool33 / Gen-6 ONLY):
//   - no operator signatures are gathered: carryOver=true is signatureless on
//     the merge-only path (nInputs >= 2)
//   - nInputs >= 2 is enforced client-side (single-input carry-over stays on
//     the signed 2-of-3 path)
//   - fee = exact serialized size at 1 sat/B, asserted <= 600*nInputs + 2000
//     (the in-script formula bound on both paths)
//   - the written unsigned-tx.hex IS the FINAL transaction (no sign/combine
//     step): the BCH 2026 VM is evaluated directly on it
//
// Usage:
//   tsx scripts-ops/consolidate-pool.mjs --params <gen6-params.json> \
//       --pool-address <cashaddr> --script-hash <64hex> \
//       [--count 12] [--fee <sats>] [--permissionless] [--utxos <file>] \
//       [--out <dir>] [--window-open-height <n>] [--api <url>]
//
// NEVER broadcasts. Non-permissionless: next sign-gen5-pool.mjs (op1, op2) then
// combine-gen5-pool.mjs. Permissionless: the tx is final; broadcast it directly.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/consolidate-pool.mjs [options]

Required:
  --params <file>              Contract params JSON (see docs/loop/gen6-pool.TEMPLATE.json)
  --pool-address <cashaddr>    expected P2SH32 pool address (hard-asserted)
  --script-hash <hex>          expected pool scriptHash, 64 hex (hash256 of the redeem
                               script, hard-asserted)

Options:
  --count <k>                  number of pool UTXOs to consolidate, default ${DEFAULT_CONSOLIDATION_COUNT}
                               (selection rule: the k largest by value, ties by txid/vout)
  --fee <sats>                 explicit fee; default = estimated final tx size at 1 sat/B.
                               Must be >= 1 sat/B and <= the fee bound (Gen-5 fixed
                               feeCeiling 10000; M12Pool33 formula 600*nInputs + 2000).
  --permissionless             M12Pool33 (Gen-6) signatureless carry-over: no op sigs,
                               carryOver=true, nInputs >= 2 enforced, fee = exact
                               serialized size <= 600*nInputs + 2000. The output tx is
                               FINAL (no sign/combine step).
  --utxos <file>               read a cached UTXO list (fulcrum JSON or our JSON list)
                               instead of fetching from fulcrum
  --out <dir>                  output directory, default out/consolidate
  --window-open-height <n>     optional extra assertion on derived windowStart+window
  --api <url>                  fulcrum API base, default ${DEFAULT_FULCRUM_API_BASE}
  --help

Writes <out>/unsigned-tx.hex + consolidation.json and validates the written tx
offline (including the BCH 2026 VM carryOver self-check). NOTHING IS BROADCAST.`

const DEFAULT_OUT_DIR = resolve(process.cwd(), 'out/consolidate')
const EXPECTED_TREASURY_HASH160 = GEN0_LOOP.treasuryHash160
const PERMISSIONLESS_FEE_PER_INPUT = 600n
const PERMISSIONLESS_FEE_BASE = 2000n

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
    if (name === 'help' || name === 'permissionless') {
      flags[name] = true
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
      `ASSERTION FAILED: params treasury ${treasury} != documented treasury ` +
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
    raw,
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
  const { flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  if (typeof flags.params !== 'string') fail('--params <params.json> is required')
  if (typeof flags['pool-address'] !== 'string') fail('--pool-address <cashaddr> is required')
  if (typeof flags['script-hash'] !== 'string') fail('--script-hash <64hex> is required')

  const permissionless = flags.permissionless === true
  const paramsConfig = parseParams(resolve(flags.params))
  const EXPECTED_POOL_ADDRESS = flags['pool-address']
  const EXPECTED_SCRIPT_HASH = flags['script-hash'].toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(EXPECTED_SCRIPT_HASH)) {
    fail(
      `--script-hash must be 64 lowercase hex chars (P2SH32 hash256 of the redeem script), ` +
        `got ${flags['script-hash']}`,
    )
  }

  // Assert the address is mainnet P2SH32 (32-byte payload) and agrees with
  // --script-hash before doing any network work.
  {
    const decoded = decodeCashAddress(EXPECTED_POOL_ADDRESS)
    if (typeof decoded === 'string') fail(`--pool-address is invalid: ${decoded}`)
    if (decoded.prefix !== 'bitcoincash') fail('--pool-address must be a mainnet (bitcoincash:) address')
    if (decoded.type !== 'p2sh') fail('--pool-address must be a P2SH address')
    if (decoded.payload.length !== 32) {
      fail(
        `--pool-address must be P2SH32 (32-byte payload), got ${decoded.payload.length} bytes`,
      )
    }
    const addressHash = binToHex(decoded.payload)
    if (addressHash !== EXPECTED_SCRIPT_HASH) {
      fail(`ASSERTION FAILED: pool address hash ${addressHash} != --script-hash ${EXPECTED_SCRIPT_HASH}`)
    }
  }

  let count = DEFAULT_CONSOLIDATION_COUNT
  if (typeof flags.count === 'string') {
    if (!/^[0-9]+$/.test(flags.count)) fail(`--count must be a positive integer, got ${flags.count}`)
    count = Number(flags.count)
  }
  let feeSats
  if (typeof flags.fee === 'string') {
    if (!/^[0-9]+$/.test(flags.fee)) fail(`--fee must be a non-negative integer, got ${flags.fee}`)
    feeSats = BigInt(flags.fee)
  }

  // (a) Fetch ALL UTXOs at the pool address (or load the cached fixture).
  let allUtxos
  if (typeof flags.utxos === 'string') {
    allUtxos = readUtxosFile(resolve(flags.utxos))
    console.log('utxos loaded from file:', resolve(flags.utxos))
  } else {
    allUtxos = await fetchFulcrumUtxos(EXPECTED_POOL_ADDRESS, {
      apiBase: typeof flags.api === 'string' ? flags.api : undefined,
    })
    console.log('utxos fetched from fulcrum:', allUtxos.length)
  }
  if (allUtxos.length === 0) {
    throw new Error(`ASSERTION FAILED: no UTXOs at pool address ${EXPECTED_POOL_ADDRESS}`)
  }
  const totalIn = sumUtxoValues(allUtxos)
  console.log(`pool UTXOs: ${allUtxos.length}, total: ${totalIn} sats`)
  for (const utxo of allUtxos) {
    console.log(`  ${utxo.txid}:${utxo.vout}  ${utxo.valueSatoshis} sats`)
  }

  // (b) Select the k largest pool UTXOs.
  const selected = selectConsolidationUtxos(allUtxos, count)
  console.log(
    `selected ${selected.length} of ${allUtxos.length} UTXOs (rule: largest-value, ` +
      `ties txid/vout); selected sumIn: ${sumUtxoValues(selected)} sats`,
  )

  // Permissionless mode is M12Pool33 (Gen-6) only and merge-only: enforce the
  // nInputs >= 2 gate client-side before any tx is composed.
  if (permissionless && selected.length < 2) {
    fail(
      `--permissionless requires at least 2 pool inputs (merge-only), got ${selected.length}; ` +
        'single-input carry-over needs 2-of-3 signatures (drop --permissionless)',
    )
  }

  // (c) Build config from params + the selected inputs, then hard-assert.
  const payoutTarget = (role, hash160Hex) => ({
    role,
    hash160Hex,
    cashAddress: p2pkhAddress(hash160Hex),
  })
  const config = makeLoopConfig({
    label: permissionless ? 'pool-consolidation-permissionless' : 'pool-consolidation',
    contractType: permissionless ? GEN6_CONTRACT_TYPE : GEN5_CONTRACT_TYPE,
    params: {
      op1: paramsConfig.op1,
      op2: paramsConfig.op2,
      op3: paramsConfig.op3,
      treasury: paramsConfig.treasury,
      windowStart: paramsConfig.windowStart,
      window: paramsConfig.window,
      // M12Pool33 has NO feeCeiling constructor arg; Gen-5 keeps it.
      ...(permissionless ? {} : { feeCeiling: paramsConfig.feeCeiling }),
    },
    utxo: selected[0],
    utxos: selected,
    payout: {
      sam: payoutTarget('op1', binToHex(hash160(paramsConfig.op1))),
      devops: payoutTarget('op2', binToHex(hash160(paramsConfig.op2))),
      treasury: payoutTarget('treasury', binToHex(paramsConfig.treasury)),
    },
  })
  if (config.scriptHash !== EXPECTED_SCRIPT_HASH) {
    throw new Error(
      `ASSERTION FAILED: derived scriptHash ${config.scriptHash} != expected ` +
        `${EXPECTED_SCRIPT_HASH} (params are wrong — DO NOT proceed)`,
    )
  }
  if (config.poolAddress !== EXPECTED_POOL_ADDRESS) {
    throw new Error(
      `ASSERTION FAILED: derived pool address ${config.poolAddress} != expected ${EXPECTED_POOL_ADDRESS}`,
    )
  }
  if (permissionless) {
    if (config.contractType !== GEN6_CONTRACT_TYPE) {
      throw new Error(
        `ASSERTION FAILED: derived contractType ${config.contractType} != ${GEN6_CONTRACT_TYPE} ` +
          '(M12Pool33 permissionless mode)',
      )
    }
  } else if (config.contractType !== 'p2sh32') {
    throw new Error(`ASSERTION FAILED: derived contractType ${config.contractType} != p2sh32`)
  }
  if (config.lockingBytecodeHex !== `aa20${EXPECTED_SCRIPT_HASH}87`) {
    throw new Error(
      `ASSERTION FAILED: derived locking bytecode ${config.lockingBytecodeHex} != ` +
        `aa20${EXPECTED_SCRIPT_HASH}87 (expected P2SH32 form)`,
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
  console.log('windowOpenHeight:', config.windowOpenHeight, '(locktime = windowStart + window)')
  console.log('mode:', permissionless ? 'PERMISSIONLESS (M12Pool33, no signatures)' : 'signed (2-of-3)')
  console.log(
    permissionless
      ? `fee bound: 600 * nInputs + 2000 (formula; ${config.feeCeilingSats} sats for ${config.utxos.length} inputs)`
      : `feeCeiling: ${config.feeCeilingSats} sats`,
  )

  // (d) Build, validate, fee-cap and VM self-check the carry-over tx.
  const built = buildConsolidation(config, {
    ...(feeSats === undefined ? {} : { feeSats }),
    ...(permissionless ? { permissionless: true } : {}),
  })
  // Client-side assertion of the fee bound (formula on Gen-6, ceiling on Gen-5).
  const expectedBound = permissionless
    ? PERMISSIONLESS_FEE_PER_INPUT * BigInt(built.inputCount) + PERMISSIONLESS_FEE_BASE
    : config.feeCeilingSats
  if (built.feeSats > expectedBound) {
    throw new Error(
      `ASSERTION FAILED: fee ${built.feeSats} sats exceeds the fee bound ${expectedBound} sats`,
    )
  }
  if (permissionless && built.inputCount < 2) {
    throw new Error(
      `ASSERTION FAILED: permissionless carry-over has ${built.inputCount} input(s), need >= 2`,
    )
  }
  const output = built.validation.outputs[0]
  console.log('')
  console.log(
    `inputs: ${built.inputCount} | sumIn: ${built.sumInSats} sats | fee: ${built.feeSats} sats ` +
      `(${feeSats === undefined ? 'computed at 1 sat/B' : 'explicit --fee'})`,
  )
  console.log(
    permissionless
      ? `exact final tx size: ${built.estimatedFinalSizeBytes} bytes (signatureless)`
      : `estimated final tx size: ${built.estimatedFinalSizeBytes} bytes`,
  )
  console.log(
    `carryOver unlock selection: a1=${built.selection.a1} a2=${built.selection.a2} ` +
      `a3=${built.selection.a3} carryOver=${built.selection.carryOver}`,
  )
  console.log(
    `output 0: ${output.valueSats} sats -> ${output.address} (${output.scriptType}) ` +
      `lock ${output.lockingBytecodeHex.slice(0, 16)}…${output.lockingBytecodeHex.slice(-8)}`,
  )
  console.log(`conservation: sumOut ${built.sumOutSats} + fee ${built.feeSats} == sumIn ${built.sumInSats} PASS`)
  console.log(
    permissionless
      ? 'validatePermissionlessConsolidationTx: PASS (no sigs, >= 2 inputs, one pool output, formula bound)'
      : 'validateConsolidationTx: PASS',
  )
  console.log(
    `VM verdict: ${built.vmSelfCheck} (` +
      (permissionless
        ? 'BCH 2026 VM evaluated directly on the signatureless final tx)'
        : 'BCH 2026 carryOver path self-check, throwaway-key twin; unsigned tx)'),
  )

  const outDir = typeof flags.out === 'string' ? resolve(flags.out) : DEFAULT_OUT_DIR
  mkdirSync(outDir, { recursive: true })
  writeFileSync(`${outDir}/unsigned-tx.hex`, built.unsignedTxHex + '\n')
  const consolidationDoc = {
    kind: permissionless ? 'm12-pool-consolidation-permissionless' : 'm12-pool-consolidation',
    carryOver: true,
    permissionless: built.permissionless,
    signatureless: built.permissionless,
    contract: permissionless ? 'M12Pool33' : 'M12Pool32',
    contractType: config.contractType,
    network: 'mainnet',
    selection: built.selection,
    selectionRule: built.selectionRule,
    poolAddress: config.poolAddress,
    poolScriptHash: config.scriptHash,
    poolLockingBytecode: config.lockingBytecodeHex,
    poolRedeemScript: config.redeemScriptHex,
    params: {
      op1: binToHex(config.params.op1),
      op2: binToHex(config.params.op2),
      op3: binToHex(config.params.op3),
      treasury: binToHex(config.params.treasury),
      windowStart: config.params.windowStart.toString(),
      window: config.params.window.toString(),
      ...(config.params.feeCeiling === undefined
        ? {}
        : { feeCeiling: config.params.feeCeiling.toString() }),
    },
    locktime: built.locktime,
    sequence: built.sequence,
    sighashType: built.permissionless ? 'none (signatureless)' : built.sighashType,
    inputCount: built.inputCount,
    inputs: config.utxos.map((utxo) => ({
      txid: utxo.txid,
      vout: utxo.vout,
      valueSats: utxo.valueSatoshis.toString(),
    })),
    sumInSats: built.sumInSats.toString(),
    feeSats: built.feeSats.toString(),
    feeBoundSats: built.feeBoundSats.toString(),
    ...(permissionless ? { feeBoundFormula: '600 * nInputs + 2000' } : {}),
    finalTx: built.permissionless,
    estimatedFinalSizeBytes: built.estimatedFinalSizeBytes,
    output: {
      index: 0,
      valueSats: output.valueSats.toString(),
      lockingBytecode: output.lockingBytecodeHex,
      address: output.address,
      scriptType: output.scriptType,
    },
    vmSelfCheck: built.vmSelfCheck,
    broadcast: false,
  }
  writeFileSync(`${outDir}/consolidation.json`, JSON.stringify(consolidationDoc, null, 2) + '\n')

  console.log('')
  console.log('WRITTEN:', `${outDir}/unsigned-tx.hex + ${outDir}/consolidation.json`)
  if (permissionless) {
    console.log(
      'NOT BROADCAST. This tx is FINAL (signatureless permissionless carry-over): ' +
        'no op signatures or combine step are needed.',
    )
  } else {
    console.log(
      'NOT BROADCAST. Next: each operator signs every input with scripts-ops/sign-gen5-pool.mjs',
    )
  }
  console.log(
    `SUMMARY: ${permissionless ? 'PERMISSIONLESS ' : ''}carryOver consolidation built ` +
      `(contract ${permissionless ? 'M12Pool33' : 'M12Pool32'}, scriptHash ${config.scriptHash}, ` +
      `inputs ${built.inputCount}, tx size ${built.estimatedFinalSizeBytes} B, ` +
      `fee ${built.feeSats} sats <= bound ${built.feeBoundSats}, ` +
      `VM ${built.vmSelfCheck}) — NOT BROADCAST`,
  )
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
