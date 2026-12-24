import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { binToHex, hexToBin } from '@bitauth/libauth'
import {
  GEN7_POOL_ADDRESS,
  GEN7_SCRIPT_HASH,
  GEN7_WINDOW_OPEN_HEIGHT,
  assertGen7Config,
  expectedGen7Outputs,
  makeGen7LoopConfig,
  parseGen7Params,
} from '../src/loop/gen7.ts'
import { planFromJson } from '../src/loop/aggregate.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import { gen6FeeBound } from '../src/loop/config.ts'
import {
  decodeSettlementTx,
  evaluateSettlementVm,
  summarizeOutputs,
} from '../src/loop/tx.ts'
import { compareOutputsToPlan, verifyTransaction } from '../src/loop/verify.ts'

// ---------------------------------------------------------------------------
// Gen-7 epoch settle plan-match verifier (M12Pool33 / p2sh32-gen6, unlock 983700).
//
//   tsx scripts-ops/verify-gen7-983700.mjs <txid | tx-hex | tx-hex-file> <plan.json> \
//       [--params <json>] [--pool-address <addr>] [--script-hash <hex>] [--api <url>]
//
// Mirrors verify-gen3-982587.mjs, with the M12Pool33 rules:
//   - hard-asserts pool params/address/scriptHash/windowOpenHeight (983700)
//   - asserts conservation: sumIn == sumOut + fee, sumIn == plan.poolValueSats
//   - asserts locktime == 983700 and non-final input sequences
//   - asserts outputs match the plan (op1 sam / op2 devops / treasury legs)
//   - asserts fee == plan.feeSats, fee == exact serialized tx size,
//     and fee <= 600 * nInputs + 2000 (M12Pool33 formula bound)
//   - evaluates the final signed tx with the offline BCH 2026 VM
//
// A 64-hex argument is treated as a txid and fetched read-only via the
// fullstack.cash getRawTransaction route; a file path or raw tx hex is
// decoded locally with no network. Never broadcasts, no keys.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/verify-gen7-983700.mjs <txid | tx-hex | tx-hex-file> <plan.json> [options]

Options:
  --params <file>        M12Pool33 Gen-7 params JSON (default: embedded Gen-7 params)
  --pool-address <addr>  expected pool P2SH32 address
  --script-hash <hex>    expected scriptHash (64 hex)
  --api <url>            full-node API base (for txid lookup)
  --help

Read-only: never broadcasts, no keys. Exits non-zero on any assertion failure.`

const DEFAULT_PARAMS = {
  op1: '023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad',
  op2: '02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab',
  op3: '029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9',
  treasury: '22c8565e056cccf3f859aeda15484d7b2604a5fa',
  windowStart: '983124',
  window: '576',
}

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

function planUtxos(planDoc) {
  const settlement = planDoc.settlement ?? {}
  const inputs = Array.isArray(settlement.inputs)
    ? settlement.inputs
    : settlement.input
      ? [settlement.input]
      : []
  if (inputs.length === 0) throw new Error('plan JSON has no settlement input list')
  return inputs.map((entry) => ({
    txid: entry.txid,
    vout: entry.vout,
    valueSatoshis: BigInt(entry.valueSats),
  }))
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  const txRef = positionals[0] ?? flags.tx ?? flags.txid
  const planPath = positionals[1] ?? flags.plan
  if (!txRef || !planPath) fail('<txid | tx-hex | tx-hex-file> <plan.json> are required')

  const params = parseGen7Params(
    flags.params ? JSON.parse(readFileSync(resolve(flags.params), 'utf8')) : DEFAULT_PARAMS,
  )
  if (params.windowStart !== 983124n || params.window !== 576n) {
    throw new Error(
      `ASSERTION FAILED: Gen-7 params windowStart+window are ${params.windowStart}+${params.window}, expected 983124+576`,
    )
  }
  const planDoc = JSON.parse(readFileSync(resolve(planPath), 'utf8'))
  const plan = planFromJson(planDoc)
  console.log(`plan loaded from ${planPath} (epoch ${plan.epoch}, fee ${plan.feeSats} sats)`)

  const utxos = planUtxos(planDoc)
  const config = makeGen7LoopConfig(params, utxos, plan.epoch || 'gen7-983700')
  assertGen7Config(config, {
    poolAddress: flags['pool-address'] ?? GEN7_POOL_ADDRESS,
    scriptHash: (flags['script-hash'] ?? GEN7_SCRIPT_HASH).toLowerCase(),
    windowOpenHeight: GEN7_WINDOW_OPEN_HEIGHT,
  })
  if (
    typeof planDoc.settlement?.poolAddress === 'string' &&
    planDoc.settlement.poolAddress !== config.poolAddress
  ) {
    throw new Error(
      `ASSERTION FAILED: plan settlement poolAddress ${planDoc.settlement.poolAddress} != derived ${config.poolAddress}`,
    )
  }

  let rawHex
  let result = null
  const isTxid = /^[0-9a-fA-F]{64}$/.test(txRef)
  if (isTxid) {
    // Read-only fetch of the broadcast tx (no broadcast, no keys).
    result = await verifyTransaction({
      txid: txRef,
      plan,
      config,
      apiBase: typeof flags.api === 'string' ? flags.api : undefined,
    })
    rawHex = result.rawHex
  } else {
    const maybeFile = resolve(txRef)
    if (existsSync(maybeFile)) {
      rawHex = readFileSync(maybeFile, 'utf8').trim().replace(/^0x/i, '').toLowerCase()
    } else if (/^[0-9a-fA-F]+$/.test(txRef) && txRef.length % 2 === 0) {
      rawHex = txRef.trim().replace(/^0x/i, '').toLowerCase()
    } else {
      fail(`'${txRef}' is not a 64-hex txid, a readable tx hex file, or raw tx hex`)
    }
  }
  if (!/^[0-9a-f]+$/.test(rawHex) || rawHex.length % 2 !== 0) {
    fail('transaction hex is not valid even-length hex')
  }

  const tx = decodeSettlementTx(rawHex)
  const outputs = summarizeOutputs(tx)
  const sumIn = utxos.reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n)
  const sumOut = outputs.reduce((sum, output) => sum + output.valueSats, 0n)
  const feeSats = sumIn - sumOut
  const feeBound = gen6FeeBound(tx.inputs.length)
  const txSizeBytes = rawHex.length / 2
  const comparison = result?.comparison ?? compareOutputsToPlan(outputs, config, plan)

  let failures = 0
  function check(label, ok, detail) {
    if (!ok) failures += 1
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? `  (${detail})` : ''}`)
  }

  const expectedInputs = utxos.map((utxo) => `${utxo.txid}:${utxo.vout}`).sort()
  const actualInputs = tx.inputs
    .map((input) => `${binToHex(input.outpointTransactionHash)}:${input.outpointIndex}`)
    .sort()
  check('input count matches plan', tx.inputs.length === utxos.length, `${tx.inputs.length} vs ${utxos.length}`)
  check(
    'input outpoints match plan pool UTXOs',
    JSON.stringify(actualInputs) === JSON.stringify(expectedInputs),
    actualInputs.length === expectedInputs.length ? 'set match' : actualInputs.join(','),
  )
  check('sumIn == plan poolValueSats', sumIn === plan.poolValueSats, `${sumIn} vs ${plan.poolValueSats}`)
  check(
    'locktime == window open height (983700)',
    tx.locktime === Number(GEN7_WINDOW_OPEN_HEIGHT),
    `${tx.locktime} vs ${GEN7_WINDOW_OPEN_HEIGHT}`,
  )
  check(
    'all input sequences non-final (0xfffffffe)',
    tx.inputs.every((input) => input.sequenceNumber === 0xfffffffe),
    [...new Set(tx.inputs.map((input) => `0x${input.sequenceNumber.toString(16)}`))].join(','),
  )

  const expected = expectedGen7Outputs(config, plan)
  for (const leg of expected) {
    const match = outputs.find(
      (output) =>
        output.scriptType === 'p2pkh' &&
        output.valueSats === leg.valueSats &&
        output.hash160Hex === leg.hash160Hex,
    )
    check(
      `output ${leg.label}: ${leg.valueSats} sats -> ${leg.hash160Hex}`,
      Boolean(match),
      match ? `output ${match.index} ${match.address}` : 'missing',
    )
  }
  check('output count matches plan', outputs.length === expected.length, `${outputs.length} vs ${expected.length}`)
  check(
    'value conservation: sumIn == sumOut + fee',
    sumIn === sumOut + feeSats && sumOut === plan.samSats + plan.devopsSats + plan.op3Sats + plan.treasurySats,
    `${sumIn} == ${sumOut} + ${feeSats}`,
  )
  check('fee matches plan', feeSats === plan.feeSats, `${feeSats} vs ${plan.feeSats}`)
  check(
    'fee == exact serialized tx size',
    BigInt(txSizeBytes) === feeSats,
    `${feeSats} sats vs ${txSizeBytes} bytes`,
  )
  check(
    'fee <= M12Pool33 formula bound (600*n + 2000)',
    feeSats >= 0n && feeSats <= feeBound,
    `${feeSats} <= ${feeBound} (600 * ${tx.inputs.length} + 2000)`,
  )
  check('no change output back to the pool', !outputs.some((output) => output.address === config.poolAddress), 'pool drained')

  const vmError = evaluateSettlementVm(tx, config)
  check('BCH 2026 VM evaluation', vmError === undefined, vmError ?? 'ACCEPT')

  check(
    'compareOutputsToPlan',
    comparison ? comparison.ok : false,
    comparison ? (comparison.ok ? 'plan match' : comparison.errors.join('; ')) : 'no comparison',
  )

  if (result) {
    const conf = result.confirmations
    if (conf.confirmations !== undefined) {
      console.log(`confirmations ${conf.confirmations}${conf.confirmations === 0 ? ' (mempool / unconfirmed)' : ''}`)
    } else if (conf.confirmedUnknownDepth) {
      console.log(`confirmations unknown (confirmed in block ${conf.blockHash})`)
    } else {
      console.log('confirmations unknown (route returned no block data)')
    }
    if (conf.height !== undefined) console.log(`block height  ${conf.height}`)
    if (result.tipHeight !== undefined) console.log(`chain tip     ${result.tipHeight}`)
  }
  console.log(`pool address  ${config.poolAddress}`)
  console.log(`scriptHash    ${config.scriptHash}`)
  for (const output of outputs) {
    console.log(`output ${output.index}  ${output.valueSats} sats  ${output.scriptType}  ${output.address}`)
  }

  if (failures > 0) {
    console.log(`SUMMARY: VERIFY FAILED (${failures} assertion(s))`)
    process.exitCode = 1
  } else {
    console.log(
      `SUMMARY: VERIFY PASS (fee ${feeSats} sats, ${tx.inputs.length} input(s), ${outputs.length} outputs, ` +
        `bound ${feeBound})`,
    )
  }
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
