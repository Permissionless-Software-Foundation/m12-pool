import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { binToHex, hexToBin } from '@bitauth/libauth'
import { readFileSync } from 'node:fs'
import { planFromJson } from '../src/loop/aggregate.ts'
import { decodeSettlementTx, summarizeOutputs } from '../src/loop/tx.ts'
import { verifyTransaction } from '../src/loop/verify.ts'

// Gen-1 weekly pool params (windowStart 981,475, window 1,008 → unlock 982,483)
const params = {
  op1: hexToBin('023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad'),
  op2: hexToBin('02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab'),
  op3: hexToBin('029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9'),
  treasury: hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
  windowStart: 981475n,
  window: 1008n,
  feeCeiling: 10000n,
}
const config = makeLoopConfig({
  label: 'gen1-weekly-982483',
  params,
  utxo: { txid: '446ce38579456932985e46f059720653b1e7530c8d9803c6fbad0a1aa917deed', vout: 0, valueSatoshis: 50000n },
  payout: GEN0_LOOP.payout,
  operators: ['op1', 'op2'],
})

// HARD ASSERTIONS — same as combine-gen1-982483.mjs.
const EXPECTED_SCRIPT_HASH = 'b0e83b707672ba9e8a0210a50b7afb6c1d6f6044'
const EXPECTED_POOL_ADDRESS = 'bitcoincash:pzcwswmsweet4852qgg22zm6ldkp6mmqgsrcm4mpvv'
const EXPECTED_WINDOW_OPEN_HEIGHT = 982483n
if (config.scriptHash !== EXPECTED_SCRIPT_HASH) {
  throw new Error(
    `ASSERTION FAILED: derived scriptHash ${config.scriptHash} != expected ${EXPECTED_SCRIPT_HASH} ` +
      '(params are wrong — DO NOT proceed)',
  )
}
if (config.windowOpenHeight !== EXPECTED_WINDOW_OPEN_HEIGHT) {
  throw new Error(
    `ASSERTION FAILED: derived windowOpenHeight ${config.windowOpenHeight} != expected ` +
      `${EXPECTED_WINDOW_OPEN_HEIGHT} (params are wrong — DO NOT proceed)`,
  )
}
if (config.poolAddress !== EXPECTED_POOL_ADDRESS) {
  throw new Error(
    `ASSERTION FAILED: derived pool address ${config.poolAddress} != expected ${EXPECTED_POOL_ADDRESS}`,
  )
}

// argv: <txid> <plan.json path>
const txid = process.argv[2]
const planPath = process.argv[3]
if (!txid || !planPath) {
  console.error('usage: tsx scripts-ops/verify-gen1-982483.mjs <txid> <plan.json>')
  process.exit(1)
}
const plan = planFromJson(JSON.parse(readFileSync(planPath, 'utf8')))
console.log(`plan loaded from ${planPath} (epoch ${plan.epoch}, fee ${plan.feeSats} sats)`)

// Read-only: fetches raw tx hex via the fullstack.cash getRawTransaction route
// (same code path as src/loop/verify.ts), never broadcasts, no keys.
const result = await verifyTransaction({ txid, plan, config })
const tx = decodeSettlementTx(result.rawHex)
const outputs = summarizeOutputs(tx)

const input = tx.inputs[0]
const inputTxid = input ? binToHex(input.outpointTransactionHash) : '(none)'
const feeSats = plan.poolValueSats - outputs.reduce((sum, o) => sum + o.valueSats, 0n)

let failures = 0
function check(label, ok, detail) {
  if (!ok) failures += 1
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? `  (${detail})` : ''}`)
}

check('single input', tx.inputs.length === 1, `${tx.inputs.length} input(s)`)
check(
  'input outpoint == pool UTXO',
  inputTxid === config.utxo.txid && input?.outpointIndex === config.utxo.vout,
  `${inputTxid}:${input?.outpointIndex} vs ${config.utxo.txid}:${config.utxo.vout}`,
)
check(
  'input value == plan pool value',
  plan.poolValueSats === config.utxo.valueSatoshis,
  `${plan.poolValueSats} sats (pool UTXO ${config.utxo.valueSatoshis})`,
)
check('locktime == window open height', tx.locktime === Number(config.windowOpenHeight), `${tx.locktime} vs ${config.windowOpenHeight}`)
check('input sequence non-final', input?.sequenceNumber === 0xfffffffe, `0x${(input?.sequenceNumber ?? 0).toString(16)}`)

// Both outputs: values + hash160s, compared against the plan's payout legs.
const expected = [
  { valueSats: plan.samSats, hash160Hex: config.payout.sam.hash160Hex, label: 'sam/op1' },
  { valueSats: plan.devopsSats, hash160Hex: config.payout.devops.hash160Hex, label: 'devops/op2' },
  ...(plan.treasurySats > 0n
    ? [{ valueSats: plan.treasurySats, hash160Hex: config.payout.treasury.hash160Hex, label: 'treasury' }]
    : []),
]
for (const leg of expected) {
  const match = outputs.find(
    (o) => o.scriptType === 'p2pkh' && o.valueSats === leg.valueSats && o.hash160Hex === leg.hash160Hex,
  )
  check(
    `output ${leg.label}: ${leg.valueSats} sats -> ${leg.hash160Hex}`,
    Boolean(match),
    match ? `output ${match.index} ${match.address}` : 'missing',
  )
}
check('output count matches plan', outputs.length === expected.length, `${outputs.length} vs ${expected.length}`)
check('fee matches plan', feeSats === plan.feeSats, `${feeSats} vs ${plan.feeSats}`)
check('fee <= ceiling', feeSats >= 0n && feeSats <= config.feeCeilingSats, `${feeSats} <= ${config.feeCeilingSats}`)

const comparison = result.comparison
check(
  'compareOutputsToPlan',
  comparison ? comparison.ok : false,
  comparison ? (comparison.ok ? 'plan match' : comparison.errors.join('; ')) : 'no comparison',
)

// Confirmation info.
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
console.log(`pool address  ${config.poolAddress}`)
console.log(`scriptHash    ${config.scriptHash}`)
for (const output of outputs) {
  console.log(`output ${output.index}  ${output.valueSats} sats  ${output.scriptType}  ${output.address}`)
}

if (failures > 0) {
  console.log(`SUMMARY: VERIFY FAILED (${failures} assertion(s)) for txid ${txid}`)
  process.exitCode = 1
} else {
  console.log(`SUMMARY: VERIFY PASS for txid ${txid} (fee ${feeSats} sats)`)
}
