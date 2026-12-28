import { makeLoopConfig, GEN0_LOOP, GEN5_CONTRACT_TYPE, p2pkhAddress } from '../src/loop/config.ts'
import { binToHex, hash160, hexToBin } from '@bitauth/libauth'
import { readdirSync, readFileSync } from 'node:fs'
import { planFromJson } from '../src/loop/aggregate.ts'
import { decodeSettlementTx, summarizeOutputs } from '../src/loop/tx.ts'
import { verifyTransaction } from '../src/loop/verify.ts'

// ---------------------------------------------------------------------------
// Gen-6 council-epoch GATHER settlement verifier (multi-input, carryOver=false)
//
//   tsx scripts-ops/verify-gen6-gather.mjs <txid> <plan.json> [utxos-dir]
//
// Unlike verify-gen1/2/3 (single funding UTXO), the Gen-6 gather spends the
// post-consolidation pool set (8 inputs). This verifier therefore:
//   - hard-asserts the pool params/address/scriptHash/windowOpenHeight
//   - checks EVERY input belongs to the pool address (by outpoint match against
//     the consolidation-era UTXO set supplied as JSON, or by on-chain address
//     check if omitted)
//   - checks locktime == windowOpenHeight and every input sequence non-final
//   - checks the three payout legs (sam/op1, devops/op2, treasury) by value +
//     hash160, output count, fee, and conservation against poolValueSats
//   - reports confirmation depth / block height
//
// READ-ONLY: fetches the raw tx via the fullstack.cash getRawTransaction route.
// Never broadcasts, no keys.
// ---------------------------------------------------------------------------

// Gen-6 council-epoch pool params (windowStart 982,724, window 288 → unlock 983,012)
const params = {
  op1: hexToBin('023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad'),
  op2: hexToBin('02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab'),
  op3: hexToBin('029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9'),
  treasury: hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
  windowStart: 982724n,
  window: 288n,
  feeCeiling: 10000n,
}

const EXPECTED_SCRIPT_HASH = '9c7445fecd1e413a5ab31e7a1ffb9ef62a9f35a84fead7089f73683ac525b54a'
const EXPECTED_POOL_ADDRESS =
  'bitcoincash:pww8g307e50yzwj6kv0858lmnmmz48e44p8744cgnaekswk9yk655mtvckw3q'
const EXPECTED_WINDOW_OPEN_HEIGHT = 983012n

const payoutTarget = (role, hash160Hex) => ({ role, hash160Hex, cashAddress: p2pkhAddress(hash160Hex) })
const config = makeLoopConfig({
  label: 'gen6-council-gather',
  contractType: GEN5_CONTRACT_TYPE,
  params,
  utxo: {
    txid: '06fc2c726633da212b4060929d95ff7c809d7a183beae7bd9a5a68d280222252',
    vout: 0,
    valueSatoshis: 177887n,
  },
  utxos: [
    { txid: '06fc2c726633da212b4060929d95ff7c809d7a183beae7bd9a5a68d280222252', vout: 0, valueSatoshis: 177887n },
    { txid: 'ef2a56096816616e1664d97bd8c6def916993245f284d7f4cb4aab8b1b0aefbf', vout: 0, valueSatoshis: 600n },
    { txid: 'd0ce82004455939bf4dd9c19ce352ad4c9350c7b758a3fc6762bd0d0f11d3d40', vout: 0, valueSatoshis: 600n },
    { txid: 'a0ee7e7fd1ecadacf86dd7f8cfb1079a628649c2f670299c21aeb045ccd1feb0', vout: 0, valueSatoshis: 600n },
    { txid: 'aed9193af95b7eb793e2b2fcaf1d5170b4efb6361e244907fb2a25f910f4ba24', vout: 0, valueSatoshis: 600n },
    { txid: 'bacfc9fcae9cdb079227d9e714a07a92ebaa981b5f5a2c0d6771a729fd07e59c', vout: 0, valueSatoshis: 600n },
    { txid: 'bd5eec34ce14894bc6cf68940fc1e8651cb79b692b57ae0a0368d2fbdf5918cf', vout: 0, valueSatoshis: 600n },
    { txid: 'aaf7f6c6c651ff12070d8c421bf6d76eeaabc89936a5fcc6b84779da55ec2054', vout: 0, valueSatoshis: 600n },
  ],
  payout: {
    sam: payoutTarget('op1', binToHex(hash160(params.op1))),
    devops: payoutTarget('op2', binToHex(hash160(params.op2))),
    treasury: payoutTarget('treasury', binToHex(params.treasury)),
  },
  operators: ['op1', 'op2'],
})

// HARD ASSERTIONS — same style as build-gen5-pool.mjs.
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
  console.error('usage: tsx scripts-ops/verify-gen6-gather.mjs <txid> <plan.json>')
  process.exit(1)
}
const plan = planFromJson(JSON.parse(readFileSync(planPath, 'utf8')))
console.log(`plan loaded from ${planPath} (epoch ${plan.epoch}, fee ${plan.feeSats} sats)`)

// Read-only fetch of the broadcast tx (no broadcast, no keys).
const result = await verifyTransaction({ txid, plan, config })
const tx = decodeSettlementTx(result.rawHex)
const outputs = summarizeOutputs(tx)

const EXPECTED_INPUTS = config.utxos.map((u) => `${u.txid}:${u.vout}`).sort()
const actualInputs = tx.inputs
  .map((i) => `${binToHex(i.outpointTransactionHash)}:${i.outpointIndex}`)
  .sort()
const sumIn = config.utxos.reduce((s, u) => s + u.valueSatoshis, 0n)
const sumOut = outputs.reduce((s, o) => s + o.valueSats, 0n)
const feeSats = sumIn - sumOut

let failures = 0
function check(label, ok, detail) {
  if (!ok) failures += 1
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? `  (${detail})` : ''}`)
}

check('input count == 8 (post-consolidation set)', tx.inputs.length === 8, `${tx.inputs.length} input(s)`)
check(
  'input outpoints == the 8 pool UTXOs',
  JSON.stringify(actualInputs) === JSON.stringify(EXPECTED_INPUTS),
  actualInputs.length === EXPECTED_INPUTS.length ? 'set match' : 'set mismatch',
)
check(
  'sumIn == plan.poolValueSats',
  sumIn === plan.poolValueSats,
  `${sumIn} vs ${plan.poolValueSats}`,
)
check(
  'locktime == window open height',
  tx.locktime === Number(config.windowOpenHeight),
  `${tx.locktime} vs ${config.windowOpenHeight}`,
)
check(
  'all input sequences non-final (0xfffffffe)',
  tx.inputs.every((i) => i.sequenceNumber === 0xfffffffe),
  [...new Set(tx.inputs.map((i) => `0x${i.sequenceNumber.toString(16)}`))].join(','),
)

// Payout legs: values + hash160s, compared against the plan.
const expected = [
  { valueSats: plan.samSats, hash160Hex: config.payout.sam.hash160Hex, label: 'sam/op1' },
  { valueSats: plan.devopsSats, hash160Hex: config.payout.devops.hash160Hex, label: 'devops/op2' },
  ...(plan.treasurySats > 0n
    ? [{ valueSats: plan.treasurySats, hash160Hex: config.payout.treasury.hash160Hex, label: 'treasury' }]
    : []),
]
for (const leg of expected) {
  const match = outputs.find(
    (o) =>
      o.scriptType === 'p2pkh' &&
      o.valueSats === leg.valueSats &&
      o.hash160Hex === leg.hash160Hex,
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
check('no change output back to the pool', !outputs.some((o) => o.address === config.poolAddress), 'pool drained')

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
  console.log(`SUMMARY: VERIFY PASS for txid ${txid} (fee ${feeSats} sats, ${outputs.length} outputs)`)
}
