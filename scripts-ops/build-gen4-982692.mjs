import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { hexToBin } from '@bitauth/libauth'
import { aggregateScores, loadAttestationsFile, planFromJson } from '../src/loop/aggregate.ts'
import { buildSettlement } from '../src/loop/build.ts'
import { validateSettlementTx } from '../src/loop/tx.ts'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'

// Gen-4 pool params (windowStart 982,442, window 250 → unlock 982,692)
const params = {
  op1: hexToBin('023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad'),
  op2: hexToBin('02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab'),
  op3: hexToBin('029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9'),
  treasury: hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
  windowStart: 982442n,
  window: 250n,
  feeCeiling: 10000n,
}
const config = makeLoopConfig({
  label: 'gen4-3op-982692',
  params,
  utxo: { txid: 'af66b19b2c7c5e69f9fe22f0380f61c9f6c3c189c81503055cd49f5f99c8aebc', vout: 0, valueSatoshis: 50000n },
  payout: GEN0_LOOP.payout,
  operators: ['op1', 'op2', 'op3'],
})

// HARD ASSERTIONS — the funding tx's own locking script (verified on-chain)
// commits to scriptHash 77272a0de5ebcf4ddd3a86e719cd6a54a1e9023d and the
// window must open at height 982692. If either differs, the params are wrong.
const EXPECTED_SCRIPT_HASH = '77272a0de5ebcf4ddd3a86e719cd6a54a1e9023d'
const EXPECTED_POOL_ADDRESS = 'bitcoincash:ppmjw2sduh4u7nwa82rwwxwddf22r6gz85wd8mk6hk'
const EXPECTED_WINDOW_OPEN_HEIGHT = 982692n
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

const DEFAULT_LEGS_FILE = 'docs/loop/attestations-gen4-982692.json'
const REQUIRED_OPERATORS = ['op1', 'op2', 'op3']
const DEFAULT_OUT_DIR = '/home/sam/work/sam/sam-backup/scripts/m12-t3/settle-gen4-982692'
const inputArg = process.argv[2]
const outDir = process.argv[3] ?? DEFAULT_OUT_DIR
if (!inputArg) {
  console.error('usage: tsx scripts-ops/build-gen4-982692.mjs <plan.json | attestations.json> [out-dir]')
  console.error(`  (Gen-4 default legs file: ${DEFAULT_LEGS_FILE}, must declare operators ['op1','op2','op3'])`)
  process.exit(1)
}

function assertThreeOperators(operators, source) {
  if (!Array.isArray(operators)) {
    throw new Error(
      `${source} must declare operators ['op1','op2','op3'] for the Gen-4 3-operator round ` +
        '(see docs/loop/attestations-gen4-3op.TEMPLATE.json)',
    )
  }
  if (
    operators.length !== REQUIRED_OPERATORS.length ||
    operators.some((operator, index) => operator !== REQUIRED_OPERATORS[index])
  ) {
    throw new Error(
      `${source} declares operators [${operators.join(',')}], expected ['op1','op2','op3'] ` +
        '(see docs/loop/attestations-gen4-3op.TEMPLATE.json)',
    )
  }
}

console.log('pool address:', config.poolAddress)
console.log('scriptHash:', config.scriptHash)
console.log('windowOpenHeight:', config.windowOpenHeight)
console.log('spending UTXO:', `${config.utxo.txid}:${config.utxo.vout}`, `(${config.utxo.valueSatoshis} sats)`)

// argv[2]: a plan JSON (planFromJson, like src/loop/build.ts) or an
// attestations file (aggregateScores with the Gen-4 epoch/fee/pool value).
let plan
if (inputArg.endsWith('.json')) {
  const parsed = JSON.parse(readFileSync(inputArg, 'utf8'))
  if (parsed && typeof parsed === 'object' && Array.isArray(parsed.attestations)) {
    assertThreeOperators(parsed.operators, inputArg)
    plan = aggregateScores({
      attestations: parsed.attestations,
      operators: parsed.operators,
      epoch: 'gen4-3op-982692',
      feeBudgetSats: 1000n,
      poolValueSats: 50000n,
    })
    console.log('plan aggregated from attestations:', inputArg)
  } else {
    plan = planFromJson(parsed)
    assertThreeOperators(plan.operators, `${inputArg} plan`)
    console.log('plan loaded from:', inputArg)
  }
} else {
  const loaded = loadAttestationsFile(inputArg)
  assertThreeOperators(loaded.operators, inputArg)
  plan = aggregateScores({
    attestations: loaded.attestations,
    operators: loaded.operators,
    epoch: 'gen4-3op-982692',
    feeBudgetSats: 1000n,
    poolValueSats: 50000n,
  })
  console.log('plan aggregated from attestations:', inputArg)
}

const built = buildSettlement(config, plan)
console.log('unsigned tx hex:', built.unsignedTxHex.slice(0, 40) + '…' + built.unsignedTxHex.slice(-12))
const settlement = built.planDocument.settlement
console.log('locktime:', settlement.locktime, '| outputs:', JSON.stringify(settlement.outputs))
console.log(
  `payouts: sam=${plan.samSats} devops=${plan.devopsSats} ` +
    (plan.operators.includes('op3') ? `op3=${plan.op3Sats} ` : '') +
    `treasury=${plan.treasurySats} fee=${plan.feeSats}`,
)

mkdirSync(outDir, { recursive: true })
writeFileSync(`${outDir}/unsigned-tx.hex`, built.unsignedTxHex + '\n')
writeFileSync(`${outDir}/plan.json`, JSON.stringify(built.planDocument, null, 2) + '\n')

// Post-write check: re-read the written hex and validate it offline.
const writtenHex = readFileSync(`${outDir}/unsigned-tx.hex`, 'utf8').trim()
const validation = validateSettlementTx(writtenHex, config, plan)
console.log('post-write validateSettlementTx: PASS')
for (const output of validation.outputs) {
  console.log(`  output ${output.index}  ${output.valueSats} sats  ${output.scriptType}  ${output.address}`)
}
console.log(`fee ${validation.feeSats} sats (ceiling ${config.feeCeilingSats})`)

console.log('WRITTEN:', `${outDir}/unsigned-tx.hex + plan.json`)
console.log('NOT BROADCAST. Next: each operator signs with scripts-ops/sign-gen4-982692.mjs')
console.log(
  `SUMMARY: gen4 settlement built (scriptHash ${config.scriptHash}, locktime ${config.windowOpenHeight}, ` +
    `fee ${validation.feeSats}) — NOT BROADCAST`,
)
