import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { hexToBin } from '@bitauth/libauth'
import { aggregateScores, loadAttestationsFile, planFromJson } from '../src/loop/aggregate.ts'
import { buildSettlement } from '../src/loop/build.ts'
import { validateSettlementTx } from '../src/loop/tx.ts'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'

// Gen-3 pool params (windowStart 982,299, window 288 → unlock 982,587)
const params = {
  op1: hexToBin('023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad'),
  op2: hexToBin('02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab'),
  op3: hexToBin('029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9'),
  treasury: hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
  windowStart: 982299n,
  window: 288n,
  feeCeiling: 10000n,
}
const config = makeLoopConfig({
  label: 'gen3-2day-982587',
  params,
  utxo: { txid: '54930fefd606712fe62643fdad1a2db6e14f62cdf0dbf13d60b93abb774e767e', vout: 0, valueSatoshis: 50000n },
  payout: GEN0_LOOP.payout,
  operators: ['op1', 'op2'],
})

// HARD ASSERTIONS — the funding tx's own locking script (verified on-chain)
// commits to scriptHash 14c2125a09e004aff5c0ca05168efdd7cab8e42d and the
// window must open at height 982587. If either differs, the params are wrong.
const EXPECTED_SCRIPT_HASH = '14c2125a09e004aff5c0ca05168efdd7cab8e42d'
const EXPECTED_POOL_ADDRESS = 'bitcoincash:pq2vyyj6p8sqftl4cr9q295wlhtu4w8y95x4c03k5s'
const EXPECTED_WINDOW_OPEN_HEIGHT = 982587n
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

const DEFAULT_OUT_DIR = '/home/sam/work/sam/sam-backup/scripts/m12-t3/settle-gen3-982587'
const inputArg = process.argv[2]
const outDir = process.argv[3] ?? DEFAULT_OUT_DIR
if (!inputArg) {
  console.error('usage: tsx scripts-ops/build-gen3-982587.mjs <plan.json | attestations.json> [out-dir]')
  process.exit(1)
}

console.log('pool address:', config.poolAddress)
console.log('scriptHash:', config.scriptHash)
console.log('windowOpenHeight:', config.windowOpenHeight)
console.log('spending UTXO:', `${config.utxo.txid}:${config.utxo.vout}`, `(${config.utxo.valueSatoshis} sats)`)

// argv[2]: a plan JSON (planFromJson, like src/loop/build.ts) or an
// attestations file (aggregateScores with the Gen-3 epoch/fee/pool value).
let plan
if (inputArg.endsWith('.json')) {
  const parsed = JSON.parse(readFileSync(inputArg, 'utf8'))
  if (parsed && typeof parsed === 'object' && Array.isArray(parsed.attestations)) {
    plan = aggregateScores({
      attestations: parsed.attestations,
      ...(Array.isArray(parsed.operators) ? { operators: parsed.operators } : {}),
      epoch: 'gen3-2day-982587',
      feeBudgetSats: 1000n,
      poolValueSats: 50000n,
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
    ...(loaded.operators ? { operators: loaded.operators } : {}),
    epoch: 'gen3-2day-982587',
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
console.log('NOT BROADCAST. Next: each operator signs with scripts-ops/sign-gen3-982587.mjs')
console.log(
  `SUMMARY: gen3 settlement built (scriptHash ${config.scriptHash}, locktime ${config.windowOpenHeight}, ` +
    `fee ${validation.feeSats}) — NOT BROADCAST`,
)
