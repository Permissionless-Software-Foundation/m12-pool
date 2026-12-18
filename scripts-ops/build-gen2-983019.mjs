import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { hexToBin } from '@bitauth/libauth'
import { aggregateScores, loadAttestationsFile, planFromJson } from '../src/loop/aggregate.ts'
import { buildSettlement } from '../src/loop/build.ts'
import { validateSettlementTx } from '../src/loop/tx.ts'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'

// Gen-2 pool params (windowStart 982,011, window 1,008 → unlock 983,019)
const params = {
  op1: hexToBin('023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad'),
  op2: hexToBin('02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab'),
  op3: hexToBin('029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9'),
  treasury: hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
  windowStart: 982011n,
  window: 1008n,
  feeCeiling: 10000n,
}
const config = makeLoopConfig({
  label: 'gen2-weekly-983019',
  params,
  utxo: { txid: '60a3d0333483de39d8dccb592076dc110d11862d34925f9e7f78314d2bf5d578', vout: 0, valueSatoshis: 50000n },
  payout: GEN0_LOOP.payout,
  operators: ['op1', 'op2'],
})

// HARD ASSERTIONS — the funding tx's own locking script (verified on-chain)
// commits to scriptHash 81f05c1e8a17aa45e2a4aa45b909e3d3357a1c32 and the
// window must open at height 983019. If either differs, the params are wrong.
const EXPECTED_SCRIPT_HASH = '81f05c1e8a17aa45e2a4aa45b909e3d3357a1c32'
const EXPECTED_POOL_ADDRESS = 'bitcoincash:pzqlqhq73gt6530z5j4ytwgfu0fn27suxguakvq7uz'
const EXPECTED_WINDOW_OPEN_HEIGHT = 983019n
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

const DEFAULT_OUT_DIR = '/home/sam/work/sam/sam-backup/scripts/m12-t3/settle-gen2-983019'
const inputArg = process.argv[2]
const outDir = process.argv[3] ?? DEFAULT_OUT_DIR
if (!inputArg) {
  console.error('usage: tsx scripts-ops/build-gen2-983019.mjs <plan.json | attestations.json> [out-dir]')
  process.exit(1)
}

console.log('pool address:', config.poolAddress)
console.log('scriptHash:', config.scriptHash)
console.log('windowOpenHeight:', config.windowOpenHeight)
console.log('spending UTXO:', `${config.utxo.txid}:${config.utxo.vout}`, `(${config.utxo.valueSatoshis} sats)`)

// argv[2]: a plan JSON (planFromJson, like src/loop/build.ts) or an
// attestations file (aggregateScores with the Gen-2 epoch/fee/pool value).
let plan
if (inputArg.endsWith('.json')) {
  const parsed = JSON.parse(readFileSync(inputArg, 'utf8'))
  if (parsed && typeof parsed === 'object' && Array.isArray(parsed.attestations)) {
    plan = aggregateScores({
      attestations: parsed.attestations,
      epoch: 'gen2-weekly-983019',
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
    epoch: 'gen2-weekly-983019',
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
  `payouts: sam=${plan.samSats} devops=${plan.devopsSats} treasury=${plan.treasurySats} fee=${plan.feeSats}`,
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
console.log('NOT BROADCAST. Next: each operator signs with scripts-ops/sign-gen2-983019.mjs')
console.log(
  `SUMMARY: gen2 settlement built (scriptHash ${config.scriptHash}, locktime ${config.windowOpenHeight}, ` +
    `fee ${validation.feeSats}) — NOT BROADCAST`,
)
