import { makeLoopConfig, GEN0_LOOP } from '/home/sam/work/repos/m12-pool/src/loop/config.ts'
import { hexToBin } from '@bitauth/libauth'
import { aggregateScores } from '/home/sam/work/repos/m12-pool/src/loop/aggregate.ts'
import { buildSettlement } from '/home/sam/work/repos/m12-pool/src/loop/build.ts'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'

// ACCELERATED pool params (windowStart 981,987, window 12 → unlock 981,999)
const params = {
  op1: hexToBin('023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad'),
  op2: hexToBin('02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab'),
  op3: hexToBin('029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9'),
  treasury: hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
  windowStart: 981987n,
  window: 12n,
  feeCeiling: 10000n,
}
const config = makeLoopConfig({
  label: 'accelerated-window-981999',
  params,
  utxo: { txid: 'f7055bd30cd1340178c89d3d293a2ea598e195e058b20870368ade9ded467351', vout: 0, valueSatoshis: 50000n },
  payout: GEN0_LOOP.payout,
  operators: ['op1', 'op2'],
})
console.log('pool address:', config.poolAddress)
console.log('scriptHash:', config.scriptHash, '(expect d9b72709ee87c3209e3338e6f890e495f2ea464c)')
console.log('windowOpenHeight:', config.windowOpenHeight, '(expect 981999)')

const loaded = JSON.parse(readFileSync('/home/sam/work/repos/m12-pool/docs/loop/attestations-accel-981999.json','utf8'))
const plan = aggregateScores({
  attestations: loaded.attestations,
  epoch: 'accelerated-window-981999',
  feeBudgetSats: 1000n,
  poolValueSats: 50000n,
})
const built = buildSettlement(config, plan)
console.log('unsigned tx hex:', built.unsignedTxHex.slice(0, 40) + '…' + built.unsignedTxHex.slice(-12))
console.log('locktime:', built.planDocument.locktime, '| outputs:', JSON.stringify(built.planDocument.outputs))
mkdirSync('/home/sam/work/sam/sam-backup/scripts/m12-t3/settle-accel', { recursive: true })
writeFileSync('/home/sam/work/sam/sam-backup/scripts/m12-t3/settle-accel/unsigned-tx.hex', built.unsignedTxHex + '\n')
writeFileSync('/home/sam/work/sam/sam-backup/scripts/m12-t3/settle-accel/plan.json', JSON.stringify(built.planDocument, null, 2) + '\n')
console.log('WRITTEN: settle-accel/unsigned-tx.hex + plan.json')
