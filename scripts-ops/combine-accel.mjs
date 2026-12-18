import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { hexToBin } from '@bitauth/libauth'
import { readFileSync } from 'node:fs'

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
console.log(JSON.stringify({
  poolAddress: config.poolAddress,
  redeemScriptHex: config.redeemScriptHex,
  lockingBytecodeHex: config.lockingBytecodeHex,
  locktime: config.windowOpenHeight.toString(),
}, null, 2))
