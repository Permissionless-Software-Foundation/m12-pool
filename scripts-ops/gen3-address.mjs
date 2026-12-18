// Gen-3 pool address derivation (epoch A — 2-day, per Chris 2026-12-18 turn 2fd9b765).
// Same keySet as Gen-1/2 (op1 sam-ops, op2 devops, op3 Chris), treasury 22c856…, feeCeiling 10k.
// windowStart = funding tip 982,299; window = 288 blocks (48h at ~6 blk/hr) → unlock 982,587.
// READ-ONLY: derives + prints scriptHash/poolAddress; funds nothing, signs nothing.
import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { hexToBin } from '@bitauth/libauth'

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
  utxo: { txid: '00'.repeat(32), vout: 0, valueSatoshis: 50000n }, // placeholder until funding tx exists
  payout: GEN0_LOOP.payout,
  operators: ['op1', 'op2'],
})
console.log(JSON.stringify({
  label: config.label,
  scriptHash: config.scriptHash,
  poolAddress: config.poolAddress,
  windowStart: Number(config.params.windowStart),
  window: Number(config.params.window),
  windowOpenHeight: Number(config.windowOpenHeight),
  lockingBytecode: config.lockingBytecodeHex,
}, null, 2))
