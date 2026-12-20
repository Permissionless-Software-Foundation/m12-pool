// Gen-5 pool address derivation from a params JSON file.
//
//   tsx scripts-ops/gen5-address.mjs <gen5-params.json>
//
// READ-ONLY: derives + prints scriptHash / poolAddress / windowOpenHeight from
// the contract params. Funds nothing, signs nothing, broadcasts nothing.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { binToHex, hash160, hexToBin } from '@bitauth/libauth'
import { GEN0_LOOP, makeLoopConfig, p2pkhAddress } from '../src/loop/config.ts'
import { REAL_PUBKEYS } from '../src/lib/pool.ts'

const file = process.argv[2]
if (!file) {
  console.error('usage: tsx scripts-ops/gen5-address.mjs <gen5-params.json>')
  process.exit(1)
}
const doc = JSON.parse(readFileSync(resolve(file), 'utf8'))
const raw = doc.params ?? doc
const treasuryHash = (raw.treasury ?? GEN0_LOOP.treasuryHash160).toLowerCase()
const op = (value, fallback, label) => {
  const hex = (value ?? fallback).toLowerCase()
  if (!/^0[23][0-9a-f]{64}$/.test(hex)) throw new Error(`params.${label} is not a compressed pubkey hex`)
  return hexToBin(hex)
}
const params = {
  op1: op(raw.op1, REAL_PUBKEYS.op1, 'op1'),
  op2: op(raw.op2, REAL_PUBKEYS.op2, 'op2'),
  op3: op(raw.op3, REAL_PUBKEYS.op3, 'op3'),
  treasury: hexToBin(treasuryHash),
  windowStart: BigInt(raw.windowStart),
  window: BigInt(raw.window),
  feeCeiling: BigInt(raw.feeCeiling ?? 10000n),
}
const hash160Hex = (bytes) => binToHex(hash160(bytes))
const target = (role, h) => ({ role, hash160Hex: h, cashAddress: p2pkhAddress(h) })
const config = makeLoopConfig({
  label: doc.label ?? 'gen5-gather',
  params,
  // Placeholder UTXO until the funding tx exists (only the address matters here).
  utxo: { txid: '00'.repeat(32), vout: 0, valueSatoshis: 50000n },
  payout: {
    sam: target('op1', hash160Hex(params.op1)),
    devops: target('op2', hash160Hex(params.op2)),
    treasury: target('treasury', treasuryHash),
  },
})
console.log(
  JSON.stringify(
    {
      label: config.label,
      scriptHash: config.scriptHash,
      poolAddress: config.poolAddress,
      lockingBytecode: config.lockingBytecodeHex,
      windowStart: Number(config.params.windowStart),
      window: Number(config.params.window),
      windowOpenHeight: Number(config.windowOpenHeight),
      feeCeiling: Number(config.feeCeilingSats),
    },
    null,
    2,
  ),
)
