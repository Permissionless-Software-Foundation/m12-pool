// Gen-5 pool address derivation from a params JSON file.
//
//   tsx scripts-ops/gen5-address.mjs <gen5-params.json>
//
// Gen-5 uses the P2SH32 covenant variant (src/contracts/M12Pool32.cash) so the
// pool address is a mainnet P2SH32 cashaddr — the only form the pin-service
// pool-registry adapter accepts for `poolCashAddr` (see SCRIPTS-GEN5.md).
//
// READ-ONLY: derives + prints scriptHash (hash256, 64 hex) / poolAddress
// (bitcoincash:p... P2SH32) / lockingBytecode (aa20<hash256>87) /
// windowOpenHeight from the contract params. Funds nothing, signs nothing,
// broadcasts nothing.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { binToHex, decodeCashAddress, hash160, hexToBin } from '@bitauth/libauth'
import { GEN0_LOOP, GEN5_CONTRACT_TYPE, makeLoopConfig, p2pkhAddress } from '../src/loop/config.ts'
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
  contractType: GEN5_CONTRACT_TYPE,
  // Placeholder UTXO until the funding tx exists (only the address matters here).
  utxo: { txid: '00'.repeat(32), vout: 0, valueSatoshis: 50000n },
  payout: {
    sam: target('op1', hash160Hex(params.op1)),
    devops: target('op2', hash160Hex(params.op2)),
    treasury: target('treasury', treasuryHash),
  },
})

// Hard assertions on the P2SH32 form (fail loudly, never emit a P2SH20 or
// malformed address).
if (config.contractType !== 'p2sh32') {
  throw new Error(`ASSERTION FAILED: contractType ${config.contractType} != p2sh32`)
}
if (!/^[0-9a-f]{64}$/.test(config.scriptHash)) {
  throw new Error(
    `ASSERTION FAILED: P2SH32 scriptHash must be 64 lowercase hex chars (hash256), got ${config.scriptHash}`,
  )
}
if (config.lockingBytecodeHex !== `aa20${config.scriptHash}87`) {
  throw new Error(
    `ASSERTION FAILED: P2SH32 locking bytecode ${config.lockingBytecodeHex} != aa20${config.scriptHash}87`,
  )
}
{
  const decoded = decodeCashAddress(config.poolAddress)
  if (typeof decoded === 'string') throw new Error(`ASSERTION FAILED: ${decoded}`)
  if (decoded.prefix !== 'bitcoincash') {
    throw new Error(`ASSERTION FAILED: pool address prefix ${decoded.prefix} != bitcoincash`)
  }
  if (decoded.type !== 'p2sh' || decoded.payload.length !== 32) {
    throw new Error(
      `ASSERTION FAILED: pool address must be P2SH32 (32-byte payload), got ${decoded.type} / ${decoded.payload.length} bytes`,
    )
  }
  if (binToHex(decoded.payload) !== config.scriptHash) {
    throw new Error(
      `ASSERTION FAILED: pool address payload ${binToHex(decoded.payload)} != scriptHash ${config.scriptHash}`,
    )
  }
}

console.log(
  JSON.stringify(
    {
      label: config.label,
      contractType: config.contractType, // 'p2sh32'
      scriptHash: config.scriptHash, // hash256(redeemScript), 64 hex
      poolAddress: config.poolAddress, // bitcoincash:p... P2SH32
      lockingBytecode: config.lockingBytecodeHex, // aa20<scriptHash>87
      windowStart: Number(config.params.windowStart),
      window: Number(config.params.window),
      windowOpenHeight: Number(config.windowOpenHeight),
      feeCeiling: Number(config.feeCeilingSats),
    },
    null,
    2,
  ),
)
