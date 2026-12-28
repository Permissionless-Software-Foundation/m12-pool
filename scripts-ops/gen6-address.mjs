// Gen-6 (M12Pool33) pool address derivation from a params JSON file.
//
//   tsx scripts-ops/gen6-address.mjs <gen6-m12pool33-params.json>
//
// M12Pool33 (src/contracts/M12Pool33.cash) is the permissionless carry-over
// generation: P2SH32 like Gen-5 (aa20<hash256(redeem)>87), same 6 constructor
// args as Gen-5 MINUS feeCeiling (op1, op2, op3, treasury, windowStart,
// window). The fee bound is the in-script formula 600 * nInputs + 2000.
//
// NOTE (Gen-5 lesson): the default contract type was P2SH20, which the
// pin-service pool-registry adapter rejects. M12Pool33 is explicitly built and
// asserted as P2SH32 here, and makeLoopConfig callers must opt in with
// GEN6_CONTRACT_TYPE.
//
// READ-ONLY: derives + prints scriptHash (hash256, 64 hex) / poolAddress
// (bitcoincash:p... P2SH32) / lockingBytecode (aa20<hash256>87) /
// windowOpenHeight from the contract params. Funds nothing, signs nothing,
// broadcasts nothing.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { binToHex, decodeCashAddress, hash160, hexToBin } from '@bitauth/libauth'
import { GEN0_LOOP, GEN6_CONTRACT_TYPE, makeLoopConfig, p2pkhAddress } from '../src/loop/config.ts'
import { REAL_PUBKEYS } from '../src/lib/pool.ts'

const file = process.argv[2]
if (!file) {
  console.error('usage: tsx scripts-ops/gen6-address.mjs <gen6-m12pool33-params.json>')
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
// M12Pool33 takes NO feeCeiling constructor arg. If a copied Gen-5 template
// still carries one, it is ignored (and flagged below) because the address is
// derived from the 6-arg M12Pool33 constructor.
const params = {
  op1: op(raw.op1, REAL_PUBKEYS.op1, 'op1'),
  op2: op(raw.op2, REAL_PUBKEYS.op2, 'op2'),
  op3: op(raw.op3, REAL_PUBKEYS.op3, 'op3'),
  treasury: hexToBin(treasuryHash),
  windowStart: BigInt(raw.windowStart),
  window: BigInt(raw.window),
}
const hash160Hex = (bytes) => binToHex(hash160(bytes))
const target = (role, h) => ({ role, hash160Hex: h, cashAddress: p2pkhAddress(h) })
const config = makeLoopConfig({
  label: doc.label ?? 'gen6-m12pool33',
  params,
  contractType: GEN6_CONTRACT_TYPE,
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
if (config.contractType !== GEN6_CONTRACT_TYPE) {
  throw new Error(`ASSERTION FAILED: contractType ${config.contractType} != ${GEN6_CONTRACT_TYPE}`)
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

if (raw.feeCeiling !== undefined) {
  console.error(
    'NOTE: params.feeCeiling is ignored for M12Pool33 (no feeCeiling constructor arg; fee bound is 600*nInputs + 2000)',
  )
}

console.log(
  JSON.stringify(
    {
      label: config.label,
      contractType: config.contractType, // 'p2sh32-gen6'
      contract: 'M12Pool33',
      scriptHash: config.scriptHash, // hash256(redeemScript), 64 hex
      poolAddress: config.poolAddress, // bitcoincash:p... P2SH32
      lockingBytecode: config.lockingBytecodeHex, // aa20<scriptHash>87
      windowStart: Number(config.params.windowStart),
      window: Number(config.params.window),
      windowOpenHeight: Number(config.windowOpenHeight),
      feeBound: '600 * nInputs + 2000 (in-script, both paths)',
      feeCeilingSats: Number(config.feeCeilingSats), // formula bound for 1 input (snapshot only)
      constructorArgs: ['op1', 'op2', 'op3', 'treasury', 'windowStart', 'window'],
    },
    null,
    2,
  ),
)
