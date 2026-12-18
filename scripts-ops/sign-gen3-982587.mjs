import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { hexToBin } from '@bitauth/libauth'
import { readFileSync } from 'node:fs'
import { loadWallet, signSettlementWithWallet, DEFAULT_WALLET_DIR } from '../src/loop/sign.ts'
import { validateSettlementTx } from '../src/loop/tx.ts'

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

// HARD ASSERTIONS — same as build-gen3-982587.mjs.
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

// argv: <tx-hex-file> <wallet-name> <role>
const txFile = process.argv[2]
const walletName = process.argv[3]
const role = process.argv[4]
if (!txFile || !walletName || !['op1', 'op2', 'op3'].includes(role)) {
  console.error('usage: tsx scripts-ops/sign-gen3-982587.mjs <tx-hex-file> <wallet-name> <op1|op2|op3>')
  process.exit(1)
}

const txHex = readFileSync(txFile, 'utf8').trim()
validateSettlementTx(txHex, config)
// loadWallet(walletDir, name): read-only, by name only; no key material printed.
const wallet = loadWallet(DEFAULT_WALLET_DIR, walletName)
const sigHex = signSettlementWithWallet(config, txHex, wallet, role)
// Only stdout line: the 65-byte signature-with-sighash hex. Nothing broadcast.
console.error(
  `SUMMARY: signed gen3 input 0 as ${role} with wallet '${wallet.name}' -> ${sigHex.length / 2} bytes, NOT BROADCAST`,
)
console.log(sigHex)
