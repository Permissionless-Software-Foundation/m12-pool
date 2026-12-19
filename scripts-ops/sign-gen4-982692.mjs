import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { hexToBin } from '@bitauth/libauth'
import { readFileSync } from 'node:fs'
import { loadWallet, signSettlementWithWallet, DEFAULT_WALLET_DIR } from '../src/loop/sign.ts'
import { validateSettlementTx } from '../src/loop/tx.ts'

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

// HARD ASSERTIONS — same as build-gen4-982692.mjs.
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

// argv: <tx-hex-file> <wallet-name> <role>
const txFile = process.argv[2]
const walletName = process.argv[3]
const role = process.argv[4]
if (!txFile || !walletName || !['op1', 'op2', 'op3'].includes(role)) {
  console.error('usage: tsx scripts-ops/sign-gen4-982692.mjs <tx-hex-file> <wallet-name> <op1|op2|op3>')
  process.exit(1)
}

const txHex = readFileSync(txFile, 'utf8').trim()
validateSettlementTx(txHex, config)
// loadWallet(walletDir, name): read-only, by name only; no key material printed.
const wallet = loadWallet(DEFAULT_WALLET_DIR, walletName)
const sigHex = signSettlementWithWallet(config, txHex, wallet, role)
// Only stdout line: the 65-byte signature-with-sighash hex. Nothing broadcast.
console.error(
  `SUMMARY: signed gen4 input 0 as ${role} with wallet '${wallet.name}' -> ${sigHex.length / 2} bytes, NOT BROADCAST`,
)
console.log(sigHex)
