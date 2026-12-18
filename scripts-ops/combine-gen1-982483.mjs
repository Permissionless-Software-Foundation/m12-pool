import { makeLoopConfig, GEN0_LOOP } from '../src/loop/config.ts'
import { binToHex, hexToBin } from '@bitauth/libauth'
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { parseCli } from '../src/loop/cli.ts'
import { planFromJson } from '../src/loop/aggregate.ts'
import { combineSettlement, decodeSettlementTx, summarizeOutputs } from '../src/loop/tx.ts'
import { broadcastRawTransaction } from '../src/loop/combine.ts'

// Gen-1 weekly pool params (windowStart 981,475, window 1,008 → unlock 982,483)
const params = {
  op1: hexToBin('023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad'),
  op2: hexToBin('02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab'),
  op3: hexToBin('029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9'),
  treasury: hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
  windowStart: 981475n,
  window: 1008n,
  feeCeiling: 10000n,
}
const config = makeLoopConfig({
  label: 'gen1-weekly-982483',
  params,
  utxo: { txid: '446ce38579456932985e46f059720653b1e7530c8d9803c6fbad0a1aa917deed', vout: 0, valueSatoshis: 50000n },
  payout: GEN0_LOOP.payout,
  operators: ['op1', 'op2'],
})

// HARD ASSERTIONS — the funding tx's own locking script (verified on-chain)
// commits to scriptHash b0e83b707672ba9e8a0210a50b7afb6c1d6f6044 (docs/gen1-weekly.json)
// and the window must open at height 982483. If either differs, the params are wrong.
const EXPECTED_SCRIPT_HASH = 'b0e83b707672ba9e8a0210a50b7afb6c1d6f6044'
const EXPECTED_POOL_ADDRESS = 'bitcoincash:pzcwswmsweet4852qgg22zm6ldkp6mmqgsrcm4mpvv'
const EXPECTED_WINDOW_OPEN_HEIGHT = 982483n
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

const USAGE =
  'usage: tsx scripts-ops/combine-gen1-982483.mjs --tx-file <unsigned hex file> ' +
  '--sig1 <sig hex or file> --sig2 <sig hex or file> --out <output dir> [--plan <plan.json>] [--broadcast]'

let cli
try {
  cli = parseCli(process.argv.slice(2), ['broadcast'])
} catch (error) {
  console.error(`ERROR: ${error instanceof Error ? error.message : String(error)}`)
  console.error(USAGE)
  process.exit(1)
}
if (typeof cli['tx-file'] !== 'string' || typeof cli.sig1 !== 'string' ||
    typeof cli.sig2 !== 'string' || typeof cli.out !== 'string') {
  console.error(USAGE)
  process.exit(1)
}

// A signature arg is either 130 hex chars (65 bytes) or a path to a file holding it.
function readSig(arg, label) {
  if (/^[0-9a-fA-F]{130}$/.test(arg.trim())) return arg.trim()
  try {
    return readFileSync(arg, 'utf8').trim()
  } catch (error) {
    throw new Error(`${label}: not a 65-byte hex signature and could not read file '${arg}': ` +
      `${error instanceof Error ? error.message : String(error)}`)
  }
}

const txFile = cli['tx-file']
const unsignedTxHex = readFileSync(txFile, 'utf8').trim()
const sig1 = readSig(cli.sig1, '--sig1')
const sig2 = readSig(cli.sig2, '--sig2')

// Plan: explicit --plan, else plan.json next to the unsigned tx if present.
let plan
const planCandidate = typeof cli.plan === 'string' ? cli.plan : resolve(dirname(txFile), 'plan.json')
if (typeof cli.plan === 'string' || existsSync(planCandidate)) {
  plan = planFromJson(JSON.parse(readFileSync(planCandidate, 'utf8')))
  console.error(`plan loaded from ${planCandidate}`)
}

// Reuse src/loop/tx.ts combineSettlement: verifies both signatures against
// the embedded op1/op2 pubkeys and evaluates the final tx on the BCH 2026 VM.
const result = combineSettlement(config, unsignedTxHex, sig1, sig2, plan)

// Post-verification of the final tx before anything is written.
const tx = decodeSettlementTx(result.txHex)
const outputs = summarizeOutputs(tx)
const EXPECTED_INPUT_TXID = '446ce38579456932985e46f059720653b1e7530c8d9803c6fbad0a1aa917deed'
const EXPECTED_LOCKTIME = 982483
const EXPECTED_OUTPUTS = [
  { valueSats: 24500n, hash160Hex: 'edb46c6b522f4ac54848a0f418a806b11fa34e9a', label: 'sam/op1' },
  { valueSats: 24500n, hash160Hex: '24769b63abd16fe0bd461f296860d28b88fe1996', label: 'devops/op2' },
]

const input = tx.inputs[0]
const inputTxid = binToHex(input.outpointTransactionHash)
if (tx.inputs.length !== 1) throw new Error(`POST-CHECK FAILED: expected 1 input, got ${tx.inputs.length}`)
if (inputTxid !== EXPECTED_INPUT_TXID || input.outpointIndex !== 0) {
  throw new Error(`POST-CHECK FAILED: input is ${inputTxid}:${input.outpointIndex}, expected ${EXPECTED_INPUT_TXID}:0`)
}
if (config.utxo.valueSatoshis !== 50000n) {
  throw new Error(`POST-CHECK FAILED: input value ${config.utxo.valueSatoshis} != 50000`)
}
if (tx.locktime !== EXPECTED_LOCKTIME) {
  throw new Error(`POST-CHECK FAILED: locktime ${tx.locktime} != ${EXPECTED_LOCKTIME}`)
}
if (outputs.length !== 2) {
  throw new Error(`POST-CHECK FAILED: expected exactly 2 outputs, got ${outputs.length}`)
}
for (const expected of EXPECTED_OUTPUTS) {
  const match = outputs.find(
    (o) => o.scriptType === 'p2pkh' && o.valueSats === expected.valueSats && o.hash160Hex === expected.hash160Hex,
  )
  if (!match) {
    throw new Error(
      `POST-CHECK FAILED: no P2PKH output of ${expected.valueSats} sats to ${expected.hash160Hex} (${expected.label})`,
    )
  }
}
const feeSats = config.utxo.valueSatoshis - outputs.reduce((sum, o) => sum + o.valueSats, 0n)
if (feeSats < 0n || feeSats > 10000n) {
  throw new Error(`POST-CHECK FAILED: fee ${feeSats} sats outside 0..10000`)
}
console.error('POST-CHECK: PASS (input, locktime, 2 P2PKH outputs, fee <= 10000)')

// Write outputs.
const outDir = cli.out
mkdirSync(outDir, { recursive: true })
const finalTxPath = resolve(outDir, 'final-tx.hex')
const finalTxidPath = resolve(outDir, 'final-txid.txt')
writeFileSync(finalTxPath, result.txHex + '\n')
writeFileSync(finalTxidPath, result.txid + '\n')

console.error(`txid        ${result.txid}`)
console.error(`size        ${result.sizeBytes} bytes`)
console.error(`locktime    ${tx.locktime}`)
console.error(`fee         ${feeSats} sats (ceiling ${config.feeCeilingSats})`)
for (const output of outputs) {
  console.error(`  output ${output.index}  ${output.valueSats} sats  ${output.scriptType}  ${output.address}`)
}
console.error(`written     ${finalTxPath}`)
console.error(`written     ${finalTxidPath}`)

if (cli.broadcast === true) {
  console.error('BROADCASTING: submitting the transaction to the network NOW (--broadcast given).')
  const broadcast = await broadcastRawTransaction(result.txHex)
  if (broadcast.txid !== result.txid) {
    throw new Error(
      `node returned txid ${broadcast.txid}, locally computed ${result.txid}; ` +
        'the transaction WAS broadcast — check the raw tx',
    )
  }
  console.error(`BROADCAST: accepted, txid ${broadcast.txid}`)
  console.log(broadcast.txid)
  console.error(`SUMMARY: gen1 settlement combined + broadcast txid ${result.txid}`)
} else {
  console.error('NOT BROADCAST. Review final-tx.hex, then re-run with --broadcast to send.')
  console.log(result.txid)
  console.error(`SUMMARY: gen1 settlement combined (txid ${result.txid}, ${result.sizeBytes} bytes) — NOT BROADCAST`)
}
