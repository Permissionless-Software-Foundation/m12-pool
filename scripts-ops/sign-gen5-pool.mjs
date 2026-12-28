import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { binToHex, hash160, hexToBin } from '@bitauth/libauth'
import { GEN0_LOOP, GEN5_CONTRACT_TYPE, makeLoopConfig, p2pkhAddress } from '../src/loop/config.ts'
import { planFromJson } from '../src/loop/aggregate.ts'
import {
  DEFAULT_WALLET_DIR,
  loadWallet,
  signConsolidationWithWalletAllInputs,
  signSettlementWithWalletAllInputs,
} from '../src/loop/sign.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import { validateConsolidationTx, validateSettlementTx } from '../src/loop/tx.ts'

// ---------------------------------------------------------------------------
// Gen-5 gather settlement signer (all inputs, one role).
//
//   tsx scripts-ops/sign-gen5-pool.mjs <settle-dir> <wallet-name> <op1|op2|op3> \
//       --params <gen5-params.json> --pool-address <cashaddr> --script-hash <hex> \
//       [--wallet-dir <dir>]
//
// Reads <settle-dir>/unsigned-tx.hex + plan.json (build-gen5-pool.mjs) or
// consolidation.json (consolidate-pool.mjs; the carryOver path), validates
// the tx offline, signs EVERY input with the operator wallet and prints ONE
// comma-separated line of 65-byte signature-with-sighash hex values (tx input
// order) to stdout. The 0x61 sighash preimage/scriptCode is identical for
// settle and carryOver spends.
//
// Read-only on the wallet; no key material printed; NOTHING IS BROADCAST.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/sign-gen5-pool.mjs <settle-dir> <wallet-name> <op1|op2|op3> --params <file> --pool-address <cashaddr> --script-hash <hex> [--wallet-dir <dir>]`

function fail(message) {
  console.error(`\nERROR: ${message}\n\n${USAGE}\n`)
  process.exit(1)
}

function parseArgs(argv) {
  const positionals = []
  const flags = {}
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (!arg.startsWith('--')) {
      positionals.push(arg)
      continue
    }
    const body = arg.slice(2)
    const eq = body.indexOf('=')
    const name = eq === -1 ? body : body.slice(0, eq)
    if (name === 'help') {
      flags.help = true
      continue
    }
    const value = eq === -1 ? argv[i + 1] : body.slice(eq + 1)
    if (value === undefined || value.startsWith('--')) fail(`missing value for --${name}`)
    if (eq === -1) i += 1
    flags[name] = value
  }
  return { positionals, flags }
}

function configFromParams(flags) {
  if (typeof flags.params !== 'string') fail('--params <gen5-params.json> is required')
  if (typeof flags['pool-address'] !== 'string') fail('--pool-address <cashaddr> is required')
  if (typeof flags['script-hash'] !== 'string') fail('--script-hash <hex> is required')
  const doc = JSON.parse(readFileSync(resolve(flags.params), 'utf8'))
  const raw = doc.params ?? doc
  const treasuryHash = (raw.treasury ?? GEN0_LOOP.treasuryHash160).toLowerCase()
  if (treasuryHash !== GEN0_LOOP.treasuryHash160) {
    throw new Error(`ASSERTION FAILED: params treasury ${treasuryHash} != documented Gen-5 treasury`)
  }
  const pub = (hex) => hexToBin(hex.toLowerCase())
  const params = {
    op1: pub(raw.op1),
    op2: pub(raw.op2),
    op3: pub(raw.op3),
    treasury: hexToBin(treasuryHash),
    windowStart: BigInt(raw.windowStart),
    window: BigInt(raw.window),
    feeCeiling: BigInt(raw.feeCeiling ?? 10000n),
  }
  const hash160Hex = (bytes) => binToHex(hash160(bytes))
  const target = (role, h) => ({ role, hash160Hex: h, cashAddress: p2pkhAddress(h) })
  return { params, treasuryHash, raw, target, hash160Hex }
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  const [settleDir, walletName, role] = positionals
  if (!settleDir || !walletName || !['op1', 'op2', 'op3'].includes(role)) {
    fail('expected <settle-dir> <wallet-name> <op1|op2|op3>')
  }
  const dir = resolve(settleDir)
  const txHex = readFileSync(resolve(dir, 'unsigned-tx.hex'), 'utf8').trim()
  const consolidationPath = resolve(dir, 'consolidation.json')
  const isConsolidation = existsSync(consolidationPath)
  const planDoc = JSON.parse(
    readFileSync(isConsolidation ? consolidationPath : resolve(dir, 'plan.json'), 'utf8'),
  )
  let inputs
  if (isConsolidation) {
    inputs = Array.isArray(planDoc.inputs) ? planDoc.inputs : []
    if (inputs.length === 0) fail('consolidation.json has no inputs list')
  } else {
    const settlement = planDoc.settlement ?? {}
    inputs = Array.isArray(settlement.inputs)
      ? settlement.inputs
      : settlement.input
        ? [settlement.input]
        : []
    if (inputs.length === 0) fail('plan.json has no settlement input list')
  }
  const utxos = inputs.map((entry) => ({
    txid: entry.txid,
    vout: entry.vout,
    valueSatoshis: BigInt(entry.valueSats),
  }))

  const { params, treasuryHash, target, hash160Hex } = configFromParams(flags)
  const config = makeLoopConfig({
    label: isConsolidation
      ? 'pool-consolidation'
      : (planDoc.settlement?.label ?? docLabel(flags)),
    params,
    contractType: GEN5_CONTRACT_TYPE,
    utxo: utxos[0],
    utxos,
    payout: {
      sam: target('op1', hash160Hex(params.op1)),
      devops: target('op2', hash160Hex(params.op2)),
      treasury: target('treasury', treasuryHash),
    },
  })
  const EXPECTED_SCRIPT_HASH = flags['script-hash'].toLowerCase()
  const EXPECTED_POOL_ADDRESS = flags['pool-address']
  if (config.scriptHash !== EXPECTED_SCRIPT_HASH) {
    throw new Error(
      `ASSERTION FAILED: derived scriptHash ${config.scriptHash} != expected ${EXPECTED_SCRIPT_HASH}`,
    )
  }
  if (config.poolAddress !== EXPECTED_POOL_ADDRESS) {
    throw new Error(
      `ASSERTION FAILED: derived pool address ${config.poolAddress} != expected ${EXPECTED_POOL_ADDRESS}`,
    )
  }
  if (config.contractType !== 'p2sh32' || config.scriptHash.length !== 64) {
    throw new Error(
      `ASSERTION FAILED: expected the P2SH32 pool variant (64-hex scriptHash), got ` +
        `${config.contractType} / ${config.scriptHash}`,
    )
  }

  const walletDir =
    typeof flags['wallet-dir'] === 'string' ? resolve(flags['wallet-dir']) : DEFAULT_WALLET_DIR
  const wallet = loadWallet(walletDir, walletName)
  let sigs
  if (isConsolidation) {
    validateConsolidationTx(txHex, config, BigInt(planDoc.feeSats))
    sigs = signConsolidationWithWalletAllInputs(config, txHex, wallet, role)
  } else {
    const plan = planFromJson(planDoc)
    validateSettlementTx(txHex, config, plan)
    sigs = signSettlementWithWalletAllInputs(config, txHex, wallet, role)
  }
  console.error(
    `signed ${role} (${utxos.length} inputs${isConsolidation ? ', carryOver consolidation' : ''}) ` +
      `with wallet '${wallet.name}' -> ${sigs.length} x 65-byte sigs, sighash 0x61; NOT BROADCAST`,
  )
  process.stdout.write(`${sigs.join(',')}\n`)
}

function docLabel(flags) {
  return typeof flags.label === 'string' ? flags.label : 'gen5-gather'
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
