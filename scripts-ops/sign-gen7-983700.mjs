import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import {
  GEN7_EPOCH,
  GEN7_POOL_ADDRESS,
  GEN7_SCRIPT_HASH,
  GEN7_WINDOW_OPEN_HEIGHT,
  assertGen7Config,
  createPartialSignature,
  makeGen7LoopConfig,
  parseGen7Params,
} from '../src/loop/gen7.ts'
import { planFromJson } from '../src/loop/aggregate.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import {
  DEFAULT_WALLET_DIR,
  loadWallet,
  signSettlementWithWalletAllInputs,
} from '../src/loop/sign.ts'
import { validateSettlementTx, estimateFinalTxSize } from '../src/loop/tx.ts'

// ---------------------------------------------------------------------------
// Gen-7 epoch settle signer (M12Pool33 / p2sh32-gen6, unlock 983700).
//
//   tsx scripts-ops/sign-gen7-983700.mjs [<settle-dir>] --wallet <name> \
//       --params <json> --pool-address <addr> --script-hash <hex> \
//       [--role op1|op2] [--wallet-dir <dir>] [--out <partial.json>]
//
// Reads <settle-dir>/unsigned-tx.hex + plan.json from build-gen7-983700.mjs,
// validates the tx offline against the plan + contract rules, signs EVERY
// input with the named operator wallet and writes a JSON partial signature
// document (signatures are 65-byte Schnorr+0x61 hex values, tx input order).
//
// Wallet loading uses the CORRECT argument order (walletDir, name) from
// sign-gen2-983019.mjs (sign-accel.mjs has the arguments inverted).
// Read-only on the wallet; no key material is printed; NOTHING IS BROADCAST.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/sign-gen7-983700.mjs [<settle-dir>] --wallet <name> --params <json> --pool-address <addr> --script-hash <hex> [options]

Options:
  --wallet <name>        operator wallet name in the wallets dir (sam-ops=op1, ops2=op2)
  --role <op1|op2>       signing role (optional for sam-ops/ops2; inferred from wallet name)
  --params <file>        M12Pool33 Gen-7 params JSON
  --pool-address <addr>  expected Gen-7 pool P2SH32 address (hard-asserted)
  --script-hash <hex>    expected Gen-7 scriptHash, 64 hex (hard-asserted)
  --wallet-dir <dir>     wallet directory (default /home/sam/work/repos/.wallets)
  --out <partial.json>   partial signature JSON output (default <settle-dir>/partial-<role>.json)
  --tx <file>            override unsigned tx path (default <settle-dir>/unsigned-tx.hex)
  --plan <file>          override plan JSON path (default <settle-dir>/plan.json)
  --help

Writes a partial JSON document and prints its path. NOTHING IS BROADCAST.`

const DEFAULT_SETTLE_DIR = resolve(process.cwd(), 'out/gen7')
const WALLET_ROLE_DEFAULTS = { 'sam-ops': 'op1', ops2: 'op2' }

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

function planUtxos(planDoc) {
  const settlement = planDoc.settlement ?? {}
  const inputs = Array.isArray(settlement.inputs)
    ? settlement.inputs
    : settlement.input
      ? [settlement.input]
      : []
  if (inputs.length === 0) throw new Error('plan.json has no settlement input list')
  return inputs.map((entry) => ({
    txid: entry.txid,
    vout: entry.vout,
    valueSatoshis: BigInt(entry.valueSats),
  }))
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  if (typeof flags.wallet !== 'string') fail('--wallet <name> is required')
  if (typeof flags.params !== 'string') fail('--params <json> is required')
  if (typeof flags['pool-address'] !== 'string') fail('--pool-address <addr> is required')
  if (typeof flags['script-hash'] !== 'string') fail('--script-hash <hex> is required')

  const role = flags.role ?? WALLET_ROLE_DEFAULTS[flags.wallet]
  if (role !== 'op1' && role !== 'op2') {
    fail(
      `--role must be op1 or op2 (got '${String(flags.role)}'); ` +
        'pass --role explicitly for wallets other than sam-ops/ops2',
    )
  }

  const settleDir = resolve(positionals[0] ?? DEFAULT_SETTLE_DIR)
  const txPath = typeof flags.tx === 'string' ? resolve(flags.tx) : join(settleDir, 'unsigned-tx.hex')
  const planPath = typeof flags.plan === 'string' ? resolve(flags.plan) : join(settleDir, 'plan.json')
  const txHex = readFileSync(txPath, 'utf8').trim()
  const planDoc = JSON.parse(readFileSync(planPath, 'utf8'))
  const plan = planFromJson(planDoc)
  const utxos = planUtxos(planDoc)

  const params = parseGen7Params(JSON.parse(readFileSync(resolve(flags.params), 'utf8')))
  if (params.windowStart !== 983124n || params.window !== 576n) {
    throw new Error(
      `ASSERTION FAILED: Gen-7 params windowStart+window are ${params.windowStart}+${params.window}, expected 983124+576`,
    )
  }
  const config = makeGen7LoopConfig(params, utxos, plan.epoch || GEN7_EPOCH)
  assertGen7Config(config, {
    poolAddress: flags['pool-address'],
    scriptHash: flags['script-hash'].toLowerCase(),
    windowOpenHeight: GEN7_WINDOW_OPEN_HEIGHT,
  })
  if (plan.poolValueSats !== utxos.reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n)) {
    throw new Error('plan poolValueSats does not equal the sum of its settlement inputs')
  }
  validateSettlementTx(txHex, config, plan)
  const finalSize = estimateFinalTxSize(config, txHex)
  if (BigInt(finalSize) !== plan.feeSats) {
    throw new Error(
      `ASSERTION FAILED: plan fee ${plan.feeSats} != exact final tx size ${finalSize} bytes`,
    )
  }

  const walletDir =
    typeof flags['wallet-dir'] === 'string' ? resolve(flags['wallet-dir']) : DEFAULT_WALLET_DIR
  // CORRECT pattern (see sign-gen2-983019.mjs): loadWallet(walletDir, walletName).
  const wallet = loadWallet(walletDir, flags.wallet)
  const signatures = signSettlementWithWalletAllInputs(config, txHex, wallet, role)
  const partial = createPartialSignature({
    unsignedTxHex: txHex,
    role,
    wallet: wallet.name,
    signatures,
    epoch: GEN7_EPOCH,
  })

  let outPath
  if (typeof flags.out === 'string') {
    const target = resolve(flags.out)
    outPath = target.endsWith('.json') ? target : join(target, `partial-${role}.json`)
  } else {
    outPath = join(settleDir, `partial-${role}.json`)
  }
  mkdirSync(dirname(outPath), { recursive: true })
  writeFileSync(outPath, JSON.stringify(partial, null, 2) + '\n')

  console.error(
    `signed ${role} (${signatures.length} inputs) with wallet '${wallet.name}' in ${walletDir} ` +
      `-> ${signatures.length} x 65-byte sigs, sighash 0x61; NOT BROADCAST`,
  )
  console.error(`partial written to ${outPath}`)
  console.log(outPath)
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
