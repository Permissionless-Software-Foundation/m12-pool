import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import {
  GEN7_EPOCH,
  GEN7_POOL_ADDRESS,
  GEN7_SCRIPT_HASH,
  GEN7_WINDOW_OPEN_HEIGHT,
  assertGen7Config,
  expectedGen7Outputs,
  makeGen7LoopConfig,
  parseGen7Params,
  validatePartialSignature,
} from '../src/loop/gen7.ts'
import { planFromJson } from '../src/loop/aggregate.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import { broadcastRawTransaction } from '../src/loop/combine.ts'
import {
  combineSettlement,
  decodeSettlementTx,
  summarizeOutputs,
} from '../src/loop/tx.ts'
import { gen6FeeBound } from '../src/loop/config.ts'

// ---------------------------------------------------------------------------
// Gen-7 epoch settle combiner (M12Pool33 / p2sh32-gen6, unlock 983700).
//
//   tsx scripts-ops/combine-gen7-983700.mjs [<settle-dir>] [partial1] [partial2] \
//       --params <json> --pool-address <addr> --script-hash <hex> \
//       [--out <file-or-dir>] [--broadcast] [--full-node-api <url>]
//
// Reads the unsigned tx + plan from <settle-dir> and the two operator partial
// JSON files (default <settle-dir>/partial-op1.json + partial-op2.json; roles
// are detected from the JSON, order does not matter). Both signature sets are
// verified against the embedded op1/op2 pubkeys and the finished tx is
// evaluated with the offline BCH 2026 VM before anything is printed.
//
// DRY RUN BY DEFAULT: prints the final txid + raw hex and writes final-tx.hex
// / final-txid.txt. Broadcasting requires the explicit --broadcast flag.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/combine-gen7-983700.mjs [<settle-dir>] [partial1] [partial2] --params <json> --pool-address <addr> --script-hash <hex> [options]

Options:
  --params <file>        M12Pool33 Gen-7 params JSON
  --pool-address <addr>  expected Gen-7 pool P2SH32 address (hard-asserted)
  --script-hash <hex>    expected Gen-7 scriptHash, 64 hex (hard-asserted)
  --partial1 <file>      op1/op2 partial JSON (also accepts --sig1 with a sig list/hex)
  --partial2 <file>      the other partial JSON (also accepts --sig2)
  --out <file-or-dir>    output path (default <settle-dir>). A .hex file writes the
                         final tx there; a directory gets final-tx.hex + final-txid.txt.
  --broadcast            EXPLICITLY broadcast via the full-node sendRawTransaction route
  --full-node-api <url>  override the full-node API base
  --help

Without --broadcast this is a dry run: prints the final txid + hex and never broadcasts.`

const DEFAULT_SETTLE_DIR = resolve(process.cwd(), 'out/gen7')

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
    if (name === 'help' || name === 'broadcast') {
      flags[name] = true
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

function looksLikeSignatureList(arg) {
  return arg.split(',').every((entry) => /^[0-9a-fA-F]{130}$/.test(entry.trim()))
}

/**
 * Load a partial argument: JSON partial document file, or raw comma-separated
 * signature hex list (legacy convenience). Returns { role?, signatures }.
 */
function loadPartialArg(arg, fallbackRole, unsignedTxHex) {
  if (looksLikeSignatureList(arg)) {
    return {
      role: fallbackRole,
      wallet: 'raw-sig-arg',
      signatures: arg.split(',').map((entry) => entry.trim()),
    }
  }
  const candidatePath = resolve(arg)
  if (!existsSync(candidatePath)) {
    if (/^[0-9a-fA-F]{130}$/.test(arg.trim())) {
      return { role: fallbackRole, wallet: 'raw-sig-arg', signatures: [arg.trim()] }
    }
    throw new Error(`partial file not found: ${candidatePath}`)
  }
  const raw = JSON.parse(readFileSync(candidatePath, 'utf8'))
  const doc = validatePartialSignature(raw, unsignedTxHex)
  return { role: doc.role, wallet: doc.wallet, signatures: doc.signatures }
}

function resolveOutPaths(settleDir, outArg) {
  if (outArg === undefined) {
    return {
      dir: settleDir,
      txPath: join(settleDir, 'final-tx.hex'),
      txidPath: join(settleDir, 'final-txid.txt'),
    }
  }
  const target = resolve(outArg)
  if (target.endsWith('.hex')) {
    const dir = dirname(target)
    return { dir, txPath: target, txidPath: join(dir, 'final-txid.txt') }
  }
  return {
    dir: target,
    txPath: join(target, 'final-tx.hex'),
    txidPath: join(target, 'final-txid.txt'),
  }
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  if (typeof flags.params !== 'string') fail('--params <json> is required')
  if (typeof flags['pool-address'] !== 'string') fail('--pool-address <addr> is required')
  if (typeof flags['script-hash'] !== 'string') fail('--script-hash <hex> is required')

  // Positional handling: [settleDir] [partial1] [partial2] (or partials only).
  let settleDir = DEFAULT_SETTLE_DIR
  const partialPositionals = []
  if (positionals.length > 0) {
    const first = positionals[0]
    const firstIsPartial = first.endsWith('.json') || looksLikeSignatureList(first)
    if (firstIsPartial) {
      partialPositionals.push(...positionals)
    } else {
      settleDir = resolve(first)
      partialPositionals.push(...positionals.slice(1))
    }
  }
  if (typeof flags['settle-dir'] === 'string') settleDir = resolve(flags['settle-dir'])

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

  // Resolve the two partials (flags first, then positional overrides, then defaults).
  const arg1 =
    typeof flags.partial1 === 'string'
      ? flags.partial1
      : typeof flags.sig1 === 'string'
        ? flags.sig1
        : partialPositionals[0] ?? join(settleDir, 'partial-op1.json')
  const arg2 =
    typeof flags.partial2 === 'string'
      ? flags.partial2
      : typeof flags.sig2 === 'string'
        ? flags.sig2
        : partialPositionals[1] ?? join(settleDir, 'partial-op2.json')
  const isRawArg1 = typeof flags.sig1 === 'string' || looksLikeSignatureList(arg1)
  const isRawArg2 = typeof flags.sig2 === 'string' || looksLikeSignatureList(arg2)
  const a = loadPartialArg(arg1, isRawArg1 ? 'op1' : undefined, txHex)
  const b = loadPartialArg(arg2, isRawArg2 ? 'op2' : undefined, txHex)
  let op1Sig
  let op2Sig
  if (a.role && b.role) {
    if (a.role === b.role) {
      fail(`both partials are for role ${a.role}; need one op1 and one op2`)
    }
    op1Sig = a.role === 'op1' ? a : b
    op2Sig = a.role === 'op2' ? a : b
  } else if (a.role === 'op1' || b.role === 'op2') {
    op1Sig = a.role === 'op1' ? a : b
    op2Sig = b.role === 'op2' ? b : a
  } else {
    op1Sig = a
    op2Sig = b
  }
  if (!op1Sig.role) op1Sig.role = 'op1'
  if (!op2Sig.role) op2Sig.role = 'op2'
  console.error(
    `partials: op1 from ${op1Sig.wallet ?? op1Sig.role} (${op1Sig.signatures.length} sig), ` +
      `op2 from ${op2Sig.wallet ?? op2Sig.role} (${op2Sig.signatures.length} sig)`,
  )

  let result
  try {
    result = combineSettlement(
      config,
      txHex,
      op1Sig.signatures.length === 1 ? op1Sig.signatures[0] : op1Sig.signatures,
      op2Sig.signatures.length === 1 ? op2Sig.signatures[0] : op2Sig.signatures,
      plan,
    )
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error))
  }

  // Post-checks on the final tx before writing/broadcasting.
  const finalTx = decodeSettlementTx(result.txHex)
  const outputs = summarizeOutputs(finalTx)
  const feeBound = gen6FeeBound(finalTx.inputs.length)
  if (finalTx.locktime !== Number(GEN7_WINDOW_OPEN_HEIGHT)) {
    fail(`POST-CHECK FAILED: locktime ${finalTx.locktime} != ${GEN7_WINDOW_OPEN_HEIGHT}`)
  }
  if (BigInt(result.sizeBytes) !== result.validation.feeSats) {
    fail(
      `POST-CHECK FAILED: fee ${result.validation.feeSats} != exact serialized size ${result.sizeBytes}`,
    )
  }
  if (result.validation.feeSats > feeBound) {
    fail(
      `POST-CHECK FAILED: fee ${result.validation.feeSats} > M12Pool33 bound ${feeBound} ` +
        `(600 * ${finalTx.inputs.length} + 2000)`,
    )
  }
  const expected = expectedGen7Outputs(config, plan)
  if (outputs.length !== expected.length) {
    fail(`POST-CHECK FAILED: expected ${expected.length} outputs, got ${outputs.length}`)
  }
  for (const leg of expected) {
    const match = outputs.find(
      (output) =>
        output.scriptType === 'p2pkh' &&
        output.valueSats === leg.valueSats &&
        output.hash160Hex === leg.hash160Hex,
    )
    if (!match) {
      fail(
        `POST-CHECK FAILED: missing output ${leg.label} ${leg.valueSats} sats -> ${leg.address}`,
      )
    }
  }
  console.error('POST-CHECK: PASS (locktime 983700, exact-size fee <= bound, outputs match plan)')

  const { dir, txPath: outTxPath, txidPath } = resolveOutPaths(settleDir, flags.out)
  mkdirSync(dir, { recursive: true })
  writeFileSync(outTxPath, result.txHex + '\n')
  writeFileSync(txidPath, result.txid + '\n')

  console.error(`txid        ${result.txid}`)
  console.error(`size        ${result.sizeBytes} bytes (fee ${result.validation.feeSats} sats, bound ${feeBound})`)
  console.error(`locktime    ${finalTx.locktime}`)
  for (const output of outputs) {
    console.error(`  output ${output.index}  ${output.valueSats} sats  ${output.scriptType}  ${output.address}`)
  }
  console.error('BCH 2026 VM: ACCEPT (offline evaluation passed)')
  console.error(`written     ${outTxPath}`)
  console.error(`written     ${txidPath}`)

  if (flags.broadcast === true) {
    console.error('--broadcast given: submitting the transaction to the network NOW.')
    const broadcast = await broadcastRawTransaction(result.txHex, {
      apiBase: typeof flags['full-node-api'] === 'string' ? flags['full-node-api'] : undefined,
    })
    if (broadcast.txid !== result.txid) {
      fail(
        `node returned txid ${broadcast.txid}, locally computed ${result.txid}; ` +
          'the transaction WAS broadcast — check the raw tx',
      )
    }
    console.error(`BROADCAST: accepted, txid ${broadcast.txid}`)
    console.error(`SUMMARY: gen7 settlement combined + broadcast txid ${result.txid}`)
  } else {
    console.error('NOT BROADCAST. Review final-tx.hex, then re-run with --broadcast to send.')
    console.error(`SUMMARY: gen7 settlement combined (txid ${result.txid}, ${result.sizeBytes} bytes) — NOT BROADCAST`)
  }
  console.log(result.txid)
  console.log(result.txHex)
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
