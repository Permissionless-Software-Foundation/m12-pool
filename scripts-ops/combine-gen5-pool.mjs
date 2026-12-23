import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { binToHex, hash160, hexToBin } from '@bitauth/libauth'
import { GEN0_LOOP, GEN5_CONTRACT_TYPE, makeLoopConfig, p2pkhAddress } from '../src/loop/config.ts'
import { planFromJson } from '../src/loop/aggregate.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import { combineConsolidation, combineSettlement } from '../src/loop/tx.ts'
import { broadcastRawTransaction } from '../src/loop/combine.ts'

// ---------------------------------------------------------------------------
// Gen-5 gather settlement combiner.
//
//   tsx scripts-ops/combine-gen5-pool.mjs <settle-dir> <sig1-list> <sig2-list> \
//       --params <gen5-params.json> --pool-address <cashaddr> --script-hash <hex> \
//       [--out <file>] [--broadcast] [--full-node-api <url>]
//
// Also handles a carryOver consolidation directory (consolidation.json from
// consolidate-pool.mjs): same sighash/scriptCode, carried-over unlocking
// selection a1=true, a2=true, a3=false, carryOver=true, VM-verified.
//
// <sig1-list>/<sig2-list> are comma-separated 65-byte signatures (one per
// gathered input, tx input order) from op1 (Sam) and op2 (devops). The final
// tx is verified against the embedded keys and evaluated with the BCH 2026 VM
// offline before anything is printed.
//
// DRY RUN BY DEFAULT: prints the final raw tx hex. Broadcasting requires the
// explicit --broadcast flag.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/combine-gen5-pool.mjs <settle-dir> <sig1-list> <sig2-list> --params <file> --pool-address <cashaddr> --script-hash <hex> [--out <file>] [--broadcast] [--full-node-api <url>]`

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

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  const [settleDir, sig1Arg, sig2Arg] = positionals
  if (!settleDir || !sig1Arg || !sig2Arg) {
    fail('expected <settle-dir> <sig1-list> <sig2-list>')
  }
  if (typeof flags.params !== 'string') fail('--params <gen5-params.json> is required')
  if (typeof flags['pool-address'] !== 'string') fail('--pool-address <cashaddr> is required')
  if (typeof flags['script-hash'] !== 'string') fail('--script-hash <hex> is required')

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
  const config = makeLoopConfig({
    label: 'gen5-gather',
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

  const splitSigs = (value) => value.split(',').map((entry) => entry.trim()).filter(Boolean)
  const sig1 = splitSigs(sig1Arg)
  const sig2 = splitSigs(sig2Arg)
  const result = isConsolidation
    ? combineConsolidation(
        config,
        txHex,
        sig1.length === 1 ? sig1[0] : sig1,
        sig2.length === 1 ? sig2[0] : sig2,
        BigInt(planDoc.feeSats),
      )
    : combineSettlement(
        config,
        txHex,
        sig1.length === 1 ? sig1[0] : sig1,
        sig2.length === 1 ? sig2[0] : sig2,
        planFromJson(planDoc),
      )

  if (typeof flags.out === 'string') {
    const outPath = resolve(flags.out)
    mkdirSync(dirname(outPath), { recursive: true })
    writeFileSync(outPath, `${result.txHex}\n`)
    console.error(`final tx written to ${outPath}`)
  }
  console.error('')
  console.error(`txid        ${result.txid}`)
  console.error(`size        ${result.sizeBytes} bytes`)
  console.error(`fee         ${result.validation.feeSats} sats (ceiling ${config.feeCeilingSats})`)
  for (const output of result.validation.outputs) {
    console.error(`  output ${output.index}  ${output.valueSats} sats  ${output.address}`)
  }
  console.error(
    isConsolidation
      ? 'spend path   carryOver (a1=true, a2=true, a3=false, carryOver=true)'
      : 'spend path   settle (a1=true, a2=true, a3=false, carryOver=false)',
  )
  console.error('BCH 2026 VM: ACCEPT (offline evaluation passed)')

  if (flags.broadcast === true) {
    console.error('--broadcast given: submitting the transaction to the network.')
    const broadcast = await broadcastRawTransaction(result.txHex, {
      apiBase: typeof flags['full-node-api'] === 'string' ? flags['full-node-api'] : undefined,
    })
    if (broadcast.txid !== result.txid) {
      fail(
        `node returned txid ${broadcast.txid}, locally computed ${result.txid}; the transaction ` +
          'WAS broadcast — check the raw tx',
      )
    }
    console.error('BROADCAST: transaction submitted.')
    process.stdout.write(`${broadcast.txid}\n`)
    return
  }
  console.error('NOT BROADCAST. Review the hex below, then re-run with --broadcast.')
  console.error('')
  process.stdout.write(`${result.txHex}\n`)
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
