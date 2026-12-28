import { isEntrypoint } from '../src/loop/cli.ts'
import { DEFAULT_API_BASE as DEFAULT_FULL_NODE_API_BASE } from '../src/loop/combine.ts'
import { ZERO_TXID } from '../src/loop/psp1.ts'
import { verifyAnnouncementTxid } from '../src/loop/psp1-tx.ts'

// ---------------------------------------------------------------------------
// PS010 §4.1 PSP1 pool-registry announcement verifier (read-only).
//
//   tsx scripts-ops/verify-psp1.mjs <txid> \
//     [--controller <bitcoincash:q...>] [--api <url>] [--json]
//
// Fetches the transaction via the fullstack.cash v6 full-node route used
// elsewhere in this repo:
//
//   GET https://bch.fullstack.cash/v6/full-node/rawtransactions/getRawTransaction/<txid>
//
// decodes vout[0] with decodeAnnouncement, prints the epoch fields and the
// chain-link status (genesis vs chained -> previous txid), and mirrors the
// pin-service adapter's first-input prevout auth check (fetches the parent tx
// and compares the prevout locking script against --controller when given).
//
// Read-only: never signs, never broadcasts, no keys.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/verify-psp1.mjs <txid> [options]

Required:
  <txid>                64-hex announcement transaction id

Options:
  --controller <addr>   expected POOL_REGISTRY_CONTROLLER P2PKH cashaddr; when
                        set, the first input's prevout script must match it
  --api <url>           full-node API base, default ${DEFAULT_FULL_NODE_API_BASE}
  --json                print the verification result as JSON instead of PASS/FAIL lines
  --help

Read-only: fetches raw tx hex via the fullstack.cash getRawTransaction route,
decodes vout[0] with decodeAnnouncement, prints epoch fields + link status.
Never signs or broadcasts.`

function fail(message) {
  console.error(`\nERROR: ${message}\n\n${USAGE}\n`)
  process.exit(1)
}

function parseArgs(argv) {
  const flags = {}
  const positionals = []
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (!arg.startsWith('--')) {
      positionals.push(arg)
      continue
    }
    const body = arg.slice(2)
    const eq = body.indexOf('=')
    const name = eq === -1 ? body : body.slice(0, eq)
    if (name === 'help' || name === 'json') {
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

function stringifyJson(value) {
  return JSON.stringify(value, (key, item) => (typeof item === 'bigint' ? item.toString() : item), 2)
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  const txid = positionals[0]
  if (!txid) fail('expected <txid>')
  if (positionals.length > 1) fail(`unexpected extra argument(s): ${positionals.slice(1).join(' ')}`)

  let result
  try {
    result = await verifyAnnouncementTxid(txid, {
      apiBase: typeof flags.api === 'string' ? flags.api : undefined,
      ...(typeof flags.controller === 'string' ? { controllerAddress: flags.controller } : {}),
    })
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }

  if (flags.json === true) {
    process.stdout.write(`${stringifyJson(result)}\n`)
    if (result.controllerAuth.matchesExpected === false) process.exit(1)
    return
  }

  let failures = 0
  function check(label, ok, detail) {
    if (!ok) failures += 1
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? `  (${detail})` : ''}`)
  }

  console.log(`txid              ${result.txid}`)
  console.log(`vout[0] script    ${result.scriptHex}`)
  console.log('')
  console.log('epoch fields (decodeAnnouncement):')
  console.log(`  poolCashAddr        ${result.fields.poolCashAddr} (P2SH32 mainnet)`)
  console.log(`  satsPerMb           ${result.fields.satsPerMb}`)
  console.log(`  validFromHeight     ${result.fields.validFromHeight}`)
  console.log(`  prevRegistryTxid    ${result.fields.prevRegistryTxid}`)
  console.log('')
  check(
    'vout[0] is a PSP1 announcement',
    result.scriptHex.startsWith('6a0450535031'),
    'prefix 6a0450535031',
  )
  check(
    'decoded record passes adapter validation rules',
    true,
    'validFromHeight/satsPerMb/poolCashAddr/prevRegistryTxid',
  )
  check(
    'chain link',
    result.link.valid,
    result.link.kind === 'genesis'
      ? 'genesis (prevRegistryTxid = ZERO_TXID)'
      : `chained -> previous announcement ${result.link.prevRegistryTxid}`,
  )
  if (result.link.kind === 'genesis') {
    check('genesis prevRegistryTxid is all-zero', result.fields.prevRegistryTxid === ZERO_TXID)
  }

  if (result.announcementHeight !== undefined) {
    check(
      'validFromHeight >= announcement block height',
      result.fields.validFromHeight >= result.announcementHeight,
      `${result.fields.validFromHeight} >= ${result.announcementHeight}`,
    )
    console.log(
      `announcement block height ${result.announcementHeight}` +
        (result.confirmations === undefined ? '' : ` (${result.confirmations} confirmation(s))`),
    )
  } else {
    console.log('announcement block height unknown (unconfirmed or verbose lookup unavailable)')
  }

  console.log('')
  if (result.controllerAuth.prevoutScriptHex) {
    console.log(
      `first input prevout  ${result.controllerAuth.inputTxid}:${result.controllerAuth.inputVout} ` +
        `script ${result.controllerAuth.prevoutScriptHex}` +
        (result.controllerAuth.prevoutAddress ? ` (${result.controllerAuth.prevoutAddress})` : ''),
    )
  } else {
    console.log(
      `first input prevout  ${result.controllerAuth.inputTxid}:${result.controllerAuth.inputVout} ` +
        '(parent tx unavailable)',
    )
  }
  if (result.controllerAuth.matchesExpected !== undefined) {
    check(
      'first input prevout matches --controller (PS010 interim auth)',
      result.controllerAuth.matchesExpected,
      `expected controller ${flags.controller}`,
    )
  } else if (result.controllerAuth.prevoutAddress) {
    console.log(
      `info: pass --controller ${result.controllerAuth.prevoutAddress} to assert the ` +
        'pin-service POOL_REGISTRY_CONTROLLER matches this prevout',
    )
  }

  for (const warning of result.warnings) {
    console.log(`WARN  ${warning}`)
  }

  console.log('')
  if (failures > 0) {
    console.log(`FAILED (${failures} check(s))`)
    process.exit(1)
  }
  console.log('OK: PSP1 announcement decoded and chain link is valid.')
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
