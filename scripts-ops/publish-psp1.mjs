import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { DEFAULT_WALLET_DIR, loadWallet } from '../src/loop/sign.ts'
import {
  DEFAULT_API_BASE as DEFAULT_FULL_NODE_API_BASE,
  broadcastRawTransaction,
} from '../src/loop/combine.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import {
  DEFAULT_FULCRUM_API_BASE,
  fetchFulcrumUtxos,
  parseFulcrumUtxosResponse,
} from '../src/loop/utxos.ts'
import {
  ZERO_TXID,
  normalizePrevTxid,
  validateChainLink,
  validatePoolAddressMainnetP2sh32,
} from '../src/loop/psp1.ts'
import {
  announcementFromTxHex,
  buildAnnouncementPlan,
  controllerTargetFromAddress,
  controllerTargetFromPublicKey,
  signAnnouncementPlan,
} from '../src/loop/psp1-tx.ts'

// ---------------------------------------------------------------------------
// PS010 §4.1 PSP1 pool-registry announcement publisher.
//
//   tsx scripts-ops/publish-psp1.mjs \
//     --controller-wallet <wallet-name> \
//     --pool-address <bitcoincash:p... P2SH32> \
//     --sats-per-mb <int> \
//     --valid-from <block height> \
//     --prev-txid ZERO | <previous announcement txid> \
//     [--fee 600] [--out out/psp1] [--broadcast]
//
// Builds, signs and writes a PSP1 announcement transaction:
//   vout[0] = OP_RETURN PSP1 record (0 sats)
//   vout[1] = P2PKH change back to the controller (omitted if sub-dust)
//
// DEFAULT IS A DRY RUN: nothing is broadcast and the signed tx is NOT sent.
// The out directory receives unsigned-tx.hex + plan.json (+ signed-tx.hex when
// the wallet is unlocked for signing). --broadcast is required to submit.
//
// READ-ONLY DRY RUN: pass --plan-only with --controller-address and --utxos
// <cached-fulcrum.json> to build unsigned-tx.hex + plan.json without ever
// opening a wallet file. The wallet is only opened for the final sign step,
// is read-only, and no key material is ever printed or written.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/publish-psp1.mjs --pool-address <p2sh32> --sats-per-mb <int> --valid-from <height> (--prev-txid <txid|ZERO> | --genesis) [options]

Required:
  --pool-address <cashaddr>    Gen-5 M12Pool P2SH32 mainnet address (bitcoincash:p...)
  --sats-per-mb <int>          Epoch rate in satoshis per decimal MB (positive int)
  --valid-from <height>        Inclusive first block height of the epoch (int)
  --prev-txid <txid|ZERO>      Previous PSP1 announcement txid, or ZERO for
                               genesis (first announcement)
    OR --genesis               Alias for --prev-txid ZERO

Controller key:
  --controller-wallet <name>   wallet name (without .json) in --wallet-dir
                               (default ${DEFAULT_WALLET_DIR}); read-only
  --controller-address <addr>  override/expected controller P2PKH address
                               (required with --plan-only; asserted against
                               the wallet when both are given)

Options:
  --fee <sats>                 announcement fee in sats, default 600
  --prev-valid-from <height>   previous epoch's validFromHeight; when set,
                               enforces the adapter's monotonic chain rule
  --announcement-height <int>  optional expected block height for the
                               validFromHeight >= announcement height check
  --wallet-dir <dir>           default ${DEFAULT_WALLET_DIR}
  --api <url>                  fulcrum UTXO API base, default ${DEFAULT_FULCRUM_API_BASE}
  --utxos <file>               read controller UTXOs from a cached fulcrum JSON
                               file instead of fetching
  --out <dir>                  output directory, default out/psp1
  --plan-only                  read-only dry run: never opens a wallet file
                               (requires --controller-address); writes
                               unsigned-tx.hex + plan.json only
  --full-node-api <url>        broadcast API base (only with --broadcast),
                               default ${DEFAULT_FULL_NODE_API_BASE}
  --broadcast                  EXPLICITLY sign and broadcast (default OFF)
  --help

Outputs (in --out):
  unsigned-tx.hex              empty-scriptSig skeleton
  plan.json                    PSP1 fields, inputs, fee/change, local checks
  signed-tx.hex                signed raw tx (when not --plan-only)
`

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
    if (name === 'help' || name === 'broadcast' || name === 'genesis' || name === 'plan-only') {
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

function parseUint(value, name) {
  if (!/^[0-9]+$/.test(String(value))) fail(`${name} must be a non-negative integer, got '${value}'`)
  const big = BigInt(value)
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
    fail(`${name} is above Number.MAX_SAFE_INTEGER (${Number.MAX_SAFE_INTEGER})`)
  }
  return Number(big)
}

function readUtxosFile(file) {
  const parsed = JSON.parse(readFileSync(file, 'utf8'))
  const list = Array.isArray(parsed) ? parsed : parsed?.utxos
  if (Array.isArray(list) && list.some((entry) => entry && typeof entry === 'object' && 'tx_hash' in entry)) {
    return parseFulcrumUtxosResponse(parsed)
  }
  return parseFulcrumUtxosResponse({
    utxos: (list ?? []).map((entry) => ({
      tx_hash: entry.txid,
      tx_pos: entry.vout,
      value: entry.valueSatoshis ?? entry.value,
      height: entry.height,
    })),
  })
}

function stringifyJson(value) {
  return JSON.stringify(value, (key, item) => (typeof item === 'bigint' ? item.toString() : item), 2)
}

function buildPublishSummary(plan, extra = {}) {
  return {
    schema: 'm12-psp1-announcement-plan-v1',
    network: 'bitcoincash',
    ...extra,
    poolAddress: plan.poolCashAddr,
    satsPerMb: plan.satsPerMb,
    validFromHeight: plan.validFromHeight,
    prevRegistryTxid: plan.prevRegistryTxid,
    scriptHex: plan.scriptHex,
    decoded: {
      lokad: plan.decoded.lokad,
      version: plan.decoded.version,
      poolCashAddr: plan.decoded.poolCashAddr,
      validFromHeight: plan.decoded.validFromHeight,
      satsPerMb: plan.decoded.satsPerMb,
      prevRegistryTxid: plan.decoded.prevRegistryTxid,
    },
    controllerAddress: plan.controllerAddress,
    controllerHash160Hex: plan.controllerHash160Hex,
    controllerLockingBytecodeHex: plan.controllerLockingBytecodeHex,
    feeRequestedSats: plan.feeRequestedSats,
    feeSats: plan.feeSats,
    changeSats: plan.changeSats,
    hasChange: plan.hasChange,
    inputSumSats: plan.inputSumSats,
    inputs: plan.inputs.map((utxo) => ({
      txid: utxo.txid,
      vout: utxo.vout,
      valueSats: utxo.valueSatoshis,
    })),
    unsignedTxHex: plan.unsignedTxHex,
  }
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  if (positionals.length > 0) fail(`unexpected positional argument(s): ${positionals.join(' ')}`)

  const poolAddressRaw = typeof flags['pool-address'] === 'string' ? flags['pool-address'] : null
  if (!poolAddressRaw) fail('--pool-address <cashaddr> is required')
  let poolAddress
  try {
    poolAddress = validatePoolAddressMainnetP2sh32(poolAddressRaw).poolCashAddr
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }

  if (flags['sats-per-mb'] === undefined) fail('--sats-per-mb <int> is required')
  const satsPerMb = parseUint(flags['sats-per-mb'], '--sats-per-mb')
  if (satsPerMb <= 0) fail('--sats-per-mb must be greater than zero')

  if (flags['valid-from'] === undefined) fail('--valid-from <block height> is required')
  const validFromHeight = parseUint(flags['valid-from'], '--valid-from')

  const feeSats =
    flags.fee === undefined ? 600n : BigInt(parseUint(flags.fee, '--fee'))
  if (feeSats <= 0n) fail('--fee must be greater than zero')

  // Chain link: require exactly one of --prev-txid / --genesis.
  if (flags.genesis === true && typeof flags['prev-txid'] === 'string') {
    fail('pass only one of --prev-txid or --genesis')
  }
  if (flags.genesis !== true && typeof flags['prev-txid'] !== 'string') {
    fail(
      'registry chain link is required: pass --prev-txid <previous announcement txid> ' +
        'or --prev-txid ZERO (or --genesis) for the first announcement',
    )
  }
  let prevRegistryTxid
  try {
    prevRegistryTxid = normalizePrevTxid(
      flags.genesis === true ? ZERO_TXID : flags['prev-txid'],
    )
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }

  // Chain-link order validation mirroring the pin-service adapter.
  try {
    if (prevRegistryTxid === ZERO_TXID) {
      validateChainLink({ prevRegistryTxid, validFromHeight, tip: null })
    } else if (typeof flags['prev-valid-from'] === 'string') {
      const prevValidFrom = parseUint(flags['prev-valid-from'], '--prev-valid-from')
      validateChainLink({
        prevRegistryTxid,
        validFromHeight,
        tip: { registryTxid: prevRegistryTxid, validFromHeight: prevValidFrom },
      })
    } else {
      console.error(
        'WARNING: --prev-valid-from not given; skipping the monotonic validFromHeight ' +
          'check (the pin-service adapter will still reject a non-monotonic epoch).',
      )
    }
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }

  let announcementHeight
  if (typeof flags['announcement-height'] === 'string') {
    announcementHeight = parseUint(flags['announcement-height'], '--announcement-height')
  }

  const planOnly = flags['plan-only'] === true
  const walletDir =
    typeof flags['wallet-dir'] === 'string' ? resolve(flags['wallet-dir']) : DEFAULT_WALLET_DIR

  let controller
  let wallet = null
  try {
    if (planOnly) {
      if (typeof flags['controller-address'] !== 'string') {
        fail('--plan-only requires --controller-address <cashaddr> (never opens a wallet file)')
      }
      controller = controllerTargetFromAddress(flags['controller-address'])
    } else {
      if (typeof flags['controller-wallet'] !== 'string') {
        fail('--controller-wallet <wallet name> is required (or use --plan-only with --controller-address)')
      }
      // Read-only wallet load happens here; the private key is only used at the
      // final sign step below and is never printed or written.
      wallet = loadWallet(walletDir, flags['controller-wallet'])
      controller = controllerTargetFromPublicKey(wallet.publicKey)
      if (typeof flags['controller-address'] === 'string') {
        const expected = controllerTargetFromAddress(flags['controller-address'])
        if (expected.controllerLockingBytecodeHex !== controller.controllerLockingBytecodeHex) {
          fail(
            `ASSERTION FAILED: wallet '${flags['controller-wallet']}' address ` +
              `${controller.controllerAddress} != --controller-address ${expected.controllerAddress}`,
          )
        }
      }
    }
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }

  let utxos
  try {
    if (typeof flags.utxos === 'string') {
      utxos = readUtxosFile(resolve(flags.utxos))
      console.log(`controller utxos loaded from file: ${resolve(flags.utxos)}`)
    } else {
      utxos = await fetchFulcrumUtxos(controller.controllerAddress, {
        apiBase: typeof flags.api === 'string' ? flags.api : undefined,
      })
      console.log(`controller utxos fetched from fulcrum: ${utxos.length}`)
    }
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }

  let plan
  try {
    plan = buildAnnouncementPlan({
      poolCashAddr: poolAddress,
      validFromHeight,
      satsPerMb,
      prevRegistryTxid,
      controller,
      utxos,
      feeSats,
      ...(announcementHeight === undefined ? {} : { announcementHeight }),
    })
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }

  console.log('')
  console.log(`pool address      ${plan.poolCashAddr} (P2SH32 mainnet)`)
  console.log(`epoch             validFromHeight ${plan.validFromHeight}, satsPerMb ${plan.satsPerMb}`)
  console.log(`chain link        ${prevRegistryTxid === ZERO_TXID ? 'genesis (ZERO_TXID)' : `prev ${prevRegistryTxid}`}`)
  console.log(`controller        ${plan.controllerAddress} (hash160 ${plan.controllerHash160Hex})`)
  console.log(`PSP1 script       ${plan.scriptHex}`)
  console.log(`decoded back      pool=${plan.decoded.poolCashAddr} from=${plan.decoded.validFromHeight} satsPerMb=${plan.decoded.satsPerMb} prev=${plan.decoded.prevRegistryTxid}`)
  console.log(`inputs used       ${plan.inputs.length}`)
  for (const utxo of plan.inputs) {
    console.log(`  ${utxo.txid}:${utxo.vout}  ${utxo.valueSatoshis} sats`)
  }
  console.log(`change            ${plan.changeSats} sats -> controller P2PKH${plan.hasChange ? '' : ' (none: sub-dust/exact)'}`)
  console.log(`fee               ${plan.feeSats} sats (requested ${plan.feeRequestedSats})`)

  const outDir = resolve(typeof flags.out === 'string' ? flags.out : 'out/psp1')
  mkdirSync(outDir, { recursive: true })
  const unsignedPath = resolve(outDir, 'unsigned-tx.hex')
  writeFileSync(unsignedPath, `${plan.unsignedTxHex}\n`)
  const planPath = resolve(outDir, 'plan.json')
  console.log(`unsigned tx       ${unsignedPath}`)

  let summary = buildPublishSummary(plan, {
    planOnly,
    broadcast: false,
    signed: false,
  })
  writeFileSync(planPath, `${stringifyJson(summary)}\n`)

  if (planOnly) {
    console.log(`plan              ${planPath}`)
    console.log('')
    console.log('PLAN ONLY (read-only dry run): wallet not opened, nothing signed or broadcast.')
    return
  }

  // Final sign step: the only place the private key is used.
  let signed
  try {
    signed = signAnnouncementPlan(plan, wallet.privateKey)
    const redecoded = announcementFromTxHex(signed.txHex)
    if (!redecoded || redecoded.poolCashAddr !== plan.decoded.poolCashAddr ||
        redecoded.validFromHeight !== plan.decoded.validFromHeight ||
        redecoded.satsPerMb !== plan.decoded.satsPerMb ||
        redecoded.prevRegistryTxid !== plan.decoded.prevRegistryTxid) {
      throw new Error('signed transaction vout[0] does not decode to the announced PSP1 fields')
    }
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }

  const signedPath = resolve(outDir, 'signed-tx.hex')
  writeFileSync(signedPath, `${signed.txHex}\n`)
  summary = buildPublishSummary(plan, {
    planOnly,
    broadcast: false,
    signed: true,
    txid: signed.txid,
    sizeBytes: signed.sizeBytes,
    localVmValidated: signed.localVmValidated,
  })
  writeFileSync(planPath, `${stringifyJson(summary)}\n`)

  console.log(`txid              ${signed.txid}`)
  console.log(`signed tx size    ${signed.sizeBytes} bytes`)
  console.log(`local BCH VM      ${signed.localVmValidated ? 'ACCEPT (offline evaluation passed)' : 'not run'}`)
  console.log(`signed tx         ${signedPath}`)
  console.log(`plan              ${planPath}`)

  if (flags.broadcast !== true) {
    console.log('')
    console.log('NOT BROADCAST (dry run). Re-run with --broadcast to submit.')
    return
  }

  console.log('')
  console.log('--broadcast given: submitting the PSP1 announcement to the network.')
  let broadcast
  try {
    broadcast = await broadcastRawTransaction(signed.txHex, {
      apiBase:
        typeof flags['full-node-api'] === 'string'
          ? flags['full-node-api']
          : undefined,
    })
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }
  if (broadcast.txid !== signed.txid) {
    fail(
      `node returned txid ${broadcast.txid}, locally computed ${signed.txid}; the ` +
        'transaction WAS broadcast — check the raw tx and the pin-service registry',
    )
  }
  summary = buildPublishSummary(plan, {
    planOnly,
    broadcast: true,
    signed: true,
    txid: signed.txid,
    sizeBytes: signed.sizeBytes,
    localVmValidated: signed.localVmValidated,
  })
  writeFileSync(planPath, `${stringifyJson(summary)}\n`)
  console.log(`BROADCAST: PSP1 announcement submitted: ${broadcast.txid}`)
  console.log(`next: tsx scripts-ops/verify-psp1.mjs ${broadcast.txid} --controller ${plan.controllerAddress}`)
  process.stdout.write(`${broadcast.txid}\n`)
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
