import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { binToHex, decodeCashAddress } from '@bitauth/libauth'
import { GEN0_LOOP } from '../src/loop/config.ts'
import { DEFAULT_WALLET_DIR, loadWallet } from '../src/loop/sign.ts'
import { DEFAULT_API_BASE, broadcastRawTransaction } from '../src/loop/combine.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import {
  buildPoolFundingTx,
  poolLockingBytecodeFromAddress,
  treasuryFundingTarget,
} from '../src/loop/fund.ts'
import {
  DEFAULT_FULCRUM_API_BASE,
  fetchFulcrumUtxos,
  parseFulcrumUtxosResponse,
} from '../src/loop/utxos.ts'

// ---------------------------------------------------------------------------
// Gen-5 pool funding helper: plain P2PKH -> P2SH
//
//   tsx scripts-ops/fund-gen5-pool.mjs <treasury-wallet-name> <pool-address> <amount-sats>
//
// Pays <amount-sats> from the treasury key (m12-treasury.json in the wallets
// dir by default) directly to the shared M12Pool P2SH address, with change
// back to the treasury P2PKH.
//
// DRY RUN BY DEFAULT: the transaction is built and validated with the offline
// BCH VM, then printed/written. Broadcasting requires the explicit
// --broadcast flag. The wallet file is opened read-only; no key material is
// ever printed or written.
// ---------------------------------------------------------------------------

const USAGE = `usage: tsx scripts-ops/fund-gen5-pool.mjs <treasury-wallet-name> <pool-address> <amount-sats> [options]

Required:
  <treasury-wallet-name>   wallet name (without .json) in the wallet directory
  <pool-address>           Gen-5 M12Pool32 P2SH32 cash address
  <amount-sats>            satoshis to pay into the pool

Options:
  --wallet-dir <dir>       default ${DEFAULT_WALLET_DIR}
  --api <url>              fulcrum UTXO API base, default ${DEFAULT_FULCRUM_API_BASE}
  --utxos <file>           read treasury UTXOs from a cached JSON file instead of fetching
  --fee-rate <sats/B>      default 1 (BCH standard relay minimum)
  --expect-hash160 <hex>   assert the wallet hash160 (default Gen-5 treasury ${GEN0_LOOP.treasuryHash160})
  --script-hash <hex>      also assert the pool address hash256 equals this scriptHash (64 hex)
  --out <file>             write the built raw tx hex to this file
  --full-node-api <url>    broadcast API base (only used with --broadcast), default ${DEFAULT_API_BASE}
  --broadcast              EXPLICITLY broadcast the funding tx (default OFF = dry run)
  --help

Dry run by default: prints the tx hex and summary, writes nothing unless --out,
broadcasts nothing unless --broadcast.`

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

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    console.log(USAGE)
    return
  }
  const [walletName, poolAddress, amountArg] = positionals
  if (!walletName || !poolAddress || !amountArg) {
    fail('expected <treasury-wallet-name> <pool-address> <amount-sats>')
  }
  if (!/^[0-9]+$/.test(amountArg)) fail(`amount-sats must be a positive integer, got '${amountArg}'`)
  const amountSatoshis = BigInt(amountArg)
  if (amountSatoshis <= 0n) fail('amount-sats must be positive')

  const walletDir = typeof flags['wallet-dir'] === 'string' ? resolve(flags['wallet-dir']) : DEFAULT_WALLET_DIR
  const wallet = loadWallet(walletDir, walletName)
  const target = treasuryFundingTarget(wallet.privateKey)
  const expectedHash160 =
    typeof flags['expect-hash160'] === 'string'
      ? flags['expect-hash160'].toLowerCase()
      : GEN0_LOOP.treasuryHash160
  if (target.hash160Hex !== expectedHash160) {
    fail(
      `ASSERTION FAILED: wallet '${walletName}' hash160 ${target.hash160Hex} != expected treasury ` +
        `${expectedHash160} (pass --expect-hash160 to override)`,
    )
  }

  // Validate the destination is a P2SH pool address (P2SH32 for Gen-5);
  // optionally cross-check it against an expected scriptHash.
  poolLockingBytecodeFromAddress(poolAddress)
  const decodedPool = decodeCashAddress(poolAddress)
  if (typeof decodedPool === 'string') fail(`invalid pool address: ${decodedPool}`)
  const poolScriptHash = binToHex(decodedPool.payload).toLowerCase()
  if (
    typeof flags['script-hash'] === 'string' &&
    flags['script-hash'].toLowerCase() !== poolScriptHash
  ) {
    fail(
      `ASSERTION FAILED: pool address hash ${poolScriptHash} != --script-hash ${flags['script-hash']}`,
    )
  }

  let treasuryUtxos
  if (typeof flags.utxos === 'string') {
    treasuryUtxos = readUtxosFile(resolve(flags.utxos))
    console.log('treasury utxos loaded from file:', resolve(flags.utxos))
  } else {
    treasuryUtxos = await fetchFulcrumUtxos(target.cashAddress, {
      apiBase: typeof flags.api === 'string' ? flags.api : undefined,
    })
    console.log(`treasury utxos fetched from fulcrum: ${treasuryUtxos.length}`)
  }
  if (treasuryUtxos.length === 0) {
    fail(`treasury address ${target.cashAddress} has no UTXOs to fund the pool`)
  }

  const result = await buildPoolFundingTx({
    treasuryUtxos,
    poolAddress,
    amountSatoshis,
    privateKey: wallet.privateKey,
    feeRate: typeof flags['fee-rate'] === 'string' ? Number(flags['fee-rate']) : undefined,
  })

  console.log('')
  console.log(`treasury       ${result.fundingAddress} (wallet '${walletName}', hash160 ${target.hash160Hex})`)
  console.log(`pool           ${result.poolAddress} (scriptHash ${poolScriptHash})`)
  console.log(`amount         ${result.amountSatoshis} sats -> P2SH32 pool`)
  console.log(`inputs used    ${result.inputsUsed.length}`)
  for (const utxo of result.inputsUsed) {
    console.log(`  ${utxo.txid}:${utxo.vout}  ${utxo.valueSatoshis} sats`)
  }
  console.log(`change         ${result.changeSats} sats -> treasury P2PKH`)
  console.log(`fee            ${result.feeSats} sats (${result.feeSatsPerByte} sat/B)`)
  console.log(`txid           ${result.txid}`)
  console.log(`local BCH VM   ${result.localVmValidated ? 'ACCEPT (offline evaluation passed)' : 'not run'}`)

  if (typeof flags.out === 'string') {
    const outPath = resolve(flags.out)
    mkdirSync(dirname(outPath), { recursive: true })
    writeFileSync(outPath, `${result.txHex}\n`)
    console.log(`raw tx written to ${outPath}`)
  }

  if (flags.broadcast === true) {
    console.log('')
    console.log('--broadcast given: submitting the funding tx to the network.')
    const broadcast = await broadcastRawTransaction(result.txHex, {
      apiBase: typeof flags['full-node-api'] === 'string' ? flags['full-node-api'] : undefined,
    })
    if (broadcast.txid !== result.txid) {
      fail(
        `node returned txid ${broadcast.txid}, locally computed ${result.txid}; the transaction ` +
          'WAS broadcast — check the raw tx',
      )
    }
    console.log('BROADCAST: funding tx submitted.')
    process.stdout.write(`${broadcast.txid}\n`)
    return
  }

  console.log('')
  console.log('NOT BROADCAST (dry run). Re-run with --broadcast to submit.')
  console.log('')
  process.stdout.write(`${result.txHex}\n`)
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error(`\nERROR: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
