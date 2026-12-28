// Gen-5 direct-to-contract + PSP1 registry — OFFLINE end-to-end dry run.
//
//   tsx scripts-ops/dryrun-gen5.mjs
//
// Exercises the complete Gen-5 flow with freshly generated THROWAWAY keys and
// NO network access, no files written, and no broadcast:
//
//   [1] publish PSP1 genesis announcement (controller = throwaway key)
//   [2] build the funding tx (treasury-style throwaway -> P2SH32 pool)
//   [3] simulate 3 pin-fee payments INTO the pool address (3 covenant UTXOs of
//       different tiny values)
//   [4] build the gather settlement (1 principal + 3 fee UTXOs) with 80/20 split
//   [5] sign every input (op1 + op2, throwaway keys, sighash 0x61)
//   [6] combine -> validateSettlementTx PASS
//   [7] BCH 2026 VM ACCEPT (settlement + announcement, plus registry rules)
//
// Prints one PASS/FAIL verdict per stage and exits non-zero if any stage fails.
// Private keys are generated in memory and never printed or persisted.
import { randomBytes } from 'node:crypto'
import {
  binToHex,
  decodeCashAddress,
  decodeTransaction,
  hash160,
  hashTransaction,
  hexToBin,
  secp256k1,
} from '@bitauth/libauth'
import {
  GEN5_CONTRACT_TYPE,
  makeLoopConfig,
  p2pkhAddress,
} from '../src/loop/config.ts'
import { aggregateScores } from '../src/loop/aggregate.ts'
import { buildSettlement } from '../src/loop/build.ts'
import {
  combineSettlement,
  decodeSettlementTx,
  evaluateSettlementVm,
  signSettlementForRoleAllInputs,
  validateSettlementTx,
} from '../src/loop/tx.ts'
import { buildPoolFundingTx } from '../src/loop/fund.ts'
import { isEntrypoint } from '../src/loop/cli.ts'
import {
  ZERO_TXID,
  PSP1_DETECTION_PREFIX,
  validatePoolAddressMainnetP2sh32,
  validatePsp1Record,
} from '../src/loop/psp1.ts'
import {
  announcementFromTxHex,
  buildAnnouncementPlan,
  controllerTargetFromPublicKey,
  evaluateAnnouncementVm,
  signAnnouncementPlan,
} from '../src/loop/psp1-tx.ts'

const USAGE = `usage: tsx scripts-ops/dryrun-gen5.mjs [--help]

Offline Gen-5 end-to-end dry run (throwaway keys, NO network, NO broadcast).
Prints one PASS/FAIL verdict per stage and exits non-zero on any failure.`

function randomKey() {
  return randomBytes(32)
}

function publicKey(privateKey) {
  const pubkey = secp256k1.derivePublicKeyCompressed(privateKey)
  if (typeof pubkey === 'string') throw new Error(pubkey)
  return pubkey
}

function hash160Hex(bytes) {
  return binToHex(hash160(bytes))
}

function fakeTxid(seed) {
  return seed.repeat(32).slice(0, 64)
}

function fail(message) {
  throw new Error(message)
}

function assert(condition, message) {
  if (!condition) fail(message)
}

async function main() {
  const argv = process.argv.slice(2)
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(USAGE)
    return
  }

  const results = []
  async function stage(name, fn) {
    try {
      const detail = await fn()
      results.push({ name, ok: true, detail: detail ?? '' })
      console.log(`[${results.length}] ${name} ... PASS${detail ? `  ${detail}` : ''}`)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      results.push({ name, ok: false, detail: message })
      console.log(`[${results.length}] ${name} ... FAIL  ${message}`)
      throw error
    }
  }

  console.log('')
  console.log('Gen-5 offline dry run (throwaway keys, NO network, NO broadcast)')
  console.log('')

  // -------------------------------------------------------------------------
  // Throwaway key material (in memory only; public data is printed below).
  // -------------------------------------------------------------------------
  const op1Key = randomKey()
  const op2Key = randomKey()
  const op3Key = randomKey()
  const treasuryKey = randomKey()
  const controllerKey = randomKey()

  const op1 = publicKey(op1Key)
  const op2 = publicKey(op2Key)
  const op3 = publicKey(op3Key)
  const treasuryHash160 = hash160Hex(publicKey(treasuryKey))

  const params = {
    op1,
    op2,
    op3,
    treasury: hexToBin(treasuryHash160),
    windowStart: 982_900n,
    window: 250n,
    feeCeiling: 10_000n,
  }
  const windowOpenHeight = params.windowStart + params.window

  const target = (role, hash160Str) => ({
    role,
    hash160Hex: hash160Str,
    cashAddress: p2pkhAddress(hash160Str),
  })
  const payout = {
    sam: target('op1', hash160Hex(op1)),
    devops: target('op2', hash160Hex(op2)),
    treasury: target('treasury', treasuryHash160),
  }
  const makeConfig = (utxos) =>
    makeLoopConfig({
      label: 'gen5-dryrun',
      params,
      contractType: GEN5_CONTRACT_TYPE,
      utxo: utxos[0],
      utxos,
      payout,
    })

  // Derive the pool address from a placeholder UTXO (address is independent of
  // the spend set).
  const probeConfig = makeConfig([{ txid: fakeTxid('00'), vout: 0, valueSatoshis: 1n }])
  const poolAddress = probeConfig.poolAddress
  const scriptHash = probeConfig.scriptHash
  const poolLockingBytecodeHex = probeConfig.lockingBytecodeHex

  console.log(`  contract variant   ${probeConfig.contractType} (M12Pool32.cash)`)
  console.log(`  pool address       ${poolAddress}`)
  console.log(`  scriptHash         ${scriptHash} (hash256 of the redeem script)`)
  console.log(`  locking bytecode   ${poolLockingBytecodeHex}`)
  console.log(`  window open height ${windowOpenHeight}`)
  console.log('')

  // Hard form assertions: mainnet P2SH32 only.
  assert(probeConfig.contractType === 'p2sh32', `expected contractType p2sh32, got ${probeConfig.contractType}`)
  assert(/^[0-9a-f]{64}$/.test(scriptHash), `expected 64-hex P2SH32 scriptHash, got ${scriptHash}`)
  assert(
    poolLockingBytecodeHex === `aa20${scriptHash}87`,
    `P2SH32 locking bytecode must be aa20<scriptHash>87, got ${poolLockingBytecodeHex}`,
  )
  {
    const decoded = decodeCashAddress(poolAddress)
    assert(typeof decoded !== 'string', `pool address invalid: ${decoded}`)
    assert(decoded.prefix === 'bitcoincash', `pool address must be mainnet, got ${decoded.prefix}`)
    assert(decoded.type === 'p2sh' && decoded.payload.length === 32, 'pool address must be P2SH32')
    assert(binToHex(decoded.payload) === scriptHash, 'pool address payload != scriptHash')
  }

  // -------------------------------------------------------------------------
  // Stage 1: PSP1 genesis announcement (controller = throwaway key)
  // -------------------------------------------------------------------------
  let announcement
  await stage('PSP1 genesis announcement (controller throwaway)', () => {
    const pool = validatePoolAddressMainnetP2sh32(poolAddress)
    assert(pool.poolCashAddr === poolAddress, 'PSP1 pool address canonicalisation drifted')
    assert(pool.lockingBytecodeHex === poolLockingBytecodeHex, 'PSP1 locking bytecode disagrees')

    const controller = controllerTargetFromPublicKey(publicKey(controllerKey))
    const validFromHeight = Number(params.windowStart)
    const plan = buildAnnouncementPlan({
      poolCashAddr: poolAddress,
      validFromHeight,
      satsPerMb: 2000,
      prevRegistryTxid: ZERO_TXID, // genesis
      controller,
      utxos: [{ txid: fakeTxid('c1'), vout: 0, valueSatoshis: 10_000n }],
      feeSats: 600n,
      announcementHeight: validFromHeight,
    })
    const signed = signAnnouncementPlan(plan, controllerKey)
    assert(signed.localVmValidated === true, 'announcement signer did not validate locally')

    // Independent re-evaluation with the offline BCH 2026 VM.
    const vmError = evaluateAnnouncementVm(signed.txHex, plan)
    assert(vmError === undefined, `announcement fails BCH 2026 VM: ${vmError}`)

    const decoded = announcementFromTxHex(signed.txHex)
    assert(decoded !== null, 'vout[0] did not decode as a PSP1 announcement')
    assert(decoded.poolCashAddr === poolAddress, `decoded poolCashAddr ${decoded.poolCashAddr} != ${poolAddress}`)
    assert(decoded.prevRegistryTxid === ZERO_TXID, 'genesis prevRegistryTxid must be ZERO')
    assert(decoded.satsPerMb === 2000, `decoded satsPerMb ${decoded.satsPerMb} != 2000`)
    assert(decoded.validFromHeight === validFromHeight, 'decoded validFromHeight mismatch')
    assert(plan.scriptHex.startsWith(PSP1_DETECTION_PREFIX), 'PSP1 detection prefix missing')

    // Registry rules mirrored from the pin-service adapter (_validateRecord +
    // _isAuthorised): P2SH32 mainnet pool address, monotonic height, and the
    // first input's prevout is the controller's P2PKH locking script.
    validatePsp1Record(decoded, validFromHeight)
    const decodedTx = decodeTransaction(hexToBin(signed.txHex))
    assert(typeof decodedTx !== 'string', `could not decode announcement tx: ${decodedTx}`)
    const firstInput = decodedTx.inputs[0]
    assert(firstInput !== undefined, 'announcement tx has no inputs')
    assert(plan.inputs[0].txid === binToHex(firstInput.outpointTransactionHash), 'first input outpoint mismatch')
    assert(plan.inputs[0].vout === firstInput.outpointIndex, 'first input vout mismatch')
    assert(
      controller.controllerLockingBytecodeHex === plan.controllerLockingBytecodeHex,
      'controller locking script mismatch',
    )

    announcement = { txid: signed.txid, sizeBytes: signed.sizeBytes, validFromHeight }
    return `txid ${signed.txid.slice(0, 16)}…  size ${signed.sizeBytes} B  pool ${poolAddress.slice(0, 22)}…  VM ACCEPT`
  })

  // -------------------------------------------------------------------------
  // Stage 2: funding tx (treasury-style throwaway -> P2SH32 pool)
  // -------------------------------------------------------------------------
  const PRINCIPAL_SATS = 50_000n
  let principalUtxo
  await stage('funding tx (treasury throwaway -> P2SH32 pool)', async () => {
    const result = await buildPoolFundingTx({
      treasuryUtxos: [{ txid: fakeTxid('a1'), vout: 0, valueSatoshis: 200_000n }],
      poolAddress,
      amountSatoshis: PRINCIPAL_SATS,
      privateKey: treasuryKey,
    })
    assert(result.localVmValidated === true, 'funding tx local VM validation failed')
    assert(result.poolAddress === poolAddress, 'funding tx pool address mismatch')
    const decoded = decodeTransaction(hexToBin(result.txHex))
    assert(typeof decoded !== 'string', `could not decode funding tx: ${decoded}`)
    assert(
      binToHex(decoded.outputs[0].lockingBytecode) === poolLockingBytecodeHex,
      'funding output 0 does not pay the P2SH32 pool lock',
    )
    assert(decoded.outputs[0].valueSatoshis === PRINCIPAL_SATS, 'funding output 0 value mismatch')
    // Change returns to the treasury P2PKH.
    assert(decoded.outputs.length === 2, `expected 2 funding outputs, got ${decoded.outputs.length}`)

    principalUtxo = { txid: result.txid, vout: 0, valueSatoshis: PRINCIPAL_SATS }
    return `txid ${result.txid.slice(0, 16)}…  ${PRINCIPAL_SATS} sats -> pool  fee ${result.feeSats} sats  VM ACCEPT`
  })

  // -------------------------------------------------------------------------
  // Stage 3: 3 pin-fee payments INTO the pool address (3 tiny UTXOs)
  // -------------------------------------------------------------------------
  const feeAmounts = [1_000n, 2_500n, 4_000n]
  const feeUtxos = []
  await stage('3 pin-fee payments into the pool (3 covenant UTXOs)', async () => {
    for (let i = 0; i < feeAmounts.length; i += 1) {
      const amount = feeAmounts[i]
      const payerKey = randomKey() // a different throwaway "user" per pin fee
      const result = await buildPoolFundingTx({
        treasuryUtxos: [{ txid: fakeTxid(`f${i + 1}`), vout: i, valueSatoshis: 50_000n }],
        poolAddress,
        amountSatoshis: amount,
        privateKey: payerKey,
      })
      assert(result.localVmValidated === true, `pin-fee tx ${i + 1} failed local VM validation`)
      const decoded = decodeTransaction(hexToBin(result.txHex))
      assert(typeof decoded !== 'string', `could not decode pin-fee tx ${i + 1}: ${decoded}`)
      assert(
        binToHex(decoded.outputs[0].lockingBytecode) === poolLockingBytecodeHex,
        `pin-fee tx ${i + 1} output 0 does not pay the P2SH32 pool lock`,
      )
      assert(decoded.outputs[0].valueSatoshis === amount, `pin-fee tx ${i + 1} value mismatch`)
      feeUtxos.push({ txid: result.txid, vout: 0, valueSatoshis: amount })
    }
    // Distinct outpoints and distinct tiny values.
    assert(new Set(feeUtxos.map((u) => `${u.txid}:${u.vout}`)).size === feeAmounts.length, 'duplicate fee outpoints')
    assert(new Set(feeUtxos.map((u) => u.valueSatoshis.toString())).size === feeAmounts.length, 'fee values must differ')
    return feeUtxos
      .map((u, i) => `#${i + 1} ${u.valueSatoshis} sats (txid ${u.txid.slice(0, 12)}…)`)
      .join('  ')
  })

  // -------------------------------------------------------------------------
  // Stage 4: gather settlement (1 principal + 3 fee UTXOs), 80/20 split
  // -------------------------------------------------------------------------
  const gatherUtxos = [principalUtxo, ...feeUtxos]
  const sumIn = gatherUtxos.reduce((sum, u) => sum + u.valueSatoshis, 0n)
  const FEE_BUDGET_SATS = 2_500n // 4-input gather is ~2.4 kB at 1 sat/B
  let config
  let plan
  let built
  await stage('gather settlement build (1 principal + 3 fees, 80/20)', () => {
    config = makeConfig(gatherUtxos)
    assert(config.poolAddress === poolAddress, 'gather config pool address mismatch')
    assert(config.scriptHash === scriptHash, 'gather config scriptHash mismatch')
    assert(config.contractType === 'p2sh32', 'gather config is not P2SH32')

    plan = aggregateScores({
      attestations: [
        { from: 'op2', to: 'op1', score: 100 },
        { from: 'op1', to: 'op2', score: 100 },
      ],
      epoch: 'gen5-dryrun',
      poolValueSats: sumIn,
      feeBudgetSats: FEE_BUDGET_SATS,
      treasuryShareBps: 2000,
    })
    assert(plan.treasuryShareBps === 2000, `expected 2000 bps treasury share, got ${plan.treasuryShareBps}`)
    assert(plan.roundComplete === true, 'round not complete')
    // 80/20 arithmetic: treasury = round-half-up(20% of distributable), the
    // rest split between the two operators; fee + payouts == sumIn.
    const distributable = sumIn - FEE_BUDGET_SATS
    const expectedTreasury = (distributable * 2000n + 5000n) / 10000n
    assert(plan.treasurySats === expectedTreasury, `treasury share ${plan.treasurySats} != ${expectedTreasury}`)
    assert(plan.samSats === plan.devopsSats, 'equal scores must split equally')
    assert(
      plan.samSats + plan.devopsSats + plan.treasurySats + plan.feeSats === sumIn,
      'plan payouts + fee do not conserve sumIn',
    )
    // Treasury is 20% (= 1/5), half-up: |5 * treasury - distributable| <= 2.
    const scaled = plan.treasurySats * 5n - distributable
    assert(scaled >= -2n && scaled <= 2n, 'treasury share not ~20%')

    built = buildSettlement(config, plan)
    const validated = validateSettlementTx(built.unsignedTxHex, config, plan)
    assert(validated.tx.inputs.length === 4, `expected 4 gather inputs, got ${validated.tx.inputs.length}`)
    assert(validated.sumInSats === sumIn, `sumIn ${validated.sumInSats} != ${sumIn}`)
    assert(validated.feeSats === FEE_BUDGET_SATS, `fee ${validated.feeSats} != ${FEE_BUDGET_SATS}`)
    return (
      `sumIn ${sumIn} sats  fee ${plan.feeSats}  operators ${plan.samSats} + ${plan.devopsSats}  ` +
      `treasury ${plan.treasurySats}  inputs 4  est. ${built.estimatedFinalSizeBytes} B  validateSettlementTx PASS`
    )
  })

  // -------------------------------------------------------------------------
  // Stage 5: sign every input (op1 + op2 throwaway keys)
  // -------------------------------------------------------------------------
  let sig1
  let sig2
  await stage('sign all 4 inputs (op1 + op2 throwaway, sighash 0x61)', () => {
    sig1 = signSettlementForRoleAllInputs(config, built.unsignedTxHex, op1Key, 'op1').map((sig) => binToHex(sig))
    sig2 = signSettlementForRoleAllInputs(config, built.unsignedTxHex, op2Key, 'op2').map((sig) => binToHex(sig))
    assert(sig1.length === 4 && sig2.length === 4, 'expected 4 signatures per operator')
    for (const sig of [...sig1, ...sig2]) {
      assert(sig.length === 130, `signature must be 65 bytes (130 hex), got ${sig.length}`)
      assert(sig.endsWith('61'), `signature sighash byte must be 0x61, got …${sig.slice(-2)}`)
    }
    return `op1 ${sig1.length} sigs + op2 ${sig2.length} sigs  (${sig1[0].slice(0, 12)}… / ${sig2[0].slice(0, 12)}…)`
  })

  // -------------------------------------------------------------------------
  // Stage 6: combine + validateSettlementTx PASS
  // -------------------------------------------------------------------------
  let combined
  await stage('combine + validateSettlementTx', () => {
    combined = combineSettlement(config, built.unsignedTxHex, sig1, sig2, plan)
    const validated = validateSettlementTx(combined.txHex, config, plan)
    assert(validated.tx.inputs.length === 4, 'final tx input count mismatch')
    assert(validated.feeSats === FEE_BUDGET_SATS, 'final tx fee mismatch')
    assert(validated.sumOutSats === plan.samSats + plan.devopsSats + plan.treasurySats, 'final tx sumOut mismatch')
    assert(validated.outputs.every((o) => o.scriptType === 'p2pkh'), 'final tx output not P2PKH')
    assert(combined.txid === hashTransaction(hexToBin(combined.txHex)), 'txid mismatch')
    return (
      `txid ${combined.txid.slice(0, 16)}…  ${combined.sizeBytes} B  ` +
      `sumOut ${combined.validation.sumOutSats} sats  fee ${combined.validation.feeSats} sats  PASS`
    )
  })

  // -------------------------------------------------------------------------
  // Stage 7: BCH 2026 VM ACCEPT (settlement)
  // -------------------------------------------------------------------------
  await stage('BCH 2026 VM ACCEPT (gather settlement)', () => {
    const finalTx = decodeSettlementTx(combined.txHex)
    const vmError = evaluateSettlementVm(finalTx, config)
    assert(vmError === undefined, `settlement fails BCH 2026 VM: ${vmError}`)
    // Every input's scriptSig ends with the P2SH32 redeem script; the locking
    // bytecode every input spends is the aa20..87 P2SH32 lock.
    const redeem = hexToBin(config.redeemScriptHex)
    const redeemHex = binToHex(redeem)
    for (let i = 0; i < finalTx.inputs.length; i += 1) {
      const unlockHex = binToHex(finalTx.inputs[i].unlockingBytecode)
      assert(unlockHex.endsWith(redeemHex), `input ${i} unlocking bytecode does not end with the redeem script`)
    }
    return `4/4 inputs ACCEPT  (announcement ${announcement.txid.slice(0, 12)}… + settlement ${combined.txid.slice(0, 12)}…)`
  })

  console.log('')
  console.log(`ALL ${results.length} STAGES PASS — Gen-5 P2SH32 flow is sound offline.`)
  console.log('NOT BROADCAST. No files written. Throwaway keys discarded on exit.')
  console.log('')
}

if (isEntrypoint(import.meta.url)) {
  main().catch((error) => {
    console.error('')
    console.error(`DRY RUN FAILED: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
