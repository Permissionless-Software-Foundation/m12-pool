/**
 * Gen-5 direct-to-contract gather tests — all offline.
 *
 * Covers:
 *  - 80/20 split determinism (operators by score weights / treasury 20%,
 *    half-up rounding, largest-remainder tie-break per declaration order)
 *  - multi-input gather build/sign/combine against the real M12Pool contract
 *    (BCH 2026 VM evaluation, N inputs with variable UTXO values)
 *  - fee ceiling edge cases (exact ceiling, ceiling+1, 0 fee, relay minimum)
 *  - single-input backward compatibility (legacy configs, plan JSON shape)
 *  - fulcrum UTXO fetch/parse and the P2PKH -> P2SH funding builder
 *
 * No network, no real keys, no broadcast: throwaway keys are generated at
 * runtime and the funding builder is validated through cashscript's offline
 * MockNetworkProvider.
 */

import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  binToHex,
  decodeTransaction,
  decodeCashAddress,
  hash160,
  hashTransaction,
  hexToBin,
  secp256k1,
} from '@bitauth/libauth';
import {
  aggregateScores,
  largestRemainderAllocation,
  planFromJson,
  planToJson,
  treasuryShareSats,
  type Attestation,
  type PayoutPlan,
} from '../src/loop/aggregate.js';
import {
  GEN0_LOOP,
  makeLoopConfig,
  p2pkhAddress,
  poolInputValueSatoshis,
  poolUtxos,
  type LoopConfig,
  type LoopUtxo,
} from '../src/loop/config.js';
import { buildSettlement } from '../src/loop/build.js';
import {
  combineSettlement,
  composeSettlementTx,
  decodeSettlementTx,
  settlementSighash,
  signSettlementForRole,
  signSettlementForRoleAllInputs,
  validateSettlementTx,
  verifySignatureForRole,
} from '../src/loop/tx.js';
import {
  DEFAULT_FULCRUM_API_BASE,
  fetchFulcrumUtxos,
  parseFulcrumUtxosResponse,
  sumUtxoValues,
} from '../src/loop/utxos.js';
import {
  buildPoolFundingTx,
  poolLockingBytecodeFromAddress,
  treasuryFundingTarget,
} from '../src/loop/fund.js';
import type { PoolParams } from '../src/lib/pool.js';

// ---------------------------------------------------------------------------
// fixtures (throwaway keys only)
// ---------------------------------------------------------------------------

interface GatherFixture {
  config: LoopConfig;
  keys: [Uint8Array, Uint8Array, Uint8Array];
  pubkeys: [Uint8Array, Uint8Array, Uint8Array];
}

function randomKey(): Uint8Array {
  return randomBytes(32);
}

function publicKey(privateKey: Uint8Array): Uint8Array {
  const pubkey = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof pubkey === 'string') throw new Error(pubkey);
  return pubkey;
}

function makeUtxo(seed: string, vout: number, valueSatoshis: bigint): LoopUtxo {
  return { txid: seed.repeat(32).slice(0, 64), vout, valueSatoshis };
}

function gatherFixture(
  utxos: readonly LoopUtxo[],
  options: { operators?: readonly ('op1' | 'op2' | 'op3')[]; feeCeiling?: bigint } = {},
): GatherFixture {
  const keys: [Uint8Array, Uint8Array, Uint8Array] = [randomKey(), randomKey(), randomKey()];
  const pubkeys = keys.map(publicKey) as [Uint8Array, Uint8Array, Uint8Array];
  const treasury = hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa');
  const params: PoolParams = {
    op1: pubkeys[0],
    op2: pubkeys[1],
    op3: pubkeys[2],
    treasury,
    windowStart: 982_442n,
    window: 250n,
    feeCeiling: options.feeCeiling ?? 10_000n,
  };
  const target = (role: 'op1' | 'op2' | 'treasury', hash: Uint8Array) => {
    const hash160Hex = binToHex(hash);
    return { role, hash160Hex, cashAddress: p2pkhAddress(hash160Hex) };
  };
  const config = makeLoopConfig({
    label: 'test-gen5-gather',
    params,
    utxo: utxos[0]!,
    utxos,
    payout: {
      sam: target('op1', hash160(pubkeys[0])),
      devops: target('op2', hash160(pubkeys[1])),
      treasury: target('treasury', treasury),
    },
    ...(options.operators ? { operators: options.operators } : {}),
  });
  return { config, keys, pubkeys };
}

function twoOpScores(op1: number, op2: number): Attestation[] {
  return [
    { from: 'op2', to: 'op1', score: op1 },
    { from: 'op1', to: 'op2', score: op2 },
  ];
}

function gen5Plan(poolValueSats: bigint, feeBudgetSats = 1_000n): PayoutPlan {
  return aggregateScores({
    attestations: twoOpScores(100, 100),
    epoch: 'gen5-test',
    poolValueSats,
    feeBudgetSats,
    treasuryShareBps: 2000,
  });
}

// ---------------------------------------------------------------------------
// 1. 80/20 split determinism
// ---------------------------------------------------------------------------

describe('aggregate — Gen-5 80/20 split', () => {
  it('splits the 49 000 distributable pool into 39 200 operators / 9 800 treasury', () => {
    // Pool 50 000, fee budget 1 000 -> distributable 49 000.
    expect(treasuryShareSats(49_000n, 2000)).toBe(9_800n);
    const plan = gen5Plan(50_000n);
    expect(plan.roundComplete).toBe(true);
    expect(plan.treasuryShareBps).toBe(2000);
    expect(plan.treasurySats).toBe(9_800n);
    expect(plan.samSats).toBe(19_600n);
    expect(plan.devopsSats).toBe(19_600n);
    expect(plan.samSats + plan.devopsSats).toBe(39_200n);
    expect(plan.samSats + plan.devopsSats + plan.treasurySats + plan.feeSats).toBe(50_000n);
    // Deterministic: repeated aggregation is bit-identical.
    expect(gen5Plan(50_000n)).toEqual(plan);
  });

  it('weights the 80% operator pool by score and rounds largest-remainder', () => {
    // op1 weight 50, op2 weight 100 -> 39 200 * 50/150 = 13066.67, * 100/150 = 26133.33.
    const plan = aggregateScores({
      attestations: twoOpScores(50, 100),
      poolValueSats: 50_000n,
      feeBudgetSats: 1_000n,
      treasuryShareBps: 2000,
    });
    expect(plan.treasurySats).toBe(9_800n);
    expect(plan.samSats).toBe(13_067n);
    expect(plan.devopsSats).toBe(26_133n);
    expect(plan.samSats + plan.devopsSats).toBe(39_200n);
    expect(plan.samSats + plan.devopsSats + plan.treasurySats + plan.feeSats).toBe(50_000n);
  });

  it('breaks operator remainder ties by declaration order op1 -> op2 -> op3', () => {
    const attestations: Attestation[] = [
      { from: 'op2', to: 'op1', score: 100 },
      { from: 'op3', to: 'op1', score: 100 },
      { from: 'op1', to: 'op2', score: 100 },
      { from: 'op3', to: 'op2', score: 100 },
      { from: 'op1', to: 'op3', score: 100 },
      { from: 'op2', to: 'op3', score: 100 },
    ];
    const plan = aggregateScores({
      attestations,
      operators: ['op1', 'op2', 'op3'],
      poolValueSats: 50_000n,
      feeBudgetSats: 1_000n,
      treasuryShareBps: 2000,
    });
    // Distributable 49000, treasury 9800, ops pool 39200; 39200/3 = 13066.67
    // -> two leftover sats go to op1 then op2.
    expect(plan.treasurySats).toBe(9_800n);
    expect(plan.samSats).toBe(13_067n);
    expect(plan.devopsSats).toBe(13_067n);
    expect(plan.op3Sats).toBe(13_066n);
    expect(plan.samSats + plan.devopsSats + plan.op3Sats).toBe(39_200n);
  });

  it('rounds the treasury slice half-up (same arithmetic as scoring)', () => {
    // 49003 * 20% = 9800.6 -> 9801; 49002 * 20% = 9800.4 -> 9800.
    expect(treasuryShareSats(49_003n, 2000)).toBe(9_801n);
    expect(treasuryShareSats(49_002n, 2000)).toBe(9_800n);
    // Exact half: 5 * 10% = 0.5 -> 1 (half-up).
    expect(treasuryShareSats(5n, 1000)).toBe(1n);
    const plan = aggregateScores({
      attestations: twoOpScores(100, 100),
      poolValueSats: 50_003n,
      feeBudgetSats: 1_000n,
      treasuryShareBps: 2000,
    });
    expect(plan.treasurySats).toBe(9_801n);
    expect(plan.samSats + plan.devopsSats).toBe(39_202n);
    expect(plan.samSats + plan.devopsSats + plan.treasurySats + plan.feeSats).toBe(50_003n);
    expect(() => treasuryShareSats(49_000n, 10_001)).toThrow(/0\.\.10000/);
    expect(() => treasuryShareSats(49_000n, -1)).toThrow(/0\.\.10000/);
    expect(() => treasuryShareSats(49_000n, 1.5)).toThrow(/0\.\.10000/);
  });

  it('sends the whole distributable to treasury when the round is excluded', () => {
    const plan = aggregateScores({
      attestations: [{ from: 'op1', to: 'op2', score: 100 }],
      poolValueSats: 50_000n,
      feeBudgetSats: 1_000n,
      treasuryShareBps: 2000,
    });
    expect(plan.roundComplete).toBe(false);
    expect(plan.samSats).toBe(0n);
    expect(plan.devopsSats).toBe(0n);
    expect(plan.treasurySats).toBe(49_000n);
  });

  it('keeps the legacy default (treasuryShareBps 0) byte-identical in plan JSON', () => {
    const legacy = aggregateScores({ attestations: twoOpScores(100, 100), epoch: 'legacy' });
    expect(legacy.treasuryShareBps).toBe(0);
    expect(legacy.treasurySats).toBe(0n);
    expect(legacy.samSats).toBe(24_500n);
    expect(legacy.devopsSats).toBe(24_500n);
    expect('treasuryShareBps' in planToJson(legacy)).toBe(false);

    const gen5 = gen5Plan(50_000n);
    const doc = planToJson(gen5);
    expect(doc.treasuryShareBps).toBe(2000);
    const parsed = planFromJson(doc);
    expect(parsed.treasuryShareBps).toBe(2000);
    expect(parsed.treasurySats).toBe(9_800n);
    expect(parsed.samSats).toBe(gen5.samSats);
    expect(parsed.devopsSats).toBe(gen5.devopsSats);
  });
});

// ---------------------------------------------------------------------------
// 2. gather math — N inputs, variable UTXO values
// ---------------------------------------------------------------------------

describe('build — multi-input gather settlement', () => {
  it('spends every pool UTXO, sums sumIn across inputs and pays 80/20', () => {
    const utxos = [
      makeUtxo('1a', 0, 20_000n),
      makeUtxo('2b', 1, 15_000n),
      makeUtxo('3c', 2, 14_000n),
    ];
    const fx = gatherFixture(utxos);
    expect(poolUtxos(fx.config)).toHaveLength(3);
    expect(poolInputValueSatoshis(fx.config)).toBe(49_000n);

    const plan = gen5Plan(49_000n, 2_000n);
    // 49 000 - 2 000 fee = 47 000 distributable; treasury 9 400; ops 18 800 each.
    expect(plan.treasurySats).toBe(9_400n);
    expect(plan.samSats).toBe(18_800n);
    expect(plan.devopsSats).toBe(18_800n);

    const built = buildSettlement(fx.config, plan);
    const tx = decodeSettlementTx(built.unsignedTxHex);
    expect(tx.inputs).toHaveLength(3);
    expect(tx.inputs.map((input) => binToHex(input.outpointTransactionHash))).toEqual(
      utxos.map((utxo) => utxo.txid),
    );
    expect(tx.inputs.map((input) => input.outpointIndex)).toEqual([0, 1, 2]);
    expect(tx.outputs.map((output) => output.valueSatoshis)).toEqual([
      18_800n,
      18_800n,
      9_400n,
    ]);
    expect(built.validation.sumInSats).toBe(49_000n);
    expect(built.validation.sumOutSats).toBe(47_000n);
    expect(built.validation.feeSats).toBe(2_000n);
    expect(built.validation.outputs.map((output) => output.scriptType)).toEqual([
      'p2pkh',
      'p2pkh',
      'p2pkh',
    ]);
    expect(built.validation.outputs[2]!.address).toBe(fx.config.payout.treasury.cashAddress);
    // Plan document records every gathered input (legacy single input omits this).
    const settlement = built.planDocument.settlement as Record<string, unknown>;
    expect(settlement.inputCount).toBe(3);
    expect((settlement.inputs as Array<{ txid: string }>).map((entry) => entry.txid)).toEqual(
      utxos.map((utxo) => utxo.txid),
    );
  });

  it('builds, signs every input and passes the BCH 2026 VM (3-op gather)', () => {
    const utxos = [
      makeUtxo('a1', 0, 25_000n),
      makeUtxo('b2', 3, 15_000n),
      makeUtxo('c3', 1, 10_000n),
    ];
    const fx = gatherFixture(utxos, { operators: ['op1', 'op2', 'op3'] });
    const attestations: Attestation[] = [
      { from: 'op2', to: 'op1', score: 100 },
      { from: 'op3', to: 'op1', score: 100 },
      { from: 'op1', to: 'op2', score: 100 },
      { from: 'op3', to: 'op2', score: 100 },
      { from: 'op1', to: 'op3', score: 100 },
      { from: 'op2', to: 'op3', score: 100 },
    ];
    const plan = aggregateScores({
      attestations,
      operators: ['op1', 'op2', 'op3'],
      epoch: 'gen5-3op-gather',
      poolValueSats: 50_000n,
      feeBudgetSats: 2_000n,
      treasuryShareBps: 2000,
    });
    const built = buildSettlement(fx.config, plan);
    const unsigned = decodeSettlementTx(built.unsignedTxHex);
    expect(unsigned.inputs).toHaveLength(3);

    // Every input has its own 0x61 sighash (UTXOS commits to all source outputs).
    const sighashes = unsigned.inputs.map((_, index) =>
      binToHex(settlementSighash(unsigned, fx.config, index)),
    );
    expect(new Set(sighashes).size).toBe(3);

    const sig1 = signSettlementForRoleAllInputs(
      fx.config,
      built.unsignedTxHex,
      fx.keys[0],
      'op1',
    ).map((sig) => binToHex(sig));
    const sig2 = signSettlementForRoleAllInputs(
      fx.config,
      built.unsignedTxHex,
      fx.keys[1],
      'op2',
    ).map((sig) => binToHex(sig));
    expect(sig1).toHaveLength(3);
    expect(sig2).toHaveLength(3);
    expect(sig1.every((sig) => sig.length === 130 && sig.endsWith('61'))).toBe(true);

    // A signature for input 0 does not verify for input 1.
    expect(
      verifySignatureForRole(fx.config, unsigned, hexToBin(sig1[0]!), 'op1', 0),
    ).toBe(true);
    expect(
      verifySignatureForRole(fx.config, unsigned, hexToBin(sig1[0]!), 'op1', 1),
    ).toBe(false);

    const combined = combineSettlement(fx.config, built.unsignedTxHex, sig1, sig2, plan);
    expect(combined.sizeBytes).toBe(built.estimatedFinalSizeBytes);
    expect(combined.validation.feeSats).toBe(2_000n);
    expect(combined.validation.outputs.map((output) => output.valueSats)).toEqual([
      12_800n,
      12_800n,
      12_800n,
      9_600n,
    ]);
    // Each input carries a distinct real unlocker (not the placeholder).
    const finalTx = decodeSettlementTx(combined.txHex);
    expect(finalTx.inputs.map((input) => input.unlockingBytecode.length)).toEqual([
      516, 516, 516,
    ]);
  });

  it('combines a 4-input gather with variable UTXO values and a larger fee', () => {
    const utxos = [
      makeUtxo('d1', 0, 5_000n),
      makeUtxo('d2', 1, 12_000n),
      makeUtxo('d3', 2, 8_000n),
      makeUtxo('d4', 3, 25_000n),
    ];
    const fx = gatherFixture(utxos);
    const plan = gen5Plan(50_000n, 2_500n);
    const built = buildSettlement(fx.config, plan);
    expect(built.validation.sumInSats).toBe(50_000n);
    expect(built.validation.feeSats).toBe(2_500n);
    // 47500 distributable -> treasury 9500, ops 19000 each.
    expect(plan.treasurySats).toBe(9_500n);
    expect(plan.samSats).toBe(19_000n);
    expect(plan.devopsSats).toBe(19_000n);

    const sig1 = signSettlementForRoleAllInputs(fx.config, built.unsignedTxHex, fx.keys[0], 'op1').map(
      (sig) => binToHex(sig),
    );
    const sig2 = signSettlementForRoleAllInputs(fx.config, built.unsignedTxHex, fx.keys[1], 'op2').map(
      (sig) => binToHex(sig),
    );
    const combined = combineSettlement(fx.config, built.unsignedTxHex, sig1, sig2, plan);
    expect(combined.validation.outputs.map((output) => output.valueSats)).toEqual([
      19_000n,
      19_000n,
      9_500n,
    ]);
  });

  it('NEGATIVE: a gather tx must spend exactly the configured pool UTXOs', () => {
    const utxos = [makeUtxo('e1', 0, 20_000n), makeUtxo('e2', 0, 30_000n)];
    const fx = gatherFixture(utxos);
    const plan = gen5Plan(50_000n, 1_500n);

    // Legacy 1-UTXO config built against a 2-input tx is rejected.
    const single = gatherFixture([utxos[0]!]);
    const twoInputHex = buildSettlement(fx.config, plan).unsignedTxHex;
    expect(() => validateSettlementTx(twoInputHex, single.config, plan)).toThrow(
      /exactly 1 input \(the pool\), got 2/,
    );

    // A 2-UTXO config cannot be settled with a single input.
    const oneInputHex = buildSettlement(single.config, gen5Plan(20_000n)).unsignedTxHex;
    expect(() => validateSettlementTx(oneInputHex, fx.config, plan)).toThrow(
      /exactly 2 inputs \(all pool UTXOs\), got 1/,
    );

    // A foreign input cannot sneak into the gather.
    const foreignTxHex = composeSettlementTx(fx.config, plan, {
      inputs: [
        { utxo: utxos[0]! },
        { utxo: { txid: 'ff'.repeat(32), vout: 0, valueSatoshis: 1_000n } },
      ],
    });
    expect(() => validateSettlementTx(foreignTxHex, fx.config, plan)).toThrow(
      /not a configured pool UTXO/,
    );

    // A gather cannot spend the same pool UTXO twice.
    const duplicateTxHex = composeSettlementTx(fx.config, plan, {
      inputs: [{ utxo: utxos[0]! }, { utxo: utxos[0]! }],
    });
    expect(() => validateSettlementTx(duplicateTxHex, fx.config, plan)).toThrow(
      /more than once/,
    );
  });

  it('NEGATIVE: primary pool UTXO must belong to the gather set', () => {
    const utxo = makeUtxo('aa', 0, 10_000n);
    const other = makeUtxo('bb', 0, 10_000n);
    const keys = [randomKey(), randomKey(), randomKey()] as const;
    const pubkeys = keys.map(publicKey) as [Uint8Array, Uint8Array, Uint8Array];
    const treasury = hexToBin(GEN0_LOOP.treasuryHash160);
    const params: PoolParams = {
      op1: pubkeys[0],
      op2: pubkeys[1],
      op3: pubkeys[2],
      treasury,
      windowStart: 1n,
      window: 1n,
      feeCeiling: 10_000n,
    };
    const target = (role: 'op1' | 'op2' | 'treasury', hash: Uint8Array) => ({
      role,
      hash160Hex: binToHex(hash),
      cashAddress: p2pkhAddress(binToHex(hash)),
    });
    expect(() =>
      makeLoopConfig({
        label: 'bad-primary',
        params,
        utxo,
        utxos: [other],
        payout: {
          sam: target('op1', hash160(pubkeys[0])),
          devops: target('op2', hash160(pubkeys[1])),
          treasury: target('treasury', treasury),
        },
      }),
    ).toThrow(/primary pool UTXO .* is not in the gather set/);
  });
});

// ---------------------------------------------------------------------------
// 3. multi-input sign / combine guards
// ---------------------------------------------------------------------------

describe('sign/combine — multi-input signature flow', () => {
  it('requires one signature per input for a gather', () => {
    const utxos = [makeUtxo('f1', 0, 20_000n), makeUtxo('f2', 0, 30_000n)];
    const fx = gatherFixture(utxos);
    const plan = gen5Plan(50_000n, 1_500n);
    const built = buildSettlement(fx.config, plan);
    const sig1 = binToHex(
      signSettlementForRole(fx.config, built.unsignedTxHex, fx.keys[0], 'op1', 0),
    );
    const sig2 = binToHex(
      signSettlementForRole(fx.config, built.unsignedTxHex, fx.keys[1], 'op2', 0),
    );
    expect(() =>
      combineSettlement(fx.config, built.unsignedTxHex, sig1, sig2, plan),
    ).toThrow(/must provide one signature per input/);

    const all1 = signSettlementForRoleAllInputs(
      fx.config,
      built.unsignedTxHex,
      fx.keys[0],
      'op1',
    ).map((sig) => binToHex(sig));
    const all2 = signSettlementForRoleAllInputs(
      fx.config,
      built.unsignedTxHex,
      fx.keys[1],
      'op2',
    ).map((sig) => binToHex(sig));
    expect(() =>
      combineSettlement(fx.config, built.unsignedTxHex, [all1[0]!], all2, plan),
    ).toThrow(/sig1 has 1 signature\(s\), expected 2/);
    // Swapped input signatures are rejected (each sighash commits to its input).
    expect(() =>
      combineSettlement(fx.config, built.unsignedTxHex, [all1[1]!, all1[0]!], all2, plan),
    ).toThrow(/sig1\[0\] is not a valid op1/);
    // Correct order passes the VM.
    const combined = combineSettlement(fx.config, built.unsignedTxHex, all1, all2, plan);
    expect(combined.validation.feeSats).toBe(1_500n);
  });

  it('keeps the legacy single-input string-signature path working', () => {
    const utxos = [makeUtxo('99', 0, 50_000n)];
    const fx = gatherFixture(utxos);
    const plan = gen5Plan(50_000n);
    const legacy = buildSettlement(fx.config, plan);
    const settlement = legacy.planDocument.settlement as Record<string, unknown>;
    expect('inputs' in settlement).toBe(false);
    expect('inputCount' in settlement).toBe(false);
    const sig1 = binToHex(
      signSettlementForRole(fx.config, legacy.unsignedTxHex, fx.keys[0], 'op1'),
    );
    const sig2 = binToHex(
      signSettlementForRole(fx.config, legacy.unsignedTxHex, fx.keys[1], 'op2'),
    );
    const combined = combineSettlement(fx.config, legacy.unsignedTxHex, sig1, sig2, plan);
    expect(combined.validation.outputs.map((output) => output.valueSats)).toEqual([
      19_600n,
      19_600n,
      9_800n,
    ]);
  });
});

// ---------------------------------------------------------------------------
// 4. fee ceiling edge cases
// ---------------------------------------------------------------------------

describe('fee ceiling — multi-input edge cases', () => {
  it('accepts a fee exactly equal to the contract ceiling', () => {
    const utxos = [makeUtxo('c1', 0, 30_000n), makeUtxo('c2', 0, 20_000n)];
    const fx = gatherFixture(utxos);
    const plan = gen5Plan(50_000n, 10_000n);
    expect(plan.feeSats).toBe(10_000n);
    expect(plan.treasurySats).toBe(8_000n);
    expect(plan.samSats).toBe(16_000n);
    const built = buildSettlement(fx.config, plan);
    expect(built.validation.feeSats).toBe(10_000n);
    const sig1 = signSettlementForRoleAllInputs(fx.config, built.unsignedTxHex, fx.keys[0], 'op1').map(
      (sig) => binToHex(sig),
    );
    const sig2 = signSettlementForRoleAllInputs(fx.config, built.unsignedTxHex, fx.keys[1], 'op2').map(
      (sig) => binToHex(sig),
    );
    const combined = combineSettlement(fx.config, built.unsignedTxHex, sig1, sig2, plan);
    expect(combined.validation.feeSats).toBe(10_000n);
  });

  it('rejects a fee one sat above the ceiling', () => {
    const utxos = [makeUtxo('c3', 0, 30_000n), makeUtxo('c4', 0, 20_000n)];
    const fx = gatherFixture(utxos);
    const plan = gen5Plan(50_000n, 10_001n);
    expect(() => buildSettlement(fx.config, plan)).toThrow(/fee ceiling/);

    const ceilingZero = gatherFixture(utxos, { feeCeiling: 0n });
    expect(() => buildSettlement(ceilingZero.config, gen5Plan(50_000n, 1_000n))).toThrow(
      /fee ceiling/,
    );
  });

  it('rejects a fee below the 1 sat/B relay minimum for the signed gather size', () => {
    // 5 inputs -> signed tx is > 1000 bytes, so a 1000-sat fee cannot relay.
    const utxos = Array.from({ length: 5 }, (_, index) =>
      makeUtxo(`e${index}`, index, 10_000n),
    );
    const fx = gatherFixture(utxos);
    const plan = gen5Plan(50_000n, 1_000n);
    expect(() => buildSettlement(fx.config, plan)).toThrow(/relay minimum/);
    // The same gather with a fee that clears the size builds fine.
    const bigger = gen5Plan(50_000n, 3_000n);
    const built = buildSettlement(fx.config, bigger);
    expect(built.estimatedFinalSizeBytes).toBeGreaterThan(1_000);
    expect(built.estimatedFinalSizeBytes).toBeLessThanOrEqual(3_000);
    expect(built.validation.feeSats).toBe(3_000n);
  });

  it('rejects a plan whose pool value does not match sumIn across all inputs', () => {
    const utxos = [makeUtxo('c5', 0, 30_000n), makeUtxo('c6', 0, 20_000n)];
    const fx = gatherFixture(utxos);
    // Plan claims only one UTXO's value.
    const plan = gen5Plan(30_000n, 1_000n);
    expect(() => buildSettlement(fx.config, plan)).toThrow(/plan pool value 30000 != pool UTXO value 50000/);
  });

  it('structurally accepts a zero fee (contract allows 0 <= fee <= ceiling) but the builder enforces relay', () => {
    const utxos = [makeUtxo('c7', 0, 30_000n), makeUtxo('c8', 0, 20_000n)];
    const fx = gatherFixture(utxos);
    const plan = gen5Plan(50_000n, 0n);
    expect(plan.feeSats).toBe(0n);
    expect(() => buildSettlement(fx.config, plan)).toThrow(/relay minimum/);
  });
});

// ---------------------------------------------------------------------------
// 5. fulcrum UTXO discovery
// ---------------------------------------------------------------------------

describe('utxos — fulcrum UTXO fetch/parse', () => {
  it('parses, validates and deterministically sorts the fulcrum response', () => {
    const response = {
      utxos: [
        { tx_hash: 'bb'.repeat(32), tx_pos: 1, value: 15_000, height: 982_702 },
        { tx_hash: 'aa'.repeat(32), tx_pos: 0, value: '20000', height: 982_701 },
        { tx_hash: 'aa'.repeat(32), tx_pos: 1, value: 14_000, height: 982_701 },
      ],
    };
    const utxos = parseFulcrumUtxosResponse(response);
    expect(utxos).toEqual([
      { txid: 'aa'.repeat(32), vout: 0, valueSatoshis: 20_000n },
      { txid: 'aa'.repeat(32), vout: 1, valueSatoshis: 14_000n },
      { txid: 'bb'.repeat(32), vout: 1, valueSatoshis: 15_000n },
    ]);
    expect(sumUtxoValues(utxos)).toBe(49_000n);
    // Stable across runs.
    expect(parseFulcrumUtxosResponse(response)).toEqual(utxos);
  });

  it('accepts a bare array and rejects malformed / token / duplicate entries', () => {
    expect(
      parseFulcrumUtxosResponse([{ tx_hash: 'cc'.repeat(32), tx_pos: 0, value: 1_000 }]),
    ).toEqual([{ txid: 'cc'.repeat(32), vout: 0, valueSatoshis: 1_000n }]);
    expect(() => parseFulcrumUtxosResponse({})).toThrow(/utxos/);
    expect(() =>
      parseFulcrumUtxosResponse([{ tx_hash: 'zz', tx_pos: 0, value: 1 }]),
    ).toThrow(/tx_hash/);
    expect(() =>
      parseFulcrumUtxosResponse([{ tx_hash: 'cc'.repeat(32), tx_pos: 0, value: 0 }]),
    ).toThrow(/positive/);
    expect(() =>
      parseFulcrumUtxosResponse([
        { tx_hash: 'cc'.repeat(32), tx_pos: 0, value: 100 },
        { tx_hash: 'cc'.repeat(32), tx_pos: 0, value: 200 },
      ]),
    ).toThrow(/duplicate/);
    expect(() =>
      parseFulcrumUtxosResponse([
        { tx_hash: 'cc'.repeat(32), tx_pos: 0, value: 100, token_data: { category: 'x' } },
      ]),
    ).toThrow(/token/);
  });

  it('fetches from the fulcrum /utxos/<cashaddr> endpoint (mocked fetch)', async () => {
    const address = 'bitcoincash:pptestpooladdress';
    let seenUrl = '';
    const fetchFn = (async (input: string | URL | Request) => {
      seenUrl = typeof input === 'string' ? input : input.toString();
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            utxos: [{ tx_hash: '12'.repeat(32), tx_pos: 0, value: 25_000, height: 1 }],
          }),
      } as unknown as Response;
    }) as typeof fetch;
    const utxos = await fetchFulcrumUtxos(address, { fetchFn });
    expect(seenUrl).toBe(`${DEFAULT_FULCRUM_API_BASE}/utxos/${address}`);
    expect(utxos).toEqual([{ txid: '12'.repeat(32), vout: 0, valueSatoshis: 25_000n }]);
  });

  it('surfaces fulcrum HTTP errors instead of returning an empty pool', async () => {
    const fetchFn = (async () =>
      ({ ok: false, status: 502, text: async () => 'bad gateway' }) as unknown as Response) as typeof fetch;
    await expect(fetchFulcrumUtxos('addr', { fetchFn })).rejects.toThrow(/HTTP 502/);
  });
});

// ---------------------------------------------------------------------------
// 6. treasury -> pool funding builder (P2PKH -> P2SH, offline only)
// ---------------------------------------------------------------------------

describe('fund — P2PKH -> P2SH pool funding tx (offline dry run)', () => {
  const poolAddress = 'bitcoincash:pru3catph4zuz50d3nj9d6vcyjjfxlzygqd6xe2rpk';
  const walletKey = randomKey();

  it('derives the funding target and pool locking bytecode', () => {
    const target = treasuryFundingTarget(walletKey);
    expect(target.hash160Hex).toBe(binToHex(hash160(target.publicKey)));
    expect(target.cashAddress).toBe(p2pkhAddress(target.hash160Hex));
    const lock = poolLockingBytecodeFromAddress(poolAddress);
    expect(binToHex(lock)).toBe(GEN0_LOOP.lockingBytecode);
    expect(() => poolLockingBytecodeFromAddress(p2pkhAddress(target.hash160Hex))).toThrow(/P2SH/);
  });

  it('builds a signed funding tx paying the pool and returns change to treasury', async () => {
    const utxos: LoopUtxo[] = [
      makeUtxo('a1', 0, 10_000n),
      makeUtxo('b2', 0, 30_000n),
      makeUtxo('c3', 0, 20_000n),
    ];
    const result = await buildPoolFundingTx({
      treasuryUtxos: utxos,
      poolAddress,
      amountSatoshis: 25_000n,
      privateKey: walletKey,
    });
    expect(result.localVmValidated).toBe(true);
    expect(result.amountSatoshis).toBe(25_000n);
    expect(result.poolAddress).toBe(poolAddress);
    // Only the largest UTXO (30 000) is needed to cover 25 000 + fee.
    expect(result.inputsUsed).toHaveLength(1);
    expect(result.inputsUsed[0]!.txid).toBe('b2'.repeat(32));

    const decoded = decodeTransaction(hexToBin(result.txHex));
    if (typeof decoded === 'string') throw new Error(decoded);
    expect(decoded.outputs).toHaveLength(2);
    expect(binToHex(decoded.outputs[0]!.lockingBytecode)).toBe(GEN0_LOOP.lockingBytecode);
    expect(decoded.outputs[0]!.valueSatoshis).toBe(25_000n);
    const target = treasuryFundingTarget(walletKey);
    expect(binToHex(decoded.outputs[1]!.lockingBytecode)).toBe(target.lockingBytecodeHex);
    expect(decoded.outputs[1]!.valueSatoshis).toBe(result.changeSats);
    expect(result.changeSats).toBe(30_000n - 25_000n - result.feeSats);
    expect(result.feeSats).toBeGreaterThanOrEqual(BigInt(hexToBin(result.txHex).length));
    expect(result.txid).toBe(hashTransaction(hexToBin(result.txHex)));
    // Inputs carry real P2PKH unlock scripts (sig + pubkey), not placeholders.
    expect(decoded.inputs[0]!.unlockingBytecode.length).toBeGreaterThan(60);
  });

  it('selects multiple UTXOs when one is not enough', async () => {
    const utxos: LoopUtxo[] = [
      makeUtxo('a1', 0, 10_000n),
      makeUtxo('b2', 0, 20_000n),
    ];
    const result = await buildPoolFundingTx({
      treasuryUtxos: utxos,
      poolAddress,
      amountSatoshis: 29_000n,
      privateKey: walletKey,
    });
    expect(result.inputsUsed).toHaveLength(2);
    expect(result.localVmValidated).toBe(true);
    expect(result.changeSats).toBe(30_000n - 29_000n - result.feeSats);
  });

  it('NEGATIVE: rejects insufficient treasury funds and a bad pool address', async () => {
    await expect(
      buildPoolFundingTx({
        treasuryUtxos: [makeUtxo('a1', 0, 10_000n)],
        poolAddress,
        amountSatoshis: 25_000n,
        privateKey: walletKey,
      }),
    ).rejects.toThrow(/could not build funding tx/);
    await expect(
      buildPoolFundingTx({
        treasuryUtxos: [makeUtxo('a1', 0, 10_000n)],
        poolAddress: p2pkhAddress(treasuryFundingTarget(walletKey).hash160Hex),
        amountSatoshis: 5_000n,
        privateKey: walletKey,
      }),
    ).rejects.toThrow(/P2SH/);
  });
});

// Keep an explicit import-check that the pool address in this repo is P2SH20.
describe('config — pool address sanity', () => {
  it('Gen-0 pool address decodes to its scriptHash', () => {
    const decoded = decodeCashAddress(GEN0_LOOP.address);
    if (typeof decoded === 'string') throw new Error(decoded);
    expect(binToHex(decoded.payload)).toBe(GEN0_LOOP.scriptHash);
  });
});
