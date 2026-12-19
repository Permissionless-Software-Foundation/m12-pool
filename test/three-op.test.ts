/**
 * 3-operator (op1/op2/op3) settlement tests — all offline.
 *
 * Covers the 3-op aggregate guard, three-way largest-remainder split (including
 * dust/remainder/tie-break edge cases), third attestation submitter shape, the
 * 3-output plan build/sign path, and byte-identical 2-op regression fixtures.
 */

import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { binToHex, hash160, hexToBin, secp256k1 } from '@bitauth/libauth';
import {
  aggregateScores,
  largestRemainderAllocation,
  loadAttestationsFile,
  planFromJson,
  planToJson,
  type Attestation,
  type PayoutPlan,
} from '../src/loop/aggregate.js';
import { buildSettlement } from '../src/loop/build.js';
import {
  GEN0_LOOP,
  hash160ToP2pkhLock,
  loadGen0Config,
  makeLoopConfig,
  operatorPayoutTarget,
  p2pkhAddress,
  whitelistedP2pkhHash160s,
  type LoopConfig,
} from '../src/loop/config.js';
import {
  decodeSettlementTx,
  planOutputs,
  signSettlementForRole,
  summarizeOutputs,
  validateSettlementTx,
  verifySignatureForRole,
} from '../src/loop/tx.js';
import { compareOutputsToPlan } from '../src/loop/verify.js';
import type { PoolParams } from '../src/lib/pool.js';

const THREE_OPS = ['op1', 'op2', 'op3'] as const;

// ---------------------------------------------------------------------------
// fixtures (throwaway keys only)
// ---------------------------------------------------------------------------

interface TestFixture {
  config: LoopConfig;
  keys: [Uint8Array, Uint8Array, Uint8Array];
  pubkeys: [Uint8Array, Uint8Array, Uint8Array];
}

function publicKey(privateKey: Uint8Array): Uint8Array {
  const pubkey = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof pubkey === 'string') throw new Error(pubkey);
  return pubkey;
}

function testFixture(): TestFixture {
  const keys: [Uint8Array, Uint8Array, Uint8Array] = [
    randomBytes(32),
    randomBytes(32),
    randomBytes(32),
  ];
  const pubkeys: [Uint8Array, Uint8Array, Uint8Array] = keys.map(publicKey) as [
    Uint8Array,
    Uint8Array,
    Uint8Array,
  ];
  const treasury = hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa');
  const params: PoolParams = {
    op1: pubkeys[0],
    op2: pubkeys[1],
    op3: pubkeys[2],
    treasury,
    windowStart: 981437n,
    window: 12n,
    feeCeiling: 10_000n,
  };
  const target = (role: 'op1' | 'op2' | 'treasury', hash: Uint8Array) => {
    const hash160Hex = binToHex(hash);
    return { role, hash160Hex, cashAddress: p2pkhAddress(hash160Hex) };
  };
  const config = makeLoopConfig({
    label: 'test-3op',
    params,
    utxo: { txid: 'ab'.repeat(32), vout: 0, valueSatoshis: 50_000n },
    payout: {
      sam: target('op1', hash160(pubkeys[0])),
      devops: target('op2', hash160(pubkeys[1])),
      treasury: target('treasury', treasury),
    },
    operators: THREE_OPS,
  });
  return { config, keys, pubkeys };
}

/** A complete 3-op round: each subject gets the same score from both peers. */
function completeThreeOp(scores: { op1: number; op2: number; op3: number }): Attestation[] {
  return [
    { from: 'op2', to: 'op1', score: scores.op1 },
    { from: 'op3', to: 'op1', score: scores.op1 },
    { from: 'op1', to: 'op2', score: scores.op2 },
    { from: 'op3', to: 'op2', score: scores.op2 },
    { from: 'op1', to: 'op3', score: scores.op3 },
    { from: 'op2', to: 'op3', score: scores.op3 },
  ];
}

function fixturePath(name: string): string {
  return fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
}

// ---------------------------------------------------------------------------
// 1. aggregate — 3-op guard, scores, split math
// ---------------------------------------------------------------------------

describe('aggregate — 3-operator rounds', () => {
  it('accepts operators [op1,op2,op3] and splits equally with declaration-order tie-break', () => {
    const plan = aggregateScores({
      attestations: completeThreeOp({ op1: 100, op2: 100, op3: 100 }),
      operators: THREE_OPS,
      epoch: '3op-equal',
    });
    expect(plan.roundComplete).toBe(true);
    expect(plan.operators).toEqual(['op1', 'op2', 'op3']);
    expect(plan.submitters).toEqual(['op1', 'op2', 'op3']);
    expect(plan.missingSubmitters).toEqual([]);
    expect(plan.scores).toEqual({ op1: 100, op2: 100, op3: 100 });
    expect(plan.weights.op1).toEqual({ sumScores: '200', count: 2, mean: 100 });
    expect(plan.weights.op2).toEqual({ sumScores: '200', count: 2, mean: 100 });
    expect(plan.weights.op3).toEqual({ sumScores: '200', count: 2, mean: 100 });
    // 49000 / 3 = 16333.33 each; one sat remains, fractional parts tie, so
    // declaration order gives it to op1 (then op2, then op3).
    expect(plan.samSats).toBe(16_334n);
    expect(plan.devopsSats).toBe(16_333n);
    expect(plan.op3Sats).toBe(16_333n);
    expect(plan.treasurySats).toBe(0n);
    expect(plan.feeSats).toBe(1_000n);
    expect(
      plan.samSats + plan.devopsSats + plan.op3Sats + plan.treasurySats + plan.feeSats,
    ).toBe(50_000n);
  });

  it('uses each operator mean from two peer scores for the three-way split', () => {
    const plan = aggregateScores({
      attestations: [
        { from: 'op2', to: 'op1', score: 60 },
        { from: 'op3', to: 'op1', score: 100 },
        { from: 'op1', to: 'op2', score: 100 },
        { from: 'op3', to: 'op2', score: 90 },
        { from: 'op1', to: 'op3', score: 80 },
        { from: 'op2', to: 'op3', score: 70 },
      ],
      operators: THREE_OPS,
    });
    expect(plan.roundComplete).toBe(true);
    expect(plan.scores).toEqual({ op1: 80, op2: 95, op3: 75 });
    expect(plan.weights.op1).toEqual({ sumScores: '160', count: 2, mean: 80 });
    expect(plan.weights.op2).toEqual({ sumScores: '190', count: 2, mean: 95 });
    expect(plan.weights.op3).toEqual({ sumScores: '150', count: 2, mean: 75 });
    // weights 160/190/150 of 500 -> 15680 / 18620 / 14700 of 49000 (exact).
    expect(plan.samSats).toBe(15_680n);
    expect(plan.devopsSats).toBe(18_620n);
    expect(plan.op3Sats).toBe(14_700n);
    expect(plan.treasurySats).toBe(0n);
    expect(plan.feeSats).toBe(1_000n);
  });

  it('breaks a three-way remainder tie by declaration order op1 -> op2 -> op3', () => {
    // Equal weights, 48002 distributable -> two leftover sats go to op1 and op2.
    const plan = aggregateScores({
      attestations: completeThreeOp({ op1: 100, op2: 100, op3: 100 }),
      operators: THREE_OPS,
      poolValueSats: 49_002n,
      feeBudgetSats: 1_000n,
    });
    expect(plan.samSats).toBe(16_001n);
    expect(plan.devopsSats).toBe(16_001n);
    expect(plan.op3Sats).toBe(16_000n);
    expect(plan.treasurySats).toBe(0n);
    expect(
      plan.samSats + plan.devopsSats + plan.op3Sats + plan.treasurySats + plan.feeSats,
    ).toBe(49_002n);
    expect(largestRemainderAllocation(48_002n, [1n, 1n, 1n])).toEqual([16_001n, 16_001n, 16_000n]);
    expect(largestRemainderAllocation(10n, [1n, 1n, 1n])).toEqual([4n, 3n, 3n]);
  });

  it('distributes a single remainder sat to the largest fractional weight', () => {
    // weights 14/10/6 of 30, 49000 distributable: 22866.67 / 16333.33 / 9800.
    const plan = aggregateScores({
      attestations: completeThreeOp({ op1: 7, op2: 5, op3: 3 }),
      operators: THREE_OPS,
    });
    expect(plan.samSats).toBe(22_867n);
    expect(plan.devopsSats).toBe(16_333n);
    expect(plan.op3Sats).toBe(9_800n);
    expect(plan.treasurySats).toBe(0n);
    expect(
      plan.samSats + plan.devopsSats + plan.op3Sats + plan.treasurySats + plan.feeSats,
    ).toBe(50_000n);
  });

  it('throws when a member payout is nonzero but below the 546-sat dust floor (op3 leg)', () => {
    // weights 200/200/2 -> op3 share ~244 sats, below dust; sam/devops are fine.
    expect(() =>
      aggregateScores({
        attestations: completeThreeOp({ op1: 100, op2: 100, op3: 1 }),
        operators: THREE_OPS,
      }),
    ).toThrow(/op3 payout \d+ sats is below the 546-sat dust limit/);
  });

  it('absorbs a sub-dust treasury remainder into the fee (round incomplete)', () => {
    const plan = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 100 },
        { from: 'op2', to: 'op1', score: 100 },
      ],
      operators: THREE_OPS,
      poolValueSats: 1_500n,
      feeBudgetSats: 1_000n,
    });
    expect(plan.roundComplete).toBe(false);
    expect(plan.missingSubmitters).toEqual(['op3']);
    expect(plan.samSats).toBe(0n);
    expect(plan.devopsSats).toBe(0n);
    expect(plan.op3Sats).toBe(0n);
    expect(plan.treasurySats).toBe(0n);
    expect(plan.feeSats).toBe(1_500n);
    expect(plan.notes.join(' ')).toMatch(/treasury remainder 500 sats is below the 546-sat dust limit/);
  });

  it('sends all-zero 3-op scores to treasury', () => {
    const plan = aggregateScores({
      attestations: completeThreeOp({ op1: 0, op2: 0, op3: 0 }),
      operators: THREE_OPS,
    });
    expect(plan.roundComplete).toBe(true);
    expect(plan.samSats).toBe(0n);
    expect(plan.devopsSats).toBe(0n);
    expect(plan.op3Sats).toBe(0n);
    expect(plan.treasurySats).toBe(49_000n);
    expect(plan.notes.join(' ')).toMatch(/all scores are zero/);
  });

  it('keeps the exact 2-op default working and rejects duplicate/unknown/incomplete operator sets', () => {
    const two = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 100 },
        { from: 'op2', to: 'op1', score: 100 },
      ],
    });
    expect(two.operators).toEqual(['op1', 'op2']);
    expect(two.samSats).toBe(24_500n);
    expect(two.devopsSats).toBe(24_500n);
    expect(two.op3Sats).toBe(0n);

    const atts = completeThreeOp({ op1: 100, op2: 100, op3: 100 });
    expect(() => aggregateScores({ attestations: atts, operators: ['op1', 'op1', 'op2'] })).toThrow(
      /duplicate operator id 'op1'/,
    );
    expect(() =>
      aggregateScores({ attestations: atts, operators: ['op1', 'op2', 'op3', 'op3'] }),
    ).toThrow(/duplicate operator id 'op3'/);
    expect(() =>
      aggregateScores({ attestations: atts, operators: ['op1', 'op2', 'op4' as never] }),
    ).toThrow(/unknown operator id 'op4'/);
    expect(() => aggregateScores({ attestations: atts, operators: ['op1', 'op3'] })).toThrow(
      /supports exactly the operators/,
    );
  });

  it('round-trips 3-op plan JSON including op3Sats', () => {
    const plan = aggregateScores({
      attestations: completeThreeOp({ op1: 100, op2: 100, op3: 100 }),
      operators: THREE_OPS,
      epoch: '3op-json',
    });
    const doc = planToJson(plan);
    expect(doc.op3Sats).toBe(plan.op3Sats.toString());
    expect(doc.sumOutSats).toBe('49000');
    const parsed = planFromJson(doc);
    expect(parsed.operators).toEqual(['op1', 'op2', 'op3']);
    expect(parsed.op3Sats).toBe(plan.op3Sats);
    expect(parsed.samSats).toBe(plan.samSats);
    expect(parsed.devopsSats).toBe(plan.devopsSats);
    expect(parsed.treasurySats).toBe(plan.treasurySats);
    expect(parsed.feeSats).toBe(plan.feeSats);
  });

  it('omits op3Sats from 2-op plan JSON (byte-identical key set)', () => {
    const plan = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 100 },
        { from: 'op2', to: 'op1', score: 100 },
      ],
      epoch: 'test-round',
    });
    const doc = planToJson(plan);
    expect('op3Sats' in doc).toBe(false);
    expect(Object.keys(doc)).toEqual([
      'schema',
      'epoch',
      'operators',
      'roundComplete',
      'submitters',
      'missingSubmitters',
      'scores',
      'weights',
      'excluded',
      'notes',
      'poolValueSats',
      'feeSats',
      'samSats',
      'devopsSats',
      'treasurySats',
      'sumOutSats',
    ]);
  });
});

// ---------------------------------------------------------------------------
// 2. attestation legs file — third submitter op3
// ---------------------------------------------------------------------------

describe('attestation legs file — third submitter shape', () => {
  it('loads the 3-op TEMPLATE with operators declared and 6 ordered-pair legs', () => {
    const templateUrl = new URL('../docs/loop/attestations-gen4-3op.TEMPLATE.json', import.meta.url);
    const loaded = loadAttestationsFile(templateUrl);
    expect(loaded.operators).toEqual(['op1', 'op2', 'op3']);
    expect(loaded.attestations).toHaveLength(6);
    const pairs = loaded.attestations.map((a) => `${a.from}->${a.to}`).sort();
    expect(pairs).toEqual(
      ['op1->op2', 'op1->op3', 'op2->op1', 'op2->op3', 'op3->op1', 'op3->op2'].sort(),
    );
    const raw = JSON.parse(readFileSync(templateUrl, 'utf8')) as {
      idMap: Record<string, string>;
      attestations: Array<Record<string, unknown>>;
    };
    expect(Object.keys(raw.idMap).sort()).toEqual(['op1', 'op2', 'op3']);
    const op3Leg = raw.attestations.find((leg) => leg.from === 'op3')!;
    expect(Object.keys(op3Leg)).toEqual(['from', 'to', 'score', 'metrics', 'ts', 'sig']);
    expect(op3Leg.ts).toBeNull();
    expect(op3Leg.sig).toBeNull();
  });

  it('legacy 2-op legs files have no operators declaration', () => {
    const loaded = loadAttestationsFile(
      new URL('../docs/loop/attestations-gen2-983019.json', import.meta.url),
    );
    expect(loaded.operators).toBeUndefined();
    expect(loaded.attestations).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------
// 3. build + sign — three operator P2PKH outputs
// ---------------------------------------------------------------------------

describe('build — 3-operator settlement outputs', () => {
  it('emits sam/devops/op3 P2PKH outputs in declaration order', () => {
    const fx = testFixture();
    const plan = aggregateScores({
      attestations: completeThreeOp({ op1: 100, op2: 100, op3: 100 }),
      operators: THREE_OPS,
      epoch: '3op-build',
    });
    const built = buildSettlement(fx.config, plan);
    const tx = decodeSettlementTx(built.unsignedTxHex);
    expect(tx.outputs).toHaveLength(3);
    expect(tx.outputs.map((output) => output.valueSatoshis)).toEqual([
      16_334n,
      16_333n,
      16_333n,
    ]);
    expect(binToHex(tx.outputs[0]!.lockingBytecode)).toBe(
      binToHex(hash160ToP2pkhLock(fx.config.payout.sam.hash160Hex)),
    );
    expect(binToHex(tx.outputs[1]!.lockingBytecode)).toBe(
      binToHex(hash160ToP2pkhLock(fx.config.payout.devops.hash160Hex)),
    );
    expect(binToHex(tx.outputs[2]!.lockingBytecode)).toBe(
      binToHex(hash160ToP2pkhLock(operatorPayoutTarget(fx.config, 'op3').hash160Hex)),
    );
    expect(built.validation.feeSats).toBe(1_000n);
    expect(built.validation.feeSats).toBeLessThanOrEqual(fx.config.feeCeilingSats);
    expect(built.planDocument.settlement).toMatchObject({ broadcast: false });

    // The 3-op plan's validation must accept the op3 leg against the contract whitelist.
    const whitelist = whitelistedP2pkhHash160s(fx.config);
    expect(whitelist.has(operatorPayoutTarget(fx.config, 'op3').hash160Hex)).toBe(true);
    expect(() => validateSettlementTx(built.unsignedTxHex, fx.config, plan)).not.toThrow();
  });

  it('builds 3 operator outputs + treasury (4 outputs) when the plan leaves a remainder', () => {
    const fx = testFixture();
    const base = aggregateScores({
      attestations: completeThreeOp({ op1: 100, op2: 100, op3: 100 }),
      operators: THREE_OPS,
      epoch: '3op-treasury',
    });
    const plan: PayoutPlan = {
      ...base,
      samSats: 20_000n,
      devopsSats: 20_000n,
      op3Sats: 8_000n,
      treasurySats: 1_000n,
      feeSats: 1_000n,
    };
    const built = buildSettlement(fx.config, plan);
    const outputs = built.validation.outputs;
    expect(planOutputs(fx.config, plan).map((output) => output.leg)).toEqual([
      'sam',
      'devops',
      'op3',
      'treasury',
    ]);
    expect(outputs.map((output) => output.valueSats)).toEqual([20_000n, 20_000n, 8_000n, 1_000n]);
    expect(outputs[2]!.address).toBe(operatorPayoutTarget(fx.config, 'op3').cashAddress);
    expect(outputs[3]!.address).toBe(fx.config.payout.treasury.cashAddress);
  });

  it('pays the real deployed Gen-0 contract whitelist key op3 (3 outputs valid offline)', () => {
    const config = loadGen0Config();
    const plan = aggregateScores({
      attestations: completeThreeOp({ op1: 100, op2: 100, op3: 100 }),
      operators: THREE_OPS,
      epoch: 'gen0-3op-probe',
    });
    const built = buildSettlement(config, plan);
    expect(planOutputs(config, plan).map((output) => output.leg)).toEqual(['sam', 'devops', 'op3']);
    expect(built.validation.outputs[2]!.valueSats).toBe(16_333n);
    expect(built.validation.outputs[2]!.hash160Hex).toBe(
      operatorPayoutTarget(config, 'op3').hash160Hex,
    );
    expect(whitelistedP2pkhHash160s(config).has(operatorPayoutTarget(config, 'op3').hash160Hex)).toBe(
      true,
    );
  });

  it('verify comparison accepts the 3-op output set and resolves the op3 address in errors', () => {
    const fx = testFixture();
    const threePlan = aggregateScores({
      attestations: completeThreeOp({ op1: 100, op2: 100, op3: 100 }),
      operators: THREE_OPS,
    });
    const built = buildSettlement(fx.config, threePlan);
    const outputs = summarizeOutputs(decodeSettlementTx(built.unsignedTxHex));
    const comparison = compareOutputsToPlan(outputs, fx.config, threePlan);
    expect(comparison.ok).toBe(true);
    expect(comparison.sumOutSats).toBe(49_000n);
    expect(comparison.feeSats).toBe(1_000n);

    const twoPlan = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 100 },
        { from: 'op2', to: 'op1', score: 100 },
      ],
    });
    const twoOutputs = summarizeOutputs(
      decodeSettlementTx(buildSettlement(fx.config, twoPlan).unsignedTxHex),
    );
    const missing = compareOutputsToPlan(twoOutputs, fx.config, threePlan);
    expect(missing.ok).toBe(false);
    expect(missing.errors.join(' ')).toContain(
      `to op3 (${operatorPayoutTarget(fx.config, 'op3').cashAddress}`,
    );
  });

  it('op3 signs via the existing sign role path and verifies only under op3', () => {
    const fx = testFixture();
    const plan = aggregateScores({
      attestations: completeThreeOp({ op1: 100, op2: 100, op3: 100 }),
      operators: THREE_OPS,
    });
    const { unsignedTxHex } = buildSettlement(fx.config, plan);
    const signature = signSettlementForRole(fx.config, unsignedTxHex, fx.keys[2], 'op3');
    expect(signature).toHaveLength(65);
    expect(signature[64]).toBe(0x61);
    const tx = decodeSettlementTx(unsignedTxHex);
    expect(verifySignatureForRole(fx.config, tx, signature, 'op3')).toBe(true);
    expect(verifySignatureForRole(fx.config, tx, signature, 'op2')).toBe(false);
    expect(() => signSettlementForRole(fx.config, unsignedTxHex, fx.keys[0], 'op3')).toThrow(
      /not the embedded op3 key/,
    );
  });
});

// ---------------------------------------------------------------------------
// 4. 2-op byte-identical regression (Gen-2 / Gen-3 golden fixtures)
// ---------------------------------------------------------------------------

describe('2-op regression — plan/build output stays byte-identical', () => {
  it('Gen-2 2-op plan.json bytes match the golden fixture', () => {
    const config = loadGen0Config();
    const loaded = loadAttestationsFile(
      new URL('../docs/loop/attestations-gen2-983019.json', import.meta.url),
    );
    const plan = aggregateScores({
      attestations: loaded.attestations,
      epoch: 'gen2-weekly-983019',
      feeBudgetSats: 1_000n,
      poolValueSats: 50_000n,
    });
    const built = buildSettlement(config, plan);
    const actual = `${JSON.stringify(built.planDocument, null, 2)}\n`;
    expect(actual).toBe(readFileSync(fixturePath('gen2-2op-plan.golden.json'), 'utf8'));
  });

  it('Gen-3 2-op plan.json and unsigned tx hex match the golden fixtures', () => {
    const params: PoolParams = {
      op1: hexToBin('023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad'),
      op2: hexToBin('02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab'),
      op3: hexToBin('029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9'),
      treasury: hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
      windowStart: 982299n,
      window: 288n,
      feeCeiling: 10_000n,
    };
    const config = makeLoopConfig({
      label: 'gen3-2day-982587',
      params,
      utxo: {
        txid: '54930fefd606712fe62643fdad1a2db6e14f62cdf0dbf13d60b93abb774e767e',
        vout: 0,
        valueSatoshis: 50_000n,
      },
      payout: GEN0_LOOP.payout,
      operators: ['op1', 'op2'],
    });
    const loaded = loadAttestationsFile(
      new URL('../docs/loop/attestations-gen2-983019.json', import.meta.url),
    );
    const plan = aggregateScores({
      attestations: loaded.attestations,
      epoch: 'gen3-2day-982587',
      feeBudgetSats: 1_000n,
      poolValueSats: 50_000n,
    });
    const built = buildSettlement(config, plan);
    expect(`${JSON.stringify(built.planDocument, null, 2)}\n`).toBe(
      readFileSync(fixturePath('gen3-2op-plan.golden.json'), 'utf8'),
    );
    expect(`${built.unsignedTxHex}\n`).toBe(
      readFileSync(fixturePath('gen3-2op-unsigned-tx.golden.hex'), 'utf8'),
    );
  });
});
