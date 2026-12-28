/**
 * Gen-7 settle tooling tests — all offline.
 *
 * Covers:
 *  - params parsing + hard assertions for the Gen-7 M12Pool33 instance
 *    (p2sh32-gen6, no feeCeiling arg, unlock 983700)
 *  - exact-fee builder (fee == exact serialized final tx size, <= 600*n+2000)
 *  - equal op1/op2 split + 20% treasury
 *  - canary UTXOs merge / --extra-utxo spec parsing
 *  - partial signature JSON creation + validation (bind to tx hash/role/count)
 *  - throwaway-key end-to-end build/sign/combine proving exact final size
 */

import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { binToHex, hexToBin, secp256k1 } from '@bitauth/libauth';
import { GEN6_CONTRACT_TYPE, makeLoopConfig, p2pkhAddress, type LoopUtxo } from '../src/loop/config.js';
import { aggregateScores, treasuryShareSats } from '../src/loop/aggregate.js';
import { combineSettlement, signSettlementForRoleAllInputs } from '../src/loop/tx.js';
import {
  GEN7_EPOCH,
  GEN7_FUNDING_UTXO,
  GEN7_PAYOUT_ADDRESSES,
  GEN7_POOL_ADDRESS,
  GEN7_SCRIPT_HASH,
  GEN7_TREASURY_SHARE_BPS,
  GEN7_WINDOW_OPEN_HEIGHT,
  assertGen7Config,
  buildExactFeeSettlement,
  createPartialSignature,
  expectedGen7Outputs,
  makeGen7LoopConfig,
  mergeUtxos,
  parseExtraUtxoSpec,
  parseGen7Params,
  validatePartialSignature,
} from '../src/loop/gen7.js';

const GEN7_PARAMS_PATH = fileURLToPath(new URL('../docs/loop/m12pool33-gen7.json', import.meta.url));

function gen7ParamsDoc() {
  return JSON.parse(readFileSync(GEN7_PARAMS_PATH, 'utf8'));
}

function randomKey(): Uint8Array {
  return randomBytes(32);
}

function publicKey(privateKey: Uint8Array): Uint8Array {
  const pub = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof pub === 'string') throw new Error(pub);
  return pub;
}

function fixture(utxos: readonly LoopUtxo[]) {
  const keys: [Uint8Array, Uint8Array, Uint8Array] = [randomKey(), randomKey(), randomKey()];
  const pubkeys = keys.map(publicKey) as [Uint8Array, Uint8Array, Uint8Array];
  const treasury = hexToBin('22c8565e056cccf3f859aeda15484d7b2604a5fa');
  const params = {
    op1: pubkeys[0],
    op2: pubkeys[1],
    op3: pubkeys[2],
    treasury,
    windowStart: 983_124n,
    window: 576n,
  };
  const config = makeGen7LoopConfig(params, utxos, 'test-gen7-throwaway');
  return { config, keys };
}

describe('Gen-7 params + assertions', () => {
  it('parses docs/loop/m12pool33-gen7.json and derives the expected instance', () => {
    const params = parseGen7Params(gen7ParamsDoc());
    expect(params.feeCeiling).toBeUndefined();
    expect(params.windowStart).toBe(983_124n);
    expect(params.window).toBe(576n);
    const config = makeGen7LoopConfig(params, [GEN7_FUNDING_UTXO]);
    expect(config.contractType).toBe('p2sh32-gen6');
    expect(config.scriptHash).toBe(GEN7_SCRIPT_HASH);
    expect(config.poolAddress).toBe(GEN7_POOL_ADDRESS);
    expect(config.windowOpenHeight).toBe(GEN7_WINDOW_OPEN_HEIGHT);
    expect(config.params.feeCeiling).toBeUndefined();
    expect(config.payout.sam.cashAddress).toBe(GEN7_PAYOUT_ADDRESSES.sam);
    expect(config.payout.devops.cashAddress).toBe(GEN7_PAYOUT_ADDRESSES.devops);
    expect(config.payout.treasury.cashAddress).toBe(GEN7_PAYOUT_ADDRESSES.treasury);
    expect(config.feeCeilingSats).toBe(2600n); // 600*1 + 2000 for the configured 1 input
    expect(() => assertGen7Config(config)).not.toThrow();
    expect(() =>
      assertGen7Config(config, { scriptHash: '00'.repeat(32) }),
    ).toThrow(/ASSERTION FAILED/);
  });

  it('ignores a stray feeCeiling copied from a Gen-5 template', () => {
    const doc = gen7ParamsDoc();
    doc.params.feeCeiling = '10000';
    const params = parseGen7Params(doc);
    expect(params.feeCeiling).toBeUndefined();
    const config = makeGen7LoopConfig(params, [GEN7_FUNDING_UTXO]);
    expect(config.scriptHash).toBe(GEN7_SCRIPT_HASH);
  });
});

describe('Gen-7 exact-fee settle builder', () => {
  it('pins fee to exact final tx size, equal op splits, 20% treasury, within formula bound', () => {
    const params = parseGen7Params(gen7ParamsDoc());
    const config = makeGen7LoopConfig(params, [GEN7_FUNDING_UTXO]);
    const result = buildExactFeeSettlement(config);
    expect(result.feeSats).toBe(BigInt(result.finalSizeBytes));
    expect(result.built.estimatedFinalSizeBytes).toBe(Number(result.feeSats));
    expect(result.feeBoundSats).toBe(2600n);
    expect(result.feeSats).toBeLessThanOrEqual(result.feeBoundSats);
    // Equal op1/op2 split of the 80% operator pool, 20% treasury.
    const distributable = 50_000n - result.feeSats;
    expect(result.plan.samSats).toBe(result.plan.devopsSats);
    expect(result.plan.treasurySats).toBe(treasuryShareSats(distributable, GEN7_TREASURY_SHARE_BPS));
    expect(
      result.plan.samSats + result.plan.devopsSats + result.plan.treasurySats + result.plan.feeSats,
    ).toBe(50_000n);
    // Plan metadata carries the Gen-7 locktime / pool address.
    const settlement = result.built.planDocument.settlement as Record<string, unknown>;
    expect(settlement.locktime).toBe(983700);
    expect(settlement.poolAddress).toBe(GEN7_POOL_ADDRESS);
    expect(result.plan.epoch).toBe(GEN7_EPOCH);
    expect(result.built.unsignedTxHex).toMatch(/^[0-9a-f]+$/);
  });

  it('handles merged canary UTXOs (nInputs > 1) with scaling formula bound', () => {
    const canary: LoopUtxo = {
      txid: 'aa'.repeat(32),
      vout: 0,
      valueSatoshis: 600n,
    };
    const utxos = mergeUtxos([GEN7_FUNDING_UTXO], [canary]);
    expect(utxos).toHaveLength(2);
    const params = parseGen7Params(gen7ParamsDoc());
    const config = makeGen7LoopConfig(params, utxos);
    const result = buildExactFeeSettlement(config);
    expect(result.inputCount).toBe(2);
    expect(result.sumInSats).toBe(50_600n);
    expect(result.feeBoundSats).toBe(3200n); // 600*2 + 2000
    expect(result.feeSats).toBe(BigInt(result.finalSizeBytes));
    expect(result.feeSats).toBeLessThanOrEqual(result.feeBoundSats);
  });

  it('throwaway-key build -> sign all inputs -> combine matches exact final size', () => {
    const canary: LoopUtxo = { txid: 'bb'.repeat(32), vout: 1, valueSatoshis: 700n };
    const utxos = mergeUtxos([GEN7_FUNDING_UTXO], [canary]);
    const { config, keys } = fixture(utxos);
    const result = buildExactFeeSettlement(config);
    const sig1 = signSettlementForRoleAllInputs(
      config,
      result.built.unsignedTxHex,
      keys[0],
      'op1',
    ).map(binToHex);
    const sig2 = signSettlementForRoleAllInputs(
      config,
      result.built.unsignedTxHex,
      keys[1],
      'op2',
    ).map(binToHex);
    expect(sig1).toHaveLength(2);
    expect(sig2).toHaveLength(2);
    const combined = combineSettlement(
      config,
      result.built.unsignedTxHex,
      sig1,
      sig2,
      result.plan,
    );
    expect(BigInt(combined.sizeBytes)).toBe(result.feeSats);
    expect(combined.validation.feeSats).toBe(result.feeSats);
  });

  it('rejects a non-Gen6 config', () => {
    const params = parseGen7Params(gen7ParamsDoc());
    const legacy = makeLoopConfig({
      label: 'legacy',
      params: { ...params, feeCeiling: 10_000n },
      utxo: GEN7_FUNDING_UTXO,
      payout: {
        sam: {
          role: 'op1',
          hash160Hex: 'edb46c6b522f4ac54848a0f418a806b11fa34e9a',
          cashAddress: p2pkhAddress('edb46c6b522f4ac54848a0f418a806b11fa34e9a'),
        },
        devops: {
          role: 'op2',
          hash160Hex: '24769b63abd16fe0bd461f296860d28b88fe1996',
          cashAddress: p2pkhAddress('24769b63abd16fe0bd461f296860d28b88fe1996'),
        },
        treasury: {
          role: 'treasury',
          hash160Hex: '22c8565e056cccf3f859aeda15484d7b2604a5fa',
          cashAddress: p2pkhAddress('22c8565e056cccf3f859aeda15484d7b2604a5fa'),
        },
      },
    });
    expect(() => buildExactFeeSettlement(legacy)).toThrow(/M12Pool33/);
  });
});

describe('Gen-7 partial signature JSON', () => {
  it('creates and validates a partial bound to tx hash, locktime, role and input count', () => {
    const { config, keys } = fixture([GEN7_FUNDING_UTXO]);
    const result = buildExactFeeSettlement(config);
    const sigs = signSettlementForRoleAllInputs(
      config,
      result.built.unsignedTxHex,
      keys[0],
      'op1',
    ).map(binToHex);
    const partial = createPartialSignature({
      unsignedTxHex: result.built.unsignedTxHex,
      role: 'op1',
      wallet: 'sam-ops',
      signatures: sigs,
    });
    expect(partial.epoch).toBe(GEN7_EPOCH);
    expect(partial.locktime).toBe(983700);
    expect(partial.inputCount).toBe(1);
    expect(partial.sighashType).toBe('0x61');
    const revalidated = validatePartialSignature(partial, result.built.unsignedTxHex, 'op1');
    expect(revalidated.signatures).toEqual(sigs);

    expect(() =>
      validatePartialSignature(
        { ...partial, unsignedTxHash: '00'.repeat(32) },
        result.built.unsignedTxHex,
      ),
    ).toThrow(/unsignedTxHash/);
    expect(() =>
      validatePartialSignature(partial, result.built.unsignedTxHex, 'op2'),
    ).toThrow(/role/);
    expect(() =>
      validatePartialSignature({ ...partial, signatures: [] }),
    ).toThrow(/non-empty/);
    expect(() =>
      validatePartialSignature({ ...partial, signatures: ['00'.repeat(65)] }),
    ).toThrow(/sighash 0x61/);
  });
});

describe('Gen-7 extra UTXO specs + merge', () => {
  it('parses txid:vout:value specs and merges deterministically', () => {
    const canary = parseExtraUtxoSpec(`${'cc'.repeat(32)}:2:1234`);
    expect(canary).toEqual({ txid: 'cc'.repeat(32), vout: 2, valueSatoshis: 1234n });
    expect(() => parseExtraUtxoSpec('bad')).toThrow(/txid:vout:valueSats/);
    expect(() => parseExtraUtxoSpec(`${'cc'.repeat(32)}:0:0`)).toThrow(/positive/);

    const merged = mergeUtxos([GEN7_FUNDING_UTXO], [canary, GEN7_FUNDING_UTXO]);
    expect(merged).toHaveLength(2);
    expect(merged[0]).toEqual(GEN7_FUNDING_UTXO);
    expect(() =>
      mergeUtxos([GEN7_FUNDING_UTXO], [{ ...GEN7_FUNDING_UTXO, valueSatoshis: 49_999n }]),
    ).toThrow(/conflicting values/);
  });

  it('expected payout legs cover sam/devops/treasury', () => {
    const params = parseGen7Params(gen7ParamsDoc());
    const config = makeGen7LoopConfig(params, [GEN7_FUNDING_UTXO]);
    const plan = aggregateScores({
      attestations: [
        { from: 'op2', to: 'op1', score: 100 },
        { from: 'op1', to: 'op2', score: 100 },
      ],
      poolValueSats: 50_000n,
      feeBudgetSats: 1000n,
      treasuryShareBps: 2000,
    });
    const legs = expectedGen7Outputs(config, plan);
    expect(legs.map((leg) => leg.label)).toEqual(['sam/op1', 'devops/op2', 'treasury']);
    expect(legs[0]!.address).toBe(GEN7_PAYOUT_ADDRESSES.sam);
    expect(legs[1]!.address).toBe(GEN7_PAYOUT_ADDRESSES.devops);
    expect(legs[2]!.address).toBe(GEN7_PAYOUT_ADDRESSES.treasury);
  });
});

