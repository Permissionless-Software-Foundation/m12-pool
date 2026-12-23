/**
 * Carry-over consolidation tests — all offline (throwaway keys, no broadcast).
 *
 * The Gen-6 council pool holds 19 UTXOs / 188,849 sats; a single gather
 * settlement of 19 inputs needs ~10,733 B at 1 sat/B, above the contract's
 * 10,000-sat feeCeiling (docs/verification.md §4.2). The fix is a carry-over
 * consolidation: spend k pool UTXOs in ONE tx with the carryOver unlocking
 * selection (a1=true, a2=true, a3=false, carryOver=true) and ONE output back
 * to the SAME P2SH32 pool address.
 *
 * Covers:
 *  - Gen-6 params template derives the documented P2SH32 address/scriptHash
 *  - selection rule (k largest, deterministic) on the cached 19-UTXO fixture
 *  - buildConsolidation: fee = estimated size at 1 sat/B, conservation,
 *    output lock == pool lock, VM self-check ACCEPT
 *  - sign (op1 + op2, same 0x61 scriptCode) + combine -> VM ACCEPT
 *  - fee > feeCeiling refused (explicit fee and too many inputs)
 *  - output to a different address refused (validator + VM reject)
 *  - settle validator is NOT relaxed for carry-over spends
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  binToHex,
  decodeCashAddress,
  encodeTransaction,
  hash160,
  hexToBin,
  secp256k1,
  type TransactionCommon,
} from '@bitauth/libauth';
import {
  GEN5_CONTRACT_TYPE,
  makeLoopConfig,
  p2pkhAddress,
  type LoopConfig,
  type LoopUtxo,
} from '../src/loop/config.js';
import {
  CONSOLIDATION_SELECTION_RULE,
  DEFAULT_CONSOLIDATION_COUNT,
  buildConsolidation,
  selectConsolidationUtxos,
} from '../src/loop/consolidate.js';
import {
  CARRY_OVER_SELECTION,
  SIGHASH_ALL_UTXOS_FORKID,
  combineConsolidation,
  composeConsolidationTx,
  decodeSettlementTx,
  encodeUnlockScript,
  estimateFinalTxSize,
  evaluateConsolidationVm,
  settlementSighash,
  signConsolidationForRoleAllInputs,
  simulateCarryOverVm,
  validateConsolidationTx,
  validateSettlementTx,
  type SpendSelection,
} from '../src/loop/tx.js';
import { parseFulcrumUtxosResponse } from '../src/loop/utxos.js';

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

const TREASURY_HASH160 = '22c8565e056cccf3f859aeda15484d7b2604a5fa';
// Gen-6 council epoch (docs/loop/gen6-pool.TEMPLATE.json): window 288, opens 983012.
const GEN6_WINDOW_START = 982_724n;
const GEN6_WINDOW = 288n;
const GEN6_WINDOW_OPEN = 983_012n;
const GEN6_FEE_CEILING = 10_000n;

const FIXTURE_PATH = fileURLToPath(
  new URL('./fixtures/gen6-pool-utxos.synthetic.json', import.meta.url),
);
const GEN6_TEMPLATE_PATH = fileURLToPath(
  new URL('../docs/loop/gen6-pool.TEMPLATE.json', import.meta.url),
);

function syntheticUtxos(): LoopUtxo[] {
  const doc = JSON.parse(readFileSync(FIXTURE_PATH, 'utf8'));
  return parseFulcrumUtxosResponse(doc);
}

function randomKey(): Uint8Array {
  return randomBytes(32);
}

function publicKey(privateKey: Uint8Array): Uint8Array {
  const pubkey = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof pubkey === 'string') throw new Error(pubkey);
  return pubkey;
}

function target(role: 'op1' | 'op2' | 'treasury', hash: Uint8Array) {
  const hash160Hex = binToHex(hash);
  return { role, hash160Hex, cashAddress: p2pkhAddress(hash160Hex) };
}

interface ConsolidationFixture {
  config: LoopConfig;
  keys: [Uint8Array, Uint8Array, Uint8Array];
}

function gen6Fixture(utxos: readonly LoopUtxo[]): ConsolidationFixture {
  const keys: [Uint8Array, Uint8Array, Uint8Array] = [randomKey(), randomKey(), randomKey()];
  const pubs = keys.map(publicKey) as [Uint8Array, Uint8Array, Uint8Array];
  const treasury = hexToBin(TREASURY_HASH160);
  const config = makeLoopConfig({
    label: 'test-gen6-consolidation',
    contractType: GEN5_CONTRACT_TYPE,
    params: {
      op1: pubs[0],
      op2: pubs[1],
      op3: pubs[2],
      treasury,
      windowStart: GEN6_WINDOW_START,
      window: GEN6_WINDOW,
      feeCeiling: GEN6_FEE_CEILING,
    },
    utxo: utxos[0]!,
    utxos,
    payout: {
      sam: target('op1', hash160(pubs[0])),
      devops: target('op2', hash160(pubs[1])),
      treasury: target('treasury', treasury),
    },
  });
  return { config, keys };
}

function signCarryOverArbitrary(
  config: LoopConfig,
  tx: TransactionCommon,
  keys: readonly [Uint8Array, Uint8Array, Uint8Array],
  selection: SpendSelection,
): TransactionCommon {
  return {
    ...tx,
    inputs: tx.inputs.map((input, inputIndex) => {
      const sighash = settlementSighash(tx, config, inputIndex);
      const sigFor = (key: Uint8Array) => {
        const sig = secp256k1.signMessageHashSchnorr(key, sighash);
        if (typeof sig === 'string') throw new Error(sig);
        return Uint8Array.from([...sig, SIGHASH_ALL_UTXOS_FORKID]);
      };
      return {
        ...input,
        unlockingBytecode: encodeUnlockScript(
          config.redeemScriptHex,
          [sigFor(keys[0]), sigFor(keys[1]), new Uint8Array(0)],
          selection,
        ),
      };
    }),
  };
}

// ---------------------------------------------------------------------------
// 1. Gen-6 params + selection rule
// ---------------------------------------------------------------------------

describe('consolidation — Gen-6 params and selection rule', () => {
  it('derives the documented Gen-6 P2SH32 pool address and scriptHash from the template', () => {
    const template = JSON.parse(readFileSync(GEN6_TEMPLATE_PATH, 'utf8'));
    const raw = template.params;
    const treasury = hexToBin(raw.treasury);
    const config = makeLoopConfig({
      label: 'gen6-template-check',
      contractType: GEN5_CONTRACT_TYPE,
      params: {
        op1: hexToBin(raw.op1),
        op2: hexToBin(raw.op2),
        op3: hexToBin(raw.op3),
        treasury,
        windowStart: BigInt(raw.windowStart),
        window: BigInt(raw.window),
        feeCeiling: BigInt(raw.feeCeiling),
      },
      utxo: { txid: '11'.repeat(32), vout: 0, valueSatoshis: 1_000n },
      payout: {
        sam: target('op1', hash160(hexToBin(raw.op1))),
        devops: target('op2', hash160(hexToBin(raw.op2))),
        treasury: target('treasury', treasury),
      },
    });
    expect(config.scriptHash).toBe(
      '9c7445fecd1e413a5ab31e7a1ffb9ef62a9f35a84fead7089f73683ac525b54a',
    );
    expect(config.poolAddress).toBe(
      'bitcoincash:pww8g307e50yzwj6kv0858lmnmmz48e44p8744cgnaekswk9yk655mtvckw3q',
    );
    expect(config.lockingBytecodeHex).toBe(`aa20${config.scriptHash}87`);
    expect(config.windowOpenHeight).toBe(GEN6_WINDOW_OPEN);
    expect(config.feeCeilingSats).toBe(GEN6_FEE_CEILING);
    const decoded = decodeCashAddress(config.poolAddress);
    if (typeof decoded === 'string') throw new Error(decoded);
    expect(decoded.payload).toHaveLength(32);
  });

  it('selects the k largest UTXOs deterministically and preserves input order', () => {
    const utxos = syntheticUtxos();
    expect(utxos).toHaveLength(19);
    expect(utxos.reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n)).toBe(188_849n);
    expect(CONSOLIDATION_SELECTION_RULE).toBe('largest-value');
    expect(DEFAULT_CONSOLIDATION_COUNT).toBe(12);

    const selected = selectConsolidationUtxos(utxos, 12);
    expect(selected).toHaveLength(12);
    // The 7 smallest were left behind.
    const selectedOutpoints = new Set(selected.map((utxo) => `${utxo.txid}:${utxo.vout}`));
    const left = utxos.filter((utxo) => !selectedOutpoints.has(`${utxo.txid}:${utxo.vout}`));
    expect(left).toHaveLength(7);
    const minSelected = selected.reduce(
      (min, utxo) => (utxo.valueSatoshis < min ? utxo.valueSatoshis : min),
      selected[0]!.valueSatoshis,
    );
    const maxLeft = left.reduce(
      (max, utxo) => (utxo.valueSatoshis > max ? utxo.valueSatoshis : max),
      left[0]!.valueSatoshis,
    );
    expect(minSelected).toBeGreaterThanOrEqual(maxLeft);
    // Deterministic: repeated selection is identical, and original order is kept.
    expect(selectConsolidationUtxos(utxos, 12)).toEqual(selected);
    const originalIndex = new Map(utxos.map((utxo, index) => [`${utxo.txid}:${utxo.vout}`, index]));
    for (let i = 1; i < selected.length; i += 1) {
      const prev = originalIndex.get(`${selected[i - 1]!.txid}:${selected[i - 1]!.vout}`)!;
      const cur = originalIndex.get(`${selected[i]!.txid}:${selected[i]!.vout}`)!;
      expect(prev).toBeLessThan(cur);
    }

    // Ties break by txid then vout.
    const tieUtxos: LoopUtxo[] = [
      { txid: 'aa'.repeat(32), vout: 0, valueSatoshis: 5_000n },
      { txid: 'aa'.repeat(32), vout: 1, valueSatoshis: 5_000n },
      { txid: 'bb'.repeat(32), vout: 0, valueSatoshis: 5_000n },
      { txid: 'cc'.repeat(32), vout: 0, valueSatoshis: 9_000n },
    ];
    expect(selectConsolidationUtxos(tieUtxos, 3).map((u) => `${u.txid.slice(0, 2)}:${u.vout}`))
      .toEqual(['aa:0', 'aa:1', 'cc:0']);

    expect(() => selectConsolidationUtxos(utxos, 1)).toThrow(/>= 2/);
    expect(() => selectConsolidationUtxos(utxos, 20)).toThrow(/exceeds/);
  });
});

// ---------------------------------------------------------------------------
// 2. Valid consolidation: build -> sign -> combine -> VM ACCEPT
// ---------------------------------------------------------------------------

describe('consolidation — carryOver spend path', () => {
  it('consolidates 12 pool UTXOs into one, signs op1+op2 and passes the VM', () => {
    const selected = selectConsolidationUtxos(syntheticUtxos(), 12);
    const fx = gen6Fixture(selected);
    const built = buildConsolidation(fx.config);

    // Fee default = estimated final tx size at 1 sat/B, inside the ceiling.
    expect(built.estimatedFinalSizeBytes).toBeGreaterThan(0);
    expect(built.feeSats).toBe(BigInt(built.estimatedFinalSizeBytes));
    expect(built.feeSats).toBeLessThanOrEqual(GEN6_FEE_CEILING);
    expect(built.inputCount).toBe(12);
    expect(built.selection).toEqual(CARRY_OVER_SELECTION);
    expect(built.selection).toEqual({
      a1: true,
      a2: true,
      a3: false,
      carryOver: true,
    });
    // Conservation: sumOut + fee == sumIn.
    expect(built.sumOutSats + built.feeSats).toBe(built.sumInSats);
    expect(built.sumOutSats).toBe(built.sumInSats - built.feeSats);

    const unsigned = decodeSettlementTx(built.unsignedTxHex);
    expect(unsigned.inputs).toHaveLength(12);
    expect(unsigned.outputs).toHaveLength(1);
    expect(unsigned.locktime).toBe(Number(GEN6_WINDOW_OPEN));
    expect(unsigned.inputs.every((input) => input.sequenceNumber === 0xfffffffe)).toBe(true);
    // ONE output back to the SAME P2SH32 pool locking bytecode.
    expect(binToHex(unsigned.outputs[0]!.lockingBytecode)).toBe(fx.config.lockingBytecodeHex);
    expect(unsigned.outputs[0]!.valueSatoshis).toBe(built.sumOutSats);

    // Validator rejects settle selection and confirms carryOver selection.
    const validation = validateConsolidationTx(built.unsignedTxHex, fx.config, built.feeSats);
    expect(validation.feeSats).toBe(built.feeSats);
    expect(validation.outputs[0]!.address).toBe(fx.config.poolAddress);
    // The settle validator is not relaxed for carry-over spends.
    expect(() => validateSettlementTx(built.unsignedTxHex, fx.config)).toThrow();

    // Unsigned VM self-check (throwaway-key twin) ACCEPTs.
    expect(built.vmSelfCheck).toBe('ACCEPT');
    expect(simulateCarryOverVm(fx.config, built.unsignedTxHex)).toBeUndefined();

    // Sign op1 + op2 (same 0x61 sighash/scriptCode) and combine.
    const sig1 = signConsolidationForRoleAllInputs(
      fx.config,
      built.unsignedTxHex,
      fx.keys[0],
      'op1',
    ).map((sig) => binToHex(sig));
    const sig2 = signConsolidationForRoleAllInputs(
      fx.config,
      built.unsignedTxHex,
      fx.keys[1],
      'op2',
    ).map((sig) => binToHex(sig));
    expect(sig1).toHaveLength(12);
    expect(sig2).toHaveLength(12);

    const combined = combineConsolidation(
      fx.config,
      built.unsignedTxHex,
      sig1,
      sig2,
      built.feeSats,
    );
    expect(combined.sizeBytes).toBe(built.estimatedFinalSizeBytes);
    expect(combined.validation.feeSats).toBe(built.feeSats);
    expect(combined.validation.outputs).toHaveLength(1);
    expect(combined.validation.outputs[0]!.address).toBe(fx.config.poolAddress);
    const finalTx = decodeSettlementTx(combined.txHex);
    expect(binToHex(finalTx.outputs[0]!.lockingBytecode)).toBe(fx.config.lockingBytecodeHex);
    // Empty op3 signature push encoded for a1=true,a2=true,a3=false,carryOver=true.
    for (const input of finalTx.inputs) {
      expect(binToHex(input.unlockingBytecode).startsWith('51005151')).toBe(true);
    }
    // Explicit VM verdict: undefined == ACCEPT.
    expect(evaluateConsolidationVm(finalTx, fx.config)).toBeUndefined();
  });

  it('combine refuses a tx that is not carryOver-selected (settle selection)', () => {
    const selected = selectConsolidationUtxos(syntheticUtxos(), 2);
    const fx = gen6Fixture(selected);
    const built = buildConsolidation(fx.config);
    const tx = decodeSettlementTx(built.unsignedTxHex);
    // Re-encode the unsigned unlock with carryOver=false and re-sign it; the
    // resulting tx is rejected by validateConsolidationTx before the VM.
    const settlePlaceholder: TransactionCommon = {
      ...tx,
      inputs: tx.inputs.map((input) => ({
        ...input,
        unlockingBytecode: encodeUnlockScript(fx.config.redeemScriptHex, [
          new Uint8Array(0),
          new Uint8Array(0),
          new Uint8Array(0),
        ]),
      })),
    };
    const wrong = binToHex(encodeTransaction(settlePlaceholder));
    expect(() => validateConsolidationTx(wrong, fx.config, built.feeSats)).toThrow(
      /not carryOver/,
    );
  });
});

// ---------------------------------------------------------------------------
// 3. Negatives: fee ceiling, wrong output address, too many inputs
// ---------------------------------------------------------------------------

describe('consolidation — negative cases', () => {
  it('refuses an explicit fee above the contract fee ceiling', () => {
    const selected = selectConsolidationUtxos(syntheticUtxos(), 3);
    const fx = gen6Fixture(selected);
    expect(() => buildConsolidation(fx.config, { feeSats: 10_001n })).toThrow(/fee ceiling/);

    // Validator itself also rejects fee > ceiling.
    const sumIn = selected.reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n);
    const txHex = composeConsolidationTx(fx.config, 10_001n);
    expect(() => validateConsolidationTx(txHex, fx.config)).toThrow(/fee ceiling/);
    // Even if the fee is forced via an output override with the same pool lock.
    const forced = composeConsolidationTx(fx.config, 0n, {
      outputs: [
        {
          lockingBytecode: hexToBin(fx.config.lockingBytecodeHex),
          valueSatoshis: sumIn - 10_001n,
        },
      ],
    });
    expect(() => validateConsolidationTx(forced, fx.config, 10_001n)).toThrow(/fee ceiling/);
  });

  it('refuses an explicit fee below the 1 sat/B relay minimum', () => {
    const selected = selectConsolidationUtxos(syntheticUtxos(), 3);
    const fx = gen6Fixture(selected);
    const built = buildConsolidation(fx.config);
    expect(built.feeSats).toBeGreaterThan(1_000n);
    expect(() => buildConsolidation(fx.config, { feeSats: 100n })).toThrow(/1 sat\/B/);
  });

  it('refuses an output to a different address (validator + VM reject)', () => {
    const selected = selectConsolidationUtxos(syntheticUtxos(), 3);
    const fx = gen6Fixture(selected);
    const sumIn = selected.reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n);
    const fee = 1_800n;
    const outsider = binToHex(hash160(publicKey(randomKey())));
    const txHex = composeConsolidationTx(fx.config, fee, {
      outputs: [
        { lockingBytecode: hexToBin(`76a914${outsider}88ac`), valueSatoshis: sumIn - fee },
      ],
    });
    expect(() => validateConsolidationTx(txHex, fx.config, fee)).toThrow(
      /not the same pool locking bytecode/,
    );

    // Even bypassing the validator, the BCH 2026 VM rejects the spend.
    const signed = signCarryOverArbitrary(
      fx.config,
      decodeSettlementTx(txHex),
      fx.keys,
      CARRY_OVER_SELECTION,
    );
    expect(evaluateConsolidationVm(signed, fx.config)).toBeDefined();
  });

  it('refuses a count whose 1 sat/B fee exceeds the ceiling (18 inputs)', () => {
    // docs/verification.md §4.2: 17 inputs fit, 18 exceed 10 000 sats at 1 sat/B.
    const utxos = syntheticUtxos();
    const selected17 = selectConsolidationUtxos(utxos, 17);
    const fx17 = gen6Fixture(selected17);
    const built17 = buildConsolidation(fx17.config);
    expect(built17.feeSats).toBeLessThanOrEqual(GEN6_FEE_CEILING);

    const selected18 = selectConsolidationUtxos(utxos, 18);
    const fx18 = gen6Fixture(selected18);
    const size18 = estimateFinalTxSize(
      fx18.config,
      composeConsolidationTx(fx18.config, 0n),
      CARRY_OVER_SELECTION,
    );
    expect(size18).toBeGreaterThan(Number(GEN6_FEE_CEILING));
    expect(() => buildConsolidation(fx18.config)).toThrow(/exceeds the contract fee ceiling/);
  });
});
