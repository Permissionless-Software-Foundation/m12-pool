/**
 * M12Pool33 (Gen-6) contract + permissionless carry-over tests — all offline.
 *
 * M12Pool33 is the next-generation P2SH32 pool:
 *  - settle path: byte-for-byte same semantics as Gen-5 M12Pool32 (2-of-3
 *    distinct-key threshold, output whitelist, conservation, CLTV floor,
 *    sighash 0x61 on every signed path, no-token rules on inputs AND outputs)
 *  - carry-over path (carryOver = true) is SIGNATURELESS when it merges >= 2
 *    pool inputs: no sigs, exactly ONE output back to the same pool locking
 *    bytecode, fee bounded by the in-script formula 600 * nInputs + 2000
 *  - fee bound formula applies to BOTH paths; feeCeiling constructor arg dropped
 *  - single-input carry-over stays on the signed 2-of-3 path (Gen-5 capability)
 *
 * Covers (per spec §Test plan):
 *  - artifact/ABI/address derivation (P2SH32, no feeCeiling arg, GEN6 opt-in)
 *  - own-derivation stability (no OP_CODESEPARATOR)
 *  - permissionless happy path: 2, 8 and 100+ inputs -> 1 output, exact
 *    conservation, fee = exact serialized size
 *  - formula boundary: fee == 600n + 2000 passes, +1 fails (both paths)
 *  - nInputs = 1 permissionless carry-over REJECTED; 1-input carry-over WITH
 *    2 sigs still passes
 *  - outputs > 1 rejected, foreign input rejected, token-bearing input/output
 *    rejected, foreign output rejected, CLTV floor enforced
 *  - settle-path golden semantics unchanged (build/sign/combine + VM ACCEPT)
 *  - sighash 0x61 rule on signed paths
 *  - verify.ts permissionless verifier (no sigs, one pool output, formula)
 *
 * No network, no real keys, no broadcast: throwaway keys at runtime.
 */

import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { compileFile } from 'cashc';
import {
  binToHex,
  createVirtualMachineBch2026,
  decodeCashAddress,
  decodeTransaction,
  encodeTransaction,
  generateSigningSerializationBch,
  hash160,
  hash256,
  hexToBin,
  secp256k1,
  type Output,
  type TransactionCommon,
} from '@bitauth/libauth';
import {
  ARTIFACT33_PATH,
  ARTIFACT32_PATH,
  CONTRACT33_SOURCE,
  CONTRACT32_SOURCE,
  addressInfo32,
  addressInfo33,
  instantiatePool33,
  offlineProvider,
  p2sh32Lock,
  type PoolParams,
} from '../src/lib/pool.js';
import {
  GEN5_CONTRACT_TYPE,
  GEN6_CONTRACT_TYPE,
  gen6FeeBound,
  isGen6Config,
  makeLoopConfig,
  maxFeeSats,
  p2pkhAddress,
  poolUtxos,
  type LoopConfig,
  type LoopUtxo,
} from '../src/loop/config.js';
import { aggregateScores, type Attestation } from '../src/loop/aggregate.js';
import { buildPermissionlessCarryOver, buildSettlement } from '../src/loop/build.js';
import { buildConsolidation } from '../src/loop/consolidate.js';
import {
  CARRY_OVER_SELECTION,
  SIGHASH_ALL_UTXOS_FORKID,
  SETTLE_SELECTION,
  combineConsolidation,
  combineSettlement,
  composeConsolidationTx,
  composePermissionlessConsolidationTx,
  composeSettlementTx,
  decodeSettlementTx,
  encodeUnlockScript,
  evaluateConsolidationVm,
  evaluateSettlementVm,
  exactTxSizeBytes,
  placeholderUnlockScript,
  signConsolidationForRoleAllInputs,
  signSettlementForRoleAllInputs,
  validateConsolidationTx,
  validatePermissionlessConsolidationTx,
  validateSettlementTx,
  type SpendSelection,
} from '../src/loop/tx.js';
import { verifyPermissionlessCarryOverTx } from '../src/loop/verify.js';

// ---------------------------------------------------------------------------
// fixtures (throwaway keys only)
// ---------------------------------------------------------------------------

const TREASURY_HASH160 = '22c8565e056cccf3f859aeda15484d7b2604a5fa';
const WINDOW_START = 982_900n;
const WINDOW = 250n;
const WINDOW_OPEN = WINDOW_START + WINDOW;
const EMPTY = new Uint8Array(0);

function randomKey(): Uint8Array {
  return randomBytes(32);
}

function publicKey(privateKey: Uint8Array): Uint8Array {
  const pubkey = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof pubkey === 'string') throw new Error(pubkey);
  return pubkey;
}

function makeUtxo(index: number, valueSatoshis: bigint, vout = 0): LoopUtxo {
  return {
    txid: index.toString(16).padStart(64, '0'),
    vout,
    valueSatoshis,
  };
}

function manyUtxos(count: number, valueSatoshis = 10_000n): LoopUtxo[] {
  return Array.from({ length: count }, (_, index) => makeUtxo(index + 1, valueSatoshis));
}

function target(role: 'op1' | 'op2' | 'treasury', hash: Uint8Array) {
  const hash160Hex = binToHex(hash);
  return { role, hash160Hex, cashAddress: p2pkhAddress(hash160Hex) };
}

interface Gen6Fixture {
  config: LoopConfig;
  keys: [Uint8Array, Uint8Array, Uint8Array];
  params: PoolParams;
}

function gen6Fixture(utxos: readonly LoopUtxo[]): Gen6Fixture {
  const keys: [Uint8Array, Uint8Array, Uint8Array] = [randomKey(), randomKey(), randomKey()];
  const pubkeys = keys.map(publicKey) as [Uint8Array, Uint8Array, Uint8Array];
  const treasury = hexToBin(TREASURY_HASH160);
  // NOTE: no feeCeiling — M12Pool33 has no such constructor arg.
  const params: PoolParams = {
    op1: pubkeys[0],
    op2: pubkeys[1],
    op3: pubkeys[2],
    treasury,
    windowStart: WINDOW_START,
    window: WINDOW,
  };
  const config = makeLoopConfig({
    label: 'test-m12pool33',
    contractType: GEN6_CONTRACT_TYPE,
    params,
    utxo: utxos[0]!,
    utxos,
    payout: {
      sam: target('op1', hash160(pubkeys[0])),
      devops: target('op2', hash160(pubkeys[1])),
      treasury: target('treasury', treasury),
    },
  });
  return { config, keys, params };
}

function twoOpScores(): Attestation[] {
  return [
    { from: 'op2', to: 'op1', score: 100 },
    { from: 'op1', to: 'op2', score: 100 },
  ];
}

function poolSourceOutputs(config: LoopConfig, tx: TransactionCommon) {
  const pool = poolUtxos(config);
  return tx.inputs.map((input) => {
    const txid = binToHex(input.outpointTransactionHash);
    const matched = pool.find(
      (utxo) => utxo.txid === txid && utxo.vout === input.outpointIndex,
    );
    if (!matched) throw new Error(`input ${txid}:${input.outpointIndex} is not a pool UTXO`);
    return {
      lockingBytecode: hexToBin(config.lockingBytecodeHex),
      valueSatoshis: matched.valueSatoshis,
    };
  });
}

function vmEvaluate(
  tx: TransactionCommon,
  sourceOutputs: readonly (Output | { lockingBytecode: Uint8Array; valueSatoshis: bigint })[],
): string | undefined {
  const vm = createVirtualMachineBch2026(false);
  for (let inputIndex = 0; inputIndex < tx.inputs.length; inputIndex += 1) {
    const state = vm.evaluate({
      transaction: tx,
      sourceOutputs,
      inputIndex,
    } as never);
    const error = (state as { error?: string }).error;
    if (error) return `input ${inputIndex}: ${error}`;
  }
  return undefined;
}

/** Sign every input with op1+op2 using an arbitrary sighash type byte. */
function signWithSighashType(
  config: LoopConfig,
  tx: TransactionCommon,
  keys: readonly [Uint8Array, Uint8Array, Uint8Array],
  selection: SpendSelection,
  sighashType: number,
): TransactionCommon {
  const sourceOutputs = poolSourceOutputs(config, tx);
  return {
    ...tx,
    inputs: tx.inputs.map((input, inputIndex) => {
      const preimage = generateSigningSerializationBch(
        { inputIndex, sourceOutputs, transaction: tx },
        {
          coveredBytecode: hexToBin(config.redeemScriptHex),
          signingSerializationType: Uint8Array.from([sighashType]),
        },
      );
      const sighash = hash256(preimage);
      const sigFor = (key: Uint8Array): Uint8Array => {
        const sig = secp256k1.signMessageHashSchnorr(key, sighash);
        if (typeof sig === 'string') throw new Error(sig);
        return Uint8Array.from([...sig, sighashType]);
      };
      return {
        ...input,
        unlockingBytecode: encodeUnlockScript(
          config.redeemScriptHex,
          [sigFor(keys[0]), sigFor(keys[1]), EMPTY],
          selection,
        ),
      };
    }),
  };
}

function reencode(tx: TransactionCommon): string {
  return binToHex(encodeTransaction(tx));
}

function decodeTx(hex: string): TransactionCommon {
  const decoded = decodeTransaction(hexToBin(hex));
  if (typeof decoded === 'string') throw new Error(decoded);
  return decoded;
}

// ---------------------------------------------------------------------------
// 1. artifact, ABI, address derivation, opt-in
// ---------------------------------------------------------------------------

describe('M12Pool33 — artifact, ABI, P2SH32 address derivation', () => {
  it('compiles with a 6-arg constructor (no feeCeiling) and the same spend ABI', () => {
    const fresh = compileFile(fileURLToPath(CONTRACT33_SOURCE));
    const gen5 = compileFile(fileURLToPath(CONTRACT32_SOURCE));
    expect(fresh.contractName).toBe('M12Pool33');
    expect(fresh.constructorInputs.map((input) => input.name)).toEqual([
      'op1',
      'op2',
      'op3',
      'treasury',
      'windowStart',
      'window',
    ]);
    expect(fresh.constructorInputs.map((input) => input.type)).toEqual([
      'pubkey',
      'pubkey',
      'pubkey',
      'bytes20',
      'int',
      'int',
    ]);
    // No feeCeiling constructor arg.
    expect(fresh.constructorInputs.some((input) => input.name === 'feeCeiling')).toBe(false);
    // Same spend ABI as Gen-5: spend(sig,sig,sig,bool,bool,bool,bool).
    expect(fresh.abi).toEqual(gen5.abi);
    expect(fresh.abi[0]!.name).toBe('spend');

    // No OP_CODESEPARATOR anywhere in the compiled script, so `own` is always
    // derived from the FULL redeem script (fail-closed if one were added).
    expect(/\bOP_CODESEPARATOR\b/.test(fresh.bytecode)).toBe(false);
    expect(/\bOP_CODESEPARATOR\b/.test(gen5.bytecode)).toBe(false);
  });

  it('committed M12Pool33 artifact on disk is up to date with its source', () => {
    const onDisk = JSON.parse(readFileSync(fileURLToPath(ARTIFACT33_PATH), 'utf8')) as {
      contractName: string;
      bytecode: string;
      abi: unknown;
      constructorInputs: unknown;
    };
    const fresh = compileFile(fileURLToPath(CONTRACT33_SOURCE));
    expect(onDisk.contractName).toBe('M12Pool33');
    expect(onDisk.bytecode).toBe(fresh.bytecode);
    expect(onDisk.abi).toEqual(fresh.abi);
    expect(onDisk.constructorInputs).toEqual(fresh.constructorInputs);
  });

  it('derives a mainnet P2SH32 address (hash256, 32-byte payload) and never P2SH20', () => {
    const fx = gen6Fixture(manyUtxos(2));
    const artifact = compileFile(fileURLToPath(CONTRACT33_SOURCE));
    const info = addressInfo33(artifact, fx.params, offlineProvider());
    const redeem = hexToBin(info.redeemScriptHex);

    expect(info.contractType).toBe('p2sh32-gen6');
    expect(info.scriptHash).toHaveLength(64);
    expect(info.scriptHash).toBe(binToHex(hash256(redeem)));
    expect(info.scriptHash).not.toBe(binToHex(hash160(redeem)));
    expect(info.lockingBytecodeHex).toBe(`aa20${info.scriptHash}87`);
    expect(binToHex(p2sh32Lock(redeem))).toBe(info.lockingBytecodeHex);

    const decoded = decodeCashAddress(info.mainnet);
    if (typeof decoded === 'string') throw new Error(decoded);
    expect(decoded.prefix).toBe('bitcoincash');
    expect(decoded.type).toBe('p2sh');
    expect(decoded.payload).toHaveLength(32);
    expect(binToHex(decoded.payload)).toBe(info.scriptHash);

    // Cross-check against CashScript's own P2SH32 instance locking bytecode.
    const instance = instantiatePool33(artifact, fx.params, offlineProvider());
    expect(instance.contractType).toBe('p2sh32');
    expect(instance.lockingBytecode).toBe(info.lockingBytecodeHex);

    // Same params on Gen-5 M12Pool32 (with feeCeiling) give a DIFFERENT
    // P2SH32 address: the new generation is a new contract/address.
    const gen5Info = addressInfo32(
      compileFile(fileURLToPath(CONTRACT32_SOURCE)),
      { ...fx.params, feeCeiling: 10_000n },
      offlineProvider(),
    );
    expect(gen5Info.contractType).toBe('p2sh32');
    expect(gen5Info.scriptHash).not.toBe(info.scriptHash);
    expect(gen5Info.mainnet).not.toBe(info.mainnet);
    expect(info.redeemScriptHex).not.toBe(gen5Info.redeemScriptHex);
  });

  it('makeLoopConfig opts in explicitly via GEN6_CONTRACT_TYPE and matches the template address', () => {
    expect(GEN5_CONTRACT_TYPE).toBe('p2sh32');
    expect(GEN6_CONTRACT_TYPE).toBe('p2sh32-gen6');
    const fx = gen6Fixture(manyUtxos(3));
    expect(fx.config.contractType).toBe(GEN6_CONTRACT_TYPE);
    expect(isGen6Config(fx.config)).toBe(true);
    expect(fx.config.scriptHash).toHaveLength(64);
    expect(fx.config.lockingBytecodeHex).toBe(`aa20${fx.config.scriptHash}87`);
    expect(fx.config.lockingBytecodeHex).toHaveLength(70);
    expect(fx.config.params.feeCeiling).toBeUndefined();
    // Reported snapshot = formula bound for the configured input set.
    expect(fx.config.feeCeilingSats).toBe(gen6FeeBound(3));
    expect(maxFeeSats(fx.config, 8)).toBe(600n * 8n + 2000n);

    // Default contractType stays legacy P2SH20 (Gen-5 lesson: opt in or you
    // silently get the wrong address type).
    const targetFn = (role: 'op1' | 'op2' | 'treasury', hash: Uint8Array) => ({
      role,
      hash160Hex: binToHex(hash),
      cashAddress: p2pkhAddress(binToHex(hash)),
    });
    const legacy = makeLoopConfig({
      label: 'legacy-default',
      params: { ...fx.params, feeCeiling: 10_000n },
      utxo: poolUtxos(fx.config)[0]!,
      utxos: poolUtxos(fx.config),
      payout: {
        sam: targetFn('op1', hash160(fx.params.op1)),
        devops: targetFn('op2', hash160(fx.params.op2)),
        treasury: targetFn('treasury', fx.params.treasury),
      },
    });
    expect(legacy.contractType).toBe('p2sh20');
    expect(legacy.scriptHash).toHaveLength(40);

    // Template-derived address matches the documented template record.
    const template = JSON.parse(
      readFileSync(
        fileURLToPath(new URL('../docs/loop/m12pool33-pool.TEMPLATE.json', import.meta.url)),
        'utf8',
      ),
    ) as {
      params: Record<string, string>;
      expectedPoolAddress: string;
      expectedScriptHash: string;
    };
    const raw = template.params;
    const treasury = hexToBin(raw.treasury!);
    const templateConfig = makeLoopConfig({
      label: 'm12pool33-template-check',
      contractType: GEN6_CONTRACT_TYPE,
      params: {
        op1: hexToBin(raw.op1!),
        op2: hexToBin(raw.op2!),
        op3: hexToBin(raw.op3!),
        treasury,
        windowStart: BigInt(raw.windowStart!),
        window: BigInt(raw.window!),
      },
      utxo: { txid: '11'.repeat(32), vout: 0, valueSatoshis: 1_000n },
      payout: {
        sam: targetFn('op1', hash160(hexToBin(raw.op1!))),
        devops: targetFn('op2', hash160(hexToBin(raw.op2!))),
        treasury: targetFn('treasury', treasury),
      },
    });
    expect(templateConfig.poolAddress).toBe(template.expectedPoolAddress);
    expect(templateConfig.scriptHash).toBe(template.expectedScriptHash);
    const templateDecoded = decodeCashAddress(templateConfig.poolAddress);
    if (typeof templateDecoded === 'string') throw new Error(templateDecoded);
    expect(templateDecoded.payload).toHaveLength(32);
  });
});

// ---------------------------------------------------------------------------
// 2. permissionless carry-over happy path (2, 8, 100 inputs)
// ---------------------------------------------------------------------------

describe('M12Pool33 — permissionless carry-over happy path', () => {
  for (const count of [2, 8, 100]) {
    it(`merges ${count} pool UTXOs into ONE pool output with exact conservation`, () => {
      const utxos = manyUtxos(count, 10_000n);
      const fx = gen6Fixture(utxos);
      const built = buildPermissionlessCarryOver(fx.config);

      expect(built.permissionless).toBe(true);
      expect(built.inputCount).toBe(count);
      expect(built.selection).toEqual(CARRY_OVER_SELECTION);
      const sumIn = BigInt(count) * 10_000n;
      expect(built.sumInSats).toBe(sumIn);
      // Fee = exact serialized size at 1 sat/B (the tx is final: no sigs).
      expect(built.feeSats).toBe(BigInt(built.estimatedFinalSizeBytes));
      expect(BigInt(built.estimatedFinalSizeBytes)).toBe(BigInt(exactTxSizeBytes(built.unsignedTxHex)));
      expect(built.feeSats).toBeLessThanOrEqual(gen6FeeBound(count));
      expect(built.feeBoundSats).toBe(gen6FeeBound(count));
      // Exact conservation: sumOut + fee == sumIn.
      expect(built.sumOutSats).toBe(sumIn - built.feeSats);
      expect(built.sumOutSats + built.feeSats).toBe(sumIn);

      const tx = decodeTx(built.unsignedTxHex);
      expect(tx.inputs).toHaveLength(count);
      expect(tx.outputs).toHaveLength(1);
      expect(tx.locktime).toBe(Number(WINDOW_OPEN));
      expect(tx.inputs.every((input) => input.sequenceNumber === 0xfffffffe)).toBe(true);
      // ONE output back to the SAME pool locking bytecode.
      expect(binToHex(tx.outputs[0]!.lockingBytecode)).toBe(fx.config.lockingBytecodeHex);
      expect(tx.outputs[0]!.valueSatoshis).toBe(built.sumOutSats);
      // Every input carries NO signatures: exact empty-sig carryOver unlock.
      const expectedUnlock = placeholderUnlockScript(fx.config, CARRY_OVER_SELECTION);
      for (const input of tx.inputs) {
        expect(binToHex(input.unlockingBytecode)).toBe(binToHex(expectedUnlock));
      }
      // Standardness sanity for the 100-input case (< 100 kB).
      expect(built.estimatedFinalSizeBytes).toBeLessThan(100_000);

      // Offline validators + verifier + direct BCH 2026 VM evaluation.
      const validation = validatePermissionlessConsolidationTx(
        built.unsignedTxHex,
        fx.config,
        built.feeSats,
      );
      expect(validation.permissionless).toBe(true);
      expect(validation.feeBoundSats).toBe(gen6FeeBound(count));
      expect(validation.outputs).toHaveLength(1);
      expect(validation.outputs[0]!.address).toBe(fx.config.poolAddress);
      // Settle validator is NOT relaxed for the permissionless carry-over.
      expect(() => validateSettlementTx(built.unsignedTxHex, fx.config)).toThrow();
      // The unsigned tx IS final: evaluate the REAL contract directly (no twin).
      expect(evaluateConsolidationVm(tx, fx.config)).toBeUndefined();
      const verified = verifyPermissionlessCarryOverTx(
        built.unsignedTxHex,
        fx.config,
        built.feeSats,
      );
      expect(verified.vmVerdict).toBe('ACCEPT');
      expect(verified.inputCount).toBe(count);
      expect(verified.feeBoundSats).toBe(gen6FeeBound(count));
      expect(verified.poolAddress).toBe(fx.config.poolAddress);
    });
  }

  it('composePermissionlessConsolidationTx rejects non-Gen-6 configs', () => {
    const fx = gen6Fixture(manyUtxos(2));
    const gen5 = makeLoopConfig({
      label: 'gen5-consolidation',
      contractType: GEN5_CONTRACT_TYPE,
      params: { ...fx.params, feeCeiling: 10_000n },
      utxo: poolUtxos(fx.config)[0]!,
      utxos: poolUtxos(fx.config),
      payout: fx.config.payout,
    });
    expect(() => composePermissionlessConsolidationTx(gen5, 1_000n)).toThrow(/M12Pool33|Gen-6/);
    expect(() => buildPermissionlessCarryOver(gen5)).toThrow(/M12Pool33|Gen-6/);
  });
});

// ---------------------------------------------------------------------------
// 3. formula boundary: fee == 600n + 2000 passes, +1 fails (both paths)
// ---------------------------------------------------------------------------

describe('M12Pool33 — fee formula boundary (600 * nInputs + 2000)', () => {
  it('permissionless carry-over: fee == 3200 passes (2 inputs), 3201 fails', () => {
    const fx = gen6Fixture(manyUtxos(2, 10_000n));
    const sumIn = 20_000n;
    const bound = 600n * 2n + 2000n;
    expect(bound).toBe(3_200n);

    const atBound = composePermissionlessConsolidationTx(fx.config, bound);
    expect(
      validatePermissionlessConsolidationTx(atBound, fx.config, bound).feeSats,
    ).toBe(bound);
    const atBoundTx = decodeTx(atBound);
    expect(binToHex(atBoundTx.outputs[0]!.lockingBytecode)).toBe(fx.config.lockingBytecodeHex);
    expect(atBoundTx.outputs[0]!.valueSatoshis).toBe(sumIn - bound);
    expect(evaluateConsolidationVm(atBoundTx, fx.config)).toBeUndefined();
    expect(verifyPermissionlessCarryOverTx(atBound, fx.config).feeSats).toBe(bound);

    const overBound = composePermissionlessConsolidationTx(fx.config, bound + 1n);
    expect(() => validatePermissionlessConsolidationTx(overBound, fx.config)).toThrow(
      /fee bound 3200/,
    );
    expect(evaluateConsolidationVm(decodeTx(overBound), fx.config)).toBeDefined();
    expect(() => verifyPermissionlessCarryOverTx(overBound, fx.config)).toThrow(/fee bound/);
    // Builder refuses too (explicit fee).
    expect(() => buildPermissionlessCarryOver(fx.config, { feeSats: bound + 1n })).toThrow(
      /fee bound 3200/,
    );
  });

  it('settle path: fee == 3200 passes (2 inputs), 3201 fails', () => {
    const utxos = manyUtxos(2, 50_000n);
    const fx = gen6Fixture(utxos);
    const sumIn = 100_000n;
    const bound = 600n * 2n + 2000n;

    const planAtBound = aggregateScores({
      attestations: twoOpScores(),
      epoch: 'gen6-fee-boundary',
      poolValueSats: sumIn,
      feeBudgetSats: bound,
      treasuryShareBps: 2000,
    });
    expect(planAtBound.feeSats).toBe(bound);
    const built = buildSettlement(fx.config, planAtBound);
    expect(built.validation.feeSats).toBe(bound);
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
    const combined = combineSettlement(fx.config, built.unsignedTxHex, sig1, sig2, planAtBound);
    expect(combined.validation.feeSats).toBe(bound);
    expect(evaluateSettlementVm(decodeTx(combined.txHex), fx.config)).toBeUndefined();

    // Builder refuses plan at bound + 1.
    const planOver = aggregateScores({
      attestations: twoOpScores(),
      epoch: 'gen6-fee-boundary-over',
      poolValueSats: sumIn,
      feeBudgetSats: bound + 1n,
      treasuryShareBps: 2000,
    });
    expect(() => buildSettlement(fx.config, planOver)).toThrow(/fee bound 3200/);

    // VM-level boundary: a hand-composed whitelisted-output settle at +1 fails
    // the in-script formula require, at bound it passes.
    const makeSettle = (fee: bigint): TransactionCommon => {
      const txHex = composeSettlementTx(
        fx.config,
        planAtBound,
        {
          outputs: [
            {
              lockingBytecode: hexToBin(`76a914${fx.config.payout.sam.hash160Hex}88ac`),
              valueSatoshis: sumIn - fee - 1_000n,
            },
            {
              lockingBytecode: hexToBin(`76a914${fx.config.payout.treasury.hash160Hex}88ac`),
              valueSatoshis: 1_000n,
            },
          ],
        },
      );
      const tx = decodeTx(txHex);
      return signWithSighashType(fx.config, tx, fx.keys, SETTLE_SELECTION, 0x61);
    };
    expect(evaluateSettlementVm(makeSettle(bound), fx.config)).toBeUndefined();
    expect(evaluateSettlementVm(makeSettle(bound + 1n), fx.config)).toBeDefined();
  });

  it('settle path rejects a fee that Gen-5 would have allowed but the formula forbids on 1 input', () => {
    // 1 input: formula bound = 2600, Gen-5 fixed ceiling was 10 000.
    const fx = gen6Fixture(manyUtxos(1, 50_000n));
    const plan = aggregateScores({
      attestations: twoOpScores(),
      epoch: 'gen6-one-input-settle',
      poolValueSats: 50_000n,
      feeBudgetSats: 2_601n,
      treasuryShareBps: 2000,
    });
    expect(() => buildSettlement(fx.config, plan)).toThrow(/fee bound 2600/);
  });
});

// ---------------------------------------------------------------------------
// 4. nInputs gate: 1-input permissionless rejected, signed 1-input passes
// ---------------------------------------------------------------------------

describe('M12Pool33 — nInputs >= 2 gate and signed single-input carry-over', () => {
  it('REJECTS a 1-input permissionless carry-over (client validator + VM)', () => {
    const fx = gen6Fixture(manyUtxos(1, 50_000n));
    expect(() => buildPermissionlessCarryOver(fx.config)).toThrow(/>= 2/);
    expect(() => composePermissionlessConsolidationTx(fx.config, 1_000n)).toThrow(/>= 2/);
    expect(() => buildConsolidation(fx.config, { permissionless: true })).toThrow(/>= 2/);

    // Even a hand-composed tx with the signatureless unlock is rejected: the
    // contract routes a 1-input carryOver to the signed path, where empty sigs
    // fail the 2-of-3 threshold.
    const txHex = composeConsolidationTx(fx.config, 1_000n);
    const tx = decodeTx(txHex);
    expect(binToHex(tx.inputs[0]!.unlockingBytecode)).toBe(
      binToHex(placeholderUnlockScript(fx.config, CARRY_OVER_SELECTION)),
    );
    expect(() => validatePermissionlessConsolidationTx(txHex, fx.config)).toThrow(/>= 2/);
    expect(evaluateConsolidationVm(tx, fx.config)).toBeDefined();
    expect(() => verifyPermissionlessCarryOverTx(txHex, fx.config)).toThrow(/>= 2/);
  });

  it('1-input carry-over WITH 2 signatures still passes (Gen-5 capability kept)', () => {
    const fx = gen6Fixture(manyUtxos(1, 50_000n));
    const built = buildConsolidation(fx.config);
    expect(built.permissionless).toBe(false);
    expect(built.inputCount).toBe(1);
    expect(built.feeSats).toBeLessThanOrEqual(maxFeeSats(fx.config, 1));
    expect(maxFeeSats(fx.config, 1)).toBe(2_600n);
    expect(built.sumOutSats).toBe(50_000n - built.feeSats);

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
    const combined = combineConsolidation(fx.config, built.unsignedTxHex, sig1, sig2, built.feeSats);
    const finalTx = decodeTx(combined.txHex);
    expect(finalTx.outputs).toHaveLength(1);
    expect(binToHex(finalTx.outputs[0]!.lockingBytecode)).toBe(fx.config.lockingBytecodeHex);
    expect(evaluateConsolidationVm(finalTx, fx.config)).toBeUndefined();
    // Not permissionless: the strict verifier requires >= 2 inputs AND no sigs.
    expect(() => validatePermissionlessConsolidationTx(combined.txHex, fx.config)).toThrow();
  });
});

// ---------------------------------------------------------------------------
// 5. negatives: outputs, foreign input/output, tokens, CLTV
// ---------------------------------------------------------------------------

describe('M12Pool33 — permissionless carry-over negatives', () => {
  it('rejects outputs > 1 (even if both return to the pool)', () => {
    const fx = gen6Fixture(manyUtxos(2, 10_000n));
    const fee = 1_000n;
    const sumIn = 20_000n;
    const twoOutputs: Output[] = [
      {
        lockingBytecode: hexToBin(fx.config.lockingBytecodeHex),
        valueSatoshis: sumIn - fee - 5_000n,
      },
      {
        lockingBytecode: hexToBin(fx.config.lockingBytecodeHex),
        valueSatoshis: 5_000n,
      },
    ];
    const txHex = composePermissionlessConsolidationTx(fx.config, fee, { outputs: twoOutputs });
    expect(() => validatePermissionlessConsolidationTx(txHex, fx.config, fee)).toThrow(
      /exactly ONE output/,
    );
    expect(evaluateConsolidationVm(decodeTx(txHex), fx.config)).toBeDefined();
  });

  it('rejects a foreign input (validator + VM)', () => {
    const fx = gen6Fixture(manyUtxos(2, 10_000n));
    const fee = 1_000n;
    const base = decodeTx(composePermissionlessConsolidationTx(fx.config, fee));
    const foreignTx: TransactionCommon = {
      ...base,
      inputs: base.inputs.map((input, index) =>
        index === 1
          ? {
              ...input,
              outpointTransactionHash: hexToBin('ff'.repeat(32)),
              outpointIndex: 0,
            }
          : input,
      ),
    };
    expect(() => validatePermissionlessConsolidationTx(reencode(foreignTx), fx.config)).toThrow(
      /not a selected pool UTXO/,
    );
    // Contract-level: every input must be locked by `own`, so a foreign P2PKH
    // input fails the input lock check.
    const outsider = hash160(publicKey(randomKey()));
    const sources = [
      { lockingBytecode: hexToBin(fx.config.lockingBytecodeHex), valueSatoshis: 10_000n },
      { lockingBytecode: hexToBin(`76a914${binToHex(outsider)}88ac`), valueSatoshis: 10_000n },
    ];
    expect(vmEvaluate(foreignTx, sources)).toBeDefined();
  });

  it('rejects a token-bearing input (contract input token rule)', () => {
    const fx = gen6Fixture(manyUtxos(2, 10_000n));
    const tx = decodeTx(composePermissionlessConsolidationTx(fx.config, 1_000n));
    const sources = poolSourceOutputs(fx.config, tx);
    const tokenSource = {
      ...sources[0]!,
      token: { category: hexToBin('22'.repeat(32)), amount: 1n },
    };
    expect(vmEvaluate(tx, [tokenSource, sources[1]!])).toBeDefined();
  });

  it('rejects a token-bearing output (validator + VM)', () => {
    const fx = gen6Fixture(manyUtxos(2, 10_000n));
    const fee = 1_000n;
    const sumIn = 20_000n;
    const tokenOutput: Output = {
      lockingBytecode: hexToBin(fx.config.lockingBytecodeHex),
      valueSatoshis: sumIn - fee,
      token: { category: hexToBin('22'.repeat(32)), amount: 1n },
    };
    const txHex = composePermissionlessConsolidationTx(fx.config, fee, {
      outputs: [tokenOutput],
    });
    expect(() => validatePermissionlessConsolidationTx(txHex, fx.config, fee)).toThrow(/token/);
    expect(evaluateConsolidationVm(decodeTx(txHex), fx.config)).toBeDefined();
  });

  it('rejects an output to a foreign address (validator + VM)', () => {
    const fx = gen6Fixture(manyUtxos(2, 10_000n));
    const fee = 1_000n;
    const sumIn = 20_000n;
    const outsider = binToHex(hash160(publicKey(randomKey())));
    const foreignOutput: Output = {
      lockingBytecode: hexToBin(`76a914${outsider}88ac`),
      valueSatoshis: sumIn - fee,
    };
    const txHex = composePermissionlessConsolidationTx(fx.config, fee, {
      outputs: [foreignOutput],
    });
    expect(() => validatePermissionlessConsolidationTx(txHex, fx.config, fee)).toThrow(
      /not the same pool locking bytecode/,
    );
    expect(evaluateConsolidationVm(decodeTx(txHex), fx.config)).toBeDefined();

    // Whitelisted member address is also foreign on the carry-over path.
    const memberOutput: Output = {
      lockingBytecode: hexToBin(`76a914${fx.config.payout.sam.hash160Hex}88ac`),
      valueSatoshis: sumIn - fee,
    };
    const memberHex = composePermissionlessConsolidationTx(fx.config, fee, {
      outputs: [memberOutput],
    });
    expect(() => validatePermissionlessConsolidationTx(memberHex, fx.config, fee)).toThrow(
      /not the same pool locking bytecode/,
    );
    expect(evaluateConsolidationVm(decodeTx(memberHex), fx.config)).toBeDefined();
  });

  it('enforces the CLTV floor: one block early fails, at window open passes', () => {
    const fx = gen6Fixture(manyUtxos(2, 10_000n));
    const base = decodeTx(composePermissionlessConsolidationTx(fx.config, 1_000n));
    const early: TransactionCommon = { ...base, locktime: Number(WINDOW_OPEN) - 1 };
    expect(vmEvaluate(early, poolSourceOutputs(fx.config, early))).toBeDefined();
    expect(() => validatePermissionlessConsolidationTx(reencode(early), fx.config)).toThrow(
      /locktime/,
    );
    const atOpen: TransactionCommon = { ...base, locktime: Number(WINDOW_OPEN) };
    expect(vmEvaluate(atOpen, poolSourceOutputs(fx.config, atOpen))).toBeUndefined();
    expect(
      validatePermissionlessConsolidationTx(reencode(atOpen), fx.config).feeSats,
    ).toBe(1_000n);
  });
});

// ---------------------------------------------------------------------------
// 6. settle path unchanged (golden semantics) + sighash 0x61 rule
// ---------------------------------------------------------------------------

describe('M12Pool33 — settle path (same semantics as Gen-5)', () => {
  it('builds, signs op1+op2 and passes the BCH 2026 VM with whitelisted outputs', () => {
    const utxos = [makeUtxo(1, 30_000n), makeUtxo(2, 20_000n)];
    const fx = gen6Fixture(utxos);
    const plan = aggregateScores({
      attestations: twoOpScores(),
      epoch: 'm12pool33-settle',
      poolValueSats: 50_000n,
      feeBudgetSats: 1_500n,
      treasuryShareBps: 2000,
    });
    const built = buildSettlement(fx.config, plan);
    expect(built.validation.sumInSats).toBe(50_000n);
    expect(built.validation.feeSats).toBe(1_500n);
    expect(built.validation.outputs.map((output) => output.scriptType)).toEqual([
      'p2pkh',
      'p2pkh',
      'p2pkh',
    ]);
    expect(built.validation.outputs.map((output) => output.valueSats)).toEqual([
      plan.samSats,
      plan.devopsSats,
      plan.treasurySats,
    ]);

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
    const combined = combineSettlement(fx.config, built.unsignedTxHex, sig1, sig2, plan);
    expect(combined.validation.feeSats).toBe(1_500n);
    const finalTx = decodeTx(combined.txHex);
    expect(evaluateSettlementVm(finalTx, fx.config)).toBeUndefined();
  });

  it('enforces the 0x61 sighash rule on signed settles (0x41 signature rejected)', () => {
    const fx = gen6Fixture(manyUtxos(2, 50_000n));
    const plan = aggregateScores({
      attestations: twoOpScores(),
      epoch: 'm12pool33-sighash',
      poolValueSats: 100_000n,
      feeBudgetSats: 2_000n,
      treasuryShareBps: 2000,
    });
    const unsignedHex = composeSettlementTx(fx.config, plan);
    const unsigned = decodeTx(unsignedHex);
    expect(unsigned.inputs).toHaveLength(2);

    // 0x61 (ALL|UTXOS|FORKID) -> VM ACCEPT (also via combineSettlement).
    const good = signWithSighashType(fx.config, unsigned, fx.keys, SETTLE_SELECTION, 0x61);
    expect(evaluateSettlementVm(good, fx.config)).toBeUndefined();
    const sig1 = signSettlementForRoleAllInputs(
      fx.config,
      unsignedHex,
      fx.keys[0],
      'op1',
    ).map((sig) => binToHex(sig));
    const sig2 = signSettlementForRoleAllInputs(
      fx.config,
      unsignedHex,
      fx.keys[1],
      'op2',
    ).map((sig) => binToHex(sig));
    expect(sig1.every((sig) => sig.endsWith('61'))).toBe(true);
    expect(combineSettlement(fx.config, unsignedHex, sig1, sig2, plan).validation.feeSats).toBe(
      2_000n,
    );

    // 0x41 (ALL|FORKID, no UTXOS) -> checkSig itself can pass, but the contract
    // requireSighashAllUtxos rejects; 0x01 (ALL|FORKID? no: bare ALL) rejected too.
    for (const badType of [0x41, 0x01]) {
      const bad = signWithSighashType(fx.config, unsigned, fx.keys, SETTLE_SELECTION, badType);
      expect(evaluateSettlementVm(bad, fx.config)).toBeDefined();
    }
  });

  it('settle rejects carryOver-style pool outputs (whitelist unchanged)', () => {
    const fx = gen6Fixture([makeUtxo(1, 50_000n)]);
    const plan = aggregateScores({
      attestations: twoOpScores(),
      epoch: 'm12pool33-settle-whitelist',
      poolValueSats: 50_000n,
      feeBudgetSats: 1_000n,
      treasuryShareBps: 2000,
    });
    const txHex = composeSettlementTx(fx.config, plan, {
      outputs: [
        {
          lockingBytecode: hexToBin(fx.config.lockingBytecodeHex),
          valueSatoshis: 49_000n,
        },
      ],
    });
    const tx = decodeTx(txHex);
    const signed = signWithSighashType(fx.config, tx, fx.keys, SETTLE_SELECTION, 0x61);
    expect(evaluateSettlementVm(signed, fx.config)).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// 7. own derivation stability
// ---------------------------------------------------------------------------

describe('M12Pool33 — `own` derivation stability', () => {
  it('has no OP_CODESEPARATOR and commits the full redeem script as P2SH32', () => {
    const fx = gen6Fixture(manyUtxos(2, 10_000n));
    const artifact = compileFile(fileURLToPath(CONTRACT33_SOURCE));
    expect(/\bOP_CODESEPARATOR\b/.test(artifact.bytecode)).toBe(false);
    // The config lock equals OP_HASH256 <hash256(redeemScript)> OP_EQUAL.
    const redeem = hexToBin(fx.config.redeemScriptHex);
    expect(fx.config.lockingBytecodeHex).toBe(
      `aa20${binToHex(hash256(redeem))}87`,
    );
    // A real spend only succeeds if the in-script `own` (derived from
    // this.activeBytecode) matches the locking bytecode we derived, which
    // would fail closed if a codeseparator truncated activeBytecode.
    const txHex = composePermissionlessConsolidationTx(fx.config, 1_000n);
    expect(evaluateConsolidationVm(decodeTx(txHex), fx.config)).toBeUndefined();
  });
});
