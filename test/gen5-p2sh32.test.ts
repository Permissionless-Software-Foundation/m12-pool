/**
 * Gen-5 P2SH32 pool variant tests — all offline.
 *
 * The pin-service pool-registry adapter refuses any announced pool address
 * that is not a mainnet P2SH32 cashaddr (`pool.type !== 1 ||
 * pool.addressType !== 'P2SH32'`), so Gen-5 needs a P2SH32 covenant variant:
 * `src/contracts/M12Pool32.cash`. It has identical spend-path semantics to
 * `M12Pool.cash` (Gen-0..4, P2SH20); the ONLY difference is the self-reference
 * `new LockingBytecodeP2SH32(hash256(this.activeBytecode))`.
 *
 * Covers:
 *  - P2SH32 hashing (hash256, NOT hash160) and address/locking-bytecode form
 *  - committed artifact up to date with source; P2SH20 variant untouched
 *  - makeLoopConfig(contractType 'p2sh32') derivation + cross-checks
 *  - covenant VM ACCEPT on a real 4-input gather spend (1 principal + 3 fees)
 *    with 80/20 split, signed by op1+op2 and combined
 *  - carryOver consolidation to the P2SH32 pool address
 *  - VM rejections (unauthorised output, fee ceiling, CLTV before window)
 *  - PSP1 announcement carrying the derived P2SH32 address; P2SH20 rejected
 *
 * No network, no real keys, no broadcast: throwaway keys are generated at
 * runtime.
 */

import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { compileFile } from 'cashc';
import {
  binToHex,
  decodeCashAddress,
  decodeTransaction,
  encodeTransaction,
  hash160,
  hash256,
  hexToBin,
  secp256k1,
  type TransactionCommon,
} from '@bitauth/libauth';
import {
  ARTIFACT32_PATH,
  CONTRACT32_SOURCE,
  CONTRACT_SOURCE,
  addressInfo,
  addressInfo32,
  instantiatePool32,
  offlineProvider,
  p2sh32Lock,
  type PoolParams,
} from '../src/lib/pool.js';
import {
  GEN0_LOOP,
  GEN5_CONTRACT_TYPE,
  loadArtifact32,
  makeLoopConfig,
  p2pkhAddress,
  poolUtxos,
  type LoopConfig,
  type LoopUtxo,
} from '../src/loop/config.js';
import { aggregateScores, type Attestation } from '../src/loop/aggregate.js';
import { buildSettlement } from '../src/loop/build.js';
import {
  combineSettlement,
  composeSettlementTx,
  decodeSettlementTx,
  encodeUnlockScript,
  evaluateSettlementVm,
  settlementSighash,
  signSettlementForRoleAllInputs,
  summarizeLockingBytecode,
  validateSettlementTx,
  SIGHASH_ALL_UTXOS_FORKID,
  SETTLE_SELECTION,
  type SpendSelection,
} from '../src/loop/tx.js';
import { buildPoolFundingTx, poolLockingBytecodeFromAddress } from '../src/loop/fund.js';
import {
  validatePoolAddressMainnetP2sh32,
  validatePsp1Record,
  type DecodedAnnouncement,
} from '../src/loop/psp1.js';
import {
  announcementFromTxHex,
  buildAnnouncementPlan,
  controllerTargetFromPublicKey,
  signAnnouncementPlan,
} from '../src/loop/psp1-tx.js';

// ---------------------------------------------------------------------------
// fixtures (throwaway keys only)
// ---------------------------------------------------------------------------

const TREASURY_HASH160 = '22c8565e056cccf3f859aeda15484d7b2604a5fa';
const WINDOW_START = 982_900n;
const WINDOW = 250n;
const WINDOW_OPEN = WINDOW_START + WINDOW;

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

interface P2sh32Fixture {
  config: LoopConfig;
  keys: [Uint8Array, Uint8Array, Uint8Array];
  params: PoolParams;
}

/**
 * Gen-5 fixture: 1 principal UTXO + 3 small pin-fee UTXOs at the same P2SH32
 * pool address, exactly the direct-to-contract shape.
 */
function p2sh32Fixture(
  utxos: readonly LoopUtxo[] = [
    makeUtxo('a1', 0, 50_000n), // principal (bootstrap/top-up)
    makeUtxo('b2', 0, 3_000n), // pin fee 1
    makeUtxo('c3', 0, 4_000n), // pin fee 2
    makeUtxo('d4', 1, 5_000n), // pin fee 3
  ],
  options: { feeCeiling?: bigint } = {},
): P2sh32Fixture {
  const keys: [Uint8Array, Uint8Array, Uint8Array] = [randomKey(), randomKey(), randomKey()];
  const pubkeys = keys.map(publicKey) as [Uint8Array, Uint8Array, Uint8Array];
  const treasury = hexToBin(TREASURY_HASH160);
  const params: PoolParams = {
    op1: pubkeys[0],
    op2: pubkeys[1],
    op3: pubkeys[2],
    treasury,
    windowStart: WINDOW_START,
    window: WINDOW,
    feeCeiling: options.feeCeiling ?? 10_000n,
  };
  const target = (role: 'op1' | 'op2' | 'treasury', hash: Uint8Array) => {
    const hash160Hex = binToHex(hash);
    return { role, hash160Hex, cashAddress: p2pkhAddress(hash160Hex) };
  };
  const config = makeLoopConfig({
    label: 'test-gen5-p2sh32-gather',
    params,
    contractType: 'p2sh32',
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

function signArbitraryPoolTx(
  config: LoopConfig,
  tx: TransactionCommon,
  keys: readonly [Uint8Array, Uint8Array, Uint8Array],
  selection: SpendSelection,
): TransactionCommon {
  return {
    ...tx,
    inputs: tx.inputs.map((input, inputIndex) => {
      const sighash = settlementSighash(tx, config, inputIndex);
      const sigs = [keys[0], keys[1], keys[2]].map((key) => {
        const sig = secp256k1.signMessageHashSchnorr(key, sighash);
        if (typeof sig === 'string') throw new Error(sig);
        return Uint8Array.from([...sig, SIGHASH_ALL_UTXOS_FORKID]);
      }) as [Uint8Array, Uint8Array, Uint8Array];
      return {
        ...input,
        unlockingBytecode: encodeUnlockScript(config.redeemScriptHex, sigs, selection),
      };
    }),
  };
}

// ---------------------------------------------------------------------------
// 1. P2SH32 hashing + address derivation
// ---------------------------------------------------------------------------

describe('P2SH32 variant — artifact and address derivation', () => {
  it('compiles M12Pool32 with the same ABI and derives a mainnet P2SH32 address', () => {
    const artifact20 = compileFile(fileURLToPathSafe(CONTRACT_SOURCE));
    const artifact32 = compileFile(fileURLToPathSafe(CONTRACT32_SOURCE));

    expect(artifact32.contractName).toBe('M12Pool32');
    expect(artifact20.contractName).toBe('M12Pool');
    // Identical spend/constructor ABI: only the self-reference derivation differs.
    expect(artifact32.abi).toEqual(artifact20.abi);
    expect(artifact32.constructorInputs).toEqual(artifact20.constructorInputs);

    const fx = p2sh32Fixture();
    const info32 = addressInfo32(artifact32, fx.params, offlineProvider());

    expect(info32.contractType).toBe('p2sh32');
    // P2SH32 script hash is hash256 (double SHA-256) of the redeem script.
    const redeem = hexToBin(info32.redeemScriptHex);
    expect(info32.scriptHash).toHaveLength(64);
    expect(info32.scriptHash).toBe(binToHex(hash256(redeem)));
    expect(info32.scriptHash).not.toBe(binToHex(hash160(redeem)));
    // Locking bytecode is OP_HASH256 <32-byte hash> OP_EQUAL.
    expect(info32.lockingBytecodeHex).toBe(`aa20${info32.scriptHash}87`);
    expect(binToHex(p2sh32Lock(redeem))).toBe(info32.lockingBytecodeHex);

    // Mainnet cashaddr: type P2SH with a 32-byte payload (version byte p2sh32).
    expect(info32.mainnet).toMatch(/^bitcoincash:p[a-z0-9]+$/);
    const decoded = decodeCashAddress(info32.mainnet);
    if (typeof decoded === 'string') throw new Error(decoded);
    expect(decoded.prefix).toBe('bitcoincash');
    expect(decoded.type).toBe('p2sh');
    expect(decoded.payload).toHaveLength(32);
    expect(binToHex(decoded.payload)).toBe(info32.scriptHash);

    // Cross-check against CashScript's own P2SH32 instance locking bytecode.
    const instance = instantiatePool32(artifact32, fx.params, offlineProvider());
    expect(instance.lockingBytecode).toBe(info32.lockingBytecodeHex);
    expect(instance.contractType).toBe('p2sh32');

    // The P2SH20 (Gen-0..4) derivation is unchanged and produces a different
    // address/scriptHash for the same params.
    const info20 = addressInfo(artifact20, fx.params, offlineProvider());
    expect(info20.contractType).toBe('p2sh20');
    expect(info20.scriptHash).toHaveLength(40);
    expect(info20.lockingBytecodeHex).toBe(`a914${info20.scriptHash}87`);
    expect(info20.scriptHash).not.toBe(info32.scriptHash);
    expect(info20.mainnet).not.toBe(info32.mainnet);
    expect(info20.redeemScriptHex).not.toBe(info32.redeemScriptHex);
    // Same length redeem script; only the self-reference opcodes differ
    // (OP_HASH160/push20/OP_HASH160 -> OP_HASH256/push32/OP_HASH256).
    expect(info32.redeemScriptHex.length).toBe(info20.redeemScriptHex.length);
    const b20 = hexToBin(info20.redeemScriptHex);
    const b32 = hexToBin(info32.redeemScriptHex);
    const differingBytes = b20.filter((byte, index) => byte !== b32[index]).length;
    expect(differingBytes).toBe(3);
    // eslint-disable-next-line no-console
    console.log(
      `[p2sh32] pool address ${info32.mainnet} (scriptHash ${info32.scriptHash}, redeem ${info32.redeemScriptHex.length / 2} B)`,
    );
  });

  it('committed M12Pool32 artifact on disk is up to date with its source', () => {
    const onDisk = JSON.parse(
      readFileSyncSafe(fileURLToPathSafe(ARTIFACT32_PATH)),
    ) as {
      contractName: string;
      bytecode: string;
      abi: unknown;
      constructorInputs: unknown;
    };
    const fresh = compileFile(fileURLToPathSafe(CONTRACT32_SOURCE));
    expect(onDisk.contractName).toBe(fresh.contractName);
    expect(onDisk.bytecode).toBe(fresh.bytecode);
    expect(onDisk.abi).toEqual(fresh.abi);
    expect(onDisk.constructorInputs).toEqual(fresh.constructorInputs);
    expect(loadArtifact32().contractName).toBe('M12Pool32');
  });

  it('makeLoopConfig(contractType p2sh32) derives, cross-checks and defaults to p2sh20', () => {
    expect(GEN5_CONTRACT_TYPE).toBe('p2sh32');
    const fx = p2sh32Fixture();
    expect(fx.config.contractType).toBe('p2sh32');
    const info32 = addressInfo32(loadArtifact32(), fx.params, offlineProvider());
    expect(fx.config.scriptHash).toBe(info32.scriptHash);
    expect(fx.config.scriptHash).toHaveLength(64);
    expect(fx.config.poolAddress).toBe(info32.mainnet);
    expect(fx.config.lockingBytecodeHex).toBe(`aa20${info32.scriptHash}87`);

    // Explicit P2SH20 (default) stays the legacy derivation.
    const utxos = poolUtxos(fx.config);
    const target = (role: 'op1' | 'op2' | 'treasury', hash: Uint8Array) => {
      const hash160Hex = binToHex(hash);
      return { role, hash160Hex, cashAddress: p2pkhAddress(hash160Hex) };
    };
    const legacy = makeLoopConfig({
      label: 'legacy-default',
      params: fx.params,
      utxo: utxos[0]!,
      utxos,
      payout: {
        sam: target('op1', hash160(fx.params.op1)),
        devops: target('op2', hash160(fx.params.op2)),
        treasury: target('treasury', fx.params.treasury),
      },
    });
    expect(legacy.contractType).toBe('p2sh20');
    expect(legacy.scriptHash).toHaveLength(40);
    expect(legacy.lockingBytecodeHex).toBe(`a914${legacy.scriptHash}87`);
  });

  it('poolLockingBytecodeFromAddress and summarizeLockingBytecode handle both P2SH forms', () => {
    const fx = p2sh32Fixture();
    const lock32 = poolLockingBytecodeFromAddress(fx.config.poolAddress);
    expect(binToHex(lock32)).toBe(fx.config.lockingBytecodeHex);
    expect(lock32.length).toBe(35);

    // Legacy Gen-0 P2SH20 address still maps to its documented 23-byte lock.
    const lock20 = poolLockingBytecodeFromAddress(GEN0_LOOP.address);
    expect(binToHex(lock20)).toBe(GEN0_LOOP.lockingBytecode);

    // A P2PKH address is rejected.
    expect(() => poolLockingBytecodeFromAddress(p2pkhAddress(TREASURY_HASH160))).toThrow(/P2SH/);

    const summary32 = summarizeLockingBytecode(lock32);
    expect(summary32.scriptType).toBe('p2sh32');
    expect(summary32.hash256Hex).toBe(fx.config.scriptHash);
    expect(summary32.address).toBe(fx.config.poolAddress);

    const summary20 = summarizeLockingBytecode(lock20);
    expect(summary20.scriptType).toBe('p2sh20');
    expect(summary20.hash160Hex).toBe(GEN0_LOOP.scriptHash);
  });
});

// ---------------------------------------------------------------------------
// 2. covenant VM acceptance on P2SH32
// ---------------------------------------------------------------------------

describe('P2SH32 covenant — BCH 2026 VM', () => {
  it('gathers 1 principal + 3 pin-fee UTXOs, signs op1+op2 and passes validateSettlementTx + VM ACCEPT', () => {
    const utxos = [
      makeUtxo('a1', 0, 50_000n), // principal
      makeUtxo('b2', 0, 3_000n), // pin fee 1
      makeUtxo('c3', 0, 4_000n), // pin fee 2
      makeUtxo('d4', 1, 5_000n), // pin fee 3
    ];
    const fx = p2sh32Fixture(utxos);
    const plan = aggregateScores({
      attestations: twoOpScores(),
      epoch: 'gen5-p2sh32-gather',
      poolValueSats: 62_000n,
      feeBudgetSats: 2_500n,
      treasuryShareBps: 2000,
    });
    // 62 000 - 2 500 fee = 59 500 distributable; treasury 20% = 11 900;
    // operators 47 600 / 2 = 23 800 each.
    expect(plan.treasurySats).toBe(11_900n);
    expect(plan.samSats).toBe(23_800n);
    expect(plan.devopsSats).toBe(23_800n);

    const built = buildSettlement(fx.config, plan);
    const unsigned = decodeSettlementTx(built.unsignedTxHex);
    expect(unsigned.inputs).toHaveLength(4);
    expect(built.validation.outputs.map((output) => output.valueSats)).toEqual([
      23_800n,
      23_800n,
      11_900n,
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
    expect(sig1).toHaveLength(4);
    expect(sig2).toHaveLength(4);

    const combined = combineSettlement(fx.config, built.unsignedTxHex, sig1, sig2, plan);
    expect(combined.validation.feeSats).toBe(2_500n);
    expect(combined.validation.sumInSats).toBe(62_000n);
    const finalTx = decodeSettlementTx(combined.txHex);
    expect(finalTx.inputs).toHaveLength(4);
    // Explicit VM verdict: undefined == ACCEPT.
    expect(evaluateSettlementVm(finalTx, fx.config)).toBeUndefined();
    // Every input is locked by the P2SH32 locking bytecode, so the covenant's
    // in-script `own` (hash256 self-reference) matched on every input.
    expect(fx.config.lockingBytecodeHex.startsWith('aa20')).toBe(true);
    expect(fx.config.lockingBytecodeHex.endsWith('87')).toBe(true);
    expect(fx.config.lockingBytecodeHex).toHaveLength(70);
  });

  it('carryOver consolidates back to the P2SH32 pool address and passes the VM', () => {
    const utxos = [makeUtxo('a1', 0, 50_000n), makeUtxo('b2', 0, 3_000n)];
    const fx = p2sh32Fixture(utxos);
    const fee = 1_000n;
    const carryTxHex = composeSettlementTx(
      fx.config,
      // plan is unused when `outputs` is overridden
      aggregateScores({
        attestations: twoOpScores(),
        poolValueSats: 53_000n,
        feeBudgetSats: fee,
        treasuryShareBps: 2000,
      }),
      {
        outputs: [
          {
            lockingBytecode: hexToBin(fx.config.lockingBytecodeHex),
            valueSatoshis: 53_000n - fee,
          },
        ],
      },
    );
    const carryTx = decodeSettlementTx(carryTxHex);
    const signed = signArbitraryPoolTx(fx.config, carryTx, fx.keys, {
      ...SETTLE_SELECTION,
      carryOver: true,
    });
    expect(evaluateSettlementVm(signed, fx.config)).toBeUndefined();
    // The output really is the P2SH32 pool lock (consolidation back to `own`).
    expect(binToHex(signed.outputs[0]!.lockingBytecode)).toBe(fx.config.lockingBytecodeHex);
  });

  it('NEGATIVE: P2SH32 covenant rejects an unauthorised output address', () => {
    const utxos = [makeUtxo('a1', 0, 50_000n)];
    const fx = p2sh32Fixture(utxos);
    const outsider = binToHex(hash160(publicKey(randomKey())));
    const txHex = composeSettlementTx(
      fx.config,
      aggregateScores({
        attestations: twoOpScores(),
        poolValueSats: 50_000n,
        feeBudgetSats: 1_000n,
        treasuryShareBps: 2000,
      }),
      {
        outputs: [
          {
            lockingBytecode: hexToBin(`76a914${outsider}88ac`),
            valueSatoshis: 49_000n,
          },
        ],
      },
    );
    const signed = signArbitraryPoolTx(
      fx.config,
      decodeSettlementTx(txHex),
      fx.keys,
      SETTLE_SELECTION,
    );
    expect(evaluateSettlementVm(signed, fx.config)).toBeDefined();
  });

  it('NEGATIVE: P2SH32 covenant rejects a fee above the ceiling', () => {
    const utxos = [makeUtxo('a1', 0, 50_000n)];
    const fx = p2sh32Fixture(utxos);
    const treasuryHash160 = TREASURY_HASH160;
    const overCeilingFee = 10_001n;
    const txHex = composeSettlementTx(
      fx.config,
      aggregateScores({
        attestations: twoOpScores(),
        poolValueSats: 50_000n,
        feeBudgetSats: 1_000n,
        treasuryShareBps: 2000,
      }),
      {
        outputs: [
          {
            lockingBytecode: hexToBin(`76a914${treasuryHash160}88ac`),
            valueSatoshis: 50_000n - overCeilingFee,
          },
        ],
      },
    );
    const signed = signArbitraryPoolTx(
      fx.config,
      decodeSettlementTx(txHex),
      fx.keys,
      SETTLE_SELECTION,
    );
    expect(evaluateSettlementVm(signed, fx.config)).toBeDefined();
  });

  it('NEGATIVE: P2SH32 covenant rejects a spend before the CLTV window opens', () => {
    const utxos = [makeUtxo('a1', 0, 50_000n)];
    const fx = p2sh32Fixture(utxos);
    const plan = aggregateScores({
      attestations: twoOpScores(),
      poolValueSats: 50_000n,
      feeBudgetSats: 1_000n,
      treasuryShareBps: 2000,
    });
    const txHex = composeSettlementTx(fx.config, plan);
    const tx = decodeSettlementTx(txHex);
    // One block before window open: CLTV must reject.
    const early: TransactionCommon = { ...tx, locktime: Number(WINDOW_OPEN) - 1 };
    const signed = signArbitraryPoolTx(fx.config, early, fx.keys, SETTLE_SELECTION);
    expect(evaluateSettlementVm(signed, fx.config)).toBeDefined();

    // Exactly at the window open the same spend is accepted.
    const atOpen: TransactionCommon = { ...tx, locktime: Number(WINDOW_OPEN) };
    const signedAtOpen = signArbitraryPoolTx(fx.config, atOpen, fx.keys, SETTLE_SELECTION);
    expect(evaluateSettlementVm(signedAtOpen, fx.config)).toBeUndefined();
  });

  it('NEGATIVE: builder enforces the fee ceiling on a P2SH32 gather', () => {
    const utxos = [makeUtxo('a1', 0, 50_000n), makeUtxo('b2', 0, 3_000n)];
    const fx = p2sh32Fixture(utxos);
    const plan = aggregateScores({
      attestations: twoOpScores(),
      poolValueSats: 53_000n,
      feeBudgetSats: 10_001n,
      treasuryShareBps: 2000,
    });
    expect(() => buildSettlement(fx.config, plan)).toThrow(/fee ceiling/);
  });
});

// ---------------------------------------------------------------------------
// 3. PSP1 announcement + registry compatibility
// ---------------------------------------------------------------------------

describe('P2SH32 pool + PSP1 announcement (offline)', () => {
  it('announces the derived P2SH32 address and round-trips a signed genesis PSP1', () => {
    const fx = p2sh32Fixture();
    const validated = validatePoolAddressMainnetP2sh32(fx.config.poolAddress);
    expect(validated.poolCashAddr).toBe(fx.config.poolAddress);
    expect(validated.payloadHex).toBe(fx.config.scriptHash);
    expect(validated.lockingBytecodeHex).toBe(fx.config.lockingBytecodeHex);

    const controllerKey = randomKey();
    const controller = controllerTargetFromPublicKey(publicKey(controllerKey));
    const plan = buildAnnouncementPlan({
      poolCashAddr: fx.config.poolAddress,
      validFromHeight: Number(WINDOW_START),
      satsPerMb: 2000,
      prevRegistryTxid: '0'.repeat(64),
      controller,
      utxos: [{ txid: '11'.repeat(32), vout: 0, valueSatoshis: 10_000n }],
      feeSats: 600n,
    });
    const signed = signAnnouncementPlan(plan, controllerKey);
    expect(signed.localVmValidated).toBe(true);

    const decoded = announcementFromTxHex(signed.txHex) as DecodedAnnouncement;
    expect(decoded).not.toBeNull();
    expect(decoded.poolCashAddr).toBe(fx.config.poolAddress);
    expect(decoded.prevRegistryTxid).toBe('0'.repeat(64));
    // Same rules the pin-service adapter's _validateRecord applies.
    expect(() => validatePsp1Record(decoded, Number(WINDOW_START))).not.toThrow();
  });

  it('the P2SH20 Gen-0 pool address is rejected as an announcement target', () => {
    // Mirrors the adapter: poolCashAddr must be mainnet P2SH32; P2SH20 fails closed.
    expect(() => validatePoolAddressMainnetP2sh32(GEN0_LOOP.address)).toThrow(/P2SH32/);
    const decoded20 = decodeCashAddress(GEN0_LOOP.address);
    if (typeof decoded20 === 'string') throw new Error(decoded20);
    expect(decoded20.payload).toHaveLength(20);
  });

  it('a P2SH32 pool address can be funded from a throwaway P2PKH treasury (offline VM)', async () => {
    const fx = p2sh32Fixture();
    const treasuryKey = randomKey();
    const result = await buildPoolFundingTx({
      treasuryUtxos: [makeUtxo('ee', 0, 80_000n)],
      poolAddress: fx.config.poolAddress,
      amountSatoshis: 62_000n,
      privateKey: treasuryKey,
    });
    expect(result.localVmValidated).toBe(true);
    expect(result.poolAddress).toBe(fx.config.poolAddress);
    const decoded = decodeTransaction(hexToBin(result.txHex));
    if (typeof decoded === 'string') throw new Error(decoded);
    // Output 0 pays the P2SH32 pool locking bytecode (aa20..87).
    expect(binToHex(decoded.outputs[0]!.lockingBytecode)).toBe(fx.config.lockingBytecodeHex);
    expect(decoded.outputs[0]!.valueSatoshis).toBe(62_000n);
    expect(encodeTransaction(decoded).length).toBe(hexToBin(result.txHex).length);
  });
});

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function fileURLToPathSafe(url: URL): string {
  return fileURLToPath(url);
}

function readFileSyncSafe(path: string): string {
  return readFileSync(path, 'utf8');
}
