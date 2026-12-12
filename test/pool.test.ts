/**
 * M12 pool contract tests.
 *
 * Every test that is expected to succeed is evaluated by the BCH VM: the
 * `MockNetworkProvider` validates broadcasts against the *actual* locking
 * bytecode of the spent UTXOs (`validateTransactions` defaults to true), so a
 * passing test means the redeem script really ran and returned true — not just
 * that a transaction was constructed.
 *
 * Fees in this suite are always realistic: the builder enforces BCH's 1 sat/B
 * standard relay minimum, so each happy-path test pays `tx size + 10` sats,
 * and each negative test pays a fee that is high enough to clear that check
 * (so the failure we observe comes from the contract, not from the fee
 * sanity check). FEE_CEILING = 10 000 sats comfortably covers a Gen-0 settle
 * whose unlock script embeds the ~376-byte redeem script, and supports ~18
 * pool inputs at 1 sat/B.
 *
 * Test signing keys are generated randomly at runtime (`randomBytes(32)`).
 * No operator key material exists anywhere in this repo — the real key set is
 * public keys only (see src/lib/pool.ts).
 */

import { describe, expect, it } from 'vitest';
import { compileFile } from 'cashc';
import {
  Contract,
  MockNetworkProvider,
  SighashType,
  SignatureTemplate,
  TransactionBuilder,
} from 'cashscript';
import type { Artifact } from 'cashscript';
import {
  binToHex,
  createVirtualMachineBch2026,
  decodeCashAddress,
  hexToBin,
} from '@bitauth/libauth';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  ARTIFACT_PATH,
  CONTRACT_SOURCE,
  GEN0_DEFAULTS,
  REAL_PUBKEYS,
  TREASURY_PLACEHOLDER_HASH160,
  VM_TARGET,
  ZERO_TREASURY_HASH160,
  assertDistinctSignerKeys,
  addressInfo,
  instantiatePool,
  offlineProvider,
  p2pkhLock,
  realKeyParams,
  validateDeployParams,
  windowOpenHeight,
  type PoolParams,
} from '../src/lib/pool.js';

// ---------------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------------

/** An unauthorised 65-byte blob used where a signature is never evaluated. */
const EMPTY_SIG = new Uint8Array(0);

type Out = { to: string | Uint8Array; amount: bigint };

let cachedArtifact: Artifact | undefined;
function compileArtifact(): Artifact {
  cachedArtifact ??= compileFile(fileURLToPath(CONTRACT_SOURCE));
  return cachedArtifact;
}

interface TestKey {
  /** SignatureTemplate wrapping a throwaway private key (never logged). */
  template: SignatureTemplate;
  /** 33-byte compressed public key. */
  pubkey: Uint8Array;
  /** Throwaway private key, only so a test can re-sign with a different sighash flag. */
  privateKey: Uint8Array;
}

function makeKey(): TestKey {
  const privateKey = randomBytes(32);
  const template = new SignatureTemplate(privateKey);
  return { template, pubkey: template.publicKey, privateKey };
}

const FEE_CEILING = GEN0_DEFAULTS.feeCeiling;
const WINDOW_START = 950_000n;
const WINDOW = 12n;
const POOL_VALUE = 100_000n;
const TEST_TREASURY = hexToBin('11'.repeat(20));

/** Test-only deploy inputs: all-zero treasury explicitly allowed, window still closed. */
const TEST_DEPLOY_INPUT = {
  treasury: ZERO_TREASURY_HASH160,
  windowStart: WINDOW_START,
  currentHeight: WINDOW_START - 1n,
  allowTestTreasury: true,
} as const;

interface Fixture {
  artifact: Artifact;
  keys: [TestKey, TestKey, TestKey];
  outsider: TestKey;
  params: PoolParams;
  contract: Contract<Artifact, any, 'p2sh20'>;
  provider: MockNetworkProvider;
  /** Absolute height at which the spending window opens. */
  openHeight: bigint;
}

function setup(overrides: { poolValues?: bigint[] } = {}): Fixture {
  const artifact = compileArtifact();
  const keys: [TestKey, TestKey, TestKey] = [makeKey(), makeKey(), makeKey()];
  const outsider = makeKey();
  const params: PoolParams = {
    op1: keys[0].pubkey,
    op2: keys[1].pubkey,
    op3: keys[2].pubkey,
    treasury: TEST_TREASURY,
    windowStart: WINDOW_START,
    window: WINDOW,
    feeCeiling: FEE_CEILING,
  };
  const provider = new MockNetworkProvider();
  const contract = instantiatePool(artifact, params, provider);
  const openHeight = windowOpenHeight(params);
  provider.setBlockHeight(Number(openHeight) + 10);

  const values = overrides.poolValues ?? [POOL_VALUE];
  values.forEach((satoshis, index) => {
    provider.addUtxo(contract.address, {
      txid: `${(index + 1).toString(16).padStart(2, '0')}${'ab'.repeat(31)}`,
      vout: 0,
      satoshis,
    });
  });

  return { artifact, keys, outsider, params, contract, provider, openHeight };
}

interface SpendArgs {
  /** Which keys sign, as indices into the fixture key set. */
  signers: number[];
  /** Values for the three boolean selectors; defaults derived from `signers`. */
  active?: [boolean, boolean, boolean];
  carryOver?: boolean;
  /** Override the sig templates (e.g. sign with the wrong key). */
  sigTemplates?: [SignatureTemplate | Uint8Array, SignatureTemplate | Uint8Array, SignatureTemplate | Uint8Array];
  locktime?: number;
  /** Total fee to pay; defaults to `tx size + 10` (a realistic 1 sat/B fee). */
  fee?: bigint;
  /** Per-input nSequence (e.g. 0xffffffff for an all-final transaction). */
  sequence?: number;
  /** Extra, already-registered inputs that are not pool UTXOs. */
  extraInputs?: { utxo: ReturnType<MockNetworkProvider['addUtxo']>; unlocker: any }[];
}

function buildRaw(
  fx: Fixture,
  outputs: Out[],
  args: SpendArgs,
): Promise<{ builder: TransactionBuilder; unlocker: any }> {
  const { contract, provider, keys } = fx;
  const active = args.active ?? ([0, 1, 2].map((i) => args.signers.includes(i)) as [boolean, boolean, boolean]);
  const sigs: (SignatureTemplate | Uint8Array)[] = args.sigTemplates
    ? [...args.sigTemplates]
    : [0, 1, 2].map((i) => (args.signers.includes(i) ? keys[i]!.template : EMPTY_SIG));

  const unlocker = contract.unlock.spend(
    sigs[0]!,
    sigs[1]!,
    sigs[2]!,
    active[0],
    active[1],
    active[2],
    args.carryOver ?? false,
  );

  return contract.getUtxos().then((utxos) => {
    if (utxos.length === 0) throw new Error('no pool utxos to spend');
    const builder = new TransactionBuilder({ provider });
    if (args.sequence === undefined) builder.addInputs(utxos, unlocker);
    else builder.addInputs(utxos, unlocker, { sequence: args.sequence });
    for (const extra of args.extraInputs ?? []) builder.addInput(extra.utxo, extra.unlocker);
    builder.setLocktime(args.locktime ?? Number(fx.openHeight));
    builder.addOutputs(outputs);
    return { builder, unlocker };
  });
}

/**
 * Build a pool spend with a realistic fee. `makeOutputs` receives the fee and
 * returns the output set; the transaction is measured once so the paid fee is
 * always >= the 1 sat/B standard minimum.
 */
async function buildSpend(
  fx: Fixture,
  makeOutputs: (fee: bigint) => Out[],
  args: SpendArgs,
): Promise<TransactionBuilder> {
  const probe = await buildRaw(fx, makeOutputs(args.fee ?? FEE_CEILING), args);
  const size = probe.builder.getTransactionSize();
  const fee = args.fee ?? size + 10n;
  if (fee < size) {
    throw new Error(`configured fee ${fee} is below the 1 sat/B minimum for a ${size}-byte tx`);
  }
  const { builder } = await buildRaw(fx, makeOutputs(fee), args);
  return builder;
}

/** Member P2PKH lock, used by size-cap tests. */
function fxMemberLock(fx: Fixture): Uint8Array {
  return p2pkhLock(fx.keys[0]!.pubkey);
}

/** Standard settle: members + treasury, total = pool - fee. */
function settleOutputs(fx: Fixture) {
  const treasuryAmount = 25_000n;
  return (fee: bigint): Out[] => {
    const distributable = POOL_VALUE - fee;
    return [
      { to: p2pkhLock(fx.keys[0].pubkey), amount: distributable - treasuryAmount },
      { to: p2pkhLock(fx.params.treasury), amount: treasuryAmount },
    ];
  };
}

async function expectTxFail(builder: TransactionBuilder): Promise<Error> {
  try {
    await builder.send();
  } catch (error) {
    return error as Error;
  }
  throw new Error('expected transaction to fail, but it was accepted');
}

/**
 * Evaluate only the scripts for one input, skipping the VM's transaction-level
 * pre-checks (e.g. "outputs exceed inputs" / "at least one output"). This lets
 * a test prove that the *contract* rejects a case even when a real node would
 * reject the transaction earlier for the same structural reason.
 */
function evaluateInputOnly(
  builder: TransactionBuilder,
  inputIndex = 0,
): { error: string | undefined } {
  const transaction = (builder as any).buildLibauthTransaction(true);
  const sourceOutputs = builder.inputs.map((input) => ({
    lockingBytecode: hexToBin(input.lockingBytecode!),
    valueSatoshis: input.satoshis,
  }));
  const vm = createVirtualMachineBch2026(false);
  const state = vm.evaluate({ transaction, sourceOutputs, inputIndex } as any);
  return { error: (state as any).error };
}

/** Assert a contract-level require failed, optionally pinning the statement. */
async function expectContractFailure(
  builder: TransactionBuilder,
  statement: string,
): Promise<Error> {
  const error = await expectTxFail(builder);
  expect(error.message).toContain('Failing statement:');
  expect(error.message).toContain(statement);
  return error;
}

// ---------------------------------------------------------------------------
// 1. compile / artifact / address
// ---------------------------------------------------------------------------

describe('artifact', () => {
  it('compiles, exposes the spend ABI, and generates a P2SH20 mainnet address', () => {
    const artifact = compileArtifact();
    expect(artifact.contractName).toBe('M12Pool');
    expect(artifact.abi).toHaveLength(1);
    expect(artifact.abi[0]!.name).toBe('spend');
    expect(artifact.abi[0]!.inputs.map((i) => i.type)).toEqual([
      'sig', 'sig', 'sig', 'bool', 'bool', 'bool', 'bool',
    ]);
    expect(artifact.constructorInputs.map((i) => i.type)).toEqual([
      'pubkey', 'pubkey', 'pubkey', 'bytes20', 'int', 'int', 'int',
    ]);

    const provider = offlineProvider();
    const params = realKeyParams(TEST_DEPLOY_INPUT);
    const info = addressInfo(artifact, params, provider);
    expect(info.contractType).toBe('p2sh20');
    expect(info.mainnet).toMatch(/^bitcoincash:p[a-z0-9]{38,}$/);
    // The address encodes hash160(redeem script) as its P2SH20 payload.
    expect(info.scriptHash).toHaveLength(40);
    expect(info.lockingBytecodeHex).toBe(`a914${info.scriptHash}87`);
    // Redeem script must stay inside the legacy 520-byte P2SH element limit.
    expect(info.redeemScriptHex.length / 2).toBeLessThan(520);

    // Cross-check the hand-rolled mainnet encoding against CashScript's own
    // address derivation for the same contract instance (P2SH20, same payload).
    const cashscriptAddress = instantiatePool(artifact, params, provider).address;
    const decodedOurs = decodeCashAddress(info.mainnet);
    const decodedCashScript = decodeCashAddress(cashscriptAddress);
    if (typeof decodedOurs === 'string' || typeof decodedCashScript === 'string') {
      throw new Error('address decoding failed');
    }
    expect(decodedOurs.prefix).toBe('bitcoincash');
    expect(decodedOurs.type).toBe('p2sh');
    expect(decodedOurs.payload).toHaveLength(20); // P2SH20, not P2SH32
    expect(binToHex(decodedOurs.payload)).toBe(binToHex(decodedCashScript.payload));
    expect(decodedCashScript.payload).toHaveLength(20);
    // eslint-disable-next-line no-console
    console.log(`[artifact] mainnet pool address: ${info.mainnet} (redeem ${info.redeemScriptHex.length / 2} bytes)`);
  });

  it('committed deploy record (docs/gen0-params.json) reproduces its own real params', () => {
    const record = JSON.parse(
      readFileSync(fileURLToPath(new URL('../docs/gen0-params.json', import.meta.url)), 'utf8'),
    );
    expect(record.vmTarget).toBe(VM_TARGET);
    expect(record.contract.artifactFingerprint).toBe((compileArtifact() as any).fingerprint);
    expect(record.keySet).toEqual(REAL_PUBKEYS);
    expect(record.instances).toHaveLength(2);
    expect(record.treasury).toMatch(/^[0-9a-f]{40}$/);
    // The old placeholder burn treasury must never be accepted as a deploy value.
    expect(record.treasury).not.toBe(TREASURY_PLACEHOLDER_HASH160);
    expect(record.warning).toContain(VM_TARGET);
    expect(record.currentHeightAtGeneration).toMatch(/^[0-9]+$/);

    const currentHeight = BigInt(record.currentHeightAtGeneration);
    const allowTestTreasury = record.testParams === true || record.treasuryIsTestValue === true;
    const firstParams = record.instances[0].params;

    // Every instance reproduces from the params in the record itself (not a
    // placeholder or a copy of an earlier hard-coded address).
    for (const instance of record.instances) {
      const p = instance.params;
      expect(p.treasury).toBe(record.treasury);
      expect(p.treasury).not.toBe(TREASURY_PLACEHOLDER_HASH160);
      expect(p.windowStart).toBe(firstParams.windowStart);
      expect(p.feeCeiling).toBe(firstParams.feeCeiling);

      const params: PoolParams = {
        op1: hexToBin(p.op1),
        op2: hexToBin(p.op2),
        op3: hexToBin(p.op3),
        treasury: hexToBin(p.treasury),
        windowStart: BigInt(p.windowStart),
        window: BigInt(p.window),
        feeCeiling: BigInt(p.feeCeiling),
      };
      validateDeployParams(params, { currentHeight, allowTestTreasury });
      expect(instance.windowOpensAtHeight).toBe(
        (params.windowStart + params.window).toString(),
      );

      const info = addressInfo(compileArtifact(), params);
      expect(instance.address).toBe(info.mainnet);
      expect(instance.scriptHash).toBe(info.scriptHash);
      expect(instance.redeemScriptHex).toBe(info.redeemScriptHex);
      expect(instance.lockingBytecode).toBe(info.lockingBytecodeHex);
    }
  });

  it('committed artifact on disk is up to date with the source', () => {
    const onDisk = JSON.parse(readFileSync(fileURLToPath(ARTIFACT_PATH), 'utf8'));
    const fresh = compileArtifact();
    // Debug/source-map paths embed absolute locations, so compare the parts
    // that define behaviour.
    expect(onDisk.contractName).toBe(fresh.contractName);
    expect(onDisk.bytecode).toBe(fresh.bytecode);
    expect(onDisk.abi).toEqual(fresh.abi);
    expect(onDisk.constructorInputs).toEqual(fresh.constructorInputs);
  });
});

// ---------------------------------------------------------------------------
// 1b. deploy-parameter validation (fail loudly, never derive a degrade address)
// ---------------------------------------------------------------------------

describe('deploy parameter validation', () => {
  it('rejects a duplicate signer key before any address is derived', () => {
    const params = realKeyParams(TEST_DEPLOY_INPUT);
    const duplicate: PoolParams = { ...params, op2: params.op1 };
    expect(() => assertDistinctSignerKeys(params.op1, params.op1, params.op3)).toThrow(
      /pairwise distinct/,
    );
    expect(() => addressInfo(compileArtifact(), duplicate)).toThrow(/pairwise distinct/);
    expect(() => instantiatePool(compileArtifact(), duplicate, offlineProvider())).toThrow(
      /pairwise distinct/,
    );
  });

  it('rejects undefined signer keys', () => {
    const params = realKeyParams(TEST_DEPLOY_INPUT);
    expect(() => assertDistinctSignerKeys(params.op1, undefined, params.op3)).toThrow(
      /op2 is required/,
    );
    expect(() =>
      addressInfo(compileArtifact(), { ...params, op2: undefined as unknown as Uint8Array }),
    ).toThrow(/op2 is required/);
  });

  it('requires treasury, windowStart and currentHeight (no defaults)', () => {
    expect(() =>
      realKeyParams({ ...TEST_DEPLOY_INPUT, treasury: undefined as unknown as string }),
    ).toThrow(/treasury is required/);
    expect(() =>
      realKeyParams({ ...TEST_DEPLOY_INPUT, windowStart: undefined as unknown as string }),
    ).toThrow(/windowStart is required/);
    expect(() =>
      realKeyParams({ ...TEST_DEPLOY_INPUT, currentHeight: undefined as unknown as string }),
    ).toThrow(/currentHeight is required/);
  });

  it('rejects the placeholder burn treasury and the unmarked all-zero test treasury', () => {
    expect(() =>
      realKeyParams({ ...TEST_DEPLOY_INPUT, treasury: TREASURY_PLACEHOLDER_HASH160 }),
    ).toThrow(/PLACEHOLDER/);
    expect(() =>
      realKeyParams({ ...TEST_DEPLOY_INPUT, allowTestTreasury: false }),
    ).toThrow(/all-zero TEST value/);
    // The explicit TEST opt-in is the only way the all-zero hash is accepted.
    expect(realKeyParams(TEST_DEPLOY_INPUT).treasury).toEqual(hexToBin(ZERO_TREASURY_HASH160));
  });

  it('validates 0 < window, 0 < feeCeiling', () => {
    expect(() => realKeyParams({ ...TEST_DEPLOY_INPUT, window: 0 })).toThrow(/window must be > 0/);
    expect(() => realKeyParams({ ...TEST_DEPLOY_INPUT, feeCeiling: 0 })).toThrow(
      /feeCeiling must be > 0/,
    );
  });

  it('validates 0 < windowStart + window < 500_000_000', () => {
    expect(() =>
      realKeyParams({ ...TEST_DEPLOY_INPUT, windowStart: -5, window: 5 }),
    ).toThrow(/windowStart \+ window must be > 0/);
    expect(() =>
      realKeyParams({ ...TEST_DEPLOY_INPUT, windowStart: 499_999_999, window: 1 }),
    ).toThrow(/must be < 500000000/);
    // Just below the threshold is valid (with the TEST treasury opt-in).
    expect(() =>
      realKeyParams({
        ...TEST_DEPLOY_INPUT,
        windowStart: 499_999_998,
        window: 1,
        currentHeight: 1,
      }),
    ).not.toThrow();
  });

  it('rejects a window that is already open at the recorded height', () => {
    const open = WINDOW_START + WINDOW;
    expect(() =>
      realKeyParams({
        ...TEST_DEPLOY_INPUT,
        windowStart: WINDOW_START,
        window: WINDOW,
        currentHeight: open,
      }),
    ).toThrow(/must be greater than currentHeight/);
  });
});

// ---------------------------------------------------------------------------
// 2/3. threshold authorisation
// ---------------------------------------------------------------------------

describe('settle — threshold', () => {
  it('any 2 of the 3 keys can settle (op1+op2)', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [0, 1] });
    const tx = await builder.send();
    expect(tx.txid).toMatch(/^[0-9a-f]{64}$/);
  });

  it('any 2 of the 3 keys can settle (op1+op3)', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [0, 2] });
    await expect(builder.send()).resolves.toBeTruthy();
  });

  it('any 2 of the 3 keys can settle (op2+op3)', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [1, 2] });
    await expect(builder.send()).resolves.toBeTruthy();
  });

  it('all 3 keys also satisfy the 2-of-3 threshold', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [0, 1, 2] });
    await expect(builder.send()).resolves.toBeTruthy();
  });

  it('NEGATIVE: a single signature is not enough', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [0] });
    const error = await expectTxFail(builder);
    expect(error.message).toMatch(/require|failed|evaluat/i);
  });

  it('NEGATIVE: two signatures from the same key do not count twice', async () => {
    const fx = setup();
    // Both sig slots are signed by key 0; key 1 is claimed but its sig is not key 1's.
    const builder = await buildSpend(fx, settleOutputs(fx), {
      signers: [],
      active: [true, true, false],
      sigTemplates: [fx.keys[0]!.template, fx.keys[0]!.template, EMPTY_SIG],
    });
    await expectTxFail(builder);
  });

  it('NEGATIVE: signatures by a key outside the embedded set do not authorise', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), {
      signers: [],
      active: [true, true, false],
      sigTemplates: [fx.outsider.template, fx.outsider.template, EMPTY_SIG],
    });
    await expectTxFail(builder);
  });

  it('NEGATIVE: SIGHASH_NONE signatures are valid but rejected by the contract', async () => {
    const fx = setup();
    // These signatures are cryptographically valid, but SIGHASH_NONE does not
    // commit to the payout outputs. The in-script sighash-byte check rejects
    // them before they can authorise a settle.
    const none1 = new SignatureTemplate(fx.keys[0]!.privateKey, SighashType.SIGHASH_NONE);
    const none2 = new SignatureTemplate(fx.keys[1]!.privateKey, SighashType.SIGHASH_NONE);
    const builder = await buildSpend(fx, settleOutputs(fx), {
      signers: [],
      active: [true, true, false],
      sigTemplates: [none1, none2, EMPTY_SIG],
    });
    await expectContractFailure(builder, 'raw.split(raw.length - 1)[1] == 0x61');
  });
});

// ---------------------------------------------------------------------------
// 4. output whitelist
// ---------------------------------------------------------------------------

describe('settle — approved outputs only', () => {
  it('pays each member P2PKH and the treasury P2PKH', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => {
        const distributable = POOL_VALUE - fee;
        return [
          { to: p2pkhLock(fx.keys[0].pubkey), amount: 25_000n },
          { to: p2pkhLock(fx.keys[1].pubkey), amount: 25_000n },
          { to: p2pkhLock(fx.keys[2].pubkey), amount: 25_000n },
          { to: p2pkhLock(fx.params.treasury), amount: distributable - 75_000n },
        ];
      },
      { signers: [0, 1] },
    );
    await expect(builder.send()).resolves.toBeTruthy();
  });

  it('NEGATIVE: an output to an unauthorised address is rejected', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => {
        const distributable = POOL_VALUE - fee;
        return [
          { to: p2pkhLock(fx.keys[0].pubkey), amount: distributable - 40_000n },
          { to: p2pkhLock(fx.outsider.pubkey), amount: 40_000n }, // not a member, not treasury
        ];
      },
      { signers: [0, 1] },
    );
    await expectContractFailure(builder, 'tx.outputs[j].lockingBytecode == new LockingBytecodeP2PKH');
  });

  it('NEGATIVE: an OP_RETURN output is rejected', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => {
        const distributable = POOL_VALUE - fee;
        return [
          { to: p2pkhLock(fx.keys[0].pubkey), amount: distributable - 1_000n },
          { to: Uint8Array.from([0x6a, 0x02, 0xbe, 0xef]), amount: 1_000n },
        ];
      },
      { signers: [0, 1] },
    );
    await expectContractFailure(builder, 'tx.outputs[j].lockingBytecode == new LockingBytecodeP2PKH');
  });

  it('NEGATIVE: a token-bearing output cannot ride a settle', async () => {
    const fx = setup();
    const category = '11'.repeat(32);
    const builder = await buildSpend(
      fx,
      (fee) => {
        const distributable = POOL_VALUE - fee;
        return [
          {
            to: p2pkhLock(fx.keys[0].pubkey),
            amount: distributable - 1_000n,
            token: { category, amount: 1n },
          },
          { to: p2pkhLock(fx.params.treasury), amount: 1_000n },
        ];
      },
      { signers: [0, 1] },
    );
    await expectContractFailure(builder, 'tx.outputs[j].tokenCategory.length == 0');
  });

  it('NEGATIVE: settle cannot leave change at the pool address', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => {
        const distributable = POOL_VALUE - fee;
        return [
          { to: p2pkhLock(fx.keys[0].pubkey), amount: distributable - 10_000n },
          { to: fx.contract.address, amount: 10_000n },
        ];
      },
      { signers: [0, 1] },
    );
    await expectTxFail(builder);
  });
});

// ---------------------------------------------------------------------------
// 5. value conservation / fee ceiling
// ---------------------------------------------------------------------------

describe('settle — value conservation', () => {
  it('accepts a fee exactly equal to the ceiling', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [0, 1], fee: FEE_CEILING });
    await expect(builder.send()).resolves.toBeTruthy();
  });

  it('NEGATIVE: fee above the ceiling is rejected', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [0, 1], fee: FEE_CEILING + 1n });
    const error = await expectTxFail(builder);
    expect(error.message).toMatch(/require|failed|evaluat/i);
  });

  it('NEGATIVE (VM): the contract itself rejects an over-payout (sumIn - sumOut >= 0)', async () => {
    // Bypass the SDK's negative-fee guard so the contract, not the builder, is
    // the component under test. The VM verifies the signed transaction and the
    // in-script `require(sumIn - sumOut >= 0)` must fail.
    const fx = setup();
    const { builder } = await buildRaw(
      fx,
      [{ to: p2pkhLock(fx.keys[0].pubkey), amount: POOL_VALUE + 1n }],
      { signers: [0, 1] },
    );
    const result = evaluateInputOnly(builder);
    expect(result.error).toBeTruthy();
    // The rejection must come from the contract, not the VM's early sum check.
    expect(result.error).not.toMatch(/sum of transaction output values exceeds/);
    expect(result.error).toContain('OP_VERIFY');
  });

  it('sums values across multiple pool UTXOs', async () => {
    const fx = setup({ poolValues: [60_000n, 40_000n] });
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [0, 1] });
    await expect(builder.send()).resolves.toBeTruthy();
    expect(await fx.contract.getUtxos()).toHaveLength(0);
  });

  it('the fee ceiling covers a realistic 3-input settle at 1 sat/B', async () => {
    const fx = setup({ poolValues: [40_000n, 30_000n, 30_000n] });
    const builder = await buildSpend(fx, settleOutputs(fx), { signers: [0, 1] });
    const size = builder.getTransactionSize();
    // 3 pool inputs + 2 outputs must fit under the 10 000-sat ceiling at the
    // 1 sat/B relay minimum, otherwise pool funds could not be consolidated.
    // eslint-disable-next-line no-console
    console.log(`[fees] 3-input settle tx size: ${size} bytes (ceiling ${FEE_CEILING})`);
    expect(size).toBeLessThanOrEqual(FEE_CEILING);
    await expect(builder.send()).resolves.toBeTruthy();
  });

  it('the 10 000-sat ceiling covers a 17-input settle but not 18 at 1 sat/B', async () => {
    // Derived size cap documented in docs/verification.md §4.2. Build (do not
    // send) 17- and 18-input transactions and check the 1 sat/B fee needed.
    const many = await setup({ poolValues: Array.from({ length: 18 }, () => 10_000n) });
    const buildMany = async (count: number) => {
      const utxos = (await many.contract.getUtxos()).slice(0, count);
      const unlocker = many.contract.unlock.spend(
        many.keys[0]!.template,
        many.keys[1]!.template,
        EMPTY_SIG,
        true,
        true,
        false,
        false,
      );
      const builder = new TransactionBuilder({ provider: many.provider });
      builder.addInputs(utxos, unlocker);
      builder.setLocktime(Number(many.openHeight));
      const total = BigInt(count) * 10_000n;
      builder.addOutputs([
        { to: fxMemberLock(many), amount: total - 25_000n },
        { to: p2pkhLock(many.params.treasury), amount: 25_000n },
      ]);
      return builder.getTransactionSize();
    };
    const size17 = await buildMany(17);
    const size18 = await buildMany(18);
    // eslint-disable-next-line no-console
    console.log(`[fees] 17-input=${size17} B, 18-input=${size18} B (ceiling ${FEE_CEILING})`);
    expect(size17).toBeLessThanOrEqual(FEE_CEILING);
    expect(size18).toBeGreaterThan(FEE_CEILING);
  });

  it('NEGATIVE (VM): a zero-output transaction is rejected by the script', async () => {
    // The SDK refuses to build a zero-output transaction, so bypass that check
    // and let the VM prove the in-script `require(tx.outputs.length > 0)` fires.
    const fx = setup();
    const { builder } = await buildRaw(fx, [], { signers: [0, 1] });
    const result = evaluateInputOnly(builder);
    expect(result.error).toBeTruthy();
    expect(result.error).not.toMatch(/must have at least one output/);
    expect(result.error).toContain('OP_VERIFY');
  });

  it('NEGATIVE: a non-pool input cannot be mixed into the value math', async () => {
    const fx = setup();
    const foreign = makeKey();
    const extraUtxo = fx.provider.addUtxo(binToHex(p2pkhLock(foreign.pubkey)), {
      txid: 'ff'.repeat(32),
      vout: 1,
      satoshis: 50_000n,
    });
    // Outputs total inputs - 500, so the value rule would pass; only the
    // "every input is this pool" rule can reject this transaction.
    const builder = await buildSpend(
      fx,
      (fee) => {
        const distributable = POOL_VALUE + 50_000n - fee;
        return [
          { to: p2pkhLock(fx.keys[0].pubkey), amount: distributable - 25_000n },
          { to: p2pkhLock(fx.params.treasury), amount: 25_000n },
        ];
      },
      {
        signers: [0, 1],
        extraInputs: [{ utxo: extraUtxo, unlocker: foreign.template.unlockP2PKH() }],
      },
    );
    await expectTxFail(builder);
  });
});

// ---------------------------------------------------------------------------
// 6. CLTV window
// ---------------------------------------------------------------------------

describe('settle — CLTV window', () => {
  it('NEGATIVE: evaluation one block before the window opens fails at CLTV', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), {
      signers: [0, 1],
      locktime: Number(fx.openHeight) - 1,
    });
    const error = await expectTxFail(builder);
    expect(error.message).toContain('Failing statement: require(tx.time >= windowStart + window)');
    const vmMessage = (error as { libauthErrorMessage?: string }).libauthErrorMessage;
    expect(vmMessage).toMatch(/OP_CHECKLOCKTIMEVERIFY/);
    expect(vmMessage).toContain(`required locktime: ${fx.openHeight}`);
  });

  it('NEGATIVE: an all-final sequence disables locktime and is rejected', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), {
      signers: [0, 1],
      locktime: Number(fx.openHeight),
      sequence: 0xffffffff,
    });
    const error = await expectTxFail(builder);
    const vmMessage = (error as { libauthErrorMessage?: string }).libauthErrorMessage ?? '';
    // BIP65: CLTV must fail if the input sequence is final (0xffffffff).
    expect(vmMessage).toMatch(/sequence|final/i);
  });

  it('succeeds exactly at the window-open height', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), {
      signers: [0, 1],
      locktime: Number(fx.openHeight),
    });
    await expect(builder.send()).resolves.toBeTruthy();
  });

  it('succeeds after the window has opened', async () => {
    const fx = setup();
    fx.provider.setBlockHeight(Number(fx.openHeight) + 600);
    const builder = await buildSpend(fx, settleOutputs(fx), {
      signers: [0, 1],
      locktime: Number(fx.openHeight) + 500,
    });
    await expect(builder.send()).resolves.toBeTruthy();
  });
});

// ---------------------------------------------------------------------------
// 7. carry-over / consolidation path
// ---------------------------------------------------------------------------

describe('carry-over — consolidation path', () => {
  it('returns the pool to its own address with a fee inside the ceiling', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => [{ to: fx.contract.address, amount: POOL_VALUE - fee }],
      { signers: [0, 1], carryOver: true },
    );
    const tx = await builder.send();
    expect(tx.txid).toMatch(/^[0-9a-f]{64}$/);
    const utxos = await fx.contract.getUtxos();
    expect(utxos).toHaveLength(1);
    expect(utxos[0]!.satoshis).toBeLessThan(POOL_VALUE);
    expect(POOL_VALUE - utxos[0]!.satoshis).toBeLessThanOrEqual(FEE_CEILING);
  });

  it('carry-over can also be signed by the other key pairs', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => [{ to: fx.contract.address, amount: POOL_VALUE - fee }],
      { signers: [2, 1], carryOver: true },
    );
    await expect(builder.send()).resolves.toBeTruthy();
  });

  it('NEGATIVE: carry-over requires 2 signatures as well', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => [{ to: fx.contract.address, amount: POOL_VALUE - fee }],
      { signers: [0], carryOver: true },
    );
    await expectTxFail(builder);
  });

  it('NEGATIVE: carry-over may not pay a member', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => [{ to: p2pkhLock(fx.keys[0].pubkey), amount: POOL_VALUE - fee }],
      { signers: [0, 1], carryOver: true },
    );
    await expectContractFailure(builder, 'tx.outputs[j].lockingBytecode == own');
  });

  it('NEGATIVE: a token-bearing output cannot ride a carry-over', async () => {
    const fx = setup();
    const category = '22'.repeat(32);
    const builder = await buildSpend(
      fx,
      (fee) => [{
        to: hexToBin(fx.contract.lockingBytecode),
        amount: POOL_VALUE - fee,
        token: { category, amount: 1n },
      }],
      { signers: [0, 1], carryOver: true },
    );
    await expectContractFailure(builder, 'tx.outputs[j].tokenCategory.length == 0');
  });

  it('NEGATIVE: carry-over still obeys the fee ceiling', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => [{ to: fx.contract.address, amount: POOL_VALUE - fee }],
      { signers: [0, 1], carryOver: true, fee: FEE_CEILING + 1n },
    );
    await expectTxFail(builder);
  });

  it('NEGATIVE: carry-over before the window opens is rejected', async () => {
    const fx = setup();
    const builder = await buildSpend(
      fx,
      (fee) => [{ to: fx.contract.address, amount: POOL_VALUE - fee }],
      { signers: [0, 1], carryOver: true, locktime: Number(fx.openHeight) - 1 },
    );
    await expectTxFail(builder);
  });
});
