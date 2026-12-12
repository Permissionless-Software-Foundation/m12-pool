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
 * sanity check). FEE_CEILING = 2000 sats comfortably covers a Gen-0 settle
 * whose unlock script embeds the ~338-byte redeem script.
 *
 * Test signing keys are generated randomly at runtime (`randomBytes(32)`).
 * No operator key material exists anywhere in this repo — the real key set is
 * public keys only (see src/lib/pool.ts).
 */

import { describe, expect, it } from 'vitest';
import { compileFile } from 'cashc';
import { Contract, MockNetworkProvider, SignatureTemplate, TransactionBuilder } from 'cashscript';
import type { Artifact } from 'cashscript';
import { binToHex, decodeCashAddress, hexToBin } from '@bitauth/libauth';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  ARTIFACT_PATH,
  CONTRACT_SOURCE,
  REAL_PUBKEYS,
  TREASURY_PLACEHOLDER_HASH160,
  addressInfo,
  instantiatePool,
  offlineProvider,
  p2pkhLock,
  realKeyParams,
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
}

function makeKey(): TestKey {
  const template = new SignatureTemplate(randomBytes(32));
  return { template, pubkey: template.publicKey };
}

const FEE_CEILING = 2000n;
const WINDOW_START = 900_000n;
const WINDOW = 12n;
const POOL_VALUE = 100_000n;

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
    treasury: hexToBin('0000000000000000000000000000000000000015'),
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
    builder.addInputs(utxos, unlocker);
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
    const info = addressInfo(artifact, realKeyParams(), provider);
    expect(info.contractType).toBe('p2sh20');
    expect(info.mainnet).toMatch(/^bitcoincash:p[a-z0-9]{38,}$/);
    // The address encodes hash160(redeem script) as its P2SH20 payload.
    expect(info.scriptHash).toHaveLength(40);
    expect(info.lockingBytecodeHex).toBe(`a914${info.scriptHash}87`);
    // Redeem script must stay inside the legacy 520-byte P2SH element limit.
    expect(info.redeemScriptHex.length / 2).toBeLessThan(520);

    // Cross-check the hand-rolled mainnet encoding against CashScript's own
    // address derivation for the same contract instance (P2SH20, same payload).
    const cashscriptAddress = instantiatePool(artifact, realKeyParams(), provider).address;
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

  it('committed deploy record (docs/gen0-params.json) matches the artifact and key set', () => {
    const record = JSON.parse(
      readFileSync(fileURLToPath(new URL('../docs/gen0-params.json', import.meta.url)), 'utf8'),
    );
    expect(record.contract.artifactFingerprint).toBe((compileArtifact() as any).fingerprint);
    expect(record.keySet).toEqual(REAL_PUBKEYS);
    expect(record.instances).toHaveLength(2);
    // Every instance in the record must reproduce from the committed artifact.
    for (const instance of record.instances) {
      const params: PoolParams = {
        ...realKeyParams(),
        window: BigInt(instance.params.window),
      };
      const info = addressInfo(compileArtifact(), params);
      expect(instance.params.treasury).toBe(TREASURY_PLACEHOLDER_HASH160);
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
          { to: p2pkhLock(fx.keys[0].pubkey), amount: 30_000n },
          { to: p2pkhLock(fx.keys[1].pubkey), amount: 30_000n },
          { to: p2pkhLock(fx.keys[2].pubkey), amount: 30_000n },
          { to: p2pkhLock(fx.params.treasury), amount: distributable - 90_000n },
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
    const error = await expectTxFail(builder);
    expect(error.message).toMatch(/Require statement failed/);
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
    await expectTxFail(builder);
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

  it('NEGATIVE: an aggregate that pays out more than the pool holds cannot even be built', async () => {
    // NOTE: this is a builder-level rejection, not a VM one: the SDK refuses to
    // build a transaction whose outputs exceed its inputs (negative fee) before
    // the contract ever runs. The contract's `sumIn - sumOut >= 0` require is
    // the on-chain backstop for other (custom) transaction builders.
    const fx = setup();
    await expect(
      buildSpend(
        fx,
        () => [
          { to: p2pkhLock(fx.keys[0].pubkey), amount: POOL_VALUE + 1n },
          { to: p2pkhLock(fx.params.treasury), amount: 546n },
        ],
        { signers: [0, 1], fee: 500n },
      ),
    ).rejects.toThrow();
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
    // 3 pool inputs + 2 outputs must fit under the 2000-sat ceiling at the
    // 1 sat/B relay minimum, otherwise pool funds could not be consolidated.
    // eslint-disable-next-line no-console
    console.log(`[fees] 3-input settle tx size: ${size} bytes (ceiling ${FEE_CEILING})`);
    expect(size).toBeLessThanOrEqual(FEE_CEILING);
    await expect(builder.send()).resolves.toBeTruthy();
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
  it('NEGATIVE: evaluation one block before the window opens fails', async () => {
    const fx = setup();
    const builder = await buildSpend(fx, settleOutputs(fx), {
      signers: [0, 1],
      locktime: Number(fx.openHeight) - 1,
    });
    const error = await expectTxFail(builder);
    expect(error.message).toMatch(/locktime|require|failed|evaluat/i);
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
// 7. carry-over / liveness path
// ---------------------------------------------------------------------------

describe('carry-over — liveness fallback', () => {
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
    const error = await expectTxFail(builder);
    expect(error.message).toMatch(/Require statement failed/);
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
