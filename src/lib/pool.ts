/**
 * M12 pool — public parameters and artifact helpers.
 *
 * Everything in this file is PUBLIC data: compressed public keys (no private
 * keys, no mnemonics, ever), a treasury hash and window config. Deploy params
 * (treasury/windowStart/currentHeight) are required; there is no placeholder
 * fallback.
 */

import { Contract, MockNetworkProvider, utils } from 'cashscript';
import type { Artifact, NetworkProvider } from 'cashscript';
import { binToHex, encodeCashAddress, hash256, hexToBin } from '@bitauth/libauth';

/** Artifact produced by `npm run compile` (Gen-0..4 P2SH20 variant). */
export const ARTIFACT_PATH = new URL('../contracts/artifacts/M12Pool.json', import.meta.url);
export const CONTRACT_SOURCE = new URL('../contracts/M12Pool.cash', import.meta.url);

/**
 * Gen-5 P2SH32 variant. Identical spend-path semantics; only the self-reference
 * (`LockingBytecodeP2SH32(hash256(this.activeBytecode))`) differs, because the
 * pin-service pool-registry adapter requires announced pool addresses to be
 * mainnet P2SH32.
 */
export const ARTIFACT32_PATH = new URL('../contracts/artifacts/M12Pool32.json', import.meta.url);
export const CONTRACT32_SOURCE = new URL('../contracts/M12Pool32.cash', import.meta.url);

/**
 * M12Pool33 (Gen-6) P2SH32 variant: permissionless carry-over consolidation +
 * input-proportional fee bound (`600 * nInputs + 2000`), no `feeCeiling`
 * constructor arg. Still P2SH32 (same self-reference as Gen-5).
 */
export const ARTIFACT33_PATH = new URL('../contracts/artifacts/M12Pool33.json', import.meta.url);
export const CONTRACT33_SOURCE = new URL('../contracts/M12Pool33.cash', import.meta.url);

/**
 * Address/locking-script type (generation) of a pool instance:
 *  - 'p2sh20'       Gen-0..4 M12Pool.cash (constructor includes feeCeiling)
 *  - 'p2sh32'       Gen-5 M12Pool32.cash (P2SH32, constructor includes feeCeiling)
 *  - 'p2sh32-gen6'  M12Pool33.cash (P2SH32, no feeCeiling constructor arg)
 */
export type ContractType = 'p2sh20' | 'p2sh32' | 'p2sh32-gen6';

/** True for both P2SH32 generations (Gen-5 M12Pool32 and Gen-6 M12Pool33). */
export function isP2sh32Type(contractType: ContractType): boolean {
  return contractType === 'p2sh32' || contractType === 'p2sh32-gen6';
}

/** True only for the Gen-6 M12Pool33 contract (permissionless carry-over). */
export function isGen6Type(contractType: ContractType): boolean {
  return contractType === 'p2sh32-gen6';
}

export type Role = 'op1' | 'op2' | 'op3';

/**
 * Gen-0 key universe (runbook §0/§6). These three pubkeys are the complete,
 * embedded signer set. Threshold is 2, so any two of them can settle.
 */
export const REAL_PUBKEYS: Record<Role, string> = {
  op1: '023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad', // Sam
  op2: '02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab', // devops
  op3: '029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9', // Chris
};

/**
 * PLACEHOLDER treasury P2PKH hash160 (0x00...0015). This value is REJECTED by
 * deploy validation: it exists only to make the hazard visible in old records.
 */
export const TREASURY_PLACEHOLDER_HASH160 =
  '0000000000000000000000000000000000000015';

/** All-zero hash160, accepted only when explicitly marked as a TEST value. */
export const ZERO_TREASURY_HASH160 = '0000000000000000000000000000000000000000';

/** The VM target every spend requires (OP_BEGIN/OP_UNTIL are 2026 opcodes). */
export const VM_TARGET = 'BCH_2026_05' as const;

/**
 * BIP65 treats locktime values >= 500_000_000 as UNIX time. Keep every
 * height-based window strictly below this to avoid a timestamp-semantics flip.
 */
export const ABSOLUTE_LOCKTIME_THRESHOLD = 500_000_000n;

export interface PoolParams {
  op1: Uint8Array;
  op2: Uint8Array;
  op3: Uint8Array;
  treasury: Uint8Array;
  windowStart: bigint;
  window: bigint;
  /**
   * Hard fee-ceiling constructor arg. Required by Gen-0..5 (M12Pool /
   * M12Pool32); ABSENT/ignored for M12Pool33 (Gen-6), whose in-script bound is
   * the input-proportional formula `600 * nInputs + 2000`.
   */
  feeCeiling?: bigint;
}

/** Gen-0 non-address defaults (runbook §6). windowStart/treasury have NO default. */
export const GEN0_DEFAULTS = {
  /** ~1 week of mainnet blocks. */
  weeklyWindow: 1008n,
  /** Short window for the mainnet "synthetic week" acceptance loop. */
  syntheticWeekWindow: 12n,
  /**
   * Hard cap on the miner fee a settle/carry-over may burn (runbook §6.2).
   * 10 000 sats covers ~18 pool inputs at 1 sat/B, leaving room for normal
   * consolidation; monitor per docs/verification.md §4.2.
   */
  feeCeiling: 10_000n,
} as const;

export interface RealKeyParamsInput {
  /** Real treasury P2PKH hash160. Required. Placeholder/all-zero rejected. */
  treasury: Uint8Array | string;
  /** Absolute deploy height the window is measured from. Required, no default. */
  windowStart: bigint | number | string;
  /** Height at generation time, used to reject a vacuous (already-open) window. */
  currentHeight: bigint | number | string;
  /** Defaults to the weekly window (1008). */
  window?: bigint | number | string;
  /** Defaults to GEN0_DEFAULTS.feeCeiling (10 000). */
  feeCeiling?: bigint | number | string;
  /** Explicit opt-in for the all-zero test treasury. Never set for a real deploy. */
  allowTestTreasury?: boolean;
}

export interface DeployValidationOptions {
  currentHeight?: bigint | number | string;
  allowTestTreasury?: boolean;
}

function requireBigInt(value: unknown, field: string): bigint {
  if (value === undefined || value === null || value === '') {
    throw new Error(`${field} is required (no default is applied for deploy parameters)`);
  }
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error(`${field} must be a safe integer, got ${value}`);
    return BigInt(value);
  }
  if (typeof value === 'string' && /^-?[0-9]+$/.test(value.trim())) {
    return BigInt(value.trim());
  }
  throw new Error(`${field} must be an integer (bigint, number, or decimal string), got ${String(value)}`);
}

function requireHash160(value: unknown, field: string): Uint8Array {
  if (value === undefined || value === null || value === '') {
    throw new Error(`${field} is required (no default is applied for deploy parameters)`);
  }
  let bytes: Uint8Array;
  if (typeof value === 'string') {
    const hex = value.trim().replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{40}$/.test(hex)) {
      throw new Error(`${field} must be a 20-byte (40 hex char) hash160, got ${value}`);
    }
    bytes = hexToBin(hex.toLowerCase());
  } else if (value instanceof Uint8Array) {
    bytes = value;
  } else {
    throw new Error(`${field} must be a 20-byte Uint8Array or hex string`);
  }
  if (bytes.length !== 20) throw new Error(`${field} must be exactly 20 bytes, got ${bytes.length}`);
  return bytes;
}

/**
 * Hard guard against a duplicate signer key, which would silently degrade the
 * 2-of-3 into a 1-of-1 (one compromised key drains the pool). Also rejects
 * undefined/empty keys. Called by every address/contract-producing path.
 */
export function assertDistinctSignerKeys(
  op1: Uint8Array | undefined,
  op2: Uint8Array | undefined,
  op3: Uint8Array | undefined,
): void {
  const keys = [op1, op2, op3];
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (!(key instanceof Uint8Array) || key.length === 0) {
      throw new Error(`signer key op${i + 1} is required and must be a non-empty public key`);
    }
  }
  for (let i = 0; i < keys.length; i += 1) {
    for (let j = i + 1; j < keys.length; j += 1) {
      if (binToHex(keys[i]!) === binToHex(keys[j]!)) {
        throw new Error(
          `signer keys must be pairwise distinct: op${i + 1} and op${j + 1} are the same key ` +
            '(a duplicate would silently reduce the 2-of-3 threshold to 1-of-1)',
        );
      }
    }
  }
}

/** Window/fee bounds shared by deploy validation and the address tool. */
export function assertValidWindowAndFee(params: PoolParams): void {
  if (params.window <= 0n) {
    throw new Error(`window must be > 0, got ${params.window}`);
  }
  if (params.feeCeiling !== undefined && params.feeCeiling <= 0n) {
    throw new Error(`feeCeiling must be > 0, got ${params.feeCeiling}`);
  }
  const open = windowOpenHeight(params);
  if (open <= 0n) {
    throw new Error(`windowStart + window must be > 0, got ${open}`);
  }
  if (open >= ABSOLUTE_LOCKTIME_THRESHOLD) {
    throw new Error(
      `windowStart + window must be < ${ABSOLUTE_LOCKTIME_THRESHOLD} to stay height-based ` +
        `(BIP65 treats >= ${ABSOLUTE_LOCKTIME_THRESHOLD} as UNIX time), got ${open}`,
    );
  }
}

/**
 * Validate every deploy-time constraint. This is stricter than the in-contract
 * constructor checks and is only used for real-parameter generation/tests.
 */
export function validateDeployParams(
  params: PoolParams,
  options: DeployValidationOptions = {},
): void {
  assertDistinctSignerKeys(params.op1, params.op2, params.op3);
  if (!(params.treasury instanceof Uint8Array) || params.treasury.length !== 20) {
    throw new Error('treasury must be exactly 20 bytes');
  }
  const treasuryHex = binToHex(params.treasury);
  if (treasuryHex === TREASURY_PLACEHOLDER_HASH160) {
    throw new Error(
      `treasury is the PLACEHOLDER hash160 ${TREASURY_PLACEHOLDER_HASH160}; ` +
        'fix the real treasury hash before generating a deploy address',
    );
  }
  if (treasuryHex === ZERO_TREASURY_HASH160 && !options.allowTestTreasury) {
    throw new Error(
      'treasury is the all-zero TEST value; pass allowTestTreasury / --allow-test-treasury ' +
        'only for non-deploy verification',
    );
  }
  assertValidWindowAndFee(params);

  if (options.currentHeight !== undefined && options.currentHeight !== null) {
    const currentHeight = requireBigInt(options.currentHeight, 'currentHeight');
    const open = windowOpenHeight(params);
    if (open <= currentHeight) {
      throw new Error(
        `windowStart + window (${open}) must be greater than currentHeight (${currentHeight}); ` +
          'an already-open window provides no CLTV guard at record time',
      );
    }
  }
}

/** Params for the real key set. treasury/windowStart/currentHeight are REQUIRED. */
export function realKeyParams(input: RealKeyParamsInput): PoolParams {
  if (!input || typeof input !== 'object') {
    throw new Error('realKeyParams requires { treasury, windowStart, currentHeight }');
  }
  const currentHeight = requireBigInt(input.currentHeight, 'currentHeight');
  const params: PoolParams = {
    op1: hexToBin(REAL_PUBKEYS.op1),
    op2: hexToBin(REAL_PUBKEYS.op2),
    op3: hexToBin(REAL_PUBKEYS.op3),
    treasury: requireHash160(input.treasury, 'treasury'),
    windowStart: requireBigInt(input.windowStart, 'windowStart'),
    window:
      input.window === undefined
        ? GEN0_DEFAULTS.weeklyWindow
        : requireBigInt(input.window, 'window'),
    feeCeiling:
      input.feeCeiling === undefined
        ? GEN0_DEFAULTS.feeCeiling
        : requireBigInt(input.feeCeiling, 'feeCeiling'),
  };
  validateDeployParams(params, {
    currentHeight,
    allowTestTreasury: input.allowTestTreasury,
  });
  return params;
}

/**
 * Fixed, non-deployable probe params used only by `npm run compile` to measure
 * the instantiated redeem script. Never write an address derived from these.
 */
export function compileProbeParams(): PoolParams {
  return {
    op1: hexToBin(REAL_PUBKEYS.op1),
    op2: hexToBin(REAL_PUBKEYS.op2),
    op3: hexToBin(REAL_PUBKEYS.op3),
    treasury: hexToBin(ZERO_TREASURY_HASH160),
    windowStart: 1n,
    window: 1n,
    feeCeiling: GEN0_DEFAULTS.feeCeiling,
  };
}

/** Constructor args in the order declared by M12Pool / M12Pool32 (7 args). */
export function toConstructorArgs(p: PoolParams): [
  Uint8Array, // op1 (pubkey)
  Uint8Array, // op2 (pubkey)
  Uint8Array, // op3 (pubkey)
  Uint8Array, // treasury (bytes20)
  bigint, // windowStart (int)
  bigint, // window (int)
  bigint, // feeCeiling (int)
] {
  if (p.feeCeiling === undefined) {
    throw new Error('Gen-0..5 pool params require feeCeiling (M12Pool33 uses toConstructorArgs33)');
  }
  return [p.op1, p.op2, p.op3, p.treasury, p.windowStart, p.window, p.feeCeiling];
}

/**
 * Constructor args in the order declared by M12Pool33 (6 args — no
 * feeCeiling; the fee bound is the in-script formula `600 * nInputs + 2000`).
 */
export function toConstructorArgs33(p: PoolParams): [
  Uint8Array, // op1 (pubkey)
  Uint8Array, // op2 (pubkey)
  Uint8Array, // op3 (pubkey)
  Uint8Array, // treasury (bytes20)
  bigint, // windowStart (int)
  bigint, // window (int)
] {
  return [p.op1, p.op2, p.op3, p.treasury, p.windowStart, p.window];
}

/**
 * Instantiate the pool. Always P2SH20 (runbook §6.4 decision; note that
 * CashScript 0.14's *default* is P2SH32, so p2sh20 has to be explicit here.
 * A 3-key universe makes P2SH32's extra collision margin unnecessary).
 */
export function instantiatePool(
  artifact: Artifact,
  params: PoolParams,
  provider: NetworkProvider,
): Contract<Artifact, { constructorInputs: any; unlock: any }, 'p2sh20'> {
  if (!params) throw new Error('instantiatePool requires params');
  assertDistinctSignerKeys(params.op1, params.op2, params.op3);
  return new Contract(artifact, toConstructorArgs(params) as any, {
    provider,
    contractType: 'p2sh20',
  }) as any;
}

/**
 * Instantiate the Gen-5 P2SH32 pool variant (M12Pool32.cash). Same constructor
 * args and same spend ABI as P2SH20; only the locking script type differs.
 */
export function instantiatePool32(
  artifact: Artifact,
  params: PoolParams,
  provider: NetworkProvider,
): Contract<Artifact, { constructorInputs: any; unlock: any }, 'p2sh32'> {
  if (!params) throw new Error('instantiatePool32 requires params');
  assertDistinctSignerKeys(params.op1, params.op2, params.op3);
  return new Contract(artifact, toConstructorArgs(params) as any, {
    provider,
    contractType: 'p2sh32',
  }) as any;
}

/**
 * Instantiate the Gen-6 M12Pool33 P2SH32 pool variant. Same spend ABI as
 * Gen-5, but 6 constructor args (no feeCeiling) and permissionless carry-over.
 * The locking-script type is still P2SH32.
 */
export function instantiatePool33(
  artifact: Artifact,
  params: PoolParams,
  provider: NetworkProvider,
): Contract<Artifact, { constructorInputs: any; unlock: any }, 'p2sh32'> {
  if (!params) throw new Error('instantiatePool33 requires params');
  assertDistinctSignerKeys(params.op1, params.op2, params.op3);
  return new Contract(artifact, toConstructorArgs33(params) as any, {
    provider,
    contractType: 'p2sh32',
  }) as any;
}

/** Absolute block height (or UNIX time) at which the window opens. */
export function windowOpenHeight(params: PoolParams): bigint {
  return params.windowStart + params.window;
}

/** OP_DUP OP_HASH160 <hash160(pubkey)> OP_EQUALVERIFY OP_CHECKSIG */
export function p2pkhLock(pubkeyOrHash160: Uint8Array): Uint8Array {
  const hash = pubkeyOrHash160.length === 20 ? pubkeyOrHash160 : utils.hash160(pubkeyOrHash160);
  return Uint8Array.from([0x76, 0xa9, 0x14, ...hash, 0x88, 0xac]);
}

/** OP_HASH160 <hash160(redeemScript)> OP_EQUAL */
export function p2sh20Lock(redeemBytecode: Uint8Array): Uint8Array {
  return Uint8Array.from([0xa9, 0x14, ...utils.hash160(redeemBytecode), 0x87]);
}

/**
 * BCH P2SH32 locking bytecode (CHIP-2022-05):
 *   OP_HASH256 <hash256(redeemScript)> OP_EQUAL  =  aa20 <32-byte> 87
 * The script hash is the *double* SHA-256 (hash256) of the redeem script, not
 * hash160. This is the same construction CashScript's `contractType: 'p2sh32'`
 * and `LockingBytecodeP2SH32` use.
 */
export function p2sh32Lock(redeemBytecode: Uint8Array): Uint8Array {
  return Uint8Array.from([0xaa, 0x20, ...hash256(redeemBytecode), 0x87]);
}

export interface AddressInfo {
  /** Script hash of the redeem script (hash160 for P2SH20, hash256 for P2SH32). */
  scriptHash: string;
  /** Mainnet cash address. */
  mainnet: string;
  /** Token-aware mainnet cash address. */
  mainnetTokenAware: string;
  /** Hex redeem script (constructor args + compiled body). */
  redeemScriptHex: string;
  /** Hex P2SH locking bytecode that holds the funds. */
  lockingBytecodeHex: string;
  bytesize: number;
  contractType: string;
}

/** Provider that never touches the network and cannot send transactions. */
export function offlineProvider(): MockNetworkProvider {
  return new MockNetworkProvider({ updateUtxoSet: false, validateTransactions: false });
}

function addressInfoFor(
  artifact: Artifact,
  params: PoolParams,
  contractType: ContractType,
  provider: NetworkProvider,
): AddressInfo {
  if (!params) throw new Error(`addressInfo(${contractType}) requires params`);
  assertDistinctSignerKeys(params.op1, params.op2, params.op3);
  const contract =
    contractType === 'p2sh32-gen6'
      ? instantiatePool33(artifact, params, provider)
      : contractType === 'p2sh32'
        ? instantiatePool32(artifact, params, provider)
        : instantiatePool(artifact, params, provider);
  const redeem = hexToBin(contract.bytecode);
  const scriptHash = isP2sh32Type(contractType) ? hash256(redeem) : utils.hash160(redeem);
  const mainnet = encodeCashAddress({ prefix: 'bitcoincash', type: 'p2sh', payload: scriptHash });
  const mainnetTokenAware = encodeCashAddress({
    prefix: 'bitcoincash',
    type: 'p2shWithTokens',
    payload: scriptHash,
  });
  if (typeof mainnet === 'string' || typeof mainnetTokenAware === 'string') {
    throw new Error(`failed to encode address: ${mainnet}`);
  }
  const expectedLock = isP2sh32Type(contractType) ? p2sh32Lock(redeem) : p2sh20Lock(redeem);
  const lockingBytecodeHex = binToHex(expectedLock);
  // Cross-check against CashScript's own locking bytecode for this instance so
  // a hash-function or encoding drift fails loudly instead of deriving an
  // unspendable address.
  if (contract.lockingBytecode !== lockingBytecodeHex) {
    throw new Error(
      `${contractType} locking bytecode mismatch: derived ${lockingBytecodeHex} != ` +
        `CashScript ${contract.lockingBytecode}`,
    );
  }
  return {
    scriptHash: binToHex(scriptHash),
    mainnet: mainnet.address,
    mainnetTokenAware: mainnetTokenAware.address,
    redeemScriptHex: contract.bytecode,
    lockingBytecodeHex,
    bytesize: contract.bytesize,
    contractType,
  };
}

/**
 * Derive the pool's P2SH20 address from the instantiated contract, without any
 * network access. `Contract` needs a provider object; the offline mock is used
 * only to build and optimise the redeem script, and the address is encoded
 * explicitly for mainnet below.
 */
export function addressInfo(
  artifact: Artifact,
  params: PoolParams,
  provider: NetworkProvider = offlineProvider(),
): AddressInfo {
  return addressInfoFor(artifact, params, 'p2sh20', provider);
}

/**
 * Derive the Gen-5 P2SH32 address (`OP_HASH256 <hash256(redeem)> OP_EQUAL`,
 * `aa20<hash>87`) for the same params. Offline only.
 */
export function addressInfo32(
  artifact: Artifact,
  params: PoolParams,
  provider: NetworkProvider = offlineProvider(),
): AddressInfo {
  return addressInfoFor(artifact, params, 'p2sh32', provider);
}

/**
 * Derive the Gen-6 M12Pool33 P2SH32 address (same `aa20<hash256>87` locking
 * form as Gen-5, different redeem script: no feeCeiling arg, permissionless
 * carry-over + formula fee bound). Offline only.
 */
export function addressInfo33(
  artifact: Artifact,
  params: PoolParams,
  provider: NetworkProvider = offlineProvider(),
): AddressInfo {
  return addressInfoFor(artifact, params, 'p2sh32-gen6', provider);
}
