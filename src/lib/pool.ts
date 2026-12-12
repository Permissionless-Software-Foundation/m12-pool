/**
 * M12 pool — public parameters and artifact helpers.
 *
 * Everything in this file is PUBLIC data: compressed public keys (no private
 * keys, no mnemonics, ever), a treasury hash placeholder, and window config.
 */

import { Contract, MockNetworkProvider, utils } from 'cashscript';
import type { Artifact, NetworkProvider } from 'cashscript';
import { binToHex, encodeCashAddress, hexToBin } from '@bitauth/libauth';

/** Artifact produced by `npm run compile`. */
export const ARTIFACT_PATH = new URL('../contracts/artifacts/M12Pool.json', import.meta.url);
export const CONTRACT_SOURCE = new URL('../contracts/M12Pool.cash', import.meta.url);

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
 * PLACEHOLDER treasury P2PKH hash160 (0x00...0015). Used for address
 * computation only. The real treasury hash is picked before deploy; changing
 * it changes the pool address, so it must be fixed before funds land.
 */
export const TREASURY_PLACEHOLDER_HASH160 =
  '0000000000000000000000000000000000000015';

export interface PoolParams {
  op1: Uint8Array;
  op2: Uint8Array;
  op3: Uint8Array;
  treasury: Uint8Array;
  windowStart: bigint;
  window: bigint;
  feeCeiling: bigint;
}

/** Gen-0 deploy defaults (runbook §6): weekly window, FEE_CEILING = 2000 sats. */
export const GEN0_DEFAULTS = {
  /** Absolute block height the window is measured from. Placeholder — set at deploy. */
  windowStart: 900_000n,
  /** ~1 week of mainnet blocks. */
  weeklyWindow: 1008n,
  /** Short window for the mainnet "synthetic week" acceptance loop. */
  syntheticWeekWindow: 12n,
  /** Hard cap on the miner fee a settle/carry-over may burn (runbook §6.2). */
  feeCeiling: 2000n,
} as const;

/** Params for the real key set with the placeholder treasury. */
export function realKeyParams(
  overrides: Partial<Pick<PoolParams, 'windowStart' | 'window' | 'feeCeiling'>> = {},
): PoolParams {
  return {
    op1: hexToBin(REAL_PUBKEYS.op1),
    op2: hexToBin(REAL_PUBKEYS.op2),
    op3: hexToBin(REAL_PUBKEYS.op3),
    treasury: hexToBin(TREASURY_PLACEHOLDER_HASH160),
    windowStart: GEN0_DEFAULTS.windowStart,
    window: GEN0_DEFAULTS.weeklyWindow,
    feeCeiling: GEN0_DEFAULTS.feeCeiling,
    ...overrides,
  };
}

/** Constructor args in the order declared by the contract. */
export function toConstructorArgs(p: PoolParams): [
  Uint8Array, // op1 (pubkey)
  Uint8Array, // op2 (pubkey)
  Uint8Array, // op3 (pubkey)
  Uint8Array, // treasury (bytes20)
  bigint, // windowStart (int)
  bigint, // window (int)
  bigint, // feeCeiling (int)
] {
  return [p.op1, p.op2, p.op3, p.treasury, p.windowStart, p.window, p.feeCeiling];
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
  return new Contract(artifact, toConstructorArgs(params) as any, {
    provider,
    contractType: 'p2sh20',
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

export interface AddressInfo {
  /** P2SH20 script hash (hash160 of the redeem script). */
  scriptHash: string;
  /** Mainnet cash address. */
  mainnet: string;
  /** Token-aware mainnet cash address. */
  mainnetTokenAware: string;
  /** Hex redeem script (constructor args + compiled body). */
  redeemScriptHex: string;
  /** Hex P2SH20 locking bytecode that holds the funds. */
  lockingBytecodeHex: string;
  bytesize: number;
  contractType: string;
}

/** Provider that never touches the network and cannot send transactions. */
export function offlineProvider(): MockNetworkProvider {
  return new MockNetworkProvider({ updateUtxoSet: false, validateTransactions: false });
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
  const contract = instantiatePool(artifact, params, provider);
  const redeem = hexToBin(contract.bytecode);
  const scriptHash = utils.hash160(redeem);
  const mainnet = encodeCashAddress({ prefix: 'bitcoincash', type: 'p2sh', payload: scriptHash });
  const mainnetTokenAware = encodeCashAddress({
    prefix: 'bitcoincash',
    type: 'p2shWithTokens',
    payload: scriptHash,
  });
  if (typeof mainnet === 'string' || typeof mainnetTokenAware === 'string') {
    throw new Error(`failed to encode address: ${mainnet}`);
  }
  return {
    scriptHash: binToHex(scriptHash),
    mainnet: mainnet.address,
    mainnetTokenAware: mainnetTokenAware.address,
    redeemScriptHex: contract.bytecode,
    lockingBytecodeHex: binToHex(p2sh20Lock(redeem)),
    bytesize: contract.bytesize,
    contractType: contract.contractType,
  };
}
