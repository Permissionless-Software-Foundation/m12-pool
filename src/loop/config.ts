/**
 * Deployed M12 pool configuration for the synthetic-week settlement loop.
 *
 * This module contains PUBLIC data only: the Gen-0 contract parameters, the
 * pool's single funding UTXO and the member payout targets. No private keys.
 *
 * The Gen-0 contract is already deployed and funded on mainnet; nothing here
 * deploys, compiles or re-parameterises it. `loadGen0Config()` cross-checks
 * every value against the committed deploy record (`docs/gen0-params.json`)
 * and against the committed artifact, so a drifted constant fails loudly
 * instead of producing an unspendable transaction.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Artifact } from 'cashscript';
import {
  binToHex,
  decodeCashAddress,
  encodeCashAddress,
  hash160,
  hexToBin,
} from '@bitauth/libauth';
import {
  ARTIFACT33_PATH,
  ARTIFACT32_PATH,
  ARTIFACT_PATH,
  REAL_PUBKEYS,
  addressInfo,
  addressInfo32,
  addressInfo33,
  instantiatePool,
  instantiatePool32,
  instantiatePool33,
  isGen6Type,
  offlineProvider,
  validateDeployParams,
  windowOpenHeight,
  type ContractType,
  type PoolParams,
  type Role,
} from '../lib/pool.js';

/**
 * Gen-5 (direct-to-contract) pool instances use the P2SH32 variant so the
 * announced pool address is a mainnet P2SH32 cashaddr (required by the
 * pin-service pool-registry adapter). Gen-0..4 legacy configs stay P2SH20.
 */
export const GEN5_CONTRACT_TYPE: ContractType = 'p2sh32';

/**
 * Gen-6 (M12Pool33) contract type. Opt in EXPLICITLY via
 * `makeLoopConfig({ contractType: GEN6_CONTRACT_TYPE })`: P2SH32 like Gen-5
 * (lesson from Gen-5: the default was P2SH20), permissionless carry-over,
 * input-proportional fee bound `600 * nInputs + 2000` (no feeCeiling arg).
 */
export const GEN6_CONTRACT_TYPE: ContractType = 'p2sh32-gen6';

/** In-script fee bound for M12Pool33 (both paths): 600 sats/input + 2000. */
export const GEN6_FEE_PER_INPUT_SATS = 600n;
export const GEN6_FEE_BASE_SATS = 2_000n;

/** `fee <= 600 * nInputs + 2000` (the M12Pool33 in-script bound). */
export function gen6FeeBound(inputCount: number | bigint): bigint {
  return GEN6_FEE_PER_INPUT_SATS * BigInt(inputCount) + GEN6_FEE_BASE_SATS;
}

/** True when `config` is a Gen-6 M12Pool33 instance. */
export function isGen6Config(config: Pick<LoopConfig, 'contractType'>): boolean {
  return isGen6Type(config.contractType);
}

/**
 * The fee ceiling that actually applies to a tx with `inputCount` pool inputs:
 *  - Gen-0..5: the fixed constructor feeCeiling.
 *  - Gen-6 M12Pool33: the input-proportional formula `600 * nInputs + 2000`.
 */
export function maxFeeSats(config: LoopConfig, inputCount: number): bigint {
  if (isGen6Config(config)) return gen6FeeBound(inputCount);
  return config.feeCeilingSats;
}

/** Payout legs the loop harness can pay. `op3` (Chris) is standby for Gen-0. */
export type PayoutLeg = 'sam' | 'devops' | 'treasury';

/** Operator ids in the loop; op3 is the human slot (Gen-4). */
export type LoopOperator = 'op1' | 'op2' | 'op3';

export interface LoopPayoutTarget {
  /** Contract role this P2PKH destination must hash to ('op1', 'op2' or treasury). */
  role: Role | 'treasury';
  /** 20-byte hash160 of the payout address, hex. */
  hash160Hex: string;
  /** Mainnet cash address (display only; the tx stores raw locking bytecode). */
  cashAddress: string;
}

export interface LoopUtxo {
  txid: string;
  vout: number;
  valueSatoshis: bigint;
}

export interface LoopConfig {
  label: string;
  /** Constructor params of the deployed contract instance. */
  params: PoolParams;
  /**
   * Pool contract/locking type: 'p2sh20' (Gen-0..4), 'p2sh32' (Gen-5
   * M12Pool32) or 'p2sh32-gen6' (Gen-6 M12Pool33, P2SH32 + permissionless
   * carry-over).
   */
  contractType: ContractType;
  /** Optimised redeem script (hex) of this exact instance. */
  redeemScriptHex: string;
  /** P2SH20/P2SH32 locking bytecode holding the pool funds (hex). */
  lockingBytecodeHex: string;
  /** Script hash (hex): hash160 for P2SH20, hash256 for P2SH32. */
  scriptHash: string;
  /** Mainnet P2SH address of the pool (display only). */
  poolAddress: string;
  /**
   * Primary pool UTXO. Legacy single-input configs spend only this UTXO;
   * gather (Gen-5) configs also populate {@link utxos} and spend them all.
   */
  utxo: LoopUtxo;
  /**
   * Every pool UTXO the settlement gathers (Gen-5 direct-to-contract).
   * Absent on legacy configs, where the spend set is `[utxo]`.
   */
  utxos?: readonly LoopUtxo[];
  payout: Record<PayoutLeg, LoopPayoutTarget>;
  /** Absolute CLTV height: no spend before this block. */
  windowOpenHeight: bigint;
  /**
   * Sats the spend may burn. Gen-0..5: the fixed constructor feeCeiling.
   * Gen-6 M12Pool33: the input-proportional formula bound for the configured
   * input set (`600 * n + 2000`); tx validation uses {@link maxFeeSats} with
   * the transaction's own input count.
   */
  feeCeilingSats: bigint;
  /** Operators who participate in the loop round (2-op or 3-op). */
  operators: readonly LoopOperator[];
}

export interface LoopConfigInput {
  label: string;
  params: PoolParams;
  /** Primary pool UTXO. When `utxos` is omitted the spend set is `[utxo]`. */
  utxo: LoopUtxo;
  /**
   * Full gather set (Gen-5). Must include `utxo`; the settlement spends EVERY
   * entry. Omit for legacy single-input configs.
   */
  utxos?: readonly LoopUtxo[];
  payout: Record<PayoutLeg, LoopPayoutTarget>;
  operators?: readonly LoopOperator[];
  /**
   * Pool contract type. Defaults to 'p2sh20' (legacy Gen-0..4); Gen-5 callers
   * pass GEN5_CONTRACT_TYPE ('p2sh32'); Gen-6 (M12Pool33) callers pass
   * GEN6_CONTRACT_TYPE ('p2sh32-gen6') explicitly.
   */
  contractType?: ContractType;
  artifact?: Artifact;
}

/** Committed Gen-0 deploy record (generated by `npm run address`). */
export const GEN0_RECORD_PATH = new URL('../../docs/gen0-params.json', import.meta.url);

/**
 * Gen-0 synthetic-week instance as deployed. `loadGen0Config()` re-derives all
 * of this from the params + artifact and asserts it matches.
 */
export const GEN0_LOOP = {
  label: 'gen0-synthetic-week',
  address: 'bitcoincash:pru3catph4zuz50d3nj9d6vcyjjfxlzygqd6xe2rpk',
  scriptHash: 'f91c7561bd45c151ed8ce456e99824a4937c4440',
  lockingBytecode: 'a914f91c7561bd45c151ed8ce456e99824a4937c444087',
  redeemScriptHex:
    '0210275c03bdf90e1422c8565e056cccf3f859aeda15484d7b2604a5fa21029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c92102b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab21023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad07828c7f7701618800895a7a925b7a925c7a925d7a9200547a635b795579ac635b79008a8b6868537a635b795579ac635b79008a8b68687b635b795579ac635b79008a8b686852a269557a567a93b17502a914c1a97e01877e0000006576c39f766b6376c754798876ce8277009d527978c69372777b8b686c916675c400a069006576c49f766b6376d18277009d54796376cd5479886776cd0376a9145779a97e0288ac7e8778cd0376a9145979a97e0288ac7e879b78cd0376a9145a79a97e0288ac7e879b78cd0376a9145b797e0288ac7e879b69686ecc937b757c8b686c9166756e9400a26994577aa1696d6d6d6d7551',
  treasuryHash160: '22c8565e056cccf3f859aeda15484d7b2604a5fa',
  windowStart: 981437n,
  window: 12n,
  windowOpenHeight: 981449n,
  feeCeilingSats: 10_000n,
  /** The funded pool UTXO (txid 7a79…7821, vout 0, 50 000 sats). */
  utxo: {
    txid: '7a7955f47d88e172febb00e86ffba54d9552ca085ce3e64cff743f728a2d7821',
    vout: 0,
    valueSatoshis: 50_000n,
  },
  payout: {
    sam: {
      role: 'op1',
      hash160Hex: 'edb46c6b522f4ac54848a0f418a806b11fa34e9a',
      cashAddress: 'bitcoincash:qrkmgmrt2gh5432gfzs0gx9gq6c3lg6wngpuh0yk95',
    },
    devops: {
      role: 'op2',
      hash160Hex: '24769b63abd16fe0bd461f296860d28b88fe1996',
      cashAddress: 'bitcoincash:qqj8dxmr40gklc9agc0jj6rq629c3lsejc9ppfl0g0',
    },
    treasury: {
      role: 'treasury',
      hash160Hex: '22c8565e056cccf3f859aeda15484d7b2604a5fa',
      cashAddress: 'bitcoincash:qq3vs4j7q4kveulctxhd592gf4ajvp99lgpganu56e',
    },
  },
  operators: ['op1', 'op2'] as const,
} as const;

let cachedArtifact: Artifact | undefined;

/** Committed artifact (do not recompile for the loop harness). */
export function loadArtifact(): Artifact {
  cachedArtifact ??= JSON.parse(readFileSync(fileURLToPath(ARTIFACT_PATH), 'utf8')) as Artifact;
  return cachedArtifact;
}

let cachedArtifact32: Artifact | undefined;

/** Committed Gen-5 P2SH32 artifact (M12Pool32.cash). */
export function loadArtifact32(): Artifact {
  cachedArtifact32 ??= JSON.parse(readFileSync(fileURLToPath(ARTIFACT32_PATH), 'utf8')) as Artifact;
  return cachedArtifact32;
}

let cachedArtifact33: Artifact | undefined;

/** Committed Gen-6 P2SH32 artifact (M12Pool33.cash, permissionless carry-over). */
export function loadArtifact33(): Artifact {
  cachedArtifact33 ??= JSON.parse(readFileSync(fileURLToPath(ARTIFACT33_PATH), 'utf8')) as Artifact;
  return cachedArtifact33;
}

export function hash160ToP2pkhLock(hash160Hex: string): Uint8Array {
  return Uint8Array.from([0x76, 0xa9, 0x14, ...hexToBin(hash160Hex), 0x88, 0xac]);
}

export function p2pkhAddress(hash160Hex: string): string {
  const encoded = encodeCashAddress({
    prefix: 'bitcoincash',
    type: 'p2pkh',
    payload: hexToBin(hash160Hex),
  });
  if (typeof encoded === 'string') throw new Error(`invalid payout hash160: ${encoded}`);
  return encoded.address;
}

function deriveParams(): PoolParams {
  return {
    op1: hexToBin(REAL_PUBKEYS.op1),
    op2: hexToBin(REAL_PUBKEYS.op2),
    op3: hexToBin(REAL_PUBKEYS.op3),
    treasury: hexToBin(GEN0_LOOP.treasuryHash160),
    windowStart: GEN0_LOOP.windowStart,
    window: GEN0_LOOP.window,
    feeCeiling: GEN0_LOOP.feeCeilingSats,
  };
}

function requireFeeCeiling(params: PoolParams): bigint {
  if (params.feeCeiling === undefined) {
    throw new Error('Gen-0..5 pool params require feeCeiling');
  }
  return params.feeCeiling;
}

/**
 * Build an immutable loop config from explicit params and payout targets.
 * Payout hash160s are checked against the contract's whitelist (hash160(op1),
 * hash160(op2), treasury) so a config cannot pay an unauthorised address.
 */
export function makeLoopConfig(input: LoopConfigInput): LoopConfig {
  const { params } = input;
  const contractType: ContractType = input.contractType ?? 'p2sh20';
  const gen6 = isGen6Type(contractType);
  const artifact =
    input.artifact ??
    (gen6 ? loadArtifact33() : contractType === 'p2sh32' ? loadArtifact32() : loadArtifact());
  const info = gen6
    ? addressInfo33(artifact, params, offlineProvider())
    : contractType === 'p2sh32'
      ? addressInfo32(artifact, params, offlineProvider())
      : addressInfo(artifact, params, offlineProvider());
  const expected: Record<PayoutLeg, string> = {
    sam: binToHex(hash160(params.op1)),
    devops: binToHex(hash160(params.op2)),
    treasury: binToHex(params.treasury),
  };
  for (const leg of ['sam', 'devops', 'treasury'] as const) {
    const target = input.payout[leg];
    if (!/^[0-9a-f]{40}$/.test(target.hash160Hex)) {
      throw new Error(`${leg} payout hash160 must be 40 lowercase hex chars`);
    }
    if (target.hash160Hex !== expected[leg]) {
      throw new Error(
        `${leg} payout hash160 ${target.hash160Hex} is not whitelisted by the contract ` +
          `(expected ${expected[leg]})`,
      );
    }
    const decoded = decodeCashAddress(target.cashAddress);
    if (typeof decoded === 'string') {
      throw new Error(`${leg} payout address is invalid: ${decoded}`);
    }
    if (binToHex(decoded.payload) !== target.hash160Hex) {
      throw new Error(`${leg} payout address does not decode to its hash160`);
    }
  }
  const utxos = [...(input.utxos ?? [input.utxo])];
  if (utxos.length === 0) throw new Error('pool spend set must contain at least one UTXO');
  const seenOutpoints = new Set<string>();
  for (const utxo of utxos) {
    if (utxo.valueSatoshis <= 0n) throw new Error('pool UTXO value must be positive');
    if (!/^[0-9a-f]{64}$/.test(utxo.txid)) {
      throw new Error('pool UTXO txid must be 64 lowercase hex chars');
    }
    if (!Number.isSafeInteger(utxo.vout) || utxo.vout < 0) {
      throw new Error('pool UTXO vout must be a non-negative safe integer');
    }
    const outpoint = `${utxo.txid}:${utxo.vout}`;
    if (seenOutpoints.has(outpoint)) {
      throw new Error(`duplicate pool UTXO outpoint ${outpoint}`);
    }
    seenOutpoints.add(outpoint);
  }
  // The primary `utxo` must be one of the gathered UTXOs.
  const primaryOutpoint = `${input.utxo.txid}:${input.utxo.vout}`;
  if (!seenOutpoints.has(primaryOutpoint)) {
    throw new Error(`primary pool UTXO ${primaryOutpoint} is not in the gather set`);
  }

  // Cross-check the CashScript instance's own locking bytecode (network-independent).
  const instanceLock = gen6
    ? instantiatePool33(artifact, params, offlineProvider()).lockingBytecode
    : contractType === 'p2sh32'
      ? instantiatePool32(artifact, params, offlineProvider()).lockingBytecode
      : instantiatePool(artifact, params, offlineProvider()).lockingBytecode;
  if (instanceLock !== info.lockingBytecodeHex) {
    throw new Error('CashScript instance locking bytecode disagrees with addressInfo');
  }

  return {
    label: input.label,
    params,
    contractType,
    redeemScriptHex: info.redeemScriptHex,
    lockingBytecodeHex: info.lockingBytecodeHex,
    scriptHash: info.scriptHash,
    poolAddress: info.mainnet,
    utxo: { ...utxos[0]! },
    ...(input.utxos ? { utxos: utxos.map((utxo) => ({ ...utxo })) } : {}),
    payout: {
      sam: { ...input.payout.sam },
      devops: { ...input.payout.devops },
      treasury: { ...input.payout.treasury },
    },
    windowOpenHeight: windowOpenHeight(params),
    // Gen-6 has no feeCeiling constructor arg: report the formula bound for
    // the configured input set (validation still uses the tx input count).
    feeCeilingSats: gen6
      ? gen6FeeBound(utxos.length)
      : requireFeeCeiling(params),
    operators: input.operators ?? ['op1', 'op2'],
  };
}

/**
 * Load and verify the deployed Gen-0 loop config.
 *
 * Fails if the committed deploy record, the committed artifact and the
 * constants above disagree on any parameter, script hash, address, redeem
 * script or window height. This is the only way the CLI commands obtain a
 * config, so a partial redeploy cannot silently break the loop.
 */
export function loadGen0Config(): LoopConfig {
  const record = JSON.parse(readFileSync(fileURLToPath(GEN0_RECORD_PATH), 'utf8')) as {
    vmTarget?: string;
    treasury?: string;
    currentHeightAtGeneration?: string;
    instances?: Array<{
      label: string;
      params: {
        op1: string;
        op2: string;
        op3: string;
        treasury: string;
        windowStart: string;
        window: string;
        feeCeiling: string;
      };
      windowOpensAtHeight: string;
      scriptHash: string;
      address: string;
      lockingBytecode: string;
      redeemScriptHex: string;
    }>;
  };

  const params = deriveParams();
  validateDeployParams(params, {
    currentHeight: record.currentHeightAtGeneration ?? 0,
  });

  const config = makeLoopConfig({
    label: GEN0_LOOP.label,
    params,
    utxo: GEN0_LOOP.utxo,
    payout: GEN0_LOOP.payout,
    operators: GEN0_LOOP.operators,
  });

  const instance = record.instances?.find((entry) => entry.label === GEN0_LOOP.label);
  if (!instance) throw new Error(`deploy record has no instance labelled ${GEN0_LOOP.label}`);
  const expected = {
    op1: binToHex(params.op1),
    op2: binToHex(params.op2),
    op3: binToHex(params.op3),
    treasury: binToHex(params.treasury),
    windowStart: params.windowStart.toString(),
    window: params.window.toString(),
    feeCeiling: requireFeeCeiling(params).toString(),
  };
  for (const [key, value] of Object.entries(expected)) {
    const recorded = (instance.params as Record<string, string>)[key];
    if (recorded !== value) {
      throw new Error(`deploy record ${key} is ${recorded}, expected ${value}`);
    }
  }
  const checks: Array<[string, string, string]> = [
    ['windowOpensAtHeight', instance.windowOpensAtHeight, config.windowOpenHeight.toString()],
    ['scriptHash', instance.scriptHash, config.scriptHash],
    ['address', instance.address, config.poolAddress],
    ['lockingBytecode', instance.lockingBytecode, config.lockingBytecodeHex],
    ['redeemScriptHex', instance.redeemScriptHex, config.redeemScriptHex],
  ];
  for (const [label, recorded, derived] of checks) {
    if (recorded !== derived) {
      throw new Error(`deploy record ${label} is ${recorded}, derived ${derived}`);
    }
  }
  // The constants above are documentation; assert them too so a stray edit fails.
  if (config.poolAddress !== GEN0_LOOP.address) {
    throw new Error(`pool address ${config.poolAddress} != documented ${GEN0_LOOP.address}`);
  }
  if (config.lockingBytecodeHex !== GEN0_LOOP.lockingBytecode) {
    throw new Error('pool locking bytecode differs from the documented constant');
  }
  if (config.redeemScriptHex !== GEN0_LOOP.redeemScriptHex) {
    throw new Error('pool redeem script differs from the documented constant');
  }
  if (record.treasury !== GEN0_LOOP.treasuryHash160) {
    throw new Error('deploy record treasury differs from the documented constant');
  }
  return config;
}

/**
 * P2PKH payout target for one of the three embedded operator keys.
 * op1/op2 match config.payout.sam/devops; op3 is derived from params.op3 so
 * Gen-3 configs stay unchanged while Gen-4 can pay the standby key's hash160.
 */
export function operatorPayoutTarget(config: LoopConfig, role: LoopOperator): LoopPayoutTarget {
  const hash160Hex =
    role === 'op1'
      ? config.payout.sam.hash160Hex
      : role === 'op2'
        ? config.payout.devops.hash160Hex
        : binToHex(hash160(config.params.op3));
  return { role, hash160Hex, cashAddress: p2pkhAddress(hash160Hex) };
}

/**
 * The full pool UTXO gather set. Legacy configs without `utxos` spend `[utxo]`.
 */
export function poolUtxos(config: LoopConfig): readonly LoopUtxo[] {
  return config.utxos && config.utxos.length > 0 ? config.utxos : [config.utxo];
}

/** Sum of every pool UTXO the settlement gathers (sumIn at settlement time). */
export function poolInputValueSatoshis(config: LoopConfig): bigint {
  return poolUtxos(config).reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n);
}

/** Contract whitelist for settle outputs: hash160 of each embedded key + treasury. */
export function whitelistedP2pkhHash160s(config: LoopConfig): Set<string> {
  return new Set([
    binToHex(hash160(config.params.op1)),
    binToHex(hash160(config.params.op2)),
    binToHex(hash160(config.params.op3)),
    binToHex(config.params.treasury),
  ]);
}
