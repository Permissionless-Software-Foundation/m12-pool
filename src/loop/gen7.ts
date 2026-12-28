/**
 * Gen-7 epoch helpers for the M12Pool33 (Gen-6 contract type) settle flow.
 *
 * Gen-7 is a 4-day M12Pool33 epoch:
 *   windowStart 983124 + window 576 -> unlock (CLTV floor) 983700
 *   P2SH32 mainnet: bitcoincash:pvgwrxah5cftxj0upwp04py5qzwqy9hj0xy89svmjw8s9zr90r9tu4xdjnl82
 *   scriptHash (hash256): 10e19bb7a612b349fc0b82fa8494009c0216f2798872c19b938f02886578cabe
 *
 * M12Pool33 has NO feeCeiling constructor arg. The in-script fee bound is
 * `fee <= 600 * nInputs + 2000` (both settle and carry-over paths). For the
 * settle builder the fee is pinned to the EXACT serialized final tx size
 * (signatures are 65-byte Schnorr+sighash pushes on every input), which also
 * has to clear the 1 sat/B relay minimum and the formula bound.
 *
 * Pure/offline helpers: no network, no keys, no broadcast.
 */

import { decodeCashAddress, hash160, hash256, hexToBin, binToHex } from '@bitauth/libauth';
import {
  GEN0_LOOP,
  GEN6_CONTRACT_TYPE,
  gen6FeeBound,
  isGen6Config,
  makeLoopConfig,
  p2pkhAddress,
  poolInputValueSatoshis,
  poolUtxos,
  type LoopConfig,
  type LoopPayoutTarget,
  type LoopUtxo,
} from './config.js';
import {
  aggregateScores,
  type Attestation,
  type OperatorRole,
  type PayoutPlan,
} from './aggregate.js';
import { buildSettlement, type BuildResult } from './build.js';
import {
  composeSettlementTx,
  decodeSettlementTx,
  estimateFinalTxSize,
  validateSettlementTx,
} from './tx.js';
import type { PoolParams } from '../lib/pool.js';

/** Gen-7 epoch label used in plans / partials. */
export const GEN7_EPOCH = 'gen7-983700';
/** Gen-7 mainnet P2SH32 pool address. */
export const GEN7_POOL_ADDRESS =
  'bitcoincash:pvgwrxah5cftxj0upwp04py5qzwqy9hj0xy89svmjw8s9zr90r9tu4xdjnl82';
/** Gen-7 P2SH32 script hash = hash256(redeemScript), 64 hex. */
export const GEN7_SCRIPT_HASH =
  '10e19bb7a612b349fc0b82fa8494009c0216f2798872c19b938f02886578cabe';
/** Gen-7 CLTV floor = windowStart 983124 + window 576. */
export const GEN7_WINDOW_OPEN_HEIGHT = 983_700n;
/** Embedded funding UTXO (50 000 sats). Extra canary UTXOs may be added. */
export const GEN7_FUNDING_UTXO: LoopUtxo = {
  txid: '1a772b2d9d39e0b4a3c50d2494a21c90ad230ffcc3cfaa2865a8b12c1e458d95',
  vout: 0,
  valueSatoshis: 50_000n,
};
/** Gen-7 payout split: 80% operators (equal op1/op2) / 20% treasury. */
export const GEN7_TREASURY_SHARE_BPS = 2000;
/** Gen-7 payout destinations (hash160s match the embedded keys/treasury). */
export const GEN7_PAYOUT_ADDRESSES = {
  sam: 'bitcoincash:qrkmgmrt2gh5432gfzs0gx9gq6c3lg6wngpuh0yk95',
  devops: 'bitcoincash:qqj8dxmr40gklc9agc0jj6rq629c3lsejc9ppfl0g0',
  treasury: 'bitcoincash:qq3vs4j7q4kveulctxhd592gf4ajvp99lgpganu56e',
} as const;

/**
 * Parse a Gen-7 / M12Pool33 params document into PoolParams. Accepts
 * `{ params: {...} }` or the bare params object. There is NO feeCeiling arg;
 * a stray feeCeiling copied from a Gen-5 template is ignored (M12Pool33's fee
 * bound is the in-script formula).
 */
export function parseGen7Params(raw: unknown): PoolParams {
  if (!raw || typeof raw !== 'object') throw new Error('params JSON must be an object');
  const doc = raw as Record<string, unknown>;
  const source = ((doc.params ?? doc) as Record<string, unknown>) ?? {};
  const pubkey = (value: unknown, label: string): Uint8Array => {
    if (typeof value !== 'string' || !/^0[23][0-9a-fA-F]{64}$/.test(value)) {
      throw new Error(`params.${label} must be a 33-byte compressed pubkey hex, got ${String(value)}`);
    }
    return hexToBin(value.toLowerCase());
  };
  const treasuryValue = source.treasury;
  if (typeof treasuryValue !== 'string' || !/^[0-9a-fA-F]{40}$/.test(treasuryValue)) {
    throw new Error(`params.treasury must be a 20-byte hash160 hex, got ${String(treasuryValue)}`);
  }
  const integer = (value: unknown, label: string): bigint => {
    if (value === undefined || value === null || value === '') {
      throw new Error(`params.${label} is required`);
    }
    if (typeof value === 'bigint') return value;
    if (typeof value === 'number' && Number.isSafeInteger(value)) return BigInt(value);
    if (typeof value === 'string' && /^[0-9]+$/.test(value.trim())) return BigInt(value.trim());
    throw new Error(`params.${label} must be a non-negative integer, got ${String(value)}`);
  };
  return {
    op1: pubkey(source.op1, 'op1'),
    op2: pubkey(source.op2, 'op2'),
    op3: pubkey(source.op3, 'op3'),
    treasury: hexToBin(treasuryValue.toLowerCase()),
    windowStart: integer(source.windowStart, 'windowStart'),
    window: integer(source.window, 'window'),
  };
}

/** Whitelisted P2PKH targets derived from the params (sam/op1, devops/op2, treasury). */
export function payoutTargetsFromParams(params: PoolParams): Record<'sam' | 'devops' | 'treasury', LoopPayoutTarget> {
  const target = (
    role: LoopPayoutTarget['role'],
    hash160Hex: string,
  ): LoopPayoutTarget => ({
    role,
    hash160Hex,
    cashAddress: p2pkhAddress(hash160Hex),
  });
  return {
    sam: target('op1', binToHex(hash160(params.op1))),
    devops: target('op2', binToHex(hash160(params.op2))),
    treasury: target('treasury', binToHex(params.treasury)),
  };
}

/** Build a Gen-6/P2SH32-gen6 loop config for the given M12Pool33 params + UTXO set. */
export function makeGen7LoopConfig(
  params: PoolParams,
  utxos: readonly LoopUtxo[],
  label: string = GEN7_EPOCH,
): LoopConfig {
  if (utxos.length === 0) throw new Error('Gen-7 config needs at least one pool UTXO');
  return makeLoopConfig({
    label,
    contractType: GEN6_CONTRACT_TYPE,
    params,
    utxo: utxos[0]!,
    utxos,
    payout: payoutTargetsFromParams(params),
    operators: ['op1', 'op2'],
  });
}

export interface Gen7Expectations {
  poolAddress?: string;
  scriptHash?: string;
  windowOpenHeight?: bigint;
}

/** Hard assertions for the Gen-7 M12Pool33 instance (P2SH32-gen6, unlock 983700). */
export function assertGen7Config(config: LoopConfig, expected: Gen7Expectations = {}): void {
  const wantAddress = expected.poolAddress ?? GEN7_POOL_ADDRESS;
  const wantHash = expected.scriptHash ?? GEN7_SCRIPT_HASH;
  const wantHeight = expected.windowOpenHeight ?? GEN7_WINDOW_OPEN_HEIGHT;
  if (!isGen6Config(config) || config.contractType !== GEN6_CONTRACT_TYPE) {
    throw new Error(
      `ASSERTION FAILED: contractType ${config.contractType} != ${GEN6_CONTRACT_TYPE} (M12Pool33)`,
    );
  }
  if (config.scriptHash !== wantHash) {
    throw new Error(
      `ASSERTION FAILED: derived scriptHash ${config.scriptHash} != expected ${wantHash} ` +
        '(params are wrong — DO NOT proceed)',
    );
  }
  if (config.poolAddress !== wantAddress) {
    throw new Error(
      `ASSERTION FAILED: derived pool address ${config.poolAddress} != expected ${wantAddress}`,
    );
  }
  if (config.lockingBytecodeHex !== `aa20${wantHash}87`) {
    throw new Error(
      `ASSERTION FAILED: derived locking bytecode ${config.lockingBytecodeHex} != aa20${wantHash}87`,
    );
  }
  if (config.windowOpenHeight !== wantHeight) {
    throw new Error(
      `ASSERTION FAILED: derived windowOpenHeight ${config.windowOpenHeight} != expected ` +
        `${wantHeight} (params are wrong — DO NOT proceed)`,
    );
  }
  const decoded = decodeCashAddress(wantAddress);
  if (typeof decoded === 'string') throw new Error(`ASSERTION FAILED: invalid pool address: ${decoded}`);
  if (decoded.prefix !== 'bitcoincash' || decoded.type !== 'p2sh' || decoded.payload.length !== 32) {
    throw new Error(
      `ASSERTION FAILED: pool address must be mainnet P2SH32, got ${decoded.prefix}/${decoded.type}/${decoded.payload.length}`,
    );
  }
  if (binToHex(decoded.payload) !== wantHash) {
    throw new Error(
      `ASSERTION FAILED: pool address payload ${binToHex(decoded.payload)} != scriptHash ${wantHash}`,
    );
  }
}

/** Equal-score 2-op attestations -> 50/50 operator split of the 80% operator pool. */
export function equalSplitAttestations(): Attestation[] {
  return [
    { from: 'op2', to: 'op1', score: 100 },
    { from: 'op1', to: 'op2', score: 100 },
  ];
}

export interface ExactFeeSettlementResult {
  built: BuildResult;
  plan: PayoutPlan;
  /** Fee pinned to the exact serialized final tx size. */
  feeSats: bigint;
  finalSizeBytes: number;
  /** 600 * nInputs + 2000 (M12Pool33 in-script bound). */
  feeBoundSats: bigint;
  inputCount: number;
  sumInSats: bigint;
}

export interface BuildExactFeeOptions {
  epoch?: string;
  treasuryShareBps?: number;
  attestations?: Attestation[];
  operators?: readonly OperatorRole[];
}

/**
 * Build the unsigned Gen-7 settle with fee == EXACT serialized final tx size.
 *
 * Iterates because the output-value varints can shift the final size by a byte
 * when the fee changes. The result is then run through buildSettlement (which
 * validates conservation, whitelist, locktime, formula fee bound and the 1
 * sat/B relay minimum) and re-checked to prove fee == exact final size.
 */
export function buildExactFeeSettlement(
  config: LoopConfig,
  options: BuildExactFeeOptions = {},
): ExactFeeSettlementResult {
  if (!isGen6Config(config)) {
    throw new Error('exact-fee Gen-7 settle builder requires an M12Pool33 (p2sh32-gen6) config');
  }
  const inputCount = poolUtxos(config).length;
  const sumInSats = poolInputValueSatoshis(config);
  const feeBoundSats = gen6FeeBound(inputCount);
  const epoch = options.epoch ?? config.label ?? GEN7_EPOCH;
  const treasuryShareBps = options.treasuryShareBps ?? GEN7_TREASURY_SHARE_BPS;
  const attestations = options.attestations ?? equalSplitAttestations();
  const operators = options.operators ?? (['op1', 'op2'] as const);

  let candidateFee = 0n;
  let plan!: PayoutPlan;
  let unsignedTxHex = '';
  let finalSizeBytes = 0;
  for (let i = 0; i < 8; i += 1) {
    plan = aggregateScores({
      attestations,
      operators,
      epoch,
      feeBudgetSats: candidateFee,
      poolValueSats: sumInSats,
      treasuryShareBps,
    });
    unsignedTxHex = composeSettlementTx(config, plan);
    finalSizeBytes = estimateFinalTxSize(config, unsignedTxHex);
    if (BigInt(finalSizeBytes) === plan.feeSats) break;
    candidateFee = BigInt(finalSizeBytes);
  }
  if (BigInt(finalSizeBytes) !== plan.feeSats) {
    throw new Error(
      `exact fee did not converge: plan fee ${plan.feeSats} != final size ${finalSizeBytes}`,
    );
  }
  if (plan.feeSats > feeBoundSats) {
    throw new Error(
      `exact settle fee ${plan.feeSats} sats exceeds the M12Pool33 fee bound ${feeBoundSats} ` +
        `(600 * ${inputCount} + 2000)`,
    );
  }
  const built = buildSettlement(config, plan);
  if (BigInt(built.estimatedFinalSizeBytes) !== plan.feeSats) {
    throw new Error(
      `POST-CHECK FAILED: built final size ${built.estimatedFinalSizeBytes} != plan fee ${plan.feeSats}`,
    );
  }
  // Re-validate the written unsigned tx with the plan (throws on any mismatch).
  validateSettlementTx(built.unsignedTxHex, config, plan);
  return {
    built,
    plan,
    feeSats: plan.feeSats,
    finalSizeBytes: built.estimatedFinalSizeBytes,
    feeBoundSats,
    inputCount,
    sumInSats,
  };
}

/** Parse a `txid:vout:value` extra-UTXO CLI spec (canary payment UTXOs). */
export function parseExtraUtxoSpec(spec: string): LoopUtxo {
  const parts = spec.trim().split(':');
  if (parts.length !== 3) {
    throw new Error(`extra utxo must be txid:vout:valueSats, got '${spec}'`);
  }
  const [txidRaw, voutRaw, valueRaw] = parts as [string, string, string];
  const txid = txidRaw.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error(`extra utxo txid must be 64 hex, got '${txidRaw}'`);
  if (!/^[0-9]+$/.test(voutRaw)) throw new Error(`extra utxo vout must be a non-negative integer, got '${voutRaw}'`);
  if (!/^[0-9]+$/.test(valueRaw)) throw new Error(`extra utxo value must be a positive integer, got '${valueRaw}'`);
  const valueSatoshis = BigInt(valueRaw);
  if (valueSatoshis <= 0n) throw new Error(`extra utxo value must be positive, got '${valueRaw}'`);
  return { txid, vout: Number(voutRaw), valueSatoshis };
}

/**
 * Merge UTXO lists deterministically: base order first, then extras not
 * already present. A duplicate outpoint with a conflicting value is rejected.
 */
export function mergeUtxos(
  base: readonly LoopUtxo[],
  extras: readonly LoopUtxo[],
): LoopUtxo[] {
  const byOutpoint = new Map<string, LoopUtxo>();
  const ordered: LoopUtxo[] = [];
  for (const utxo of [...base, ...extras]) {
    const outpoint = `${utxo.txid}:${utxo.vout}`;
    const existing = byOutpoint.get(outpoint);
    if (existing) {
      if (existing.valueSatoshis !== utxo.valueSatoshis) {
        throw new Error(
          `conflicting values for UTXO ${outpoint}: ${existing.valueSatoshis} vs ${utxo.valueSatoshis}`,
        );
      }
      continue;
    }
    const copy = { ...utxo };
    byOutpoint.set(outpoint, copy);
    ordered.push(copy);
  }
  return ordered;
}

export type PartialRole = 'op1' | 'op2';

export interface Gen7PartialSignature {
  schema: 1;
  epoch: string;
  role: PartialRole;
  wallet: string;
  sighashType: '0x61';
  locktime: number;
  inputCount: number;
  /** hash256 of the raw unsigned tx bytes (binds the partial to one build). */
  unsignedTxHash: string;
  /** One 65-byte Schnorr signature + 0x61 sighash per input, in tx order. */
  signatures: string[];
}

export interface CreatePartialOptions {
  unsignedTxHex: string;
  role: PartialRole;
  wallet: string;
  signatures: readonly string[];
  epoch?: string;
}

/** Build a partial-signature document and validate its shape against the tx. */
export function createPartialSignature(options: CreatePartialOptions): Gen7PartialSignature {
  const tx = decodeSettlementTx(options.unsignedTxHex);
  const unsignedTxHash = binToHex(
    hash256(hexToBin(options.unsignedTxHex.trim().replace(/^0x/i, ''))),
  );
  const doc: Gen7PartialSignature = {
    schema: 1,
    epoch: options.epoch ?? GEN7_EPOCH,
    role: options.role,
    wallet: options.wallet,
    sighashType: '0x61',
    locktime: tx.locktime,
    inputCount: tx.inputs.length,
    unsignedTxHash,
    signatures: options.signatures.map((sig) => sig.trim().toLowerCase()),
  };
  validatePartialSignature(doc, options.unsignedTxHex);
  return doc;
}

/** Validate a partial-signature JSON document (and optionally bind it to a tx/role). */
export function validatePartialSignature(
  raw: unknown,
  unsignedTxHex?: string,
  expectedRole?: PartialRole,
): Gen7PartialSignature {
  if (!raw || typeof raw !== 'object') throw new Error('partial signature JSON must be an object');
  const doc = raw as Record<string, unknown>;
  if (doc.schema !== 1) throw new Error(`partial schema must be 1, got ${String(doc.schema)}`);
  const role = doc.role;
  if (role !== 'op1' && role !== 'op2') {
    throw new Error(`partial role must be op1 or op2, got ${String(role)}`);
  }
  if (expectedRole !== undefined && role !== expectedRole) {
    throw new Error(`partial role ${role} != expected ${expectedRole}`);
  }
  if (typeof doc.wallet !== 'string' || doc.wallet.length === 0) {
    throw new Error('partial wallet must be a non-empty string');
  }
  if (doc.sighashType !== '0x61') {
    throw new Error(`partial sighashType must be 0x61, got ${String(doc.sighashType)}`);
  }
  if (!Array.isArray(doc.signatures) || doc.signatures.length === 0) {
    throw new Error('partial signatures must be a non-empty array');
  }
  const signatures: string[] = [];
  for (let i = 0; i < doc.signatures.length; i += 1) {
    const value = doc.signatures[i];
    if (typeof value !== 'string' || !/^[0-9a-fA-F]{130}$/.test(value.trim())) {
      throw new Error(`partial signatures[${i}] must be a 65-byte (130 hex) signature`);
    }
    const clean = value.trim().toLowerCase();
    if (clean.slice(-2) !== '61') {
      throw new Error(`partial signatures[${i}] must end with sighash 0x61`);
    }
    signatures.push(clean);
  }
  const docEpoch = typeof doc.epoch === 'string' ? doc.epoch : GEN7_EPOCH;
  const locktime = Number(doc.locktime);
  const inputCount = Number(doc.inputCount);
  if (!Number.isInteger(locktime) || !Number.isInteger(inputCount) || inputCount < 1) {
    throw new Error('partial locktime/inputCount must be integers and inputCount >= 1');
  }
  if (typeof doc.unsignedTxHash !== 'string' || !/^[0-9a-f]{64}$/.test(doc.unsignedTxHash)) {
    throw new Error('partial unsignedTxHash must be 64 lowercase hex');
  }
  if (signatures.length !== inputCount) {
    throw new Error(
      `partial has ${signatures.length} signature(s), expected inputCount ${inputCount}`,
    );
  }
  if (unsignedTxHex !== undefined) {
    const cleanHex = unsignedTxHex.trim().replace(/^0x/i, '').toLowerCase();
    const tx = decodeSettlementTx(cleanHex);
    if (tx.inputs.length !== inputCount) {
      throw new Error(
        `partial inputCount ${inputCount} != transaction input count ${tx.inputs.length}`,
      );
    }
    if (tx.locktime !== locktime) {
      throw new Error(`partial locktime ${locktime} != transaction locktime ${tx.locktime}`);
    }
    const txHash = binToHex(hash256(hexToBin(cleanHex)));
    if (txHash !== doc.unsignedTxHash) {
      throw new Error(
        `partial unsignedTxHash ${doc.unsignedTxHash} does not match this unsigned tx (${txHash})`,
      );
    }
  }
  return {
    schema: 1,
    epoch: docEpoch,
    role,
    wallet: doc.wallet,
    sighashType: '0x61',
    locktime,
    inputCount,
    unsignedTxHash: doc.unsignedTxHash,
    signatures,
  };
}

/** Expected Gen-7 payout legs from a plan, in plan output order. */
export function expectedGen7Outputs(
  config: LoopConfig,
  plan: PayoutPlan,
): Array<{ label: string; valueSats: bigint; hash160Hex: string; address: string }> {
  const legs: Array<{ label: string; valueSats: bigint; target: LoopPayoutTarget }> = [
    { label: 'sam/op1', valueSats: plan.samSats, target: config.payout.sam },
    { label: 'devops/op2', valueSats: plan.devopsSats, target: config.payout.devops },
  ];
  if ((plan.op3Sats ?? 0n) > 0n) {
    const op3Hash = binToHex(hash160(config.params.op3));
    legs.push({
      label: 'op3',
      valueSats: plan.op3Sats,
      target: { role: 'op3', hash160Hex: op3Hash, cashAddress: p2pkhAddress(op3Hash) },
    });
  }
  if (plan.treasurySats > 0n) {
    legs.push({ label: 'treasury', valueSats: plan.treasurySats, target: config.payout.treasury });
  }
  return legs.map((leg) => ({
    label: leg.label,
    valueSats: leg.valueSats,
    hash160Hex: leg.target.hash160Hex,
    address: leg.target.cashAddress,
  }));
}

// Keep the documented payout address constant tied to the embedded keys.
if (GEN7_PAYOUT_ADDRESSES.sam !== GEN0_LOOP.payout.sam.cashAddress) {
  throw new Error('GEN7_PAYOUT_ADDRESSES.sam drifted from GEN0_LOOP.payout.sam');
}
if (GEN7_PAYOUT_ADDRESSES.devops !== GEN0_LOOP.payout.devops.cashAddress) {
  throw new Error('GEN7_PAYOUT_ADDRESSES.devops drifted from GEN0_LOOP.payout.devops');
}
if (GEN7_PAYOUT_ADDRESSES.treasury !== GEN0_LOOP.payout.treasury.cashAddress) {
  throw new Error('GEN7_PAYOUT_ADDRESSES.treasury drifted from GEN0_LOOP.payout.treasury');
}
