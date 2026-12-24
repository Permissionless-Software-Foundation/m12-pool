/**
 * Offline transaction primitives for the synthetic-week settlement loop.
 *
 * Everything here is pure/offline: composing the spend, computing the
 * SIGHASH_ALL|UTXOS|FORKID (0x61) preimage, signing/verifying one input and
 * evaluating the finished transaction with the BCH 2026 VM. No network calls
 * and no private-key logging.
 *
 * The pool spend is a P2SH unlock (P2SH20 for Gen-0..4 M12Pool, P2SH32 for
 * Gen-5 M12Pool32; the unlocking script shape is identical) of
 *   spend(sig s1, sig s2, sig s3, bool a1, bool a2, bool a3, bool carryOver)
 * with a1 = true, a2 = true, a3 = false, carryOver = false. CashScript pushes
 * arguments right-to-left, so the scriptSig is
 *   <carryOver> <a3> <a2> <a1> <s3> <s2> <s1> <redeemScript>
 * which the placeholder variant encodes with empty signature pushes.
 */

import { utils } from 'cashscript';
import {
  binToHex,
  decodeTransaction,
  encodeTransaction,
  encodeCashAddress,
  generateSigningSerializationBch,
  hashTransaction,
  hash256,
  hash160,
  hexToBin,
  secp256k1,
  createVirtualMachineBch2026,
  type Output,
  type TransactionCommon,
} from '@bitauth/libauth';
import {
  gen6FeeBound,
  hash160ToP2pkhLock,
  isGen6Config,
  makeLoopConfig,
  maxFeeSats,
  operatorPayoutTarget,
  p2pkhAddress,
  poolInputValueSatoshis,
  poolUtxos,
  whitelistedP2pkhHash160s,
  type LoopConfig,
  type LoopUtxo,
} from './config.js';
import type { PayoutPlan } from './aggregate.js';

/** SIGHASH_ALL (0x01) | SIGHASH_UTXOS (0x20) | SIGHASH_FORKID (0x40). */
export const SIGHASH_ALL_UTXOS_FORKID = 0x61;
/** Non-final sequence: locktime is enforced, BIP65 CLTV is active. */
export const NON_FINAL_SEQUENCE = 0xfffffffe;
export const SCHNORR_SIGNATURE_LENGTH = 64;
export const SIGNATURE_WITH_SIGHASH_LENGTH = 65;

const EMPTY = new Uint8Array(0);

/** Gen-0 settle always presents op1 + op2 and does not carry over. */
export const SETTLE_SELECTION = {
  a1: true,
  a2: true,
  a3: false,
  carryOver: false,
} as const;

/**
 * Consolidation (carry-over) selection: same 2-of-3 threshold (op1 + op2),
 * but `carryOver = true` so every output must return to the pool itself.
 */
export const CARRY_OVER_SELECTION = {
  a1: true,
  a2: true,
  a3: false,
  carryOver: true,
} as const;

export interface SpendSelection {
  a1: boolean;
  a2: boolean;
  a3: boolean;
  carryOver: boolean;
}

/** Build the P2SH unlocking bytecode (scriptSig) for this spend (P2SH20/P2SH32). */
export function encodeUnlockScript(
  redeemScriptHex: string,
  sigs: readonly [Uint8Array, Uint8Array, Uint8Array],
  selection: SpendSelection = SETTLE_SELECTION,
): Uint8Array {
  const args = [
    sigs[0],
    sigs[1],
    sigs[2],
    utils.encodeBool(selection.a1),
    utils.encodeBool(selection.a2),
    utils.encodeBool(selection.a3),
    utils.encodeBool(selection.carryOver),
  ];
  // CashScript pushes the arguments in reverse ABI order, then the redeem script.
  return utils.scriptToBytecode([...args.reverse(), hexToBin(redeemScriptHex)]);
}

/** The unsigned spend carries empty placeholder signatures. */
export function placeholderUnlockScript(
  config: LoopConfig,
  selection: SpendSelection = SETTLE_SELECTION,
): Uint8Array {
  return encodeUnlockScript(config.redeemScriptHex, [EMPTY, EMPTY, EMPTY], selection);
}

export interface PlanOutput extends Output {
  leg: 'sam' | 'devops' | 'op3' | 'treasury';
}

/**
 * Payout outputs derived from the plan: Sam, devops, op3 (3-op plans only when
 * nonzero), treasury, in that order. Zero-value legs are omitted (a 0-sat
 * P2PKH output is dust/non-standard).
 */
export function planOutputs(config: LoopConfig, plan: PayoutPlan): PlanOutput[] {
  const op3Sats = plan.op3Sats ?? 0n;
  const legs: Array<{ leg: PlanOutput['leg']; amount: bigint; hash160Hex: string }> = [
    { leg: 'sam', amount: plan.samSats, hash160Hex: config.payout.sam.hash160Hex },
    { leg: 'devops', amount: plan.devopsSats, hash160Hex: config.payout.devops.hash160Hex },
    {
      leg: 'op3',
      amount: op3Sats,
      hash160Hex: operatorPayoutTarget(config, 'op3').hash160Hex,
    },
    { leg: 'treasury', amount: plan.treasurySats, hash160Hex: config.payout.treasury.hash160Hex },
  ];
  const outputs = legs
    .filter((entry) => entry.amount > 0n)
    .map((entry) => ({
      leg: entry.leg,
      lockingBytecode: hash160ToP2pkhLock(entry.hash160Hex),
      valueSatoshis: entry.amount,
    }));
  if (outputs.length === 0) {
    throw new Error('plan produces no outputs (all payout legs are zero)');
  }
  return outputs;
}

export interface ComposeInputOverride {
  utxo: LoopUtxo;
  unlockingBytecode?: Uint8Array;
}

/** Overrides exist for negative tests; the CLI never uses them. */
export interface ComposeOverrides {
  inputs?: ComposeInputOverride[];
  outputs?: Output[];
}

function isPoolUtxo(utxo: LoopUtxo, config: LoopConfig): boolean {
  return poolUtxos(config).some(
    (expected) => expected.txid === utxo.txid && expected.vout === utxo.vout,
  );
}

/**
 * Compose the settlement transaction: every configured pool input (one for
 * legacy configs, N for a Gen-5 gather), pinned non-final sequence and
 * locktime, plan outputs. Returns raw hex.
 */
export function composeSettlementTx(
  config: LoopConfig,
  plan: PayoutPlan,
  overrides: ComposeOverrides = {},
): string {
  const inputs = overrides.inputs ??
    poolUtxos(config).map((utxo) => ({
      utxo,
      unlockingBytecode: placeholderUnlockScript(config),
    }));
  const outputs = overrides.outputs ?? planOutputs(config, plan);
  if (outputs.length === 0) throw new Error('a settlement needs at least one output');

  const transaction: TransactionCommon = {
    version: 2,
    locktime: Number(config.windowOpenHeight),
    inputs: inputs.map((input) => {
      const isPool = isPoolUtxo(input.utxo, config);
      return {
        outpointTransactionHash: hexToBin(input.utxo.txid),
        outpointIndex: input.utxo.vout,
        sequenceNumber: NON_FINAL_SEQUENCE,
        unlockingBytecode:
          input.unlockingBytecode ?? (isPool ? placeholderUnlockScript(config) : EMPTY),
      };
    }),
    outputs: outputs.map((output) => ({
      lockingBytecode: output.lockingBytecode,
      valueSatoshis: output.valueSatoshis,
      ...(output.token ? { token: output.token } : {}),
    })),
  };
  return binToHex(encodeTransaction(transaction));
}

export interface ConsolidationComposeOverrides {
  /** Overrides exist for negative tests; the CLI never uses them. */
  outputs?: Output[];
}

/**
 * Compose a carry-over consolidation transaction: spend every configured pool
 * UTXO (the selected consolidation subset) in ONE tx, with the carryOver
 * unlock selection, and send `sumIn - feeSats` back to the SAME pool locking
 * bytecode. Locktime is the CLTV floor (`windowStart + window`) and every
 * input is non-final, exactly like a settlement.
 */
export function composeConsolidationTx(
  config: LoopConfig,
  feeSats: bigint,
  overrides: ConsolidationComposeOverrides = {},
): string {
  const inputs = poolUtxos(config);
  if (inputs.length === 0) throw new Error('a consolidation needs at least one pool input');
  const sumInSats = poolInputValueSatoshis(config);
  const outputs = overrides.outputs ?? [
    {
      lockingBytecode: hexToBin(config.lockingBytecodeHex),
      valueSatoshis: sumInSats - feeSats,
    },
  ];
  if (outputs.length === 0) throw new Error('a consolidation needs at least one output');
  const transaction: TransactionCommon = {
    version: 2,
    locktime: Number(config.windowOpenHeight),
    inputs: inputs.map((utxo) => ({
      outpointTransactionHash: hexToBin(utxo.txid),
      outpointIndex: utxo.vout,
      sequenceNumber: NON_FINAL_SEQUENCE,
      unlockingBytecode: placeholderUnlockScript(config, CARRY_OVER_SELECTION),
    })),
    outputs: outputs.map((output) => ({
      lockingBytecode: output.lockingBytecode,
      valueSatoshis: output.valueSatoshis,
      ...(output.token ? { token: output.token } : {}),
    })),
  };
  return binToHex(encodeTransaction(transaction));
}

/**
 * Compose a PERMISSIONLESS carry-over consolidation tx (M12Pool33 / Gen-6
 * only): same layout as composeConsolidationTx — every configured pool UTXO in
 * ONE tx, carryOver=true selection, ONE output back to the same pool locking
 * bytecode, locktime = CLTV floor, non-final sequences — but the unlocking
 * scripts carry NO signatures (empty signature pushes). The resulting tx IS
 * the final transaction: no sign/combine step is needed on the permissionless
 * path.
 *
 * Enforces the merge-only client-side gate: at least 2 pool inputs.
 */
export function composePermissionlessConsolidationTx(
  config: LoopConfig,
  feeSats: bigint,
  overrides: ConsolidationComposeOverrides = {},
): string {
  if (!isGen6Config(config)) {
    throw new Error('permissionless carry-over requires an M12Pool33 (Gen-6) config');
  }
  const inputs = poolUtxos(config);
  if (inputs.length < 2) {
    throw new Error(
      `permissionless carry-over requires >= 2 pool inputs (merge-only), got ${inputs.length}`,
    );
  }
  return composeConsolidationTx(config, feeSats, overrides);
}

/**
 * Exact serialized byte size of a transaction already in its FINAL form
 * (e.g. a permissionless carry-over, which has no signatures to fill in).
 */
export function exactTxSizeBytes(txHex: string): number {
  return encodeTransaction(decodeSettlementTx(txHex)).length;
}

export function decodeSettlementTx(txHex: string): TransactionCommon {
  const clean = txHex.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('transaction hex is not valid hex');
  }
  const decoded = decodeTransaction(hexToBin(clean));
  if (typeof decoded === 'string') throw new Error(`could not decode transaction: ${decoded}`);
  return decoded;
}

export type ScriptType = 'p2pkh' | 'p2sh20' | 'p2sh32' | 'other';

export interface ScriptSummary {
  scriptType: ScriptType;
  hash160Hex?: string;
  /** 32-byte hash256 for P2SH32 scripts. */
  hash256Hex?: string;
  address?: string;
}

/** Classify a locking script and derive its mainnet cash address when standard. */
export function summarizeLockingBytecode(lockingBytecode: Uint8Array): ScriptSummary {
  const hex = binToHex(lockingBytecode);
  if (lockingBytecode.length === 25 && hex.startsWith('76a914') && hex.endsWith('88ac')) {
    const hash160Hex = hex.slice(6, 46);
    const encoded = encodeCashAddress({
      prefix: 'bitcoincash',
      type: 'p2pkh',
      payload: hexToBin(hash160Hex),
    });
    return {
      scriptType: 'p2pkh',
      hash160Hex,
      address: typeof encoded === 'string' ? undefined : encoded.address,
    };
  }
  if (lockingBytecode.length === 23 && hex.startsWith('a914') && hex.endsWith('87')) {
    const hash160Hex = hex.slice(4, 44);
    const encoded = encodeCashAddress({
      prefix: 'bitcoincash',
      type: 'p2sh',
      payload: hexToBin(hash160Hex),
    });
    return {
      scriptType: 'p2sh20',
      hash160Hex,
      address: typeof encoded === 'string' ? undefined : encoded.address,
    };
  }
  if (lockingBytecode.length === 35 && hex.startsWith('aa20') && hex.endsWith('87')) {
    const hash256Hex = hex.slice(4, 68);
    const encoded = encodeCashAddress({
      prefix: 'bitcoincash',
      type: 'p2sh',
      payload: hexToBin(hash256Hex),
    });
    return {
      scriptType: 'p2sh32',
      hash256Hex,
      address: typeof encoded === 'string' ? undefined : encoded.address,
    };
  }
  return { scriptType: 'other' };
}

export interface OutputSummary extends ScriptSummary {
  index: number;
  valueSats: bigint;
  lockingBytecodeHex: string;
  tokenCategoryHex?: string;
}

export function summarizeOutputs(tx: TransactionCommon): OutputSummary[] {
  return tx.outputs.map((output, index) => {
    const script = summarizeLockingBytecode(output.lockingBytecode);
    return {
      index,
      valueSats: output.valueSatoshis,
      lockingBytecodeHex: binToHex(output.lockingBytecode),
      tokenCategoryHex: output.token ? binToHex(output.token.category) : undefined,
      ...script,
    };
  });
}

function endsWith(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || haystack.length < needle.length) return false;
  const offset = haystack.length - needle.length;
  for (let i = 0; i < needle.length; i += 1) {
    if (haystack[offset + i] !== needle[i]) return false;
  }
  return true;
}

export interface SettlementValidation {
  tx: TransactionCommon;
  sumInSats: bigint;
  sumOutSats: bigint;
  feeSats: bigint;
  outputs: OutputSummary[];
}

/**
 * Validate the settlement layout against the deployed contract's rules without
 * touching the network:
 *  - exactly one input per configured pool UTXO (a legacy 1-UTXO config is the
 *    single-input case; a Gen-5 gather spends EVERY pool UTXO), no foreign or
 *    duplicate inputs
 *  - pinned locktime == window open height, non-final sequence on every input
 *  - no token-bearing input/output, every input unlocked by this pool script
 *  - every output is a whitelisted member/treasury P2PKH
 *  - 0 <= sumIn - sumOut <= feeCeiling, where sumIn is over ALL inputs
 *  - when `plan` is given: exact payout legs and fee
 * Throws on any violation.
 */
export function validateSettlementTx(
  txHex: string,
  config: LoopConfig,
  plan?: PayoutPlan,
): SettlementValidation {
  const tx = decodeSettlementTx(txHex);
  const expectedUtxos = poolUtxos(config);
  const expectedCount = expectedUtxos.length;
  if (tx.inputs.length !== expectedCount) {
    const noun = expectedCount === 1 ? 'input (the pool)' : 'inputs (all pool UTXOs)';
    throw new Error(
      `settlement must have exactly ${expectedCount} ${noun}, got ${tx.inputs.length}`,
    );
  }
  if (tx.locktime !== Number(config.windowOpenHeight)) {
    throw new Error(
      `settlement locktime is ${tx.locktime}, expected ${config.windowOpenHeight} ` +
        '(windowStart + window)',
    );
  }
  const redeem = hexToBin(config.redeemScriptHex);
  const usedOutpoints = new Set<string>();
  let sumInSats = 0n;
  for (let i = 0; i < tx.inputs.length; i += 1) {
    const input = tx.inputs[i]!;
    const outpointTxid = binToHex(input.outpointTransactionHash);
    const outpoint = `${outpointTxid}:${input.outpointIndex}`;
    const matched = expectedUtxos.find(
      (utxo) => utxo.txid === outpointTxid && utxo.vout === input.outpointIndex,
    );
    if (!matched) {
      throw new Error(
        `settlement input ${i} is ${outpoint}, not a configured pool UTXO ` +
          `(expected ${expectedUtxos.map((utxo) => `${utxo.txid}:${utxo.vout}`).join(', ')})`,
      );
    }
    if (usedOutpoints.has(outpoint)) {
      throw new Error(`settlement spends pool UTXO ${outpoint} more than once`);
    }
    usedOutpoints.add(outpoint);
    if (input.sequenceNumber !== NON_FINAL_SEQUENCE) {
      throw new Error(
        `settlement input ${i} sequence is ${input.sequenceNumber}, expected ${NON_FINAL_SEQUENCE} ` +
          '(non-final so BIP65 locktime is enforced)',
      );
    }
    if (!endsWith(input.unlockingBytecode, redeem)) {
      throw new Error(
        `settlement input ${i} scriptSig does not end with this pool redeem script`,
      );
    }
    sumInSats += matched.valueSatoshis;
  }

  if (tx.outputs.length === 0) throw new Error('settlement must have at least one output');
  if (tx.outputs.length > 4) {
    throw new Error(`settlement has ${tx.outputs.length} outputs; expected at most 4`);
  }
  const whitelist = whitelistedP2pkhHash160s(config);
  const outputs = summarizeOutputs(tx);
  let sumOutSats = 0n;
  for (const output of outputs) {
    if (output.tokenCategoryHex) {
      throw new Error(`output ${output.index} carries token category ${output.tokenCategoryHex}`);
    }
    if (output.scriptType !== 'p2pkh' || !output.hash160Hex) {
      throw new Error(
        `output ${output.index} locking bytecode ${output.lockingBytecodeHex} is not a P2PKH`,
      );
    }
    if (!whitelist.has(output.hash160Hex)) {
      throw new Error(
        `output ${output.index} pays unauthorized hash160 ${output.hash160Hex} ` +
          '(only the embedded operators and treasury are whitelisted)',
      );
    }
    sumOutSats += output.valueSats;
  }

  const feeSats = sumInSats - sumOutSats;
  if (feeSats < 0n) {
    throw new Error(`outputs (${sumOutSats}) exceed the pool input (${sumInSats})`);
  }
  const feeBound = maxFeeSats(config, tx.inputs.length);
  if (feeSats > feeBound) {
    throw new Error(
      isGen6Config(config)
        ? `fee ${feeSats} sats exceeds the contract fee bound ${feeBound} sats ` +
            `(600 * ${tx.inputs.length} + 2000)`
        : `fee ${feeSats} sats exceeds the contract fee ceiling ${feeBound}`,
    );
  }

  if (plan) {
    if (plan.poolValueSats !== sumInSats) {
      throw new Error(`plan pool value ${plan.poolValueSats} != input ${sumInSats}`);
    }
    if (feeSats !== plan.feeSats) {
      throw new Error(`settlement fee ${feeSats} != plan fee ${plan.feeSats}`);
    }
    const expectedPayout =
      plan.samSats + plan.devopsSats + (plan.op3Sats ?? 0n) + plan.treasurySats;
    if (sumOutSats !== expectedPayout) {
      throw new Error(`settlement pays ${sumOutSats} sats but the plan pays ${expectedPayout}`);
    }
    const expectedLegs = planOutputs(config, plan);
    if (expectedLegs.length !== outputs.length) {
      throw new Error(
        `settlement has ${outputs.length} outputs, plan expects ${expectedLegs.length}`,
      );
    }
    for (let i = 0; i < expectedLegs.length; i += 1) {
      const expected = expectedLegs[i]!;
      const actual = outputs[i]!;
      const expectedLock = binToHex(expected.lockingBytecode);
      if (actual.lockingBytecodeHex !== expectedLock || actual.valueSats !== expected.valueSatoshis) {
        throw new Error(
          `output ${i} is ${actual.valueSats} sats to ${actual.address ?? actual.lockingBytecodeHex}, ` +
            `plan says ${expected.valueSatoshis} sats to a ${expected.leg} P2PKH`,
        );
      }
    }
  }

  return { tx, sumInSats, sumOutSats, feeSats, outputs };
}

/** The 4-byte bool prefix of a carryOver scriptSig (carryOver, a3, a2, a1). */
const CARRY_OVER_SELECTION_PREFIX = utils.scriptToBytecode([
  utils.encodeBool(CARRY_OVER_SELECTION.carryOver),
  utils.encodeBool(CARRY_OVER_SELECTION.a3),
  utils.encodeBool(CARRY_OVER_SELECTION.a2),
  utils.encodeBool(CARRY_OVER_SELECTION.a1),
]);

export interface ConsolidationValidation {
  tx: TransactionCommon;
  sumInSats: bigint;
  sumOutSats: bigint;
  feeSats: bigint;
  outputs: OutputSummary[];
  /** Decoded spend selection (always a1=true, a2=true, a3=false, carryOver=true). */
  selection: SpendSelection;
}

/**
 * Validate a carry-over consolidation transaction against the deployed
 * contract's carryOver path, offline. Separate from validateSettlementTx so
 * the settle validator stays strictly on the settle rules.
 *
 * Checks:
 *  - inputs are exactly the configured pool UTXOs (the selected subset), no
 *    duplicate or foreign inputs, every input unlocked by this pool redeem
 *    script with the carryOver selection (a1=true, a2=true, a3=false,
 *    carryOver=true) encoded in the bool prefix
 *  - locktime == window open height, non-final sequence on every input
 *  - exactly ONE output, no token, locking bytecode identical to the pool's
 *    own P2SH32 locking bytecode (the contract's `own`)
 *  - 0 <= sumIn - sumOut <= feeCeiling
 *  - when `expectedFeeSats` is given: fee matches exactly
 * Throws on any violation.
 */
export function validateConsolidationTx(
  txHex: string,
  config: LoopConfig,
  expectedFeeSats?: bigint,
): ConsolidationValidation {
  const tx = decodeSettlementTx(txHex);
  const expectedUtxos = poolUtxos(config);
  if (tx.inputs.length !== expectedUtxos.length) {
    throw new Error(
      `consolidation must have exactly ${expectedUtxos.length} inputs (the selected pool UTXOs), ` +
        `got ${tx.inputs.length}`,
    );
  }
  if (tx.locktime !== Number(config.windowOpenHeight)) {
    throw new Error(
      `consolidation locktime is ${tx.locktime}, expected ${config.windowOpenHeight} ` +
        '(windowStart + window)',
    );
  }
  const redeem = hexToBin(config.redeemScriptHex);
  const usedOutpoints = new Set<string>();
  let sumInSats = 0n;
  for (let i = 0; i < tx.inputs.length; i += 1) {
    const input = tx.inputs[i]!;
    const outpointTxid = binToHex(input.outpointTransactionHash);
    const outpoint = `${outpointTxid}:${input.outpointIndex}`;
    const matched = expectedUtxos.find(
      (utxo) => utxo.txid === outpointTxid && utxo.vout === input.outpointIndex,
    );
    if (!matched) {
      throw new Error(
        `consolidation input ${i} is ${outpoint}, not a selected pool UTXO ` +
          `(expected ${expectedUtxos.map((utxo) => `${utxo.txid}:${utxo.vout}`).join(', ')})`,
      );
    }
    if (usedOutpoints.has(outpoint)) {
      throw new Error(`consolidation spends pool UTXO ${outpoint} more than once`);
    }
    usedOutpoints.add(outpoint);
    if (input.sequenceNumber !== NON_FINAL_SEQUENCE) {
      throw new Error(
        `consolidation input ${i} sequence is ${input.sequenceNumber}, expected ${NON_FINAL_SEQUENCE} ` +
          '(non-final so BIP65 locktime is enforced)',
      );
    }
    if (!endsWith(input.unlockingBytecode, redeem)) {
      throw new Error(
        `consolidation input ${i} scriptSig does not end with this pool redeem script`,
      );
    }
    // Verify the carryOver unlock selection (a1=true, a2=true, a3=false,
    // carryOver=true). A settle-selection scriptSig (carryOver=false) would
    // fail the contract's carryOver output rule; reject it here too.
    const prefix = input.unlockingBytecode.slice(0, CARRY_OVER_SELECTION_PREFIX.length);
    if (binToHex(prefix) !== binToHex(CARRY_OVER_SELECTION_PREFIX)) {
      throw new Error(
        `consolidation input ${i} unlock selection is not carryOver ` +
          '(expected a1=true, a2=true, a3=false, carryOver=true)',
      );
    }
    sumInSats += matched.valueSatoshis;
  }

  if (tx.outputs.length !== 1) {
    throw new Error(
      `consolidation must have exactly ONE output (back to the pool), got ${tx.outputs.length}`,
    );
  }
  const outputs = summarizeOutputs(tx);
  const output = outputs[0]!;
  if (output.tokenCategoryHex) {
    throw new Error(`consolidation output carries token category ${output.tokenCategoryHex}`);
  }
  if (output.lockingBytecodeHex !== config.lockingBytecodeHex) {
    throw new Error(
      `consolidation output locking bytecode ${output.lockingBytecodeHex} ` +
        `(${output.address ?? 'unknown address'}) is not the same pool locking bytecode ` +
        `${config.lockingBytecodeHex} (${config.poolAddress})`,
    );
  }
  const sumOutSats = output.valueSats;
  const feeSats = sumInSats - sumOutSats;
  if (feeSats < 0n) {
    throw new Error(`consolidation output (${sumOutSats}) exceeds the pool inputs (${sumInSats})`);
  }
  const consolidationFeeBound = maxFeeSats(config, tx.inputs.length);
  if (feeSats > consolidationFeeBound) {
    throw new Error(
      isGen6Config(config)
        ? `consolidation fee ${feeSats} sats exceeds the contract fee bound ` +
            `${consolidationFeeBound} sats (600 * ${tx.inputs.length} + 2000)`
        : `consolidation fee ${feeSats} sats exceeds the contract fee ceiling ` +
            `${consolidationFeeBound} sats`,
    );
  }
  if (expectedFeeSats !== undefined && feeSats !== expectedFeeSats) {
    throw new Error(`consolidation fee ${feeSats} != expected fee ${expectedFeeSats}`);
  }
  return {
    tx,
    sumInSats,
    sumOutSats,
    feeSats,
    outputs,
    selection: CARRY_OVER_SELECTION,
  };
}

export interface PermissionlessConsolidationValidation extends ConsolidationValidation {
  /** Always true: no signatures, merge-only (>= 2 inputs), one pool output. */
  permissionless: true;
  /** In-script fee bound for this input count: 600 * nInputs + 2000. */
  feeBoundSats: bigint;
}

/**
 * Validate a PERMISSIONLESS carry-over consolidation transaction (M12Pool33 /
 * Gen-6 only) offline. This is the strict verifier for the signatureless
 * merge-only path:
 *
 *  - config must be Gen-6 M12Pool33 ('p2sh32-gen6')
 *  - inputs are exactly the configured pool UTXOs, no duplicates / foreign
 *    inputs, at least TWO inputs (merge-only gate; a 1-input carry-over is a
 *    signed 2-of-3 spend, not permissionless)
 *  - every input unlocking script carries NO signatures and the carryOver
 *    selection (a1=true, a2=true, a3=false, carryOver=true): exact placeholder
 *    scriptSig = bool prefix + three OP_0 pushes + pool redeem script
 *  - locktime == window open height, non-final sequence on every input
 *  - exactly ONE output, no token, locking bytecode == the pool's own
 *    P2SH32 locking bytecode
 *  - 0 <= sumIn - sumOut <= 600 * nInputs + 2000 (formula bound)
 *  - when `expectedFeeSats` is given: fee matches exactly
 *
 * Throws on any violation.
 */
export function validatePermissionlessConsolidationTx(
  txHex: string,
  config: LoopConfig,
  expectedFeeSats?: bigint,
): PermissionlessConsolidationValidation {
  if (!isGen6Config(config)) {
    throw new Error(
      'permissionless carry-over validation requires an M12Pool33 (Gen-6) config',
    );
  }
  const tx = decodeSettlementTx(txHex);
  const expectedUtxos = poolUtxos(config);
  if (tx.inputs.length !== expectedUtxos.length) {
    throw new Error(
      `permissionless carry-over must have exactly ${expectedUtxos.length} inputs ` +
        `(the selected pool UTXOs), got ${tx.inputs.length}`,
    );
  }
  if (tx.inputs.length < 2) {
    throw new Error(
      `permissionless carry-over requires >= 2 pool inputs (merge-only), got ${tx.inputs.length}; ` +
        'a single-input carry-over needs 2-of-3 signatures',
    );
  }
  if (tx.locktime !== Number(config.windowOpenHeight)) {
    throw new Error(
      `permissionless carry-over locktime is ${tx.locktime}, expected ${config.windowOpenHeight} ` +
        '(windowStart + window)',
    );
  }
  const expectedUnlock = binToHex(placeholderUnlockScript(config, CARRY_OVER_SELECTION));
  const usedOutpoints = new Set<string>();
  let sumInSats = 0n;
  for (let i = 0; i < tx.inputs.length; i += 1) {
    const input = tx.inputs[i]!;
    const outpointTxid = binToHex(input.outpointTransactionHash);
    const outpoint = `${outpointTxid}:${input.outpointIndex}`;
    const matched = expectedUtxos.find(
      (utxo) => utxo.txid === outpointTxid && utxo.vout === input.outpointIndex,
    );
    if (!matched) {
      throw new Error(
        `permissionless carry-over input ${i} is ${outpoint}, not a selected pool UTXO ` +
          `(expected ${expectedUtxos.map((utxo) => `${utxo.txid}:${utxo.vout}`).join(', ')})`,
      );
    }
    if (usedOutpoints.has(outpoint)) {
      throw new Error(`permissionless carry-over spends pool UTXO ${outpoint} more than once`);
    }
    usedOutpoints.add(outpoint);
    if (input.sequenceNumber !== NON_FINAL_SEQUENCE) {
      throw new Error(
        `permissionless carry-over input ${i} sequence is ${input.sequenceNumber}, expected ` +
          `${NON_FINAL_SEQUENCE} (non-final so BIP65 locktime is enforced)`,
      );
    }
    if (binToHex(input.unlockingBytecode) !== expectedUnlock) {
      throw new Error(
        `permissionless carry-over input ${i} unlock is not signatureless carryOver ` +
          '(expected empty sig pushes + a1=true, a2=true, a3=false, carryOver=true + pool redeem script)',
      );
    }
    sumInSats += matched.valueSatoshis;
  }

  if (tx.outputs.length !== 1) {
    throw new Error(
      `permissionless carry-over must have exactly ONE output (back to the pool), ` +
        `got ${tx.outputs.length}`,
    );
  }
  const outputs = summarizeOutputs(tx);
  const output = outputs[0]!;
  if (output.tokenCategoryHex) {
    throw new Error(
      `permissionless carry-over output carries token category ${output.tokenCategoryHex}`,
    );
  }
  if (output.lockingBytecodeHex !== config.lockingBytecodeHex) {
    throw new Error(
      `permissionless carry-over output locking bytecode ${output.lockingBytecodeHex} ` +
        `(${output.address ?? 'unknown address'}) is not the same pool locking bytecode ` +
        `${config.lockingBytecodeHex} (${config.poolAddress})`,
    );
  }
  const sumOutSats = output.valueSats;
  const feeSats = sumInSats - sumOutSats;
  if (feeSats < 0n) {
    throw new Error(
      `permissionless carry-over output (${sumOutSats}) exceeds the pool inputs (${sumInSats})`,
    );
  }
  const feeBoundSats = gen6FeeBound(tx.inputs.length);
  if (feeSats > feeBoundSats) {
    throw new Error(
      `permissionless carry-over fee ${feeSats} sats exceeds the contract fee bound ` +
        `${feeBoundSats} sats (600 * ${tx.inputs.length} + 2000)`,
    );
  }
  if (expectedFeeSats !== undefined && feeSats !== expectedFeeSats) {
    throw new Error(
      `permissionless carry-over fee ${feeSats} != expected fee ${expectedFeeSats}`,
    );
  }
  return {
    tx,
    sumInSats,
    sumOutSats,
    feeSats,
    outputs,
    selection: CARRY_OVER_SELECTION,
    permissionless: true,
    feeBoundSats,
  };
}

function sourceOutputsForTx(config: LoopConfig, tx: TransactionCommon) {
  const pool = poolUtxos(config);
  return tx.inputs.map((input, index) => {
    const outpointTxid = binToHex(input.outpointTransactionHash);
    const matched = pool.find(
      (utxo) => utxo.txid === outpointTxid && utxo.vout === input.outpointIndex,
    );
    if (!matched) {
      throw new Error(
        `settlement input ${index} (${outpointTxid}:${input.outpointIndex}) is not a configured pool UTXO`,
      );
    }
    return {
      lockingBytecode: hexToBin(config.lockingBytecodeHex),
      valueSatoshis: matched.valueSatoshis,
    };
  });
}

/**
 * SIGHASH_ALL|UTXOS|FORKID hash the signer must commit to for `inputIndex`.
 * With N pool inputs the 0x61 preimage commits to ALL source outputs (UTXOS)
 * and the signed input's index, so every input has its own sighash.
 */
export function settlementSighash(
  tx: TransactionCommon,
  config: LoopConfig,
  inputIndex = 0,
): Uint8Array {
  if (!Number.isInteger(inputIndex) || inputIndex < 0 || inputIndex >= tx.inputs.length) {
    throw new Error(`input index ${inputIndex} is out of range (tx has ${tx.inputs.length} inputs)`);
  }
  const preimage = generateSigningSerializationBch(
    { inputIndex, sourceOutputs: sourceOutputsForTx(config, tx), transaction: tx },
    {
      coveredBytecode: hexToBin(config.redeemScriptHex),
      signingSerializationType: Uint8Array.from([SIGHASH_ALL_UTXOS_FORKID]),
    },
  );
  return hash256(preimage);
}

function assertEmbeddedKey(
  config: LoopConfig,
  privateKey: Uint8Array,
  role: 'op1' | 'op2' | 'op3',
): void {
  const publicKey = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof publicKey === 'string') throw new Error('private key is invalid');
  const expected = config.params[role];
  if (binToHex(publicKey) !== binToHex(expected)) {
    throw new Error(
      `wallet key is not the embedded ${role} key; refusing to sign ` +
        '(check --key / the wallet name)',
    );
  }
}

/**
 * Sign one settlement input with a throwaway or real private key.
 * Refuses to sign unless the key is the embedded key for `role`, so a wallet
 * mix-up cannot produce a signature the contract will reject after broadcast.
 * The private key is never included in an error message or return value.
 * `inputIndex` defaults to 0 (the only input on legacy single-input settles).
 */
export function signSettlementForRole(
  config: LoopConfig,
  txHex: string,
  privateKey: Uint8Array,
  role: 'op1' | 'op2' | 'op3',
  inputIndex = 0,
): Uint8Array {
  const { tx } = validateSettlementTx(txHex, config);
  assertEmbeddedKey(config, privateKey, role);
  const signature = secp256k1.signMessageHashSchnorr(
    privateKey,
    settlementSighash(tx, config, inputIndex),
  );
  if (typeof signature === 'string') throw new Error(`signing failed: ${signature}`);
  if (signature.length !== SCHNORR_SIGNATURE_LENGTH) {
    throw new Error(`unexpected Schnorr signature length ${signature.length}`);
  }
  return Uint8Array.from([...signature, SIGHASH_ALL_UTXOS_FORKID]);
}

function signSighashForInput(
  config: LoopConfig,
  tx: TransactionCommon,
  privateKey: Uint8Array,
  inputIndex: number,
): Uint8Array {
  const signature = secp256k1.signMessageHashSchnorr(
    privateKey,
    settlementSighash(tx, config, inputIndex),
  );
  if (typeof signature === 'string') throw new Error(`signing failed: ${signature}`);
  if (signature.length !== SCHNORR_SIGNATURE_LENGTH) {
    throw new Error(`unexpected Schnorr signature length ${signature.length}`);
  }
  return Uint8Array.from([...signature, SIGHASH_ALL_UTXOS_FORKID]);
}

/**
 * Sign EVERY input of a settlement with the role key (Gen-5 gather). Returns
 * one 65-byte signature-with-sighash per input, in tx input order.
 */
export function signSettlementForRoleAllInputs(
  config: LoopConfig,
  txHex: string,
  privateKey: Uint8Array,
  role: 'op1' | 'op2' | 'op3',
): Uint8Array[] {
  const { tx } = validateSettlementTx(txHex, config);
  assertEmbeddedKey(config, privateKey, role);
  return tx.inputs.map((_, inputIndex) =>
    signSighashForInput(config, tx, privateKey, inputIndex),
  );
}

/**
 * Sign EVERY input of a carry-over consolidation with the role key. The
 * sighash is the same 0x61 preimage over the same scriptCode (the pool redeem
 * script), so signatures are one 65-byte signature-with-sighash per input in
 * tx input order.
 */
export function signConsolidationForRoleAllInputs(
  config: LoopConfig,
  txHex: string,
  privateKey: Uint8Array,
  role: 'op1' | 'op2' | 'op3',
): Uint8Array[] {
  const { tx } = validateConsolidationTx(txHex, config);
  assertEmbeddedKey(config, privateKey, role);
  return tx.inputs.map((_, inputIndex) =>
    signSighashForInput(config, tx, privateKey, inputIndex),
  );
}

/** Verify a 65-byte signature-with-sighash against a role's embedded pubkey. */
export function verifySignatureForRole(
  config: LoopConfig,
  tx: TransactionCommon,
  signatureWithSighash: Uint8Array,
  role: 'op1' | 'op2' | 'op3',
  inputIndex = 0,
): boolean {
  if (signatureWithSighash.length !== SIGNATURE_WITH_SIGHASH_LENGTH) return false;
  if (signatureWithSighash[signatureWithSighash.length - 1] !== SIGHASH_ALL_UTXOS_FORKID) {
    return false;
  }
  const signature = signatureWithSighash.slice(0, SCHNORR_SIGNATURE_LENGTH);
  return secp256k1.verifySignatureSchnorr(
    signature,
    config.params[role],
    settlementSighash(tx, config, inputIndex),
  );
}

/**
 * Evaluate the finished transaction with the BCH 2026 VM (offline).
 * Every input is evaluated: a Gen-5 gather spend has one unlock per pool UTXO.
 */
export function evaluateSettlementVm(tx: TransactionCommon, config: LoopConfig): string | undefined {
  const vm = createVirtualMachineBch2026(false);
  const sourceOutputs = sourceOutputsForTx(config, tx);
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

/** VM evaluation for a signed consolidation (same pool-spend evaluator). */
export function evaluateConsolidationVm(
  tx: TransactionCommon,
  config: LoopConfig,
): string | undefined {
  return evaluateSettlementVm(tx, config);
}

export interface CombineResult {
  txHex: string;
  txid: string;
  sizeBytes: number;
  validation: SettlementValidation;
}

export interface ConsolidationCombineResult {
  txHex: string;
  txid: string;
  sizeBytes: number;
  validation: ConsolidationValidation;
}

/** A settlement signature argument: one hex string per input, or a single string. */
export type SettlementSignatureInput = string | readonly string[];

/** Normalise sig1/sig2 to one hex string per tx input. */
function normalizeSignatures(
  value: SettlementSignatureInput,
  inputCount: number,
  label: string,
): string[] {
  if (typeof value === 'string') {
    if (inputCount === 1) return [value];
    throw new Error(
      `${label} for a ${inputCount}-input gather must provide one signature per input ` +
        '(comma-separated or an array), got a single signature',
    );
  }
  if (value.length !== inputCount) {
    throw new Error(`${label} has ${value.length} signature(s), expected ${inputCount} (one per input)`);
  }
  return [...value];
}

/**
 * Fill the 65-byte signatures into the spend (sig1 = op1, sig2 = op2; one per
 * input for a multi-input gather, in tx input order), produce the final
 * transaction and verify it locally with the VM.
 *
 * The signature bytes cannot be swapped: each is checked against its role's
 * embedded pubkey before the transaction is assembled.
 */
export function combineSettlement(
  config: LoopConfig,
  unsignedTxHex: string,
  sig1Hex: SettlementSignatureInput,
  sig2Hex: SettlementSignatureInput,
  plan?: PayoutPlan,
): CombineResult {
  const { tx } = validateSettlementTx(unsignedTxHex, config, plan);
  const inputCount = tx.inputs.length;
  const sig1Hexes = normalizeSignatures(sig1Hex, inputCount, 'sig1');
  const sig2Hexes = normalizeSignatures(sig2Hex, inputCount, 'sig2');
  const sigs1 = sig1Hexes.map((hex) => parseSignature(hex, 'sig1'));
  const sigs2 = sig2Hexes.map((hex) => parseSignature(hex, 'sig2'));
  for (let inputIndex = 0; inputIndex < inputCount; inputIndex += 1) {
    if (!verifySignatureForRole(config, tx, sigs1[inputIndex]!, 'op1', inputIndex)) {
      throw new Error(
        inputCount === 1
          ? 'sig1 is not a valid op1 (Sam) signature for this transaction'
          : `sig1[${inputIndex}] is not a valid op1 (Sam) signature for input ${inputIndex}`,
      );
    }
    if (!verifySignatureForRole(config, tx, sigs2[inputIndex]!, 'op2', inputIndex)) {
      throw new Error(
        inputCount === 1
          ? 'sig2 is not a valid op2 (devops) signature for this transaction'
          : `sig2[${inputIndex}] is not a valid op2 (devops) signature for input ${inputIndex}`,
      );
    }
  }

  const finalTx: TransactionCommon = {
    ...tx,
    inputs: tx.inputs.map((input, index) => ({
      ...input,
      unlockingBytecode: encodeUnlockScript(config.redeemScriptHex, [
        sigs1[index]!,
        sigs2[index]!,
        EMPTY,
      ]),
    })),
  };
  const txHex = binToHex(encodeTransaction(finalTx));
  const validation = validateSettlementTx(txHex, config, plan);
  const vmError = evaluateSettlementVm(finalTx, config);
  if (vmError) {
    throw new Error(`combined transaction fails BCH VM evaluation: ${vmError}`);
  }
  const encoded = hexToBin(txHex);
  return {
    txHex,
    txid: hashTransaction(encoded),
    sizeBytes: encoded.length,
    validation,
  };
}

/**
 * Fill the operator signatures into a carry-over consolidation tx, assemble
 * the unlock with the carryOver selection (a1=true, a2=true, a3=false,
 * carryOver=true) and verify the result locally with the BCH 2026 VM.
 */
export function combineConsolidation(
  config: LoopConfig,
  unsignedTxHex: string,
  sig1Hex: SettlementSignatureInput,
  sig2Hex: SettlementSignatureInput,
  expectedFeeSats?: bigint,
): ConsolidationCombineResult {
  const { tx } = validateConsolidationTx(unsignedTxHex, config, expectedFeeSats);
  const inputCount = tx.inputs.length;
  const sig1Hexes = normalizeSignatures(sig1Hex, inputCount, 'sig1');
  const sig2Hexes = normalizeSignatures(sig2Hex, inputCount, 'sig2');
  const sigs1 = sig1Hexes.map((hex) => parseSignature(hex, 'sig1'));
  const sigs2 = sig2Hexes.map((hex) => parseSignature(hex, 'sig2'));
  for (let inputIndex = 0; inputIndex < inputCount; inputIndex += 1) {
    if (!verifySignatureForRole(config, tx, sigs1[inputIndex]!, 'op1', inputIndex)) {
      throw new Error(
        `sig1[${inputIndex}] is not a valid op1 (Sam) signature for consolidation input ${inputIndex}`,
      );
    }
    if (!verifySignatureForRole(config, tx, sigs2[inputIndex]!, 'op2', inputIndex)) {
      throw new Error(
        `sig2[${inputIndex}] is not a valid op2 (devops) signature for consolidation input ${inputIndex}`,
      );
    }
  }

  const finalTx: TransactionCommon = {
    ...tx,
    inputs: tx.inputs.map((input, index) => ({
      ...input,
      unlockingBytecode: encodeUnlockScript(
        config.redeemScriptHex,
        [sigs1[index]!, sigs2[index]!, EMPTY],
        CARRY_OVER_SELECTION,
      ),
    })),
  };
  const txHex = binToHex(encodeTransaction(finalTx));
  const validation = validateConsolidationTx(txHex, config, expectedFeeSats);
  const vmError = evaluateConsolidationVm(finalTx, config);
  if (vmError) {
    throw new Error(`combined consolidation fails BCH VM evaluation: ${vmError}`);
  }
  const encoded = hexToBin(txHex);
  return {
    txHex,
    txid: hashTransaction(encoded),
    sizeBytes: encoded.length,
    validation,
  };
}

function parseSignature(hex: string, label: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error(`${label} is not valid hex`);
  }
  const bytes = hexToBin(clean);
  if (bytes.length !== SIGNATURE_WITH_SIGHASH_LENGTH) {
    throw new Error(
      `${label} must be ${SIGNATURE_WITH_SIGHASH_LENGTH} bytes (64-byte Schnorr + sighash), ` +
        `got ${bytes.length}`,
    );
  }
  if (bytes[bytes.length - 1] !== SIGHASH_ALL_UTXOS_FORKID) {
    throw new Error(
      `${label} trailing sighash byte is 0x${bytes[bytes.length - 1]!.toString(16)}, expected 0x61`,
    );
  }
  return bytes;
}

/**
 * Exact final size: both real signatures are 65-byte Schnorr pushes (+1 byte
 * push opcode each), replacing the 1-byte empty placeholder pushes on EVERY
 * pool input. `selection` must match the spend path (SETTLE_SELECTION default,
 * CARRY_OVER_SELECTION for a consolidation; the bool pushes are 1 byte each on
 * both paths so the size is identical, but the encoding stays explicit).
 */
export function estimateFinalTxSize(
  config: LoopConfig,
  txHex: string,
  selection: SpendSelection = SETTLE_SELECTION,
): number {
  const tx = decodeSettlementTx(txHex);
  const dummy = (): Uint8Array => {
    const sig = new Uint8Array(SIGNATURE_WITH_SIGHASH_LENGTH);
    sig[sig.length - 1] = SIGHASH_ALL_UTXOS_FORKID;
    return sig;
  };
  const withSigs: TransactionCommon = {
    ...tx,
    inputs: tx.inputs.map((input) => {
      const outpointTxid = binToHex(input.outpointTransactionHash);
      const isPool = poolUtxos(config).some(
        (utxo) => utxo.txid === outpointTxid && utxo.vout === input.outpointIndex,
      );
      if (!isPool) return input;
      return {
        ...input,
        unlockingBytecode: encodeUnlockScript(
          config.redeemScriptHex,
          [dummy(), dummy(), EMPTY],
          selection,
        ),
      };
    }),
  };
  return encodeTransaction(withSigs).length;
}

/** Deterministic throwaway keys used ONLY for the offline VM self-check. */
function selfCheckKey(seed: number): Uint8Array {
  return new Uint8Array(32).fill(seed);
}

/**
 * VM self-check for an UNSIGNED consolidation transaction.
 *
 * The real covenant's checkSig cannot pass until op1/op2 sign, and the builder
 * never holds their keys. To still prove that this exact transaction layout
 * plus the carryOver unlock selection (a1=true, a2=true, a3=false,
 * carryOver=true) is accepted by the BCH 2026 VM, build a throwaway-key twin
 * of the same M12Pool32 instance (identical treasury, windowStart, window,
 * feeCeiling, contract type and UTXO set), mirror the transaction (same
 * outpoints, values, locktime, output value) with the output re-locked to the
 * twin's own pool lock, sign every input with the twin keys and evaluate.
 *
 * Returns undefined on VM ACCEPT, or the VM error string. No real key is used
 * or derived, and no state is mutated.
 */
export function simulateCarryOverVm(config: LoopConfig, txHex: string): string | undefined {
  const original = decodeSettlementTx(txHex);
  const privKeys: [Uint8Array, Uint8Array, Uint8Array] = [
    selfCheckKey(1),
    selfCheckKey(2),
    selfCheckKey(3),
  ];
  const pubKeys = privKeys.map((key) => {
    const pub = secp256k1.derivePublicKeyCompressed(key);
    if (typeof pub === 'string') throw new Error(`self-check key derivation failed: ${pub}`);
    return pub;
  }) as [Uint8Array, Uint8Array, Uint8Array];
  const twinParams = {
    op1: pubKeys[0],
    op2: pubKeys[1],
    op3: pubKeys[2],
    treasury: config.params.treasury,
    windowStart: config.params.windowStart,
    window: config.params.window,
    feeCeiling: config.params.feeCeiling,
  };
  const target = (role: 'op1' | 'op2' | 'treasury', hash160Hex: string) => ({
    role,
    hash160Hex,
    cashAddress: p2pkhAddress(hash160Hex),
  });
  const utxos = poolUtxos(config);
  const twin = makeLoopConfig({
    label: 'carryover-vm-selfcheck',
    contractType: config.contractType,
    params: twinParams,
    utxo: utxos[0]!,
    utxos,
    payout: {
      sam: target('op1', binToHex(hash160(pubKeys[0]))),
      devops: target('op2', binToHex(hash160(pubKeys[1]))),
      treasury: target('treasury', binToHex(twinParams.treasury)),
    },
  });
  // Mirror the original layout, re-locking every output to the twin's own
  // pool address (the carryOver rule) and keeping values/locktime identical.
  const twinHex = composeConsolidationTx(twin, 0n, {
    outputs: original.outputs.map((output) => ({
      lockingBytecode: hexToBin(twin.lockingBytecodeHex),
      valueSatoshis: output.valueSatoshis,
      ...(output.token ? { token: output.token } : {}),
    })),
  });
  const twinTx = decodeSettlementTx(twinHex);
  const signedTwin: TransactionCommon = {
    ...twinTx,
    inputs: twinTx.inputs.map((input, inputIndex) => {
      const sighash = settlementSighash(twinTx, twin, inputIndex);
      const sigFor = (key: Uint8Array): Uint8Array => {
        const sig = secp256k1.signMessageHashSchnorr(key, sighash);
        if (typeof sig === 'string') throw new Error(`self-check signing failed: ${sig}`);
        return Uint8Array.from([...sig, SIGHASH_ALL_UTXOS_FORKID]);
      };
      return {
        ...input,
        unlockingBytecode: encodeUnlockScript(
          twin.redeemScriptHex,
          [sigFor(privKeys[0]), sigFor(privKeys[1]), EMPTY],
          CARRY_OVER_SELECTION,
        ),
      };
    }),
  };
  return evaluateConsolidationVm(signedTwin, twin);
}
