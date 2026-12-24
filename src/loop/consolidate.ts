/**
 * Carry-over consolidation builder for M12Pool32 (P2SH32) pools.
 *
 * The pool fee ceiling is 10 000 sats and every pool input costs ~557 bytes
 * (the whole redeem script is pushed in each unlocking script), so a single
 * gather/settle transaction can spend at most ~17 pool inputs at 1 sat/B (see
 * docs/verification.md §4.2). When the pool accumulates more UTXOs than a
 * settle can gather inside the ceiling, the fix is a carry-over consolidation:
 * spend k pool UTXOs in ONE tx with the carryOver unlock selection and send
 * the value back to the SAME pool address (one output).
 *
 * This module is pure/offline: selection, composition, fee computation,
 * validation and the VM self-check. No network, no real keys, no broadcast.
 */

import {
  CARRY_OVER_SELECTION,
  NON_FINAL_SEQUENCE,
  SIGHASH_ALL_UTXOS_FORKID,
  composeConsolidationTx,
  composePermissionlessConsolidationTx,
  estimateFinalTxSize,
  evaluateConsolidationVm,
  decodeSettlementTx,
  exactTxSizeBytes,
  simulateCarryOverVm,
  validateConsolidationTx,
  validatePermissionlessConsolidationTx,
  type ConsolidationValidation,
} from './tx.js';
import {
  isGen6Config,
  maxFeeSats,
  poolInputValueSatoshis,
  poolUtxos,
  type LoopConfig,
  type LoopUtxo,
} from './config.js';

/** docs/verification.md §4.2: consolidate when the pool reaches 12 UTXOs. */
export const DEFAULT_CONSOLIDATION_COUNT = 12;

/** Minimum carry-over inputs (a 1-input "consolidation" is a pointless fee burn). */
export const MIN_CONSOLIDATION_COUNT = 2;

/** Documented selection rule for the k inputs a consolidation spends. */
export const CONSOLIDATION_SELECTION_RULE = 'largest-value' as const;

/**
 * Select the k pool UTXOs to consolidate: the k LARGEST by value, with ties
 * broken deterministically by txid then vout, returned in the input list's
 * original (fulcrum deterministic: height, txid, vout) order so the composed
 * transaction is reproducible.
 */
export function selectConsolidationUtxos(
  utxos: readonly LoopUtxo[],
  count: number = DEFAULT_CONSOLIDATION_COUNT,
): LoopUtxo[] {
  if (!Number.isInteger(count) || count < MIN_CONSOLIDATION_COUNT) {
    throw new Error(
      `consolidation count must be an integer >= ${MIN_CONSOLIDATION_COUNT}, got ${count}`,
    );
  }
  if (count > utxos.length) {
    throw new Error(
      `consolidation count ${count} exceeds the ${utxos.length} pool UTXO(s) available`,
    );
  }
  const ranked = [...utxos].sort((a, b) => {
    if (a.valueSatoshis !== b.valueSatoshis) {
      return a.valueSatoshis > b.valueSatoshis ? -1 : 1;
    }
    if (a.txid !== b.txid) return a.txid < b.txid ? -1 : 1;
    return a.vout - b.vout;
  });
  const selected = new Set(
    ranked.slice(0, count).map((utxo) => `${utxo.txid}:${utxo.vout}`),
  );
  return utxos
    .filter((utxo) => selected.has(`${utxo.txid}:${utxo.vout}`))
    .map((utxo) => ({ ...utxo }));
}

export interface BuildConsolidationOptions {
  /**
   * Explicit fee in sats. When omitted the fee is the estimated final tx size
   * at 1 sat/B (minimum relay rate). Either way it must clear the 1 sat/B
   * minimum and must not exceed the applicable fee bound (Gen-0..5 fixed
   * feeCeiling; Gen-6 M12Pool33 formula 600 * nInputs + 2000).
   */
  feeSats?: bigint;
  /**
   * Build the SIGNATURELESS permissionless carry-over variant (M12Pool33 /
   * Gen-6 only): no op signatures, carryOver=true, client-side nInputs >= 2
   * gate, fee = exact serialized size by default, fee <= 600*n + 2000. The
   * composed tx is FINAL (no sign/combine step).
   */
  permissionless?: boolean;
}

export interface ConsolidationBuildResult {
  unsignedTxHex: string;
  validation: ConsolidationValidation;
  inputCount: number;
  sumInSats: bigint;
  sumOutSats: bigint;
  feeSats: bigint;
  estimatedFinalSizeBytes: number;
  /** undefined == BCH 2026 VM ACCEPT on the throwaway-key carryOver twin. */
  vmSelfCheck: 'ACCEPT';
  selection: typeof CARRY_OVER_SELECTION;
  selectionRule: typeof CONSOLIDATION_SELECTION_RULE;
  locktime: number;
  sequence: number;
  sighashType: string;
  /** True for the signatureless permissionless carry-over (M12Pool33). */
  permissionless: boolean;
  /** Fee bound that applied to this tx: fixed ceiling or 600*n + 2000. */
  feeBoundSats: bigint;
}

/**
 * Build the unsigned carry-over consolidation tx for `config` (whose `utxos`
 * are the k selected pool inputs), compute/enforce the fee, validate it
 * offline against the contract's carryOver rules and run the VM self-check.
 *
 * Throws when:
 *  - the fee exceeds the contract fee ceiling (e.g. too many inputs)
 *  - the fee is below the 1 sat/B relay minimum
 *  - the fee would leave no value in the consolidated output
 *  - any conservation / output-lock / selection / CLTV rule fails
 */
export function buildConsolidation(
  config: LoopConfig,
  options: BuildConsolidationOptions = {},
): ConsolidationBuildResult {
  const utxos = poolUtxos(config);
  if (utxos.length === 0) throw new Error('a consolidation needs at least one pool input');
  const sumInSats = poolInputValueSatoshis(config);
  const permissionless = options.permissionless === true;
  const gen6 = isGen6Config(config);
  if (permissionless) {
    if (!gen6) {
      throw new Error(
        'permissionless carry-over requires an M12Pool33 (Gen-6) config ' +
          `(expected 'p2sh32-gen6'), got ${config.contractType}`,
      );
    }
    if (utxos.length < 2) {
      throw new Error(
        `permissionless carry-over requires >= 2 pool inputs (merge-only gate), ` +
          `got ${utxos.length}; a single-input carry-over needs 2-of-3 signatures`,
      );
    }
  }
  const feeBoundSats = maxFeeSats(config, utxos.length);
  const boundNoun = gen6 ? 'fee bound' : 'fee ceiling';
  const boundDetail = gen6 ? `(600 * ${utxos.length} + 2000)` : '';
  const compose = (fee: bigint): string =>
    permissionless
      ? composePermissionlessConsolidationTx(config, fee)
      : composeConsolidationTx(config, fee);
  let feeSats: bigint;
  let unsignedTxHex: string;
  let estimatedFinalSizeBytes: number;

  if (options.feeSats !== undefined) {
    feeSats = options.feeSats;
    if (feeSats <= 0n) {
      throw new Error(`consolidation fee must be positive, got ${feeSats} sats`);
    }
    unsignedTxHex = compose(feeSats);
    estimatedFinalSizeBytes = permissionless
      ? exactTxSizeBytes(unsignedTxHex)
      : estimateFinalTxSize(config, unsignedTxHex, CARRY_OVER_SELECTION);
    if (feeSats > feeBoundSats) {
      throw new Error(
        `consolidation fee ${feeSats} sats exceeds the contract ${boundNoun} ` +
          `${feeBoundSats} sats${boundDetail ? ` ${boundDetail}` : ''}; consolidate fewer inputs`,
      );
    }
    if (feeSats < BigInt(estimatedFinalSizeBytes)) {
      throw new Error(
        `consolidation fee ${feeSats} sats is below the 1 sat/B relay minimum for the ` +
          `${estimatedFinalSizeBytes}-byte final tx; raise --fee to at least ` +
          `${estimatedFinalSizeBytes}`,
      );
    }
  } else {
    // Default: fee = estimated final tx size at 1 sat/B. Iterate because the
    // output value varint can change the size by a byte or two once the fee is
    // deducted; converge on the exact size. For the permissionless path the
    // unsigned tx IS the final tx (no signature placeholders to expand), so
    // the fee is its exact serialized byte size.
    feeSats = 0n;
    unsignedTxHex = compose(feeSats);
    estimatedFinalSizeBytes = permissionless
      ? exactTxSizeBytes(unsignedTxHex)
      : estimateFinalTxSize(config, unsignedTxHex, CARRY_OVER_SELECTION);
    for (let i = 0; i < 4; i += 1) {
      const nextFee = BigInt(estimatedFinalSizeBytes);
      if (nextFee === feeSats) break;
      feeSats = nextFee;
      unsignedTxHex = compose(feeSats);
      estimatedFinalSizeBytes = permissionless
        ? exactTxSizeBytes(unsignedTxHex)
        : estimateFinalTxSize(config, unsignedTxHex, CARRY_OVER_SELECTION);
    }
    if (feeSats > feeBoundSats) {
      throw new Error(
        `refusing consolidation: ${utxos.length} pool inputs need ${estimatedFinalSizeBytes} ` +
          `bytes = ${feeSats} sats at 1 sat/B, which exceeds the contract ${boundNoun} ` +
          `${feeBoundSats} sats${boundDetail ? ` ${boundDetail}` : ''}; consolidate fewer inputs`,
      );
    }
    if (feeSats < BigInt(estimatedFinalSizeBytes)) {
      throw new Error(
        `computed consolidation fee ${feeSats} sats is below the 1 sat/B minimum for the ` +
          `${estimatedFinalSizeBytes}-byte final tx`,
      );
    }
  }

  if (sumInSats - feeSats <= 0n) {
    throw new Error(
      `consolidation fee ${feeSats} sats leaves no value in the consolidated pool output ` +
        `(sumIn ${sumInSats} sats)`,
    );
  }

  const validation = permissionless
    ? validatePermissionlessConsolidationTx(unsignedTxHex, config, feeSats)
    : validateConsolidationTx(unsignedTxHex, config, feeSats);
  if (validation.sumOutSats + validation.feeSats !== validation.sumInSats) {
    throw new Error(
      `conservation check failed: sumOut ${validation.sumOutSats} + fee ${validation.feeSats} ` +
        `!= sumIn ${validation.sumInSats}`,
    );
  }
  if (validation.outputs[0]!.lockingBytecodeHex !== config.lockingBytecodeHex) {
    throw new Error('consolidation output is not locked by the same pool locking bytecode');
  }

  // VM self-check: the permissionless tx is complete as-is (no signatures), so
  // evaluate it directly against the real contract. The signed path cannot
  // carry op1/op2 keys in the builder, so it uses the throwaway-key twin.
  const vmError = permissionless
    ? evaluateConsolidationVm(decodeSettlementTx(unsignedTxHex), config)
    : simulateCarryOverVm(config, unsignedTxHex);
  if (vmError) {
    throw new Error(`carryOver VM self-check failed: ${vmError}`);
  }

  return {
    unsignedTxHex,
    validation,
    inputCount: utxos.length,
    sumInSats: validation.sumInSats,
    sumOutSats: validation.sumOutSats,
    feeSats: validation.feeSats,
    estimatedFinalSizeBytes,
    vmSelfCheck: 'ACCEPT',
    selection: CARRY_OVER_SELECTION,
    selectionRule: CONSOLIDATION_SELECTION_RULE,
    locktime: Number(config.windowOpenHeight),
    sequence: NON_FINAL_SEQUENCE,
    sighashType: `0x${SIGHASH_ALL_UTXOS_FORKID.toString(16)}`,
    permissionless,
    feeBoundSats,
  };
}
