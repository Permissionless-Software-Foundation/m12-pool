/**
 * PSP1 announcement transaction builder / signer / verifier (PS010 §4.1).
 *
 * Offline by default: plan and sign a P2PKH -> OP_RETURN announcement tx from
 * controller UTXOs. The only network-touching helpers (fetching a tx for
 * verification, broadcasting) are explicit and injectable (`fetchFn`), so the
 * unit tests stay completely offline.
 *
 * Transaction shape:
 *
 *   vout[0] = OP_RETURN PSP1 announcement, 0 sats   (required by the registry)
 *   vout[1] = P2PKH change back to the controller    (omitted if sub-dust)
 *
 * The first input's prevout must be the configured controller P2PKH address
 * (PS010 §4.2 interim auth): the pin-service adapter fetches the parent tx and
 * compares the prevout locking script against
 * `76a914<controller hash160>88ac`, so the controller wallet must spend its own
 * UTXOs and put one of them first.
 */

import {
  binToHex,
  createVirtualMachineBch2026,
  decodeCashAddress,
  decodeTransaction,
  encodeCashAddress,
  encodeDataPush,
  encodeTransaction,
  generateSigningSerializationBch,
  hash160,
  hash256,
  hashTransaction,
  hexToBin,
  secp256k1,
  type Output,
  type TransactionCommon,
} from '@bitauth/libauth';
import { DEFAULT_API_BASE as DEFAULT_FULL_NODE_API_BASE } from './combine.js';
import { parseRawTransactionResponse } from './verify.js';
import {
  decodeAnnouncement,
  encodeAnnouncement,
  isPsP1,
  validatePsp1Record,
  type DecodedAnnouncement,
} from './psp1.js';

/** BCH standard dust bound (also the PS010 §3.3 floor). */
export const DUST_SATS = 546n;
/** Default announcement fee (sats). Two outputs + 1 P2PKH input is ~250 bytes. */
export const DEFAULT_ANNOUNCEMENT_FEE_SATS = 600n;
/** SIGHASH_ALL (0x01) | SIGHASH_FORKID (0x40) for the P2PKH controller inputs. */
export const SIGHASH_ALL_FORKID = 0x41;
/** Final sequence; announcement txs use no locktime/relative lock. */
export const FINAL_SEQUENCE = 0xffffffff;

export interface AnnouncementInput {
  txid: string;
  vout: number;
  valueSatoshis: bigint;
}

export interface ControllerTarget {
  /** Mainnet P2PKH cashaddr derived from the controller key. */
  controllerAddress: string;
  /** 20-byte hash160 hex. */
  controllerHash160Hex: string;
  /** 25-byte P2PKH locking bytecode hex (76a914..88ac). */
  controllerLockingBytecodeHex: string;
}

/**
 * Derive the controller P2PKH target from a compressed public key. Does not
 * touch private key material.
 */
export function controllerTargetFromPublicKey(publicKey: Uint8Array): ControllerTarget {
  const hash = hash160Hex(publicKey);
  const encoded = encodeCashAddress({
    prefix: 'bitcoincash',
    type: 'p2pkh',
    payload: hexToBin(hash),
  });
  const controllerAddress = typeof encoded === 'string' ? encoded : encoded.address;
  return {
    controllerAddress,
    controllerHash160Hex: hash,
    controllerLockingBytecodeHex: `76a914${hash}88ac`,
  };
}

function hash160Hex(bytes: Uint8Array): string {
  return binToHex(hash160(bytes));
}

/** Parse a controller P2PKH cashaddr (mainnet) into its signing target. */
export function controllerTargetFromAddress(address: string): ControllerTarget {
  const trimmed = address.trim();
  if (trimmed !== trimmed.toLowerCase() && trimmed !== trimmed.toUpperCase()) {
    throw new Error(`controller address must not use mixed case: ${trimmed}`);
  }
  const decoded = decodeCashAddress(trimmed.toLowerCase());
  if (typeof decoded === 'string') throw new Error(`invalid controller address: ${decoded}`);
  if (decoded.prefix !== 'bitcoincash') {
    throw new Error(
      `controller address must be a mainnet (bitcoincash:) address; got prefix '${decoded.prefix}'`,
    );
  }
  if (decoded.type !== 'p2pkh' || decoded.payload.length !== 20) {
    throw new Error(
      `controller address must be a P2PKH address with a 20-byte hash; got ${decoded.type} with a ${decoded.payload.length}-byte hash`,
    );
  }
  const controllerHash160Hex = binToHex(decoded.payload);
  const encoded = encodeCashAddress({
    prefix: 'bitcoincash',
    type: 'p2pkh',
    payload: decoded.payload,
  });
  return {
    controllerAddress: typeof encoded === 'string' ? trimmed.toLowerCase() : encoded.address,
    controllerHash160Hex,
    controllerLockingBytecodeHex: `76a914${controllerHash160Hex}88ac`,
  };
}

function isSafeNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function normalizeUtxo(utxo: AnnouncementInput, label: string): AnnouncementInput {
  if (!/^[0-9a-fA-F]{64}$/.test(utxo.txid)) {
    throw new Error(`${label} txid must be 64 hex chars, got '${String(utxo.txid)}'`);
  }
  if (!isSafeNonNegativeInteger(utxo.vout)) {
    throw new Error(`${label} vout must be a non-negative integer, got ${String(utxo.vout)}`);
  }
  if (typeof utxo.valueSatoshis !== 'bigint' || utxo.valueSatoshis <= 0n) {
    throw new Error(`${label} valueSatoshis must be a positive bigint`);
  }
  return { txid: utxo.txid.toLowerCase(), vout: utxo.vout, valueSatoshis: utxo.valueSatoshis };
}

function sortUtxos(utxos: readonly AnnouncementInput[]): AnnouncementInput[] {
  return [...utxos].sort((a, b) => {
    if (a.valueSatoshis !== b.valueSatoshis) return a.valueSatoshis > b.valueSatoshis ? -1 : 1;
    if (a.txid !== b.txid) return a.txid < b.txid ? -1 : 1;
    return a.vout - b.vout;
  });
}

export interface UtxoSelection {
  selected: AnnouncementInput[];
  /** Value of the P2PKH change output (0n means no change output). */
  changeSats: bigint;
  /** Actual fee paid; equals the requested fee unless sub-dust change was absorbed. */
  actualFeeSats: bigint;
  inputSumSats: bigint;
}

/**
 * Deterministically select controller UTXOs (largest value first) to fund the
 * announcement output + change + requested fee.
 *
 *  - If the selected sum leaves >= DUST_SATS change, a change output is kept.
 *  - If the selected sum exactly covers the fee, no change output is created.
 *  - If even all UTXOs leave only sub-dust change, the remainder is absorbed
 *    into the fee and no change output is created (standard BCH behaviour).
 */
export function selectAnnouncementUtxos(
  utxos: readonly AnnouncementInput[],
  feeSats: bigint = DEFAULT_ANNOUNCEMENT_FEE_SATS,
): UtxoSelection {
  if (typeof feeSats !== 'bigint' || feeSats <= 0n) {
    throw new Error('fee must be a positive number of satoshis');
  }
  if (utxos.length === 0) throw new Error('controller has no UTXOs to announce with');

  const seen = new Set<string>();
  const normalized = utxos.map((utxo, index) => {
    const clean = normalizeUtxo(utxo, `utxo[${index}]`);
    const key = `${clean.txid}:${clean.vout}`;
    if (seen.has(key)) throw new Error(`duplicate UTXO outpoint ${key}`);
    seen.add(key);
    return clean;
  });

  const sorted = sortUtxos(normalized);
  let sum = 0n;

  for (let count = 1; count <= sorted.length; count += 1) {
    const selected = sorted.slice(0, count);
    sum += sorted[count - 1]!.valueSatoshis;
    if (sum < feeSats) continue;

    const remainder = sum - feeSats;
    if (remainder === 0n) {
      return { selected, changeSats: 0n, actualFeeSats: feeSats, inputSumSats: sum };
    }
    if (remainder >= DUST_SATS) {
      return { selected, changeSats: remainder, actualFeeSats: feeSats, inputSumSats: sum };
    }
    // remainder is sub-dust: try adding another UTXO, else absorb into fee.
    if (count === sorted.length) {
      return { selected, changeSats: 0n, actualFeeSats: sum, inputSumSats: sum };
    }
  }

  const total = sorted.reduce((acc, utxo) => acc + utxo.valueSatoshis, 0n);
  throw new Error(
    `insufficient controller funds: need at least ${feeSats} sats for the fee, ` +
      `collected ${total} sats across ${sorted.length} UTXO(s)`,
  );
}

export interface AnnouncementPlanInput {
  /** Pool contract P2SH32 mainnet cashaddr (as announced). */
  poolCashAddr: string;
  validFromHeight: number;
  satsPerMb: number;
  prevRegistryTxid: string;
  controller: ControllerTarget;
  utxos: readonly AnnouncementInput[];
  feeSats?: bigint;
  /** Optional: expected announcement block height for the PS010 backdating check. */
  announcementHeight?: number;
}

export interface AnnouncementPlan {
  poolCashAddr: string;
  validFromHeight: number;
  satsPerMb: number;
  prevRegistryTxid: string;
  scriptHex: string;
  decoded: DecodedAnnouncement;
  controllerAddress: string;
  controllerHash160Hex: string;
  controllerLockingBytecodeHex: string;
  feeRequestedSats: bigint;
  feeSats: bigint;
  changeSats: bigint;
  hasChange: boolean;
  inputSumSats: bigint;
  inputs: AnnouncementInput[];
  unsignedTxHex: string;
}

/**
 * Build the unsigned announcement transaction skeleton (empty scriptSigs) and
 * the full plan. Pure/offline; never needs a private key.
 */
export function buildAnnouncementPlan(input: AnnouncementPlanInput): AnnouncementPlan {
  const feeRequested =
    input.feeSats === undefined ? DEFAULT_ANNOUNCEMENT_FEE_SATS : input.feeSats;
  if (typeof feeRequested !== 'bigint' || feeRequested <= 0n) {
    throw new Error('fee must be a positive number of satoshis');
  }

  const encoded = encodeAnnouncement({
    poolCashAddr: input.poolCashAddr,
    validFromHeight: input.validFromHeight,
    satsPerMb: input.satsPerMb,
    prevRegistryTxid: input.prevRegistryTxid,
  });

  // Round-trip through the decoder before building anything: the publisher must
  // never produce an OP_RETURN the registry cannot decode.
  const decoded = decodeAnnouncement(encoded.scriptHex);
  if (!decoded) {
    throw new Error('internal error: encoded PSP1 script did not decode as an announcement');
  }
  validatePsp1Record(decoded, input.announcementHeight);

  const selection = selectAnnouncementUtxos(input.utxos, feeRequested);
  const outputs: Output[] = [
    { lockingBytecode: hexToBin(encoded.scriptHex), valueSatoshis: 0n },
  ];
  if (selection.changeSats > 0n) {
    outputs.push({
      lockingBytecode: hexToBin(input.controller.controllerLockingBytecodeHex),
      valueSatoshis: selection.changeSats,
    });
  }

  const transaction: TransactionCommon = {
    version: 2,
    locktime: 0,
    inputs: selection.selected.map((utxo) => ({
      outpointTransactionHash: hexToBin(utxo.txid),
      outpointIndex: utxo.vout,
      sequenceNumber: FINAL_SEQUENCE,
      unlockingBytecode: new Uint8Array(0),
    })),
    outputs,
  };
  const unsignedTxHex = binToHex(encodeTransaction(transaction));

  const feeSats = selection.inputSumSats - selection.changeSats;
  if (feeSats !== selection.actualFeeSats) {
    throw new Error(
      `internal error: fee accounting mismatch (${feeSats} != ${selection.actualFeeSats})`,
    );
  }
  if (feeSats < feeRequested) {
    throw new Error(`internal error: built fee ${feeSats} is below the requested ${feeRequested}`);
  }

  return {
    poolCashAddr: encoded.poolCashAddr,
    validFromHeight: Number(decoded.validFromHeight),
    satsPerMb: Number(decoded.satsPerMb),
    prevRegistryTxid: decoded.prevRegistryTxid,
    scriptHex: encoded.scriptHex,
    decoded,
    controllerAddress: input.controller.controllerAddress,
    controllerHash160Hex: input.controller.controllerHash160Hex,
    controllerLockingBytecodeHex: input.controller.controllerLockingBytecodeHex,
    feeRequestedSats: feeRequested,
    feeSats,
    changeSats: selection.changeSats,
    hasChange: selection.changeSats > 0n,
    inputSumSats: selection.inputSumSats,
    inputs: selection.selected,
    unsignedTxHex,
  };
}

function sourceOutputsFor(plan: AnnouncementPlan): Output[] {
  const lockingBytecode = hexToBin(plan.controllerLockingBytecodeHex);
  return plan.inputs.map((utxo) => ({ lockingBytecode, valueSatoshis: utxo.valueSatoshis }));
}

function decodeTxOrThrow(txHex: string): TransactionCommon {
  const clean = txHex.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('transaction hex is not valid hex');
  }
  const decoded = decodeTransaction(hexToBin(clean));
  if (typeof decoded === 'string') throw new Error(`could not decode transaction: ${decoded}`);
  return decoded;
}

/** P2PKH sighash (SIGHASH_ALL|FORKID) for one input of the announcement tx. */
export function announcementInputSighash(
  transaction: TransactionCommon,
  sourceOutputs: readonly Output[],
  inputIndex: number,
): Uint8Array {
  const source = sourceOutputs[inputIndex];
  if (!source) throw new Error(`input index ${inputIndex} is out of range`);
  const preimage = generateSigningSerializationBch(
    { inputIndex, sourceOutputs: sourceOutputs as Output[], transaction },
    {
      coveredBytecode: source.lockingBytecode,
      signingSerializationType: Uint8Array.from([SIGHASH_ALL_FORKID]),
    },
  );
  return hash256(preimage);
}

export interface SignedAnnouncement {
  txHex: string;
  txid: string;
  sizeBytes: number;
  feeSats: bigint;
  localVmValidated: boolean;
}

/**
 * Sign every controller input of the plan's unsigned tx with the controller
 * private key (P2PKH ECDSA, sighash 0x41), then evaluate the finished tx with
 * the offline BCH 2026 VM.
 *
 * The key must match the plan's controller locking script — a wrong wallet is
 * rejected before signing, so a mismatch cannot produce an unrelayable tx.
 * No key material is ever included in an error or return value.
 */
export function signAnnouncementPlan(
  plan: AnnouncementPlan,
  privateKey: Uint8Array,
): SignedAnnouncement {
  const publicKey = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof publicKey === 'string') throw new Error('controller private key is invalid');
  const derived = controllerTargetFromPublicKey(publicKey);
  if (derived.controllerLockingBytecodeHex !== plan.controllerLockingBytecodeHex) {
    throw new Error(
      `wallet key does not match the planned controller address ${plan.controllerAddress}; refusing to sign`,
    );
  }

  const tx = decodeTxOrThrow(plan.unsignedTxHex);
  const sourceOutputs = sourceOutputsFor(plan);
  if (tx.inputs.length !== sourceOutputs.length) {
    throw new Error(
      `unsigned tx has ${tx.inputs.length} input(s), plan has ${sourceOutputs.length}`,
    );
  }

  const inputs = tx.inputs.map((txInput, inputIndex) => {
    const sighash = announcementInputSighash(tx, sourceOutputs, inputIndex);
    const der = secp256k1.signMessageHashDER(privateKey, sighash);
    if (typeof der === 'string') throw new Error(`signing input ${inputIndex} failed: ${der}`);
    const signature = Uint8Array.from([...der, SIGHASH_ALL_FORKID]);
    const unlockingBytecode = Uint8Array.from([
      ...encodeDataPush(signature),
      ...encodeDataPush(publicKey),
    ]);
    return { ...txInput, unlockingBytecode };
  });

  const signedTx: TransactionCommon = { ...tx, inputs };
  const encoded = encodeTransaction(signedTx);
  const txHex = binToHex(encoded);
  const txid = hashTransaction(encoded);

  // Offline VM evaluation: every P2PKH input must pass.
  const vm = createVirtualMachineBch2026(false);
  for (let inputIndex = 0; inputIndex < signedTx.inputs.length; inputIndex += 1) {
    const state = vm.evaluate({
      transaction: signedTx,
      sourceOutputs,
      inputIndex,
    } as never) as { error?: string };
    if (state.error) {
      throw new Error(`signed announcement fails BCH VM evaluation (input ${inputIndex}): ${state.error}`);
    }
  }

  return {
    txHex,
    txid,
    sizeBytes: encoded.length,
    feeSats: plan.feeSats,
    localVmValidated: true,
  };
}

/**
 * Evaluate every input of a signed announcement transaction with the offline
 * BCH 2026 VM. Returns `input <i>: <error>` on the first failing input, or
 * `undefined` when the VM ACCEPTs the transaction. Pure/offline.
 */
export function evaluateAnnouncementVm(
  txHex: string,
  plan: AnnouncementPlan,
): string | undefined {
  const tx = decodeTxOrThrow(txHex);
  const sourceOutputs = sourceOutputsFor(plan);
  if (tx.inputs.length !== sourceOutputs.length) {
    return `tx has ${tx.inputs.length} input(s), plan has ${sourceOutputs.length}`;
  }
  const vm = createVirtualMachineBch2026(false);
  for (let inputIndex = 0; inputIndex < tx.inputs.length; inputIndex += 1) {
    const state = vm.evaluate({
      transaction: tx,
      sourceOutputs,
      inputIndex,
    } as never) as { error?: string };
    if (state.error) return `input ${inputIndex}: ${state.error}`;
  }
  return undefined;
}

/**
 * Extract and decode the PSP1 announcement from a raw transaction hex. Returns
 * null if vout[0] is not a PSP1 announcement; throws if it is PSP1 but
 * malformed.
 */
export function announcementFromTxHex(txHex: string): DecodedAnnouncement | null {
  const tx = decodeTxOrThrow(txHex);
  const vout0 = tx.outputs[0];
  if (!vout0) throw new Error('transaction has no vout[0]');
  const scriptHex = binToHex(vout0.lockingBytecode).toLowerCase();
  if (!isPsP1(scriptHex)) return null;
  return decodeAnnouncement(scriptHex);
}

// ---------------------------------------------------------------------------
// Network helpers (explicit opt-in only; injectable fetchFn for tests)
// ---------------------------------------------------------------------------

async function getText(url: string, fetchFn: typeof fetch): Promise<string> {
  const response = await fetchFn(url, { headers: { accept: 'application/json' } });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`GET ${url} failed (HTTP ${response.status}): ${text.slice(0, 300)}`);
  }
  return text;
}

export interface FetchTxOptions {
  apiBase?: string;
  fetchFn?: typeof fetch;
}

/** GET a raw transaction hex from the fullstack.cash full-node API (read-only). */
export async function fetchRawTxHex(txid: string, options: FetchTxOptions = {}): Promise<string> {
  const clean = txid.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`txid must be 64 hex chars, got '${txid}'`);
  }
  const apiBase = (options.apiBase ?? DEFAULT_FULL_NODE_API_BASE).replace(/\/+$/, '');
  const fetchFn = options.fetchFn ?? fetch;
  const text = await getText(
    `${apiBase}/rawtransactions/getRawTransaction/${clean}`,
    fetchFn,
  );
  return parseRawTransactionResponse(text);
}

export interface AnnouncementLinkStatus {
  /** 'genesis' when prevRegistryTxid is ZERO_TXID, else 'chained'. */
  kind: 'genesis' | 'chained';
  prevRegistryTxid: string;
  /** False only for a malformed prevRegistryTxid (decoder already requires 32 bytes). */
  valid: boolean;
  description: string;
}

export function announcementLinkStatus(decoded: DecodedAnnouncement): AnnouncementLinkStatus {
  const prev = decoded.prevRegistryTxid;
  const isZero = prev === '0'.repeat(64);
  const valid = /^[0-9a-f]{64}$/.test(prev);
  return {
    kind: isZero ? 'genesis' : 'chained',
    prevRegistryTxid: prev,
    valid,
    description: isZero
      ? 'genesis (prevRegistryTxid = ZERO_TXID)'
      : `chained -> previous announcement txid ${prev}`,
  };
}

export interface AnnouncementControllerAuth {
  inputTxid: string;
  inputVout: number;
  prevoutScriptHex: string;
  /** P2PKH cashaddr derived from the prevout script, when standard. */
  prevoutAddress?: string;
  /** True when prevoutScriptHex matches the expected controller P2PKH script. */
  matchesExpected?: boolean;
}

export interface VerifyAnnouncementOptions extends FetchTxOptions {
  /** If set, assert the first input's prevout script is this controller's P2PKH script. */
  controllerAddress?: string;
}

export interface VerifyAnnouncementResult {
  txid: string;
  rawHex: string;
  scriptHex: string;
  decoded: DecodedAnnouncement;
  fields: {
    poolCashAddr: string;
    validFromHeight: number;
    satsPerMb: number;
    prevRegistryTxid: string;
  };
  link: AnnouncementLinkStatus;
  announcementHeight?: number;
  confirmations?: number;
  controllerAuth: AnnouncementControllerAuth;
  warnings: string[];
}

/**
 * Fetch, decode and verify a published PSP1 announcement transaction. Read-only.
 * Mirrors the pin-service adapter: vout[0] PSP1 script, record validity, and
 * the first-input prevout controller auth (parent tx fetched and compared).
 */
export async function verifyAnnouncementTxid(
  txid: string,
  options: VerifyAnnouncementOptions = {},
): Promise<VerifyAnnouncementResult> {
  const clean = txid.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`txid must be 64 hex chars, got '${txid}'`);
  }
  const apiBase = (options.apiBase ?? DEFAULT_FULL_NODE_API_BASE).replace(/\/+$/, '');
  const fetchFn = options.fetchFn ?? fetch;
  const warnings: string[] = [];

  const rawHex = await fetchRawTxHex(clean, { apiBase, fetchFn });
  const tx = decodeTxOrThrow(rawHex);
  const vout0 = tx.outputs[0];
  if (!vout0) throw new Error('transaction has no vout[0]');
  const scriptHex = binToHex(vout0.lockingBytecode).toLowerCase();
  if (!isPsP1(scriptHex)) {
    throw new Error(`vout[0] of ${clean} is not a PSP1 announcement (script ${scriptHex})`);
  }
  const decoded = decodeAnnouncement(scriptHex);
  if (!decoded) throw new Error(`vout[0] of ${clean} did not decode as a PSP1 announcement`);

  // Confirmation height (verbose lookup is best-effort).
  let announcementHeight: number | undefined;
  let confirmations: number | undefined;
  try {
    const verboseText = await getText(
      `${apiBase}/rawtransactions/getRawTransaction/${clean}?verbose=true`,
      fetchFn,
    );
    const verbose = JSON.parse(verboseText) as Record<string, unknown>;
    if (typeof verbose.height === 'number' && Number.isSafeInteger(verbose.height) && verbose.height > 0) {
      announcementHeight = verbose.height;
    }
    if (typeof verbose.confirmations === 'number') confirmations = verbose.confirmations;
  } catch (err) {
    warnings.push(
      `verbose lookup unavailable: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  validatePsp1Record(decoded, announcementHeight);

  // First-input prevout auth (PS010 §4.2 interim tier).
  const firstInput = tx.inputs[0];
  if (!firstInput) throw new Error('announcement transaction has no inputs');
  const inputTxid = binToHex(firstInput.outpointTransactionHash);
  const inputVout = firstInput.outpointIndex;

  let controllerAuth: AnnouncementControllerAuth;
  try {
    const parentHex = await fetchRawTxHex(inputTxid, { apiBase, fetchFn });
    const parent = decodeTxOrThrow(parentHex);
    const prevout = parent.outputs[inputVout];
    if (!prevout) {
      throw new Error(`parent tx ${inputTxid} has no vout ${inputVout}`);
    }
    const prevoutScriptHex = binToHex(prevout.lockingBytecode).toLowerCase();
    const auth: AnnouncementControllerAuth = {
      inputTxid,
      inputVout,
      prevoutScriptHex,
    };
    const match = /^76a914([0-9a-f]{40})88ac$/.exec(prevoutScriptHex);
    if (match) {
      const encoded = encodeCashAddress({
        prefix: 'bitcoincash',
        type: 'p2pkh',
        payload: hexToBin(match[1]!),
      });
      auth.prevoutAddress = typeof encoded === 'string' ? undefined : encoded.address;
    }
    if (options.controllerAddress) {
      const expected = controllerTargetFromAddress(options.controllerAddress);
      auth.matchesExpected = prevoutScriptHex === expected.controllerLockingBytecodeHex;
    }
    controllerAuth = auth;
  } catch (err) {
    warnings.push(
      `could not verify first-input prevout (${err instanceof Error ? err.message : String(err)}); ` +
        'the registry adapter would fail closed and skip this announcement',
    );
    controllerAuth = {
      inputTxid,
      inputVout,
      prevoutScriptHex: '',
      ...(options.controllerAddress
        ? { matchesExpected: false }
        : {}),
    };
  }

  return {
    txid: clean,
    rawHex,
    scriptHex,
    decoded,
    fields: {
      poolCashAddr: decoded.poolCashAddr,
      validFromHeight: Number(decoded.validFromHeight),
      satsPerMb: Number(decoded.satsPerMb),
      prevRegistryTxid: decoded.prevRegistryTxid,
    },
    link: announcementLinkStatus(decoded),
    announcementHeight,
    confirmations,
    controllerAuth,
    warnings,
  };
}
