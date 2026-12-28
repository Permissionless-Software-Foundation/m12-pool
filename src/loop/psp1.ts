/**
 * PSP1 pool-registry announcement codec + validation helpers (PS010 §4.1).
 *
 * This is a faithful TypeScript port of the shared codec in
 * `psffpp-payments/lib/pool-registry/psp1-codec.js` (the package imported by
 * the pin-service pool-registry adapter), which in turn mirrors the reference
 * implementation `psf-multisig-approval` v3 `lib/ps009v2/psp1-codec.js`.
 *
 * The wire layout is frozen in PS010 docs/infra-changes.md:
 *
 *   vout[0] scriptPubKey:
 *     OP_RETURN
 *     OP_PUSHDATA 50535031          # "PSP1"
 *     OP_PUSHDATA 01                # version = 1
 *     OP_PUSHDATA <poolCashAddrUtf8>
 *     OP_PUSHDATA <validFromHeightLE8>
 *     OP_PUSHDATA <satsPerMbLE8>
 *     OP_PUSHDATA <prevRegistryTxidBin32>
 *
 * Field rules:
 *  - version must be 0x01;
 *  - poolCashAddr is UTF-8 cashaddr *with* network prefix (bitcoincash:);
 *  - validFromHeight / satsPerMb are uint64 little-endian, always 8 bytes;
 *  - prevRegistryTxid is 32 raw bytes in Bitcoin internal byte order (the
 *    reversed bytes of the displayed/explorer txid). The API surface uses the
 *    displayed txid hex and reverses on the way in/out.
 *
 * The codec is vendored (not imported from node_modules) because
 * `psffpp-payments` is not published to npm in this environment. The frozen
 * PS010 fixture vectors in test/psp1-announcement.test.ts pin our bytes to the
 * same vectors as the psffpp-payments package; that test also cross-checks
 * byte-for-byte against the sibling package when it is present on disk.
 *
 * Offline only: no network, no keys.
 */

import { binToHex, decodeCashAddress, decodeTransaction, encodeCashAddress, hexToBin } from '@bitauth/libauth';

export const PSP1_LOKAD = 'PSP1';
export const PSP1_LOKAD_HEX = '50535031';
export const PSP1_VERSION = 1;
export const PSP1_DETECTION_PREFIX = '6a0450535031';
export const ZERO_TXID = '0'.repeat(64);

const OP_RETURN = 0x6a;
const OP_PUSHDATA1 = 0x4c;
const OP_PUSHDATA2 = 0x4d;
const OP_PUSHDATA4 = 0x4e;

const MAX_UINT64 = BigInt('18446744073709551615');
const B256 = BigInt(256);

/*
  `bchtest:` is accepted on decode only, for PS010 §4.1 and reference-codec
  parity (the reference implementation and its fixtures use it). This project's
  publishing/validation tooling is mainnet-only and rejects it explicitly in
  validatePoolAddressMainnetP2sh32().
*/
const POOL_ADDR_PREFIXES = ['bitcoincash:', 'bchtest:'];
const POOL_ADDR_PATTERN = /^(bitcoincash|bchtest):[a-z0-9]+$/;

export type Psp1ErrorCode =
  | 'PSP1_BAD_ADDRESS'
  | 'PSP1_BAD_HEIGHT'
  | 'PSP1_BAD_LENGTH'
  | 'PSP1_BAD_SATS_PER_MB'
  | 'PSP1_BAD_TRANSACTION'
  | 'PSP1_INPUT_LOOKS_LIKE_RAW_TX'
  | 'PSP1_NOT_PSP1'
  | 'PSP1_UNKNOWN_VERSION';

export interface Psp1Error extends Error {
  code: Psp1ErrorCode;
}

function psp1Error(code: Psp1ErrorCode, message: string): Psp1Error {
  const err = new Error(message) as Psp1Error;
  err.code = code;
  return err;
}

function isHex(value: unknown): value is string {
  return typeof value === 'string' && value.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(value);
}

function encodePushData(data: Uint8Array | Buffer): Buffer {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const len = buf.length;

  if (len < OP_PUSHDATA1) {
    return Buffer.concat([Buffer.from([len]), buf]);
  }
  if (len <= 0xff) {
    return Buffer.concat([Buffer.from([OP_PUSHDATA1, len]), buf]);
  }
  if (len <= 0xffff) {
    const header = Buffer.alloc(3);
    header[0] = OP_PUSHDATA2;
    header.writeUInt16LE(len, 1);
    return Buffer.concat([header, buf]);
  }

  const header = Buffer.alloc(5);
  header[0] = OP_PUSHDATA4;
  header.writeUInt32LE(len, 1);
  return Buffer.concat([header, buf]);
}

function scriptFromPushes(pushes: readonly (Uint8Array | Buffer)[]): string {
  return Buffer.concat(pushes.map(encodePushData)).toString('hex');
}

/** Encode an OP_RETURN script with one push per element (hex string). */
export function opReturnScript(pushes: readonly (Uint8Array | Buffer)[]): string {
  return '6a' + scriptFromPushes(pushes);
}

interface ScriptPush {
  opcode: number;
  data?: Buffer;
}

function readScriptPushes(scriptHex: string): ScriptPush[] {
  if (!isHex(scriptHex)) {
    throw psp1Error('PSP1_BAD_LENGTH', 'script must be an even-length hex string');
  }

  const buf = Buffer.from(scriptHex, 'hex');
  const pushes: ScriptPush[] = [];
  let i = 0;

  while (i < buf.length) {
    const opcode = buf[i]!;
    i += 1;

    let len: number;
    if (opcode < OP_PUSHDATA1) {
      len = opcode;
    } else if (opcode === OP_PUSHDATA1) {
      if (i + 1 > buf.length) throw psp1Error('PSP1_BAD_LENGTH', 'truncated OP_PUSHDATA1 length');
      len = buf[i]!;
      i += 1;
    } else if (opcode === OP_PUSHDATA2) {
      if (i + 2 > buf.length) throw psp1Error('PSP1_BAD_LENGTH', 'truncated OP_PUSHDATA2 length');
      len = buf.readUInt16LE(i);
      i += 2;
    } else if (opcode === OP_PUSHDATA4) {
      if (i + 4 > buf.length) throw psp1Error('PSP1_BAD_LENGTH', 'truncated OP_PUSHDATA4 length');
      len = buf.readUInt32LE(i);
      i += 4;
    } else {
      // Non-push opcodes are ignored rather than rejected. This mirrors the
      // reference codec's lenient push walk (intentional parity, not a
      // validation guarantee).
      pushes.push({ opcode });
      continue;
    }

    if (i + len > buf.length) {
      throw psp1Error('PSP1_BAD_LENGTH', 'truncated script push data');
    }
    pushes.push({ opcode, data: buf.slice(i, i + len) });
    i += len;
  }

  return pushes;
}

function dataPushes(scriptHex: string): Buffer[] {
  return readScriptPushes(scriptHex)
    .filter((push): push is ScriptPush & { data: Buffer } => push.data !== undefined)
    .map((push) => push.data);
}

function asmToScriptHex(asm: string): string {
  if (typeof asm !== 'string' || asm.trim().length === 0) {
    throw psp1Error('PSP1_BAD_LENGTH', 'ASM string is required');
  }

  const tokens = asm.trim().split(/\s+/);
  if (tokens[0] !== 'OP_RETURN') {
    throw psp1Error('PSP1_NOT_PSP1', 'only an OP_RETURN script can be decoded from ASM');
  }

  const pushes: Buffer[] = [];
  for (let i = 1; i < tokens.length; i += 1) {
    const token = tokens[i]!;

    // Some ASM renderers print '<length> 0x<data>'; the length is redundant.
    if (/^[0-9]+$/.test(token) && tokens[i + 1]?.startsWith('0x')) continue;

    if (token.startsWith('0x') && isHex(token.slice(2))) {
      pushes.push(Buffer.from(token.slice(2), 'hex'));
      continue;
    }
    if (isHex(token)) {
      pushes.push(Buffer.from(token, 'hex'));
      continue;
    }
    throw psp1Error('PSP1_BAD_LENGTH', `unsupported ASM token: ${token}`);
  }

  return opReturnScript(pushes);
}

// A serialized BCH transaction begins with a 4-byte version field (1 or 2 in
// practice), followed by a compact-size vin count. Decode it with libauth so
// an ordinary script that merely happens to start with those bytes is not
// misclassified.
function looksLikeRawTransaction(hex: string): boolean {
  if (hex.length < 20) return false;
  const version = hex.slice(0, 8);
  if (version !== '01000000' && version !== '02000000') return false;
  try {
    const decoded = decodeTransaction(hexToBin(hex));
    return typeof decoded !== 'string' && Array.isArray(decoded.inputs) && Array.isArray(decoded.outputs);
  } catch {
    return false;
  }
}

function scriptHexFromTransactionHex(txHex: string): string {
  if (!isHex(txHex)) {
    throw psp1Error('PSP1_BAD_LENGTH', 'transaction hex must be an even-length hex string');
  }

  let decoded: ReturnType<typeof decodeTransaction>;
  try {
    decoded = decodeTransaction(hexToBin(txHex));
  } catch (err) {
    throw psp1Error(
      'PSP1_BAD_TRANSACTION',
      `could not decode transaction: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (typeof decoded === 'string') {
    throw psp1Error('PSP1_BAD_TRANSACTION', `could not decode transaction: ${decoded}`);
  }
  if (!Array.isArray(decoded.outputs) || !decoded.outputs[0]) {
    throw psp1Error('PSP1_BAD_TRANSACTION', 'transaction has no vout[0]');
  }

  return binToHex(decoded.outputs[0].lockingBytecode).toLowerCase();
}

function outputScriptHex(out: unknown): string | undefined {
  if (!out || typeof out !== 'object') return undefined;
  const vout = out as Record<string, unknown>;
  if (typeof vout.script === 'string') return vout.script.toLowerCase();
  if (typeof vout.scriptPubKey === 'string') return vout.scriptPubKey.toLowerCase();
  if (vout.scriptPubKey && typeof vout.scriptPubKey === 'object') {
    const spk = vout.scriptPubKey as Record<string, unknown>;
    if (typeof spk.hex === 'string') return spk.hex.toLowerCase();
  }
  if (vout.lockingBytecode instanceof Uint8Array) return binToHex(vout.lockingBytecode).toLowerCase();
  return undefined;
}

function scriptHexFromDecodedTransaction(tx: unknown): string {
  const doc = tx as Record<string, unknown>;
  if (Array.isArray(doc.vout) && doc.vout[0]) {
    const script = outputScriptHex(doc.vout[0]);
    if (script !== undefined) return script;
  }
  if (Array.isArray(doc.outputs) && doc.outputs[0]) {
    const script = outputScriptHex(doc.outputs[0]);
    if (script !== undefined) return script;
  }
  throw psp1Error('PSP1_BAD_TRANSACTION', 'decoded transaction has no recognizable vout[0]');
}

function toScriptHex(input: unknown): string {
  if (typeof input !== 'string') {
    if (input && typeof input === 'object') {
      const doc = input as Record<string, unknown>;
      if (typeof doc.txHex === 'string') return scriptHexFromTransactionHex(doc.txHex);
      if (typeof doc.tx === 'string') return scriptHexFromTransactionHex(doc.tx);
      if (doc.tx && typeof doc.tx === 'object') return scriptHexFromDecodedTransaction(doc.tx);
      if (Array.isArray(doc.vout) && doc.vout[0]) {
        const script = outputScriptHex(doc.vout[0]);
        if (script !== undefined) return script;
      }
      if (Array.isArray(doc.outputs) && doc.outputs[0]) {
        const script = outputScriptHex(doc.outputs[0]);
        if (script !== undefined) return script;
      }
      if (typeof doc.hex === 'string') return toScriptHex(doc.hex);
    }
    throw psp1Error('PSP1_NOT_PSP1', 'script hex or ASM is required');
  }

  const str = input.trim();
  if (str.startsWith('OP_')) return asmToScriptHex(str);
  if (!isHex(str)) throw psp1Error('PSP1_BAD_LENGTH', 'script must be an even-length hex string');

  const hex = str.toLowerCase();
  if (looksLikeRawTransaction(hex)) {
    throw psp1Error(
      'PSP1_INPUT_LOOKS_LIKE_RAW_TX',
      'input looks like a serialized transaction; pass { txHex } / { tx } to extract vout[0], or pass the vout[0] script hex directly',
    );
  }
  return hex;
}

function isOpReturn(scriptHex: string): boolean {
  return typeof scriptHex === 'string' && scriptHex.slice(0, 2).toLowerCase() === OP_RETURN.toString(16);
}

export function encodeUint64LE(value: number | bigint | string, fieldName = 'uint64', code: Psp1ErrorCode = 'PSP1_BAD_LENGTH'): Buffer {
  let big: bigint;
  if (typeof value === 'bigint') {
    big = value;
  } else if (typeof value === 'number' || typeof value === 'string') {
    const str = String(value);
    if (!/^[0-9]+$/.test(str)) {
      throw psp1Error(code, `${fieldName} must be a non-negative integer`);
    }
    if (typeof value === 'number' && !Number.isSafeInteger(value)) {
      throw psp1Error(code, `${fieldName} must be a safe integer (or pass a decimal string / BigInt)`);
    }
    big = BigInt(str);
  } else {
    throw psp1Error(code, `${fieldName} must be a non-negative integer`);
  }

  if (big < 0n || big > MAX_UINT64) {
    throw psp1Error(code, `${fieldName} does not fit in a uint64`);
  }

  const buf = Buffer.alloc(8);
  let remaining = big;
  for (let i = 0; i < 8; i += 1) {
    buf[i] = Number(remaining % B256);
    remaining /= B256;
  }
  return buf;
}

export function decodeUint64LE(buf: Buffer, fieldName = 'uint64'): number | bigint {
  if (!Buffer.isBuffer(buf) || buf.length !== 8) {
    throw psp1Error('PSP1_BAD_LENGTH', `${fieldName} must be exactly 8 bytes`);
  }
  let big = 0n;
  for (let i = 7; i >= 0; i -= 1) {
    big = big * B256 + BigInt(buf[i]!);
  }
  if (big <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(big);
  return big;
}

export function encodeTxidInternal(txidHex: string): Buffer {
  if (typeof txidHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(txidHex)) {
    throw psp1Error('PSP1_BAD_LENGTH', 'prevRegistryTxid must be a 64-character hex txid');
  }
  return Buffer.from(txidHex, 'hex').reverse();
}

export function decodeTxidInternal(buf: Buffer): string {
  if (!Buffer.isBuffer(buf) || buf.length !== 32) {
    throw psp1Error('PSP1_BAD_LENGTH', 'prevRegistryTxid must be 32 bytes');
  }
  return Buffer.from(buf).reverse().toString('hex');
}

function validatePoolCashAddr(poolCashAddr: string): string {
  if (typeof poolCashAddr !== 'string' || !POOL_ADDR_PATTERN.test(poolCashAddr)) {
    throw psp1Error(
      'PSP1_BAD_ADDRESS',
      `poolCashAddr must be a lowercase cashaddr with prefix ${POOL_ADDR_PREFIXES.join(' or ')}`,
    );
  }
  return poolCashAddr;
}

export interface EncodeAnnouncementInput {
  poolCashAddr: string;
  validFromHeight: number | bigint | string;
  satsPerMb: number | bigint | string;
  prevRegistryTxid?: string;
  version?: number;
}

export interface EncodedAnnouncement {
  lokad: typeof PSP1_LOKAD;
  version: number;
  poolCashAddr: string;
  validFromHeight: number | bigint;
  satsPerMb: number | bigint;
  prevRegistryTxid: string;
  scriptHex: string;
  outputs: Array<{ to: null; amount: bigint; script: string }>;
}

/**
 * Encode a PSP1 announcement. Matches `encodeAnnouncement` in
 * `psffpp-payments/lib/pool-registry/psp1-codec.js` byte-for-byte.
 */
export function encodeAnnouncement({
  poolCashAddr,
  validFromHeight,
  satsPerMb,
  prevRegistryTxid = ZERO_TXID,
  version = PSP1_VERSION,
}: EncodeAnnouncementInput): EncodedAnnouncement {
  validatePoolCashAddr(poolCashAddr);

  if (version !== PSP1_VERSION) {
    throw psp1Error(
      'PSP1_UNKNOWN_VERSION',
      `Unsupported PSP1 version: ${version} (only ${PSP1_VERSION} is defined)`,
    );
  }

  if (validFromHeight === undefined || validFromHeight === null) {
    throw psp1Error('PSP1_BAD_HEIGHT', 'validFromHeight is required');
  }
  if (satsPerMb === undefined || satsPerMb === null) {
    throw psp1Error('PSP1_BAD_SATS_PER_MB', 'satsPerMb is required');
  }

  const heightBuf = encodeUint64LE(validFromHeight, 'validFromHeight', 'PSP1_BAD_HEIGHT');
  const satsBuf = encodeUint64LE(satsPerMb, 'satsPerMb', 'PSP1_BAD_SATS_PER_MB');
  const prevBuf = encodeTxidInternal(prevRegistryTxid);

  const scriptHex = opReturnScript([
    Buffer.from(PSP1_LOKAD_HEX, 'hex'),
    Buffer.from([version]),
    Buffer.from(poolCashAddr, 'utf8'),
    heightBuf,
    satsBuf,
    prevBuf,
  ]);

  return {
    lokad: PSP1_LOKAD,
    version,
    poolCashAddr,
    validFromHeight: decodeUint64LE(heightBuf) as number | bigint,
    satsPerMb: decodeUint64LE(satsBuf) as number | bigint,
    prevRegistryTxid: prevRegistryTxid.toLowerCase(),
    scriptHex,
    outputs: [{ to: null, amount: 0n, script: scriptHex }],
  };
}

/**
 * Cheap PSP1 detection, per PS010: the script hex must start with the frozen
 * prefix `6a0450535031` (OP_RETURN + push 4 + "PSP1"). Returns false for
 * anything malformed or non-PSP1.
 */
export function isPsP1(input: unknown): boolean {
  try {
    const scriptHex = toScriptHex(input);
    return scriptHex.startsWith(PSP1_DETECTION_PREFIX);
  } catch {
    return false;
  }
}

export interface DecodedAnnouncement {
  lokad: typeof PSP1_LOKAD;
  version: number;
  poolCashAddr: string;
  validFromHeight: number | bigint;
  satsPerMb: number | bigint;
  prevRegistryTxid: string;
  scriptHex: string;
}

/**
 * Decode a PSP1 announcement from a vout[0] scriptPubKey hex string, ASM
 * string, or transaction-like object.
 *
 * Returns null when the input is not a PSP1 output. Throws an Error with a
 * stable `code` when the input *is* PSP1 but malformed.
 */
export function decodeAnnouncement(input: unknown): DecodedAnnouncement | null {
  const scriptHex = toScriptHex(input);

  if (!isOpReturn(scriptHex)) return null;

  let pushes: Buffer[];
  try {
    pushes = dataPushes(scriptHex);
  } catch (err) {
    if (scriptHex.includes(PSP1_LOKAD_HEX)) throw err;
    return null;
  }

  if (pushes.length === 0) return null;
  if (pushes[0]!.toString('hex') !== PSP1_LOKAD_HEX) return null;

  if (pushes.length !== 6) {
    throw psp1Error(
      'PSP1_BAD_LENGTH',
      `PSP1 record must contain exactly 6 pushes (lokad, version, poolCashAddr, validFromHeight, satsPerMb, prevRegistryTxid); found ${pushes.length}`,
    );
  }

  const [, versionBuf, addrBuf, heightBuf, satsBuf, prevTxidBuf] = pushes as [
    Buffer,
    Buffer,
    Buffer,
    Buffer,
    Buffer,
    Buffer,
  ];

  if (versionBuf.length !== 1) {
    throw psp1Error('PSP1_BAD_LENGTH', `PSP1 version push must be exactly 1 byte; found ${versionBuf.length}`);
  }
  if (versionBuf[0] !== PSP1_VERSION) {
    throw psp1Error('PSP1_UNKNOWN_VERSION', `Unknown PSP1 version: ${versionBuf[0]}`);
  }

  let poolCashAddr: string;
  try {
    poolCashAddr = new TextDecoder('utf-8', { fatal: true }).decode(addrBuf);
  } catch (err) {
    throw psp1Error(
      'PSP1_BAD_ADDRESS',
      `PSP1 poolCashAddr is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  validatePoolCashAddr(poolCashAddr);

  if (heightBuf.length !== 8) {
    throw psp1Error('PSP1_BAD_LENGTH', `PSP1 validFromHeight must be 8 bytes; found ${heightBuf.length}`);
  }
  if (satsBuf.length !== 8) {
    throw psp1Error('PSP1_BAD_LENGTH', `PSP1 satsPerMb must be 8 bytes; found ${satsBuf.length}`);
  }
  if (prevTxidBuf.length !== 32) {
    throw psp1Error('PSP1_BAD_LENGTH', `PSP1 prevRegistryTxid must be 32 bytes; found ${prevTxidBuf.length}`);
  }

  return {
    lokad: PSP1_LOKAD,
    version: versionBuf[0],
    poolCashAddr,
    validFromHeight: decodeUint64LE(heightBuf),
    satsPerMb: decodeUint64LE(satsBuf),
    prevRegistryTxid: decodeTxidInternal(prevTxidBuf),
    scriptHex,
  };
}

// ---------------------------------------------------------------------------
// Registry-tier validation helpers (mirror the pin-service adapter rules)
// ---------------------------------------------------------------------------

/**
 * Normalise a chain-link value. Accepts the all-zero txid, the literal tokens
 * ZERO/genesis, or any 64-char hex txid (displayed/explorer form). Returns the
 * lowercase 64-char hex txid (ZERO_TXID for genesis).
 */
export function normalizePrevTxid(value: unknown): string {
  if (typeof value !== 'string') {
    throw new Error('prevRegistryTxid must be a string (64-char txid hex or ZERO)');
  }
  const trimmed = value.trim();
  const lowered = trimmed.toLowerCase();
  if (lowered === 'zero' || lowered === 'genesis' || lowered === ZERO_TXID) {
    return ZERO_TXID;
  }
  if (!/^[0-9a-f]{64}$/.test(lowered)) {
    throw new Error(
      `prevRegistryTxid must be a 64-char hex txid or ZERO (genesis); got '${value}'`,
    );
  }
  return lowered;
}

export interface ValidMainnetPoolAddress {
  /** Canonical lowercase `bitcoincash:` P2SH32 cashaddr. */
  poolCashAddr: string;
  /** 32-byte P2SH32 hash as lowercase hex. */
  payloadHex: string;
  /** 35-byte P2SH32 locking bytecode (OP_HASH256 push32 <hash> OP_EQUAL). */
  lockingBytecodeHex: string;
}

/**
 * Validate that a pool deposit address is a BCH mainnet P2SH32 cashaddr with
 * a 32-byte payload — the exact shape the pin-service adapter's
 * `_validateRecord()` accepts for `poolCashAddr` (and rejects P2PKH/P2SH20).
 *
 * Returns the canonical lowercase address (with the explicit `bitcoincash:`
 * prefix the PSP1 wire format requires).
 */
export function validatePoolAddressMainnetP2sh32(address: unknown): ValidMainnetPoolAddress {
  if (typeof address !== 'string' || address.trim().length === 0) {
    throw new Error('pool address is required');
  }
  const trimmed = address.trim();
  if (trimmed !== trimmed.toLowerCase() && trimmed !== trimmed.toUpperCase()) {
    throw new Error(`pool address must not use mixed case: ${trimmed}`);
  }
  let candidate = trimmed.toLowerCase();
  // A prefix-less cashaddr is mainnet by spec; the wire format requires the
  // explicit prefix, so restore it before decoding/canonicalising.
  if (!candidate.includes(':')) candidate = `bitcoincash:${candidate}`;

  let decoded: ReturnType<typeof decodeCashAddress>;
  try {
    decoded = decodeCashAddress(candidate);
  } catch (err) {
    throw new Error(`invalid pool address: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (typeof decoded === 'string') {
    throw new Error(`invalid pool address: ${decoded}`);
  }
  if (decoded.prefix !== 'bitcoincash') {
    throw new Error(
      `pool address must be a mainnet (bitcoincash:) address; got prefix '${decoded.prefix}'`,
    );
  }
  if (decoded.type !== 'p2sh') {
    throw new Error(`pool address must be a P2SH address; got type '${decoded.type}'`);
  }
  if (decoded.payload.length !== 32) {
    throw new Error(
      `pool address must be a P2SH32 address with a 32-byte hash; got a ${decoded.payload.length}-byte payload`,
    );
  }

  const payloadHex = binToHex(decoded.payload);
  const encoded = encodeCashAddress({ prefix: 'bitcoincash', type: 'p2sh', payload: decoded.payload });
  const poolCashAddr = typeof encoded === 'string' ? candidate : encoded.address;

  return {
    poolCashAddr,
    payloadHex,
    lockingBytecodeHex: `aa20${payloadHex}87`,
  };
}

export interface Psp1RecordFields {
  poolCashAddr: string;
  validFromHeight: number | bigint;
  satsPerMb: number | bigint;
  prevRegistryTxid: string;
}

/**
 * Validate a decoded PSP1 record the same way the pin-service adapter's
 * `_validateRecord(decoded, announcementHeight)` does. Throws with the same
 * failure reasons; fail-closed in the publisher too so we never build an
 * announcement the registry will skip.
 */
export function validatePsp1Record(
  decoded: Psp1RecordFields | null | undefined,
  announcementHeight?: number,
): void {
  if (!decoded || typeof decoded !== 'object') {
    throw new Error('decoded record is empty');
  }
  if (
    typeof decoded.validFromHeight !== 'number' ||
    !Number.isSafeInteger(decoded.validFromHeight) ||
    decoded.validFromHeight < 0
  ) {
    throw new Error(
      `validFromHeight is not a safe non-negative integer: ${String(decoded.validFromHeight)}`,
    );
  }
  if (
    typeof decoded.satsPerMb !== 'number' ||
    !Number.isSafeInteger(decoded.satsPerMb) ||
    decoded.satsPerMb <= 0
  ) {
    throw new Error(`satsPerMb is not a safe positive integer: ${String(decoded.satsPerMb)}`);
  }
  if (typeof decoded.poolCashAddr !== 'string' || decoded.poolCashAddr.length === 0) {
    throw new Error('poolCashAddr is missing');
  }
  // Same distinct reasons as the adapter: network first, then type/size.
  let pool: ReturnType<typeof decodeCashAddress>;
  try {
    pool = decodeCashAddress(decoded.poolCashAddr);
  } catch (err) {
    throw new Error(
      `poolCashAddr is not a usable cashaddr: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (typeof pool === 'string') {
    throw new Error(`poolCashAddr is not a usable cashaddr: ${pool}`);
  }
  if (pool.prefix !== 'bitcoincash') {
    throw new Error(
      `poolCashAddr must be a mainnet (bitcoincash:) address; got prefix '${pool.prefix}'`,
    );
  }
  if (pool.type !== 'p2sh' || pool.payload.length !== 32) {
    throw new Error(
      `poolCashAddr must be a P2SH32 address with a 32-byte hash; got ${pool.type} with a ${pool.payload.length}-byte hash`,
    );
  }
  if (
    typeof decoded.prevRegistryTxid !== 'string' ||
    !/^[0-9a-f]{64}$/.test(decoded.prevRegistryTxid)
  ) {
    throw new Error(
      `prevRegistryTxid is not a 32-byte hex txid: ${String(decoded.prevRegistryTxid)}`,
    );
  }
  if (
    announcementHeight !== undefined &&
    Number.isSafeInteger(announcementHeight) &&
    announcementHeight >= 0 &&
    typeof decoded.validFromHeight === 'number' &&
    decoded.validFromHeight < announcementHeight
  ) {
    throw new Error(
      `validFromHeight ${decoded.validFromHeight} is below its own block height ${announcementHeight}`,
    );
  }
}

export interface RegistryTip {
  /** Displayed txid of the previous accepted announcement. */
  registryTxid: string;
  /** That announcement's validFromHeight. */
  validFromHeight: number;
}

export interface ChainLinkInput {
  /** The new announcement's prevRegistryTxid (displayed hex or ZERO). */
  prevRegistryTxid: string;
  /** The new announcement's validFromHeight. */
  validFromHeight: number;
  /**
   * The previous accepted on-chain epoch, or null/undefined for genesis (the
   * registry is empty). Mirrors the adapter's chain rule: a child's
   * prevRegistryTxid must equal the tip txid (or ZERO_TXID when there is no
   * tip), and validFromHeight must be strictly monotonic.
   */
  tip?: RegistryTip | null;
}

/**
 * Validate the PS010 chain link / order rules before publishing an
 * announcement:
 *  - genesis (no tip) requires prevRegistryTxid == ZERO_TXID;
 *  - a child requires prevRegistryTxid == tip.registryTxid (no gaps/forks);
 *  - a child's validFromHeight must be strictly greater than the tip's
 *    (mirrors the adapter's monotonicity rejection).
 */
export function validateChainLink({ prevRegistryTxid, validFromHeight, tip = null }: ChainLinkInput): void {
  if (!Number.isSafeInteger(validFromHeight) || validFromHeight < 0) {
    throw new Error(
      `validFromHeight must be a safe non-negative integer, got ${String(validFromHeight)}`,
    );
  }
  const prev = normalizePrevTxid(prevRegistryTxid);

  if (!tip) {
    if (prev !== ZERO_TXID) {
      throw new Error(
        `chain link: genesis announcement must set prevRegistryTxid to ZERO_TXID; got ${prev}`,
      );
    }
    return;
  }

  if (typeof tip.registryTxid !== 'string' || !/^[0-9a-f]{64}$/i.test(tip.registryTxid)) {
    throw new Error(
      `chain link: tip registryTxid must be a 64-char hex txid, got '${String(tip.registryTxid)}'`,
    );
  }
  const tipTxid = tip.registryTxid.toLowerCase();
  if (tipTxid === ZERO_TXID) {
    throw new Error('chain link: a tip txid may not be ZERO_TXID (use tip=null for genesis)');
  }
  if (!Number.isSafeInteger(tip.validFromHeight) || tip.validFromHeight < 0) {
    throw new Error(
      `chain link: tip validFromHeight must be a safe non-negative integer, got ${String(tip.validFromHeight)}`,
    );
  }
  if (prev !== tipTxid) {
    throw new Error(
      `chain link: prevRegistryTxid ${prev} does not match the previous accepted announcement txid ${tipTxid} (gap/fork rejected)`,
    );
  }
  if (validFromHeight <= tip.validFromHeight) {
    throw new Error(
      `chain link: validFromHeight ${validFromHeight} must be greater than the previous epoch's ${tip.validFromHeight} (non-monotonic)`,
    );
  }
}
