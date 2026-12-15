/**
 * Tiny dependency-free CIDv1 (sha2-256, base32) helper for T2 byte verification.
 *
 * The T2 probe fetches a block from one peer and must prove those bytes really
 * hash to the requested CID. Pulling in `multiformats` just for that would add
 * a dependency tree to a repo that otherwise has none, so this module
 * implements exactly the small slice the probe needs:
 *
 *   - CIDv1, multibase base32 (lowercase, `b` prefix);
 *   - sha2-256 multihash (0x12 0x20 + 32-byte digest);
 *   - any single-byte multicodec (0x55 raw, 0x70 dag-pb, 0x71 dag-cbor, …).
 *
 * CIDv0 (base58 `Qm…`) is rejected with a clear message: canary manifests use
 * CIDv1, and supporting CIDv0 would need a base58 codec.
 */

import { createHash } from 'node:crypto';

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
const SHA2_256_CODE = 0x12;
const SHA2_256_LENGTH = 0x20;
const CIDV1_VERSION = 0x01;

/** RFC 4648 base32, lowercase, no padding. */
export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

/** RFC 4648 base32, lowercase, no padding. Throws on invalid input. */
export function base32Decode(text: string): Uint8Array {
  const clean = text.trim().toLowerCase();
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const char of clean) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) throw new Error(`invalid base32 character '${char}'`);
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

/** The multihash digest for `bytes` (sha2-256). */
export function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update(bytes).digest());
}

export interface DecodedCid {
  version: 1;
  /** Multicodec code (0x55 raw, 0x70 dag-pb, …). */
  codec: number;
  /** The multihash algorithm code (always 0x12 here). */
  hashCode: number;
  digest: Uint8Array;
}

/**
 * Encode bytes as a CIDv1 base32 string (`b…`) with a sha2-256 multihash.
 * `codec` defaults to 0x55 (raw).
 */
export function cidV1ForBytes(bytes: Uint8Array, codec = 0x55): string {
  if (codec < 0 || codec > 0x7f) throw new Error(`unsupported single-byte codec ${codec}`);
  const digest = sha256(bytes);
  const cidBytes = Uint8Array.from([
    CIDV1_VERSION,
    codec,
    SHA2_256_CODE,
    SHA2_256_LENGTH,
    ...digest,
  ]);
  return `b${base32Encode(cidBytes)}`;
}

/** Decode a CIDv1 base32 string with a sha2-256 multihash. */
export function decodeCidV1(cid: string): DecodedCid {
  if (typeof cid !== 'string' || cid.length === 0) throw new Error('CID must be a non-empty string');
  const trimmed = cid.trim();
  if (/^Qm[1-9A-HJ-NP-Za-km-z]{44}$/.test(trimmed)) {
    throw new Error('CIDv0 (base58) is not supported; use a CIDv1 (base32 "b…") canary');
  }
  if (!trimmed.startsWith('b') && !trimmed.startsWith('B')) {
    throw new Error(`unsupported CID multibase prefix in '${trimmed.slice(0, 8)}…' (expected 'b' base32)`);
  }
  const bytes = base32Decode(trimmed.slice(1));
  if (bytes.length < 4) throw new Error('CID is too short');
  if (bytes[0] !== CIDV1_VERSION) throw new Error(`unsupported CID version ${String(bytes[0])}`);
  const codec = bytes[1]!;
  const hashCode = bytes[2]!;
  const digestLength = bytes[3]!;
  if (hashCode !== SHA2_256_CODE) {
    throw new Error(`unsupported multihash 0x${hashCode.toString(16)} (expected sha2-256)`);
  }
  if (digestLength !== SHA2_256_LENGTH) {
    throw new Error(`unsupported sha2-256 digest length ${digestLength}`);
  }
  const digest = bytes.slice(4);
  if (digest.length !== SHA2_256_LENGTH) throw new Error('truncated sha2-256 digest in CID');
  return { version: 1, codec, hashCode, digest };
}

/** True when `bytes` hash to the digest embedded in `cid`. */
export function verifyCidBytes(cid: string, bytes: Uint8Array): boolean {
  const decoded = decodeCidV1(cid);
  const actual = sha256(bytes);
  if (actual.length !== decoded.digest.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i += 1) diff |= actual[i]! ^ decoded.digest[i]!;
  return diff === 0;
}
