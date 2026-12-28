/**
 * PS010 / PSP1 pool-registry announcement tests — all offline.
 *
 * Covers:
 *  - encode -> decodeAnnouncement round-trip (pool address, satsPerMb,
 *    validFromHeight, prevRegistryTxid preserved)
 *  - frozen PS010 fixture vectors (byte-for-byte parity with the
 *    psffpp-payments codec, plus an optional cross-check against the sibling
 *    package when it is on disk)
 *  - non-PSP1 rejection (isPsP1 false / decodeAnnouncement null)
 *  - wrong-field-order / malformed record rejection with documented codes
 *  - chain-link order validation (genesis vs chained, monotonic heights,
 *    displayed-vs-internal txid byte order)
 *  - announcement transaction planning, dust/fee selection, P2PKH signing and
 *    offline BCH VM evaluation (throwaway keys only)
 *  - verifyAnnouncementTxid against an injected fetch (no network)
 *
 * No network, no real wallets/keys, no broadcast.
 */

import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  binToHex,
  decodeCashAddress,
  decodeTransaction,
  encodeCashAddress,
  encodeTransaction,
  hashTransaction,
  hexToBin,
  secp256k1,
  type TransactionCommon,
} from '@bitauth/libauth';
import {
  PSP1_DETECTION_PREFIX,
  PSP1_LOKAD_HEX,
  ZERO_TXID,
  decodeAnnouncement,
  encodeAnnouncement,
  isPsP1,
  normalizePrevTxid,
  opReturnScript,
  validateChainLink,
  validatePoolAddressMainnetP2sh32,
  validatePsp1Record,
} from '../src/loop/psp1.js';
import {
  DEFAULT_ANNOUNCEMENT_FEE_SATS,
  announcementFromTxHex,
  announcementLinkStatus,
  buildAnnouncementPlan,
  controllerTargetFromAddress,
  controllerTargetFromPublicKey,
  selectAnnouncementUtxos,
  signAnnouncementPlan,
  verifyAnnouncementTxid,
  type AnnouncementInput,
} from '../src/loop/psp1-tx.js';

// ---------------------------------------------------------------------------
// fixtures (public / throwaway only)
// ---------------------------------------------------------------------------

// Frozen PS010 §4.1 vectors (same bytes as
// psffpp-payments/test/fixtures/registry-opreturn.json and
// psf-multisig-approval v3 PS009 v2 test vectors).
const FIXTURE_GENESIS_SCRIPT =
  '6a0450535031010136626974636f696e636173683a707a7970646633777638397a7937356d766a6a346165746e36336e71387363336375666d6e6b7a7a6a7108c0090e000000000008d007000000000000200000000000000000000000000000000000000000000000000000000000000000';
const FIXTURE_CHAINED_SCRIPT =
  '6a0450535031010136626974636f696e636173683a707a7970646633777638397a7937356d766a6a346165746e36336e71387363336375666d6e6b7a7a6a7108c0090e000000000008d007000000000000205ff64d25931d320d358bc3dc5f3dacd5f3634f6a1c25c662fdad8144cd1feaf8';

const FIXTURE_FIELDS = {
  lokad: 'PSP1',
  version: 1,
  poolCashAddr: 'bitcoincash:pzypdf3wv89zy75mvjj4aetn63nq8sc3cufmnkzzjq',
  validFromHeight: 920000,
  satsPerMb: 2000,
  prevRegistryTxid: ZERO_TXID,
};

const CHAINED_PREV_TXID = 'f8ea1fcd4481adfd62c6251c6a4f63f3d5ac3d5fdcc38b350d321d93254df65f';

function p2sh32Address(seedByte = 0x11): string {
  const payload = new Uint8Array(32).fill(seedByte);
  const encoded = encodeCashAddress({ prefix: 'bitcoincash', type: 'p2sh', payload });
  if (typeof encoded === 'string') throw new Error(encoded);
  return encoded.address;
}

function p2sh20Address(): string {
  const payload = new Uint8Array(20).fill(0x22);
  const encoded = encodeCashAddress({ prefix: 'bitcoincash', type: 'p2sh', payload });
  if (typeof encoded === 'string') throw new Error(encoded);
  return encoded.address;
}

function testnetP2sh32Address(): string {
  const payload = new Uint8Array(32).fill(0x33);
  const encoded = encodeCashAddress({ prefix: 'bchtest', type: 'p2sh', payload });
  if (typeof encoded === 'string') throw new Error(encoded);
  return encoded.address;
}

function p2pkhAddress(): string {
  const payload = new Uint8Array(20).fill(0x44);
  const encoded = encodeCashAddress({ prefix: 'bitcoincash', type: 'p2pkh', payload });
  if (typeof encoded === 'string') throw new Error(encoded);
  return encoded.address;
}

function randomKey(): Uint8Array {
  return randomBytes(32);
}

function publicKey(privateKey: Uint8Array): Uint8Array {
  const pubkey = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof pubkey === 'string') throw new Error(pubkey);
  return pubkey;
}

function fakeTxid(seed: string): string {
  return seed.repeat(64).slice(0, 64);
}

function fieldsOf(decoded: NonNullable<ReturnType<typeof decodeAnnouncement>>) {
  return {
    lokad: decoded.lokad,
    version: decoded.version,
    poolCashAddr: decoded.poolCashAddr,
    validFromHeight: decoded.validFromHeight,
    satsPerMb: decoded.satsPerMb,
    prevRegistryTxid: decoded.prevRegistryTxid,
  };
}

// ---------------------------------------------------------------------------
// 1. Codec round-trip and frozen vectors
// ---------------------------------------------------------------------------

describe('PSP1 codec — encode/decode round-trip', () => {
  it('encodes the frozen genesis fixture byte-for-byte and decodes it', () => {
    const encoded = encodeAnnouncement({
      poolCashAddr: FIXTURE_FIELDS.poolCashAddr,
      validFromHeight: FIXTURE_FIELDS.validFromHeight,
      satsPerMb: FIXTURE_FIELDS.satsPerMb,
      prevRegistryTxid: ZERO_TXID,
    });
    expect(encoded.scriptHex).toBe(FIXTURE_GENESIS_SCRIPT);
    expect(encoded.scriptHex.startsWith(PSP1_DETECTION_PREFIX)).toBe(true);
    expect(encoded.outputs).toEqual([{ to: null, amount: 0n, script: encoded.scriptHex }]);

    const decoded = decodeAnnouncement(encoded.scriptHex);
    expect(decoded).not.toBeNull();
    expect(fieldsOf(decoded!)).toEqual(FIXTURE_FIELDS);
  });

  it('encodes the frozen chained fixture byte-for-byte and preserves displayed txid order', () => {
    const encoded = encodeAnnouncement({
      poolCashAddr: FIXTURE_FIELDS.poolCashAddr,
      validFromHeight: FIXTURE_FIELDS.validFromHeight,
      satsPerMb: FIXTURE_FIELDS.satsPerMb,
      prevRegistryTxid: CHAINED_PREV_TXID,
    });
    expect(encoded.scriptHex).toBe(FIXTURE_CHAINED_SCRIPT);

    const decoded = decodeAnnouncement(FIXTURE_CHAINED_SCRIPT);
    expect(decoded?.prevRegistryTxid).toBe(CHAINED_PREV_TXID);
    expect(decoded?.validFromHeight).toBe(FIXTURE_FIELDS.validFromHeight);
    expect(decoded?.satsPerMb).toBe(FIXTURE_FIELDS.satsPerMb);
  });

  it('round-trips a mainnet P2SH32 pool address, satsPerMb and validFromHeight', () => {
    const pool = p2sh32Address(0xab);
    const prev = fakeTxid('12');
    const encoded = encodeAnnouncement({
      poolCashAddr: pool,
      validFromHeight: 1_234_567,
      satsPerMb: 2500,
      prevRegistryTxid: prev,
    });
    const decoded = decodeAnnouncement(encoded.scriptHex);
    expect(decoded).not.toBeNull();
    expect(decoded!.poolCashAddr).toBe(pool);
    expect(decoded!.satsPerMb).toBe(2500);
    expect(decoded!.validFromHeight).toBe(1_234_567);
    expect(decoded!.prevRegistryTxid).toBe(prev);
    expect(decoded!.version).toBe(1);
    expect(decoded!.lokad).toBe('PSP1');

    // The wire carries the txid in internal byte order (reversed vs display).
    expect(encoded.scriptHex.slice(-64)).toBe(Buffer.from(prev, 'hex').reverse().toString('hex'));
  });

  it('round-trips through the decoder when given a transaction-like object or ASM', () => {
    const decoded = decodeAnnouncement({
      txHex: buildPlainTx(FIXTURE_GENESIS_SCRIPT),
    });
    expect(decoded?.poolCashAddr).toBe(FIXTURE_FIELDS.poolCashAddr);
    expect(decoded?.satsPerMb).toBe(FIXTURE_FIELDS.satsPerMb);

    const asm =
      `OP_RETURN ${PSP1_LOKAD_HEX} 01 ` +
      `${Buffer.from(FIXTURE_FIELDS.poolCashAddr, 'utf8').toString('hex')} ` +
      'c0090e0000000000 d007000000000000 ' +
      '00'.repeat(32);
    const fromAsm = decodeAnnouncement(asm);
    expect(fromAsm?.validFromHeight).toBe(FIXTURE_FIELDS.validFromHeight);
    expect(fromAsm?.scriptHex).toBe(FIXTURE_GENESIS_SCRIPT);
  });

  it('rejects a bare serialized transaction hex with PSP1_INPUT_LOOKS_LIKE_RAW_TX', () => {
    const txHex = buildPlainTx(FIXTURE_GENESIS_SCRIPT);
    expect(() => decodeAnnouncement(txHex)).toThrowError(
      expect.objectContaining({ code: 'PSP1_INPUT_LOOKS_LIKE_RAW_TX' }),
    );
  });
});

// ---------------------------------------------------------------------------
// 2. Non-PSP1 rejection
// ---------------------------------------------------------------------------

describe('PSP1 codec — non-PSP1 rejection', () => {
  it('isPsP1 is false and decodeAnnouncement is null for non-PSP1 scripts', () => {
    const scripts = [
      '6a0400510000', // Pin Claim OP_RETURN lokad
      '6a04' + '41424344', // OP_RETURN "ABCD"
      '76a914' + '00'.repeat(20) + '88ac', // P2PKH
      '6a', // bare OP_RETURN
    ];
    for (const script of scripts) {
      expect(isPsP1(script)).toBe(false);
      expect(decodeAnnouncement(script)).toBeNull();
    }
  });

  it('isPsP1 stays false for malformed or non-hex input', () => {
    expect(isPsP1('not hex')).toBe(false);
    expect(isPsP1('')).toBe(false);
    expect(isPsP1('6a0450535031' + 'zz')).toBe(false);
  });

  it('isPsP1 detects only the frozen prefix (6a0450535031)', () => {
    expect(PSP1_DETECTION_PREFIX).toBe('6a0450535031');
    expect(isPsP1(FIXTURE_GENESIS_SCRIPT)).toBe(true);
    expect(isPsP1(FIXTURE_CHAINED_SCRIPT)).toBe(true);
    // A script that merely contains the lokad somewhere is not PSP1.
    expect(isPsP1('6a024142' + PSP1_LOKAD_HEX)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// 3. Wrong-field-order / malformed record negative tests
// ---------------------------------------------------------------------------

describe('PSP1 codec — wrong field order and malformed records', () => {
  it('fails decode with PSP1_BAD_LENGTH when prevRegistryTxid is in the validFromHeight slot', () => {
    // Wrong order: [lokad, version, poolAddr, prevTxid (32B), satsPerMb (8B), validFromHeight (8B)]
    const wrongOrder = opReturnScript([
      Buffer.from(PSP1_LOKAD_HEX, 'hex'),
      Buffer.from([1]),
      Buffer.from(FIXTURE_FIELDS.poolCashAddr, 'utf8'),
      Buffer.alloc(32),
      Buffer.from('d007000000000000', 'hex'),
      Buffer.from('c0090e0000000000', 'hex'),
    ]);
    expect(() => decodeAnnouncement(wrongOrder)).toThrowError(
      expect.objectContaining({
        code: 'PSP1_BAD_LENGTH',
        message: expect.stringContaining('PSP1 validFromHeight must be 8 bytes; found 32'),
      }),
    );
  });

  it('fails decode with PSP1_BAD_LENGTH when a field is missing (5 pushes)', () => {
    const fivePushes = opReturnScript([
      Buffer.from(PSP1_LOKAD_HEX, 'hex'),
      Buffer.from([1]),
      Buffer.from(FIXTURE_FIELDS.poolCashAddr, 'utf8'),
      Buffer.from('c0090e0000000000', 'hex'),
      Buffer.from('d007000000000000', 'hex'),
    ]);
    expect(() => decodeAnnouncement(fivePushes)).toThrowError(
      expect.objectContaining({
        code: 'PSP1_BAD_LENGTH',
        message: expect.stringContaining('exactly 6 pushes'),
      }),
    );
  });

  it('fails decode with PSP1_BAD_LENGTH for an 8-byte prevRegistryTxid', () => {
    const badPrev = opReturnScript([
      Buffer.from(PSP1_LOKAD_HEX, 'hex'),
      Buffer.from([1]),
      Buffer.from(FIXTURE_FIELDS.poolCashAddr, 'utf8'),
      Buffer.from('c0090e0000000000', 'hex'),
      Buffer.from('d007000000000000', 'hex'),
      Buffer.alloc(8),
    ]);
    expect(() => decodeAnnouncement(badPrev)).toThrowError(
      expect.objectContaining({
        code: 'PSP1_BAD_LENGTH',
        message: expect.stringContaining('prevRegistryTxid must be 32 bytes'),
      }),
    );
  });

  it('fails decode with PSP1_UNKNOWN_VERSION for a non-1 version', () => {
    const badVersion = opReturnScript([
      Buffer.from(PSP1_LOKAD_HEX, 'hex'),
      Buffer.from([2]),
      Buffer.from(FIXTURE_FIELDS.poolCashAddr, 'utf8'),
      Buffer.from('c0090e0000000000', 'hex'),
      Buffer.from('d007000000000000', 'hex'),
      Buffer.alloc(32),
    ]);
    expect(() => decodeAnnouncement(badVersion)).toThrowError(
      expect.objectContaining({ code: 'PSP1_UNKNOWN_VERSION' }),
    );
    expect(() =>
      encodeAnnouncement({
        poolCashAddr: FIXTURE_FIELDS.poolCashAddr,
        validFromHeight: 1,
        satsPerMb: 1,
        version: 2,
      }),
    ).toThrowError(expect.objectContaining({ code: 'PSP1_UNKNOWN_VERSION' }));
  });

  it('fails decode with PSP1_BAD_ADDRESS for a pool address without a cashaddr prefix', () => {
    const noPrefix = opReturnScript([
      Buffer.from(PSP1_LOKAD_HEX, 'hex'),
      Buffer.from([1]),
      Buffer.from('pzypdf3wv89zy75mvjj4aetn63nq8sc3cufmnkzzjq', 'utf8'),
      Buffer.from('c0090e0000000000', 'hex'),
      Buffer.from('d007000000000000', 'hex'),
      Buffer.alloc(32),
    ]);
    expect(() => decodeAnnouncement(noPrefix)).toThrowError(
      expect.objectContaining({ code: 'PSP1_BAD_ADDRESS' }),
    );
  });

  it('documented limitation: swapping the two 8-byte uint64 fields is not detectable by shape', () => {
    // Both fields are exactly 8 bytes with no tag, so a pure reorder of
    // validFromHeight and satsPerMb decodes successfully with swapped values.
    // This is a property of the frozen PS010 wire format, not a bug in the
    // decoder; publishers must use encodeAnnouncement() (never hand-roll).
    const swapped = opReturnScript([
      Buffer.from(PSP1_LOKAD_HEX, 'hex'),
      Buffer.from([1]),
      Buffer.from(FIXTURE_FIELDS.poolCashAddr, 'utf8'),
      Buffer.from('d007000000000000', 'hex'), // satsPerMb in the height slot
      Buffer.from('c0090e0000000000', 'hex'), // validFromHeight in the sats slot
      Buffer.alloc(32),
    ]);
    const decoded = decodeAnnouncement(swapped);
    expect(decoded?.validFromHeight).toBe(2000);
    expect(decoded?.satsPerMb).toBe(920000);
  });
});

// ---------------------------------------------------------------------------
// 4. Validation helpers (pool address, chain link, record rules)
// ---------------------------------------------------------------------------

describe('PSP1 validation — pool address rules', () => {
  it('accepts a mainnet P2SH32 pool address and derives its locking bytecode', () => {
    const address = p2sh32Address(0x55);
    const parsed = validatePoolAddressMainnetP2sh32(address);
    expect(parsed.poolCashAddr).toBe(address);
    expect(parsed.payloadHex).toBe('55'.repeat(32));
    expect(parsed.lockingBytecodeHex).toBe(`aa20${'55'.repeat(32)}87`);
    // Canonicalises a prefix-less mainnet address to bitcoincash:.
    const withoutPrefix = address.replace(/^bitcoincash:/, '');
    expect(validatePoolAddressMainnetP2sh32(withoutPrefix).poolCashAddr).toBe(address);
  });

  it('rejects P2SH20, P2PKH, testnet and mixed-case pool addresses', () => {
    expect(() => validatePoolAddressMainnetP2sh32(p2sh20Address())).toThrowError(/P2SH32/);
    expect(() => validatePoolAddressMainnetP2sh32(p2pkhAddress())).toThrowError(/P2SH/);
    expect(() => validatePoolAddressMainnetP2sh32(testnetP2sh32Address())).toThrowError(/mainnet/);
    const mixed = p2sh32Address(0x55).replace('bitcoincash:', 'BitcoinCash:');
    expect(() => validatePoolAddressMainnetP2sh32(mixed)).toThrowError(/mixed case/);
    expect(() => validatePoolAddressMainnetP2sh32('')).toThrowError(/required/);
  });
});

describe('PSP1 validation — chain link order', () => {
  it('normalises genesis tokens and 64-char txids', () => {
    expect(normalizePrevTxid(ZERO_TXID)).toBe(ZERO_TXID);
    expect(normalizePrevTxid('ZERO')).toBe(ZERO_TXID);
    expect(normalizePrevTxid('genesis')).toBe(ZERO_TXID);
    expect(normalizePrevTxid('ABCDEF'.repeat(10) + 'ABCD')).toBe('abcdef'.repeat(10) + 'abcd');
    expect(() => normalizePrevTxid('not-a-txid')).toThrowError(/64-char hex txid or ZERO/);
    expect(() => normalizePrevTxid('11'.repeat(31))).toThrowError(/64-char hex txid or ZERO/);
  });

  it('genesis requires prevRegistryTxid == ZERO_TXID', () => {
    expect(() =>
      validateChainLink({ prevRegistryTxid: ZERO_TXID, validFromHeight: 900_000, tip: null }),
    ).not.toThrow();
    expect(() =>
      validateChainLink({ prevRegistryTxid: fakeTxid('aa'), validFromHeight: 900_000, tip: null }),
    ).toThrowError(/genesis announcement must set prevRegistryTxid to ZERO_TXID/);
  });

  it('a chained announcement must reference the previous tip txid', () => {
    const tip = { registryTxid: fakeTxid('ab'), validFromHeight: 900_000 };
    expect(() =>
      validateChainLink({ prevRegistryTxid: fakeTxid('AB'), validFromHeight: 900_100, tip }),
    ).not.toThrow();
    expect(() =>
      validateChainLink({ prevRegistryTxid: fakeTxid('cd'), validFromHeight: 900_100, tip }),
    ).toThrowError(/gap\/fork rejected/);
    // ZERO is only valid at genesis, never when a tip exists.
    expect(() =>
      validateChainLink({ prevRegistryTxid: ZERO_TXID, validFromHeight: 900_100, tip }),
    ).toThrowError(/gap\/fork rejected/);
  });

  it('enforces strictly monotonic validFromHeight (mirrors the adapter)', () => {
    const tip = { registryTxid: fakeTxid('ab'), validFromHeight: 900_000 };
    expect(() =>
      validateChainLink({ prevRegistryTxid: tip.registryTxid, validFromHeight: 900_000, tip }),
    ).toThrowError(/non-monotonic/);
    expect(() =>
      validateChainLink({ prevRegistryTxid: tip.registryTxid, validFromHeight: 899_999, tip }),
    ).toThrowError(/non-monotonic/);
    expect(() =>
      validateChainLink({ prevRegistryTxid: tip.registryTxid, validFromHeight: 900_001, tip }),
    ).not.toThrow();
  });

  it('rejects a ZERO tip txid and malformed heights', () => {
    expect(() =>
      validateChainLink({
        prevRegistryTxid: ZERO_TXID,
        validFromHeight: 1,
        tip: { registryTxid: ZERO_TXID, validFromHeight: 0 },
      }),
    ).toThrowError(/tip txid may not be ZERO_TXID/);
    expect(() =>
      validateChainLink({ prevRegistryTxid: ZERO_TXID, validFromHeight: -1, tip: null }),
    ).toThrowError(/safe non-negative integer/);
  });
});

describe('PSP1 validation — record rules mirror the pin-service adapter', () => {
  const validDecoded = decodeAnnouncement(
    encodeAnnouncement({
      poolCashAddr: p2sh32Address(0x66),
      validFromHeight: 900_100,
      satsPerMb: 2000,
      prevRegistryTxid: ZERO_TXID,
    }).scriptHex,
  )!;

  it('accepts a well-formed mainnet P2SH32 record', () => {
    expect(() => validatePsp1Record(validDecoded, 900_000)).not.toThrow();
    expect(() => validatePsp1Record(validDecoded)).not.toThrow();
  });

  it('rejects a validFromHeight below the announcement block height', () => {
    expect(() => validatePsp1Record(validDecoded, 900_101)).toThrowError(
      /below its own block height 900101/,
    );
  });

  it('rejects a P2SH20 pool address and a testnet pool address with distinct reasons', () => {
    const p2sh20 = decodeAnnouncement(
      encodeAnnouncement({
        poolCashAddr: p2sh20Address(),
        validFromHeight: 1,
        satsPerMb: 1,
      }).scriptHex,
    )!;
    expect(() => validatePsp1Record(p2sh20, 1)).toThrowError(/P2SH32 address/);

    const testnet = decodeAnnouncement(
      encodeAnnouncement({
        poolCashAddr: testnetP2sh32Address(),
        validFromHeight: 1,
        satsPerMb: 1,
      }).scriptHex,
    )!;
    expect(() => validatePsp1Record(testnet, 1)).toThrowError(/mainnet \(bitcoincash:\)/);
  });

  it('rejects zero satsPerMb, unsafe values and non-hex prevRegistryTxid', () => {
    expect(() =>
      validatePsp1Record({ ...validDecoded, satsPerMb: 0 }, 900_000),
    ).toThrowError(/satsPerMb is not a safe positive integer/);
    expect(() =>
      validatePsp1Record({ ...validDecoded, validFromHeight: -5 }, 900_000),
    ).toThrowError(/validFromHeight is not a safe non-negative integer/);
    expect(() =>
      validatePsp1Record({ ...validDecoded, prevRegistryTxid: 'xyz' }, 900_000),
    ).toThrowError(/prevRegistryTxid is not a 32-byte hex txid/);
    expect(() => validatePsp1Record(null, 900_000)).toThrowError(/decoded record is empty/);
  });
});

// ---------------------------------------------------------------------------
// 5. Announcement transaction build/sign (throwaway keys, offline)
// ---------------------------------------------------------------------------

function controllerFixture(): {
  privateKey: Uint8Array;
  target: ReturnType<typeof controllerTargetFromPublicKey>;
} {
  const privateKey = randomKey();
  const target = controllerTargetFromPublicKey(publicKey(privateKey));
  return { privateKey, target };
}

function planFixture(
  controller: ReturnType<typeof controllerTargetFromPublicKey>,
  utxos: readonly AnnouncementInput[],
  overrides: Partial<Parameters<typeof buildAnnouncementPlan>[0]> = {},
) {
  return buildAnnouncementPlan({
    poolCashAddr: p2sh32Address(0x77),
    validFromHeight: 900_500,
    satsPerMb: 2000,
    prevRegistryTxid: ZERO_TXID,
    controller,
    utxos,
    ...overrides,
  });
}

describe('PSP1 announcement transaction — planning and coin selection', () => {
  it('builds vout[0] = zero-sat PSP1 OP_RETURN and vout[1] = controller change', () => {
    const { target } = controllerFixture();
    const plan = planFixture(target, [
      { txid: fakeTxid('01'), vout: 0, valueSatoshis: 10_000n },
    ]);

    expect(plan.feeSats).toBe(DEFAULT_ANNOUNCEMENT_FEE_SATS);
    expect(plan.changeSats).toBe(9_400n); // 10_000 - 600
    expect(plan.changeSats).toBe(9_400n);
    expect(plan.hasChange).toBe(true);

    const tx = decodeTransaction(hexToBin(plan.unsignedTxHex));
    expect(typeof tx).not.toBe('string');
    const decodedTx = tx as TransactionCommon;
    expect(decodedTx.inputs).toHaveLength(1);
    expect(binToHex(decodedTx.inputs[0]!.outpointTransactionHash)).toBe(fakeTxid('01'));
    expect(decodedTx.inputs[0]!.outpointIndex).toBe(0);
    expect(decodedTx.outputs).toHaveLength(2);
    expect(decodedTx.outputs[0]!.valueSatoshis).toBe(0n);
    expect(binToHex(decodedTx.outputs[0]!.lockingBytecode)).toBe(plan.scriptHex);
    expect(decodedTx.outputs[1]!.valueSatoshis).toBe(9_400n);
    expect(binToHex(decodedTx.outputs[1]!.lockingBytecode)).toBe(
      target.controllerLockingBytecodeHex,
    );

    // The embedded OP_RETURN decodes to the announced epoch fields.
    const decoded = decodeAnnouncement(plan.scriptHex);
    expect(decoded?.poolCashAddr).toBe(p2sh32Address(0x77));
    expect(decoded?.validFromHeight).toBe(900_500);
    expect(decoded?.satsPerMb).toBe(2000);
    expect(decoded?.prevRegistryTxid).toBe(ZERO_TXID);
    expect(plan.decoded.poolCashAddr).toBe(p2sh32Address(0x77));
  });

  it('selects largest UTXOs first and adds inputs until change clears dust', () => {
    const { target } = controllerFixture();
    const selection = selectAnnouncementUtxos(
      [
        { txid: fakeTxid('02'), vout: 0, valueSatoshis: 1000n },
        { txid: fakeTxid('03'), vout: 1, valueSatoshis: 700n },
        { txid: fakeTxid('04'), vout: 2, valueSatoshis: 300n },
      ],
      600n,
    );
    // 1000 leaves 400 (sub-dust) -> add 700 -> sum 1700 -> change 1100.
    expect(selection.selected.map((u) => u.txid)).toEqual([fakeTxid('02'), fakeTxid('03')]);
    expect(selection.changeSats).toBe(1100n);
    expect(selection.actualFeeSats).toBe(600n);
  });

  it('absorbs sub-dust change into the fee when no more UTXOs exist', () => {
    const selection = selectAnnouncementUtxos(
      [{ txid: fakeTxid('05'), vout: 0, valueSatoshis: 1000n }],
      600n,
    );
    expect(selection.changeSats).toBe(0n);
    expect(selection.actualFeeSats).toBe(1000n);

    const { target } = controllerFixture();
    const plan = planFixture(target, [
      { txid: fakeTxid('05'), vout: 0, valueSatoshis: 1000n },
    ]);
    expect(plan.hasChange).toBe(false);
    expect(plan.changeSats).toBe(0n);
    expect(plan.feeSats).toBe(1000n);
    const tx = decodeTransaction(hexToBin(plan.unsignedTxHex)) as TransactionCommon;
    expect(tx.outputs).toHaveLength(1);
    expect(tx.outputs[0]!.valueSatoshis).toBe(0n);
  });

  it('creates no change output when the input exactly covers the fee', () => {
    const { target } = controllerFixture();
    const plan = planFixture(target, [
      { txid: fakeTxid('06'), vout: 0, valueSatoshis: 600n },
    ]);
    expect(plan.changeSats).toBe(0n);
    expect(plan.feeSats).toBe(600n);
    expect(decodeTransaction(hexToBin(plan.unsignedTxHex)) as TransactionCommon).toMatchObject({
      outputs: expect.arrayContaining([expect.objectContaining({ valueSatoshis: 0n })]),
    });
  });

  it('rejects insufficient funds, duplicate outpoints and non-positive fees', () => {
    expect(() =>
      selectAnnouncementUtxos([{ txid: fakeTxid('07'), vout: 0, valueSatoshis: 500n }], 600n),
    ).toThrowError(/insufficient controller funds/);
    expect(() =>
      selectAnnouncementUtxos(
        [
          { txid: fakeTxid('08'), vout: 0, valueSatoshis: 1000n },
          { txid: fakeTxid('08'), vout: 0, valueSatoshis: 2000n },
        ],
        600n,
      ),
    ).toThrowError(/duplicate UTXO outpoint/);
    expect(() => selectAnnouncementUtxos([], 600n)).toThrowError(/no UTXOs/);
    expect(() =>
      selectAnnouncementUtxos([{ txid: fakeTxid('09'), vout: 0, valueSatoshis: 1000n }], 0n),
    ).toThrowError(/fee must be a positive/);
  });

  it('rejects a plan whose validFromHeight is below the announcement height', () => {
    const { target } = controllerFixture();
    expect(() =>
      planFixture(
        target,
        [{ txid: fakeTxid('0a'), vout: 0, valueSatoshis: 10_000n }],
        { announcementHeight: 900_501 },
      ),
    ).toThrowError(/below its own block height 900501/);
  });

  it('derives the controller address and asserts it round-trips via controllerTargetFromAddress', () => {
    const { target } = controllerFixture();
    const fromAddress = controllerTargetFromAddress(target.controllerAddress);
    expect(fromAddress.controllerHash160Hex).toBe(target.controllerHash160Hex);
    expect(fromAddress.controllerLockingBytecodeHex).toBe(target.controllerLockingBytecodeHex);
    expect(decodeCashAddress(target.controllerAddress)).toMatchObject({
      prefix: 'bitcoincash',
      type: 'p2pkh',
    });
    expect(() => controllerTargetFromAddress(p2sh32Address())).toThrowError(/P2PKH/);
    expect(() => controllerTargetFromAddress(testnetP2sh32Address())).toThrowError(/mainnet/);
  });
});

describe('PSP1 announcement transaction — signing and offline VM', () => {
  it('signs a P2PKH controller input and passes the offline BCH 2026 VM', () => {
    const { privateKey, target } = controllerFixture();
    const plan = planFixture(target, [
      { txid: fakeTxid('10'), vout: 0, valueSatoshis: 10_000n },
    ]);
    const signed = signAnnouncementPlan(plan, privateKey);

    expect(signed.txid).toMatch(/^[0-9a-f]{64}$/);
    expect(signed.txid).toBe(hashTransaction(hexToBin(signed.txHex)));
    expect(signed.localVmValidated).toBe(true);
    expect(signed.feeSats).toBe(600n);

    const decodedTx = decodeTransaction(hexToBin(signed.txHex)) as TransactionCommon;
    expect(binToHex(decodedTx.outputs[0]!.lockingBytecode)).toBe(plan.scriptHex);
    // scriptSig = <sig||0x41> <pubkey>, non-empty on every input.
    expect(decodedTx.inputs[0]!.unlockingBytecode.length).toBeGreaterThan(40);

    // Extract vout[0] from the signed tx and decode the epoch fields.
    const decoded = announcementFromTxHex(signed.txHex);
    expect(decoded?.poolCashAddr).toBe(p2sh32Address(0x77));
    expect(decoded?.satsPerMb).toBe(2000);
    expect(decoded?.validFromHeight).toBe(900_500);
    expect(decoded?.prevRegistryTxid).toBe(ZERO_TXID);
  });

  it('signs multiple controller inputs (chained funding) and validates the VM', () => {
    const { privateKey, target } = controllerFixture();
    const plan = planFixture(target, [
      { txid: fakeTxid('11'), vout: 0, valueSatoshis: 1000n },
      { txid: fakeTxid('12'), vout: 1, valueSatoshis: 700n },
    ]);
    expect(plan.inputs).toHaveLength(2);
    const signed = signAnnouncementPlan(plan, privateKey);
    expect(signed.localVmValidated).toBe(true);
    const decodedTx = decodeTransaction(hexToBin(signed.txHex)) as TransactionCommon;
    expect(decodedTx.inputs.every((input) => input.unlockingBytecode.length > 40)).toBe(true);
  });

  it('refuses to sign with a key that does not match the planned controller', () => {
    const { target } = controllerFixture();
    const wrongKey = randomKey();
    const plan = planFixture(target, [
      { txid: fakeTxid('13'), vout: 0, valueSatoshis: 10_000n },
    ]);
    expect(() => signAnnouncementPlan(plan, wrongKey)).toThrowError(
      /does not match the planned controller address/,
    );
  });

  it('announcementFromTxHex returns null when vout[0] is not a PSP1 output', () => {
    const nonPsp1Tx = buildPlainTx('6a0400510000');
    expect(announcementFromTxHex(nonPsp1Tx)).toBeNull();
  });

  it('announcementLinkStatus reports genesis vs chained', () => {
    const genesis = decodeAnnouncement(FIXTURE_GENESIS_SCRIPT)!;
    const chained = decodeAnnouncement(FIXTURE_CHAINED_SCRIPT)!;
    expect(announcementLinkStatus(genesis)).toMatchObject({
      kind: 'genesis',
      prevRegistryTxid: ZERO_TXID,
      valid: true,
    });
    expect(announcementLinkStatus(chained)).toMatchObject({
      kind: 'chained',
      prevRegistryTxid: CHAINED_PREV_TXID,
      valid: true,
    });
    expect(announcementLinkStatus(chained).description).toContain(CHAINED_PREV_TXID);
  });
});

// ---------------------------------------------------------------------------
// 6. verifyAnnouncementTxid (injected fetch — offline)
// ---------------------------------------------------------------------------

function buildParentTx(controllerLockingBytecodeHex: string, valueSatoshis = 10_000n): {
  txHex: string;
  txid: string;
} {
  const tx: TransactionCommon = {
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointTransactionHash: hexToBin(fakeTxid('aa')),
        outpointIndex: 0,
        sequenceNumber: 0xffffffff,
        unlockingBytecode: new Uint8Array(0),
      },
    ],
    outputs: [
      {
        lockingBytecode: hexToBin(controllerLockingBytecodeHex),
        valueSatoshis,
      },
    ],
  };
  const txHex = binToHex(encodeTransaction(tx));
  return { txHex, txid: hashTransaction(hexToBin(txHex)) };
}

function mockFetch(routes: Record<string, string>): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const body = routes[url];
    if (body === undefined) return new Response('not found', { status: 404 });
    return new Response(body, { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
}

function signedAnnouncementFixture(options: { validFromHeight?: number; height?: number } = {}) {
  const { privateKey, target } = controllerFixture();
  const parent = buildParentTx(target.controllerLockingBytecodeHex, 10_000n);
  const plan = buildAnnouncementPlan({
    poolCashAddr: p2sh32Address(0x88),
    validFromHeight: options.validFromHeight ?? 900_500,
    satsPerMb: 2000,
    prevRegistryTxid: ZERO_TXID,
    controller: target,
    utxos: [{ txid: parent.txid, vout: 0, valueSatoshis: 10_000n }],
    announcementHeight: options.height,
  });
  const signed = signAnnouncementPlan(plan, privateKey);
  return { plan, signed, parent, target };
}

describe('verifyAnnouncementTxid — offline via injected fetch', () => {
  const apiBase = 'https://example.invalid/v6/full-node';

  it('fetches, decodes, checks the controller prevout and reports link status', async () => {
    const { signed, parent, target } = signedAnnouncementFixture();
    const routes: Record<string, string> = {
      [`${apiBase}/rawtransactions/getRawTransaction/${signed.txid}`]: JSON.stringify(signed.txHex),
      [`${apiBase}/rawtransactions/getRawTransaction/${signed.txid}?verbose=true`]: JSON.stringify({
        height: 900_000,
        confirmations: 3,
      }),
      [`${apiBase}/rawtransactions/getRawTransaction/${parent.txid}`]: JSON.stringify(parent.txHex),
    };

    const result = await verifyAnnouncementTxid(signed.txid, {
      apiBase,
      fetchFn: mockFetch(routes),
      controllerAddress: target.controllerAddress,
    });

    expect(result.txid).toBe(signed.txid);
    expect(result.fields).toEqual({
      poolCashAddr: p2sh32Address(0x88),
      validFromHeight: 900_500,
      satsPerMb: 2000,
      prevRegistryTxid: ZERO_TXID,
    });
    expect(result.link.kind).toBe('genesis');
    expect(result.link.valid).toBe(true);
    expect(result.announcementHeight).toBe(900_000);
    expect(result.confirmations).toBe(3);
    expect(result.controllerAuth.inputTxid).toBe(parent.txid);
    expect(result.controllerAuth.inputVout).toBe(0);
    expect(result.controllerAuth.prevoutScriptHex).toBe(target.controllerLockingBytecodeHex);
    expect(result.controllerAuth.prevoutAddress).toBe(target.controllerAddress);
    expect(result.controllerAuth.matchesExpected).toBe(true);
    expect(result.warnings).toEqual([]);
  });

  it('flags a controller mismatch instead of pretending auth passed', async () => {
    const { signed, parent } = signedAnnouncementFixture();
    const other = controllerFixture().target;
    const routes: Record<string, string> = {
      [`${apiBase}/rawtransactions/getRawTransaction/${signed.txid}`]: JSON.stringify(signed.txHex),
      [`${apiBase}/rawtransactions/getRawTransaction/${signed.txid}?verbose=true`]: JSON.stringify({
        height: 900_000,
      }),
      [`${apiBase}/rawtransactions/getRawTransaction/${parent.txid}`]: JSON.stringify(parent.txHex),
    };
    const result = await verifyAnnouncementTxid(signed.txid, {
      apiBase,
      fetchFn: mockFetch(routes),
      controllerAddress: other.controllerAddress,
    });
    expect(result.controllerAuth.matchesExpected).toBe(false);
  });

  it('keeps going with a warning when the parent tx cannot be fetched', async () => {
    const { signed } = signedAnnouncementFixture();
    const routes: Record<string, string> = {
      [`${apiBase}/rawtransactions/getRawTransaction/${signed.txid}`]: JSON.stringify(signed.txHex),
      [`${apiBase}/rawtransactions/getRawTransaction/${signed.txid}?verbose=true`]: JSON.stringify({
        height: 900_000,
      }),
    };
    const result = await verifyAnnouncementTxid(signed.txid, {
      apiBase,
      fetchFn: mockFetch(routes),
    });
    expect(result.controllerAuth.prevoutScriptHex).toBe('');
    expect(result.warnings.some((w) => w.includes('fail closed'))).toBe(true);
  });

  it('rejects a non-PSP1 transaction and a backdated validFromHeight', async () => {
    const nonPsp1Hex = buildPlainTx('6a0400510000');
    const nonPsp1Txid = hashTransaction(hexToBin(nonPsp1Hex));
    const nonPsp1Routes: Record<string, string> = {
      [`${apiBase}/rawtransactions/getRawTransaction/${nonPsp1Txid}`]: JSON.stringify(nonPsp1Hex),
    };
    await expect(
      verifyAnnouncementTxid(nonPsp1Txid, { apiBase, fetchFn: mockFetch(nonPsp1Routes) }),
    ).rejects.toThrow(/not a PSP1 announcement/);

    // Announcement at height 900_600 with validFromHeight 900_500.
    const { signed, parent } = signedAnnouncementFixture({ validFromHeight: 900_500 });
    const backdatedRoutes: Record<string, string> = {
      [`${apiBase}/rawtransactions/getRawTransaction/${signed.txid}`]: JSON.stringify(signed.txHex),
      [`${apiBase}/rawtransactions/getRawTransaction/${signed.txid}?verbose=true`]: JSON.stringify({
        height: 900_600,
      }),
      [`${apiBase}/rawtransactions/getRawTransaction/${parent.txid}`]: JSON.stringify(parent.txHex),
    };
    await expect(
      verifyAnnouncementTxid(signed.txid, { apiBase, fetchFn: mockFetch(backdatedRoutes) }),
    ).rejects.toThrow(/below its own block height 900600/);
  });
});

// ---------------------------------------------------------------------------
// 7. Parity against the sibling psffpp-payments codec (skipped if absent)
// ---------------------------------------------------------------------------

const siblingCodecCandidates = [
  resolve(process.cwd(), '..', 'psffpp-payments', 'lib', 'pool-registry', 'index.js'),
  resolve(
    process.cwd(),
    '..',
    'ipfs-file-pin-service',
    'node_modules',
    'psffpp-payments',
    'lib',
    'pool-registry',
    'index.js',
  ),
];
const siblingCodecPath = siblingCodecCandidates.find((path) => existsSync(path));

describe.skipIf(!siblingCodecPath)('PSP1 codec — parity with psffpp-payments', () => {
  it('produces bytes that the pin-service codec decodes to the same fields (and vice versa)', async () => {
    const sibling = (await import(pathToFileURL(siblingCodecPath!).href)) as {
      encodeAnnouncement: typeof encodeAnnouncement;
      decodeAnnouncement: typeof decodeAnnouncement;
      isPsP1: (input: unknown) => boolean;
    };

    // Frozen fixtures decode identically in both codecs.
    for (const scriptHex of [FIXTURE_GENESIS_SCRIPT, FIXTURE_CHAINED_SCRIPT]) {
      const ours = decodeAnnouncement(scriptHex)!;
      const theirs = sibling.decodeAnnouncement(scriptHex)!;
      expect(fieldsOf(ours)).toEqual(fieldsOf(theirs));
      expect(sibling.isPsP1(scriptHex)).toBe(true);
    }

    // Our encoder -> their decoder, and their encoder -> our decoder.
    const pool = p2sh32Address(0x99);
    const input = {
      poolCashAddr: pool,
      validFromHeight: 1_000_000,
      satsPerMb: 2000,
      prevRegistryTxid: fakeTxid('ef'),
    };
    const ours = encodeAnnouncement(input);
    const theirs = sibling.encodeAnnouncement(input);
    expect(ours.scriptHex).toBe(theirs.scriptHex);
    expect(fieldsOf(sibling.decodeAnnouncement(ours.scriptHex)!)).toEqual({
      lokad: 'PSP1',
      version: 1,
      poolCashAddr: pool,
      validFromHeight: 1_000_000,
      satsPerMb: 2000,
      prevRegistryTxid: fakeTxid('ef'),
    });
    expect(fieldsOf(decodeAnnouncement(theirs.scriptHex)!)).toEqual(
      fieldsOf(sibling.decodeAnnouncement(theirs.scriptHex)!),
    );
  });
});

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function buildPlainTx(vout0ScriptHex: string): string {
  const tx: TransactionCommon = {
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointTransactionHash: hexToBin(fakeTxid('ff')),
        outpointIndex: 0,
        sequenceNumber: 0xffffffff,
        unlockingBytecode: new Uint8Array(0),
      },
    ],
    outputs: [{ lockingBytecode: hexToBin(vout0ScriptHex), valueSatoshis: 0n }],
  };
  return binToHex(encodeTransaction(tx));
}
