/**
 * T1/T2 probe tests — mocked fetch and mocked helia. No network, no helia dep.
 *
 * The T2 tests inject `createNode`, so the bitswap call is asserted at the
 * boundary that matters: `blockstore.get(cid, { providers: [targetPeerId] })`
 * after a direct `dialProtocol` to the target, with bytes hash-checked locally.
 */

import { describe, expect, it } from 'vitest';
import {
  base32Decode,
  base32Encode,
  cidV1ForBytes,
  decodeCidV1,
  verifyCidBytes,
} from '../src/loop/cid.js';
import {
  DEFAULT_BITSWAP_PROTOCOL,
  deriveClaimedPinned,
  fetchFromPeer,
  probeRest,
  type PeerFetchNode,
} from '../src/loop/probe.js';

const CANARY_BYTES = new TextEncoder().encode('m12 canary payload — known plaintext');
const CANARY_CID = cidV1ForBytes(CANARY_BYTES);
const PEER = '12D3KooWTargetPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

function response(text: string, ok = true, status = 200) {
  return {
    ok,
    status,
    text: async () => text,
  } as unknown as Response;
}

// ---------------------------------------------------------------------------
// CID helper
// ---------------------------------------------------------------------------

describe('cid — dependency-free CIDv1 sha2-256 helper', () => {
  it('round-trips bytes through a base32 CIDv1', () => {
    expect(CANARY_CID.startsWith('b')).toBe(true);
    expect(verifyCidBytes(CANARY_CID, CANARY_BYTES)).toBe(true);
    const decoded = decodeCidV1(CANARY_CID);
    expect(decoded.version).toBe(1);
    expect(decoded.codec).toBe(0x55);
    expect(decoded.digest).toHaveLength(32);
  });

  it('rejects bytes that do not hash to the CID', () => {
    expect(verifyCidBytes(CANARY_CID, new TextEncoder().encode('tampered'))).toBe(false);
  });

  it('encodes/decodes base32 symmetrically', () => {
    const bytes = Uint8Array.from([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    expect(base32Decode(base32Encode(bytes))).toEqual(bytes);
  });

  it('NEGATIVE: rejects CIDv0, unknown multibase and unsupported hashes', () => {
    expect(() => decodeCidV1(`Qm${'a'.repeat(44)}`)).toThrow(/CIDv0/);
    expect(() => decodeCidV1('zabc')).toThrow(/multibase prefix/);
    expect(() => decodeCidV1('b')).toThrow(/too short/);
    // sha2-512 multihash code 0x13
    const bad = Uint8Array.from([0x01, 0x55, 0x13, 0x40, ...new Array(64).fill(0)]);
    expect(() => decodeCidV1(`b${base32Encode(bad)}`)).toThrow(/unsupported multihash 0x13/);
    expect(() => decodeCidV1('b!!!!')).toThrow(/invalid base32/);
  });
});

// ---------------------------------------------------------------------------
// T1 — REST probes
// ---------------------------------------------------------------------------

describe('probe — T1 REST probe suite', () => {
  it('passes both probes and reads the pin-status claim', async () => {
    const urls: string[] = [];
    const fetchFn = (async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input.toString();
      urls.push(url);
      if (url.endsWith('/pin-status/' + CANARY_CID)) {
        return response(JSON.stringify({ cid: CANARY_CID, dataPinned: true, success: true }));
      }
      return response(JSON.stringify({ success: true, status: 200 }));
    }) as unknown as typeof fetch;

    const result = await probeRest('http://node.test:5030/ipfs/', { fetchFn, canaryCid: CANARY_CID });
    expect(result.probeCount).toBe(2);
    expect(result.probePassCount).toBe(2);
    expect(result.successRate).toBe(1);
    expect(result.claimedPinned).toBe(true);
    expect(urls).toEqual([
      'http://node.test:5030/ipfs/',
      `http://node.test:5030/ipfs/pin-status/${CANARY_CID}`,
    ]);
  });

  it('records a 500 health check as a failed probe (rate 1/2)', async () => {
    const fetchFn = (async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input.toString();
      return url.includes('pin-status')
        ? response(JSON.stringify({ cid: CANARY_CID, dataPinned: true }))
        : response('boom', false, 500);
    }) as unknown as typeof fetch;
    const result = await probeRest('http://node.test/ipfs', { fetchFn, canaryCid: CANARY_CID });
    expect(result.successRate).toBe(0.5);
    expect(result.results[0]!.ok).toBe(false);
    expect(result.results[0]!.status).toBe(500);
    expect(result.claimedPinned).toBe(true);
  });

  it('records a network error as a failed probe without throwing', async () => {
    const fetchFn = (async () => {
      throw new Error('ECONNREFUSED');
    }) as unknown as typeof fetch;
    const result = await probeRest('http://dead.test/ipfs', { fetchFn });
    expect(result.probeCount).toBe(1);
    expect(result.probePassCount).toBe(0);
    expect(result.successRate).toBe(0);
    expect(result.claimedPinned).toBe(false);
    expect(result.results[0]!.error).toMatch(/ECONNREFUSED/);
    expect(result.results[0]!.status).toBeNull();
  });

  it('fails a probe that returns {"success":false}', async () => {
    const fetchFn = (async () =>
      response(JSON.stringify({ success: false, message: 'no pin' }))) as unknown as typeof fetch;
    const result = await probeRest('http://node.test/ipfs', { fetchFn });
    expect(result.probePassCount).toBe(0);
  });

  it('parses claimed-pinned shapes tolerantly', () => {
    expect(deriveClaimedPinned({ cid: 'bafy' }, 'bafy')).toBe(true);
    expect(deriveClaimedPinned({ data: { cid: 'bafy' } }, 'bafy')).toBe(true);
    expect(deriveClaimedPinned({ dataPinned: true }, 'bafy')).toBe(true);
    expect(deriveClaimedPinned({ pinned: false }, 'bafy')).toBe(false);
    expect(deriveClaimedPinned({ success: false, cid: 'bafy' }, 'bafy')).toBe(false);
    expect(deriveClaimedPinned({ cid: 'other' }, 'bafy')).toBe(false);
    expect(deriveClaimedPinned(undefined, 'bafy')).toBe(false);
    expect(deriveClaimedPinned({ cid: 'bafy' }, undefined)).toBe(false);
  });

  it('NEGATIVE: rejects an empty rest url', async () => {
    await expect(probeRest('   ')).rejects.toThrow(/restUrl/);
  });
});

// ---------------------------------------------------------------------------
// T2 — provider-restricted fetch
// ---------------------------------------------------------------------------

interface FakeNodeOptions {
  bytes?: Uint8Array;
  throwOnGet?: Error;
  never?: boolean;
  record?: {
    dials: Array<{ peer: unknown; protocol: string }>;
    getCalls: Array<{ cid: unknown; options?: { providers?: unknown[] } }>;
    stopped: boolean;
  };
}

function fakeNode(options: FakeNodeOptions = {}): PeerFetchNode {
  const record = options.record;
  return {
    blockstore: {
      get: async (cid, getOptions) => {
        record?.getCalls.push({ cid, options: getOptions });
        if (options.never) return new Promise<Uint8Array>(() => {});
        if (options.throwOnGet) throw options.throwOnGet;
        return options.bytes ?? CANARY_BYTES;
      },
    },
    libp2p: {
      dialProtocol: async (peer, protocol) => {
        record?.dials.push({ peer, protocol });
        return {};
      },
    },
    stop: async () => {
      if (record) record.stopped = true;
    },
  };
}

describe('probe — T2 provider-restricted fetch', () => {
  it('dials the target, fetches with providers:[targetPeerId] and verifies the bytes', async () => {
    const record = { dials: [], getCalls: [], stopped: false } as {
      dials: Array<{ peer: unknown; protocol: string }>;
      getCalls: Array<{ cid: unknown; options?: { providers?: unknown[] } }>;
      stopped: boolean;
    };
    let clock = 1000;
    const result = await fetchFromPeer(CANARY_CID, PEER, {
      createNode: async () => fakeNode({ record }),
      now: () => (clock += 12),
    });

    expect(result.retrieved).toBe(true);
    expect(result.bytes).toBe(CANARY_BYTES.length);
    expect(result.durationMs).toBe(12);
    expect(result.error).toBeUndefined();
    expect(record.dials).toEqual([{ peer: PEER, protocol: DEFAULT_BITSWAP_PROTOCOL }]);
    expect(record.getCalls).toHaveLength(1);
    expect(record.getCalls[0]!.cid).toBe(CANARY_CID);
    expect(record.getCalls[0]!.options?.providers).toEqual([PEER]);
    expect(record.stopped).toBe(true);
  });

  it('honours providerRef (a real PeerId object in the live path)', async () => {
    const record = { dials: [], getCalls: [], stopped: false } as {
      dials: Array<{ peer: unknown; protocol: string }>;
      getCalls: Array<{ cid: unknown; options?: { providers?: unknown[] } }>;
      stopped: boolean;
    };
    const providerId = { toString: () => PEER };
    const result = await fetchFromPeer(CANARY_CID, PEER, {
      createNode: async () => fakeNode({ record }),
      providerRef: providerId,
    });
    expect(result.retrieved).toBe(true);
    expect(record.getCalls[0]!.options?.providers).toEqual([providerId]);
  });

  it('rejects bytes that do not hash to the requested CID', async () => {
    const result = await fetchFromPeer(CANARY_CID, PEER, {
      createNode: async () =>
        fakeNode({ bytes: new TextEncoder().encode('wrong bytes from a liar') }),
    });
    expect(result.retrieved).toBe(false);
    expect(result.bytes).toBeNull();
    expect(result.error).toMatch(/do not hash to the requested CID/);
  });

  it('turns a peer fetch failure into a clean negative', async () => {
    const result = await fetchFromPeer(CANARY_CID, PEER, {
      createNode: async () => fakeNode({ throwOnGet: new Error('no block received') }),
    });
    expect(result.retrieved).toBe(false);
    expect(result.error).toMatch(/no block received/);
  });

  it('turns a node-creation failure into a clean negative', async () => {
    const result = await fetchFromPeer(CANARY_CID, PEER, {
      createNode: async () => {
        throw new Error('optional dependency missing');
      },
    });
    expect(result.retrieved).toBe(false);
    expect(result.error).toMatch(/optional dependency missing/);
  });

  it('times out instead of hanging forever', async () => {
    const result = await fetchFromPeer(CANARY_CID, PEER, {
      createNode: async () => fakeNode({ never: true }),
      timeoutMs: 5,
    });
    expect(result.retrieved).toBe(false);
    expect(result.error).toMatch(/timed out after 5ms/);
  });

  it('dials a multiaddr when one is supplied and the node has no dialProtocol', async () => {
    const dialled: unknown[] = [];
    const node: PeerFetchNode = {
      blockstore: { get: async () => CANARY_BYTES },
      libp2p: {
        dial: async (address) => {
          dialled.push(address);
          return {};
        },
      },
    };
    const result = await fetchFromPeer(CANARY_CID, PEER, {
      createNode: async () => node,
      multiaddr: '/ip4/127.0.0.1/tcp/4001/p2p/' + PEER,
    });
    expect(result.retrieved).toBe(true);
    expect(dialled).toEqual(['/ip4/127.0.0.1/tcp/4001/p2p/' + PEER]);
  });

  it('NEGATIVE: throws on an invalid CID before doing any work', async () => {
    let created = false;
    await expect(
      fetchFromPeer('not-a-cid', PEER, {
        createNode: async () => {
          created = true;
          return fakeNode();
        },
      }),
    ).rejects.toThrow(/multibase prefix/);
    expect(created).toBe(false);
  });

  it('NEGATIVE: throws on an empty target peer id', async () => {
    await expect(fetchFromPeer(CANARY_CID, '  ')).rejects.toThrow(/targetPeerId/);
  });
});
