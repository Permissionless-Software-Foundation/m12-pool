/**
 * T1 service probes and T2 provider-restricted retrieval.
 *
 * T2 (the decisive tier, requirements doc §3): fetch a block from exactly one
 * peer with an ephemeral helia node — fresh identity, **no routing services, no
 * bootstrap peers**, tcp only — dial the target directly, then
 * `blockstore.get(cid, { providers: [targetPeerId] })`. Every returned block is
 * hash-checked against the CID locally (see ./cid.ts), so a peer that answers
 * with anything other than the requested bytes yields a clean `retrieved:false`.
 *
 * The helia/libp2p dependency set is deliberately **optional** in this repo
 * (m12-pool otherwise ships no IPFS deps). The default node factory lazy-loads
 * it and explains how to install it if it is missing; every unit test injects
 * `createNode` and never touches the network. `fetchFromPeer` itself does no
 * hidden I/O: no clock (inject `now`), no randomness, no imports at module load.
 */

import { decodeCidV1, verifyCidBytes } from './cid.js';

// ---------------------------------------------------------------------------
// T1 — REST probe suite
// ---------------------------------------------------------------------------

export interface RestProbeOutcome {
  name: string;
  url: string;
  ok: boolean;
  status: number | null;
  error?: string;
}

export interface RestProbeResult {
  successRate: number;
  probeCount: number;
  probePassCount: number;
  /** The node's own pin-status claim for the canary CID (false when no canary was probed). */
  claimedPinned: boolean;
  results: RestProbeOutcome[];
}

export interface ProbeRestOptions {
  /** Injectable fetch (defaults to global fetch). Tests pass a mock. */
  fetchFn?: typeof fetch;
  /** Canary CID for the pin-status round; omit to only run the health check. */
  canaryCid?: string;
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, '')}/${path.replace(/^\/+/, '')}`;
}

async function readJson(response: Response): Promise<unknown> {
  try {
    const text = await response.text();
    if (text.trim().length === 0) return undefined;
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

/** Tolerant "does this node claim to pin the CID" reader for the REST pin-status shape. */
export function deriveClaimedPinned(body: unknown, canaryCid: string | undefined): boolean {
  if (canaryCid === undefined) return false;
  if (!body || typeof body !== 'object') return false;
  const doc = body as Record<string, unknown>;
  if (doc.success === false) return false;
  for (const key of ['dataPinned', 'pinned', 'isPinned']) {
    if (typeof doc[key] === 'boolean') return doc[key] as boolean;
  }
  if (typeof doc.cid === 'string' && doc.cid === canaryCid) return true;
  const data = doc.data;
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    const nested = data as Record<string, unknown>;
    if (typeof nested.cid === 'string' && nested.cid === canaryCid) return true;
    if (typeof nested.dataPinned === 'boolean') return nested.dataPinned;
  }
  return false;
}

/**
 * Run the fixed REST probe suite against a node: one health/status GET and one
 * pin-status GET on the canary CID. Both are cheap and side-effect free.
 *
 * A probe "passes" when the HTTP response is ok and, for pin-status, the body
 * is not an explicit failure. Network errors are recorded as failed probes —
 * they never throw, so one flaky endpoint cannot abort a measurement.
 */
export async function probeRest(
  restUrl: string,
  options: ProbeRestOptions = {},
): Promise<RestProbeResult> {
  const fetchFn = options.fetchFn ?? fetch;
  const base = restUrl.trim();
  if (base.length === 0) throw new Error('restUrl must not be empty');

  const probes: Array<{ name: string; url: string }> = [{ name: 'health', url: joinUrl(base, '/') }];
  if (options.canaryCid) {
    probes.push({ name: 'pin-status', url: joinUrl(base, `/pin-status/${options.canaryCid}`) });
  }

  const results: RestProbeOutcome[] = [];
  let claimedPinned = false;
  for (const probe of probes) {
    try {
      const response = await fetchFn(probe.url, { method: 'GET' });
      const body = await readJson(response);
      const bodyFailed =
        body !== undefined && typeof body === 'object' && body !== null
          ? (body as Record<string, unknown>).success === false
          : false;
      results.push({
        name: probe.name,
        url: probe.url,
        ok: response.ok && !bodyFailed,
        status: response.status,
      });
      if (probe.name === 'pin-status' && response.ok) {
        claimedPinned = deriveClaimedPinned(body, options.canaryCid);
      }
    } catch (error) {
      results.push({
        name: probe.name,
        url: probe.url,
        ok: false,
        status: null,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  const probeCount = results.length;
  const probePassCount = results.filter((result) => result.ok).length;
  return {
    successRate: probeCount === 0 ? 0 : probePassCount / probeCount,
    probeCount,
    probePassCount,
    claimedPinned,
    results,
  };
}

// ---------------------------------------------------------------------------
// T2 — provider-restricted bitswap fetch from one peer
// ---------------------------------------------------------------------------

/** The narrow helia surface the probe needs (so tests can inject a fake). */
export interface PeerFetchNode {
  blockstore: {
    get(cid: unknown, options?: { providers?: unknown[]; signal?: AbortSignal }): Promise<Uint8Array>;
  };
  libp2p?: {
    dialProtocol?(peer: unknown, protocol: string): Promise<unknown>;
    dial?(address: unknown): Promise<unknown>;
  };
  stop?(): Promise<void>;
}

export const DEFAULT_BITSWAP_PROTOCOL = '/ipfs/bitswap/1.2.0';

export interface FetchFromPeerOptions {
  /** Build the ephemeral node. Defaults to lazily-loaded helia (optional dependency). */
  createNode?: (context: { cid: string; targetPeerId: string }) => Promise<PeerFetchNode>;
  /** CID/bytes verifier (defaults to ./cid.ts sha2-256 verification). */
  verifyBytes?: (cid: string, bytes: Uint8Array) => boolean;
  /** Provider reference handed to `blockstore.get` (a libp2p PeerId in the real path). */
  providerRef?: unknown;
  /** Multiaddr for the initial dial, when the peer id alone is not dialable. */
  multiaddr?: string;
  /** Bitswap protocol id used for the direct dial. */
  protocol?: string;
  /** Overall budget for dial + fetch. Default 60 s. */
  timeoutMs?: number;
  /** Injectable clock for `durationMs` (tests pass a counter). */
  now?: () => number;
}

export interface FetchFromPeerResult {
  cid: string;
  targetPeerId: string;
  retrieved: boolean;
  /** Byte length of the verified block, or null when nothing valid was fetched. */
  bytes: number | null;
  durationMs: number;
  error?: string;
}

/**
 * Try to pull `cidString` from exactly `targetPeerId`.
 *
 * Never throws for an honest negative: a peer that does not serve the block, a
 * timeout, a dial failure or wrong bytes all come back as `retrieved: false`
 * with an `error` explaining which. Only programming errors (bad CID, missing
 * optional deps) throw.
 */
export async function fetchFromPeer(
  cidString: string,
  targetPeerId: string,
  options: FetchFromPeerOptions = {},
): Promise<FetchFromPeerResult> {
  // Fail early on garbage CIDs: an invalid CID can never be "retrieved".
  decodeCidV1(cidString);
  if (typeof targetPeerId !== 'string' || targetPeerId.trim().length === 0) {
    throw new Error('targetPeerId must be a non-empty string');
  }

  const now = options.now ?? Date.now;
  const startedAt = now();
  const verifyBytes = options.verifyBytes ?? verifyCidBytes;
  const protocol = options.protocol ?? DEFAULT_BITSWAP_PROTOCOL;
  const timeoutMs = options.timeoutMs ?? 60_000;
  const provider = options.providerRef ?? targetPeerId;

  const finish = (
    retrieved: boolean,
    bytes: number | null,
    error?: string,
  ): FetchFromPeerResult => ({
    cid: cidString,
    targetPeerId,
    retrieved,
    bytes,
    durationMs: Math.max(0, now() - startedAt),
    ...(error === undefined ? {} : { error }),
  });

  let node: PeerFetchNode | undefined;
  try {
    node = await withTimeout(
      (options.createNode ?? createEphemeralHeliaNode)({
        cid: cidString,
        targetPeerId,
      }),
      timeoutMs,
      'creating the ephemeral probe node',
    );

    if (node.libp2p?.dialProtocol) {
      const dialProtocol = node.libp2p.dialProtocol.bind(node.libp2p);
      await withTimeout(
        dialProtocol(targetPeerId, protocol),
        timeoutMs,
        `dialling ${targetPeerId}`,
      );
    } else if (node.libp2p?.dial) {
      const dial = node.libp2p.dial.bind(node.libp2p);
      await withTimeout(dial(options.multiaddr ?? targetPeerId), timeoutMs, `dialling ${targetPeerId}`);
    }

    const raw = await withTimeout(
      node.blockstore.get(cidString, { providers: [provider] }),
      timeoutMs,
      `fetching ${cidString} from ${targetPeerId}`,
    );
    const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw as ArrayLike<number>);
    if (!verifyBytes(cidString, bytes)) {
      return finish(false, null, 'fetched bytes do not hash to the requested CID');
    }
    return finish(true, bytes.length);
  } catch (error) {
    return finish(false, null, error instanceof Error ? error.message : String(error));
  } finally {
    if (node?.stop) {
      try {
        await node.stop();
      } catch {
        // A failed teardown must not change the measurement.
      }
    }
  }
}

async function withTimeout<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`timed out after ${ms}ms ${what}`)), ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** Optional-dependency loader: returns undefined instead of exploding at import time. */
async function optionalImport<T = unknown>(specifier: string): Promise<T | undefined> {
  try {
    return (await import(specifier)) as T;
  } catch {
    return undefined;
  }
}

export const OPTIONAL_PROBE_DEPS = [
  'helia',
  'libp2p',
  '@libp2p/tcp',
  '@chainsafe/libp2p-noise',
  '@chainsafe/libp2p-yamux',
  '@libp2p/identify',
  'multiformats',
] as const;

/**
 * Build an ephemeral helia node for one probe: fresh identity, tcp only, no DHT,
 * no bootstrap peers, no delegated routing. It can only reach peers we dial.
 *
 * helia/libp2p are OPTIONAL dependencies of m12-pool — install them (see
 * docs/loop/measure.md) or inject `createNode`. Missing modules produce one
 * actionable error instead of a stack trace.
 */
export async function createEphemeralHeliaNode(context: {
  cid: string;
  targetPeerId: string;
}): Promise<PeerFetchNode> {
  const [
    heliaModule,
    libp2pModule,
    tcpModule,
    noiseModule,
    yamuxModule,
    identifyModule,
    multiformatsModule,
  ] = await Promise.all([
    optionalImport('helia'),
    optionalImport('libp2p'),
    optionalImport('@libp2p/tcp'),
    optionalImport('@chainsafe/libp2p-noise'),
    optionalImport('@chainsafe/libp2p-yamux'),
    optionalImport('@libp2p/identify'),
    optionalImport('multiformats/cid'),
  ]);

  const missing = [
    heliaModule ? undefined : 'helia',
    libp2pModule ? undefined : 'libp2p',
    tcpModule ? undefined : '@libp2p/tcp',
    noiseModule ? undefined : '@chainsafe/libp2p-noise',
    yamuxModule ? undefined : '@chainsafe/libp2p-yamux',
    identifyModule ? undefined : '@libp2p/identify',
    multiformatsModule ? undefined : 'multiformats',
  ].filter((entry): entry is string => entry !== undefined);
  if (missing.length > 0) {
    throw new Error(
      `the T2 probe needs the optional helia/libp2p dependencies (missing: ${missing.join(', ')}). ` +
        'Install them with `npm install --no-save ' +
        `${OPTIONAL_PROBE_DEPS.join(' ')}\` (or inject an in-memory createNode) ` +
        `— probe target ${context.targetPeerId}.`,
    );
  }

  const { createHelia } = heliaModule as { createHelia: (init?: unknown) => Promise<PeerFetchNode> };
  const { createLibp2p } = libp2pModule as { createLibp2p: (init?: unknown) => Promise<unknown> };
  const { tcp } = tcpModule as { tcp: () => unknown };
  const { noise } = noiseModule as { noise: () => unknown };
  const { yamux } = yamuxModule as { yamux: () => unknown };
  const { identify } = identifyModule as { identify: () => unknown };
  const { CID } = multiformatsModule as { CID: { parse: (cid: string) => unknown } };

  const libp2p = await createLibp2p({
    // No bootstrap list, no DHT, no peer discovery: the node can only reach
    // peers we explicitly dial, which is what makes a failed fetch meaningful.
    transports: [tcp()],
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });

  const node = await createHelia({ libp2p });
  const inner = node as unknown as {
    blockstore: {
      get(cid: unknown, options?: { providers?: unknown[]; signal?: AbortSignal }): Promise<Uint8Array>;
    };
    stop(): Promise<void>;
  };

  // helia's blockstore takes a CID object; the probe keeps the string form so
  // the CID hash check stays dependency-free (./cid.ts).
  return {
    blockstore: {
      get: (cid, getOptions) => inner.blockstore.get(CID.parse(String(cid)), getOptions),
    },
    libp2p: libp2p as PeerFetchNode['libp2p'],
    stop: () => inner.stop(),
  };
}
