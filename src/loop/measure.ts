/**
 * `npm run measure` — one measurement CLI, identical methodology for every
 * operator (requirements doc §6).
 *
 * Inputs:
 *   --target <cashAddress>    node being scored (goes into the attestation)
 *   --rpc <peerId>            the node's mesh peer id (T2 target + T0 log filter)
 *   --manifest <file>         canary manifest from `npm run canary`
 *   --receipts-log <file>     own mesh announcement-receipt log (T0)
 *   --rest-url <url>          node's public REST base, e.g. http://host:5030/ipfs (T1)
 *   --k <n>                   canaries sampled per node per epoch (default 3)
 *   --epoch-hours <h>         epoch length in hours (default 168 = Gen-1 weekly window)
 *   --out <file>              also write the measurement JSON to this path
 *
 * Output (stdout): `{ target, metrics, composite }` — paste `metrics` + `score`
 * straight into an attestation and sign it with `msg-sign`.
 *
 * Everything is injectable for tests: `measureTarget` takes the raw log lines,
 * the manifest object, `now`, and the probe/fetch functions. The CLI is the only
 * place that reads files or touches the network.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { fail, isEntrypoint, parseCli } from './cli.js';
import { computeUptime } from './receipts.js';
import { fetchFromPeer, probeRest, type FetchFromPeerResult } from './probe.js';
import {
  computeComposite,
  validateMetrics,
  type Metrics,
  type PinIntegrityResult,
} from './scoring.js';

export const DEFAULT_EPOCH_HOURS = 168;
export const DEFAULT_SAMPLE_COUNT = 3;

/** One canary file as published in the (signed/committed) manifest. */
export interface CanaryEntry {
  name: string;
  sizeBytes?: number;
  /** `null` until the canary has been uploaded + claimed (`npm run canary -- --execute`). */
  cid: string | null;
  /** Per-node eligibility (mirror-lag grace, §9.4). */
  eligibility?: Record<string, boolean>;
  pinClaimTxid?: string;
}

export interface CanaryManifest {
  schema?: string;
  epoch?: string;
  createdAt?: string;
  canaries: CanaryEntry[];
}

/** Parse + validate a canary manifest document. */
export function parseCanaryManifest(raw: unknown): CanaryManifest {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('canary manifest must be a JSON object');
  }
  const doc = raw as Record<string, unknown>;
  if (!Array.isArray(doc.canaries)) throw new Error('canary manifest must contain a `canaries` array');
  const canaries = doc.canaries.map((entry, index) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`canaries[${index}] must be an object`);
    }
    const record = entry as Record<string, unknown>;
    if (typeof record.name !== 'string' || record.name.length === 0) {
      throw new Error(`canaries[${index}].name must be a non-empty string`);
    }
    if (!(record.cid === null || record.cid === undefined || typeof record.cid === 'string')) {
      throw new Error(`canaries[${index}].cid must be a string or null`);
    }
    return {
      name: record.name,
      sizeBytes: typeof record.sizeBytes === 'number' ? record.sizeBytes : undefined,
      cid: typeof record.cid === 'string' ? record.cid : null,
      eligibility:
        record.eligibility && typeof record.eligibility === 'object'
          ? (record.eligibility as Record<string, boolean>)
          : undefined,
      pinClaimTxid: typeof record.pinClaimTxid === 'string' ? record.pinClaimTxid : undefined,
    } satisfies CanaryEntry;
  });
  return {
    schema: typeof doc.schema === 'string' ? doc.schema : undefined,
    epoch: typeof doc.epoch === 'string' ? doc.epoch : undefined,
    createdAt: typeof doc.createdAt === 'string' ? doc.createdAt : undefined,
    canaries,
  };
}

export function loadCanaryManifest(path: string | URL): CanaryManifest {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  } catch (error) {
    throw new Error(
      `could not read canary manifest ${String(path)}: ` +
        (error instanceof Error ? error.message : String(error)),
    );
  }
  return parseCanaryManifest(raw);
}

/**
 * Pick up to `count` claimable canary entries. `random` is injectable so the
 * sampling is reproducible in tests; the CLI uses `Math.random`.
 */
export function sampleCanaries(
  manifest: CanaryManifest,
  count: number,
  random: () => number = Math.random,
): CanaryEntry[] {
  if (!Number.isSafeInteger(count) || count < 1) {
    throw new Error(`sample count must be a positive integer, got ${String(count)}`);
  }
  const eligible = manifest.canaries.filter(
    (entry) => typeof entry.cid === 'string' && entry.cid.length > 0,
  );
  // Partial Fisher–Yates: only the first `count` positions need shuffling.
  const pool = [...eligible];
  const take = Math.min(count, pool.length);
  for (let i = 0; i < take; i += 1) {
    const j = i + Math.floor(random() * (pool.length - i));
    const swap = pool[i]!;
    pool[i] = pool[j]!;
    pool[j] = swap;
  }
  return pool.slice(0, take);
}

export interface Measurement {
  target: string;
  metrics: Metrics;
  composite: number;
}

export interface MeasureOptions {
  /** Cash address of the node being scored. */
  target: string;
  /** Measurement instant — required, never read from the clock behind the caller's back. */
  now: Date | number | string;
  epochHours?: number;
  /** Raw announcement-receipt log lines (T0). */
  receiptLines?: readonly string[];
  /** Mesh peer id: filters receipts and is the T2 fetch target. */
  peerId?: string;
  /** Public REST base of the node (T1). */
  restUrl?: string;
  manifest?: CanaryManifest;
  /** Canaries sampled per node per epoch. Default 3. */
  sampleCount?: number;
  random?: () => number;
  probeRestFn?: typeof probeRest;
  fetchFromPeerFn?: typeof fetchFromPeer;
  fetchOptions?: Parameters<typeof fetchFromPeer>[2];
}

function round3(value: number): number {
  return Math.round(value * 1000) / 1000;
}

/**
 * Run T0 + T1 + T2 and assemble schema-v2 metrics plus the composite.
 *
 * Deterministic given its inputs: the clock is `now`, sampling randomness is
 * `random`, and both the REST and bitswap probes are injectable.
 */
export async function measureTarget(options: MeasureOptions): Promise<Measurement> {
  const target = options.target?.trim();
  if (!target) throw new Error('target (cash address) is required');
  const epochHours = options.epochHours ?? DEFAULT_EPOCH_HOURS;
  if (!Number.isFinite(epochHours) || epochHours <= 0) {
    throw new Error(`epochHours must be a finite number > 0, got ${String(epochHours)}`);
  }
  const probeRestFn = options.probeRestFn ?? probeRest;
  const fetchFromPeerFn = options.fetchFromPeerFn ?? fetchFromPeer;
  const k = options.sampleCount ?? DEFAULT_SAMPLE_COUNT;

  // T0 — availability from our own mesh logs.
  const availability = options.receiptLines
    ? computeUptime(options.receiptLines, {
        now: options.now,
        epochHours,
        ...(options.peerId === undefined ? {} : { peerId: options.peerId }),
      })
    : { uptimeHours: 0, epochHours };

  // T2 sample selection happens before T1 so the pin-status probe reuses a
  // sampled canary as its subject (cheaper, and the same file the fetch tests).
  const samples = options.manifest ? sampleCanaries(options.manifest, k, options.random) : [];
  if (samples.length === 0) {
    throw new Error(
      'no canary samples: pass --manifest with claimed CIDs (and --rpc for the T2 target)',
    );
  }
  if (!options.peerId) {
    throw new Error('--rpc <peerId> is required: pin integrity fetches from exactly that peer');
  }

  // T1 — REST probe suite + the node's own pin-status claim.
  const canaryCid = samples[0]!.cid ?? undefined;
  const service = options.restUrl
    ? await probeRestFn(options.restUrl, { canaryCid })
    : { successRate: 0, probeCount: 0, probePassCount: 0, claimedPinned: false, results: [] };

  // T2 — provider-restricted retrieval, one result per sampled canary.
  const results: PinIntegrityResult[] = [];
  for (const sample of samples) {
    const fetched: FetchFromPeerResult = await fetchFromPeerFn(sample.cid!, options.peerId, {
      ...(options.fetchOptions ?? {}),
    });
    results.push({
      cid: sample.cid!,
      retrieved: fetched.retrieved,
      // hasBlock (T3) is not deployed yet: absence of the RPC is not a failure,
      // so both proof fields stay null and T2 carries the pin-integrity weight.
      hasBlock: null,
      hasBlockProofValid: null,
    });
  }
  const retrievedCount = results.filter((result) => result.retrieved).length;

  // Self-report consistency: claim and retrieval agree (both pinned/served, or
  // both absent). A node claiming a pin it cannot serve scores 0 here.
  const claimedPinned = service.claimedPinned;
  const matchesRetrieval = claimedPinned === (retrievedCount > 0);

  const metrics: Metrics = {
    availability: {
      uptimeHours: round3(availability.uptimeHours),
      epochHours: round3(availability.epochHours),
    },
    service: {
      successRate: service.successRate,
      probeCount: service.probeCount,
      probePassCount: service.probePassCount,
    },
    pinIntegrity: {
      sampledCount: samples.length,
      retrievedCount,
      results,
    },
    selfReport: { claimedPinned, matchesRetrieval },
  };

  const problems = validateMetrics(metrics);
  if (problems.length > 0) {
    // The measurement is still usable (composite recomputes), but the operator
    // needs to see why a reviewer might reject the attestation.
    console.error(`metrics validation warnings:\n  - ${problems.join('\n  - ')}`);
  }

  const composite = computeComposite(metrics);
  return { target, metrics, composite };
}

export function measurementToJson(measurement: Measurement): string {
  return `${JSON.stringify(
    {
      target: measurement.target,
      metrics: measurement.metrics,
      composite: measurement.composite,
    },
    null,
    2,
  )}\n`;
}

const USAGE = `
M12 loop — pin-integrity measurement (T0 availability + T1 probes + T2 fetch)

  npm run measure -- --target <cashAddress> --rpc <peerId> --manifest <file>
                     [--receipts-log <file>] [--rest-url <url>]
                     [--k <n>] [--epoch-hours <h>] [--out <file>]

Options:
  --target <cashAddress>   node being scored (required)
  --rpc <peerId>           the node's mesh peer id (required; T0 filter + T2 target)
  --manifest <file>        canary manifest written by \`npm run canary\` (required)
  --receipts-log <file>    own announcement-receipt log (T0); omit to score 0 availability
  --rest-url <url>         node REST base, e.g. http://host:5030/ipfs (T1)
  --k <n>                  canaries sampled per node per epoch, default 3
  --epoch-hours <h>        epoch length in hours, default 168
  --out <file>             also write the measurement JSON to this path
  --help

Prints { target, metrics, composite } — paste metrics + score into an attestation
and sign it with msg-sign. No keys, no spending.
`.trim();

async function main(argv: string[]): Promise<void> {
  let cli: Record<string, string | boolean>;
  try {
    cli = parseCli(argv, ['help']);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), USAGE);
  }
  if (cli.help) {
    console.log(USAGE);
    return;
  }
  if (typeof cli.target !== 'string') fail('--target <cashAddress> is required', USAGE);
  if (typeof cli['manifest'] !== 'string') fail('--manifest <file> is required', USAGE);
  if (typeof cli.rpc !== 'string') fail('--rpc <peerId> is required', USAGE);

  let measurement: Measurement;
  try {
    const manifest = loadCanaryManifest(resolve(cli.manifest));
    const receiptLines =
      typeof cli['receipts-log'] === 'string'
        ? readFileSync(resolve(cli['receipts-log']), 'utf8').split(/\r?\n/)
        : undefined;
    measurement = await measureTarget({
      target: cli.target,
      now: new Date(),
      epochHours:
        typeof cli['epoch-hours'] === 'string' ? Number(cli['epoch-hours']) : DEFAULT_EPOCH_HOURS,
      ...(receiptLines === undefined ? {} : { receiptLines }),
      peerId: cli.rpc,
      ...(typeof cli['rest-url'] === 'string' ? { restUrl: cli['rest-url'] } : {}),
      manifest,
      ...(typeof cli.k === 'string' ? { sampleCount: Number(cli.k) } : {}),
    });
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), USAGE);
  }

  const json = measurementToJson(measurement);
  if (typeof cli.out === 'string') {
    const outPath = isAbsolute(cli.out) ? cli.out : resolve(cli.out);
    writeFileSync(outPath, json);
    console.error(`measurement written to ${outPath}`);
  }
  console.error(
    `measured ${measurement.target}: composite ${measurement.composite} ` +
      `(pins ${measurement.metrics.pinIntegrity.retrievedCount}/` +
      `${measurement.metrics.pinIntegrity.sampledCount}, ` +
      `uptime ${measurement.metrics.availability.uptimeHours}h/` +
      `${measurement.metrics.availability.epochHours}h, ` +
      `probes ${measurement.metrics.service.probePassCount}/` +
      `${measurement.metrics.service.probeCount})`,
  );
  process.stdout.write(json);
}

if (isEntrypoint(import.meta.url)) {
  void main(process.argv.slice(2));
}
