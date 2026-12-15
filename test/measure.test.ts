/**
 * `measureTarget` tests — every external effect is injected: receipt lines,
 * canary manifest, `now`, the REST probe and the T2 fetch. No clock, no
 * network, deterministic sampling.
 */

import { describe, expect, it } from 'vitest';
import {
  DEFAULT_EPOCH_HOURS,
  DEFAULT_SAMPLE_COUNT,
  loadCanaryManifest,
  measureTarget,
  measurementToJson,
  parseCanaryManifest,
  sampleCanaries,
  type CanaryManifest,
} from '../src/loop/measure.js';
import { computeComposite, validateMetrics } from '../src/loop/scoring.js';
import type { RestProbeResult } from '../src/loop/probe.js';
import type { FetchFromPeerResult } from '../src/loop/probe.js';
import { cidV1ForBytes } from '../src/loop/cid.js';

const PEER = '12D3KooWTargetPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const TARGET = 'bitcoincash:qqj8dxmr40gklc9agc0jj6rq629c3lsejc9ppfl0g0';
const NOW = '2026-12-20T01:00:00.000Z';

const CIDS = ['one', 'two', 'three', 'four'].map((label) =>
  cidV1ForBytes(new TextEncoder().encode(`canary-${label}`)),
);

function manifest(count = 4, withCids = true): CanaryManifest {
  return {
    schema: 'm12/canary-manifest/1',
    epoch: 'canary-test',
    canaries: CIDS.slice(0, count).map((cid, index) => ({
      name: `canary-${index}.bin`,
      sizeBytes: 65_536,
      cid: withCids ? cid : null,
    })),
  };
}

/** A perfect 1-hour epoch of receipts, every 2 minutes. */
function receiptLines(): string[] {
  const lines: string[] = [];
  for (let minute = 0; minute <= 60; minute += 2) {
    lines.push(
      `${new Date(Date.parse(NOW) - (60 - minute) * 60_000).toISOString()} ` +
        `announcement recieved from ${PEER}`,
    );
  }
  return lines;
}

function restProbe(overrides: Partial<RestProbeResult> = {}): RestProbeResult {
  return {
    successRate: 1,
    probeCount: 2,
    probePassCount: 2,
    claimedPinned: true,
    results: [],
    ...overrides,
  };
}

function fetchResult(cid: string, retrieved: boolean): FetchFromPeerResult {
  return {
    cid,
    targetPeerId: PEER,
    retrieved,
    bytes: retrieved ? 1024 : null,
    durationMs: 5,
  };
}

describe('measure — manifest handling', () => {
  it('parses a plan-style manifest (null CIDs) and a claimed one', () => {
    const plan = parseCanaryManifest({
      schema: 'm12/canary-manifest/1',
      epoch: 'e1',
      canaries: [{ name: 'a.bin', sizeBytes: 65_536, cid: null }],
    });
    expect(plan.canaries[0]!.cid).toBeNull();
    expect(plan.canaries[0]!.sizeBytes).toBe(65_536);

    const claimed = parseCanaryManifest({
      canaries: [{ name: 'a.bin', cid: CIDS[0], eligibility: { op1: true } }],
    });
    expect(claimed.canaries[0]!.cid).toBe(CIDS[0]);
    expect(claimed.canaries[0]!.eligibility).toEqual({ op1: true });
  });

  it('NEGATIVE: rejects malformed manifests', () => {
    expect(() => parseCanaryManifest([])).toThrow(/must be a JSON object/);
    expect(() => parseCanaryManifest({})).toThrow(/canaries/);
    expect(() => parseCanaryManifest({ canaries: [{}] })).toThrow(/name/);
    expect(() => parseCanaryManifest({ canaries: [{ name: 'a', cid: 7 }] })).toThrow(/cid/);
    expect(() => loadCanaryManifest('/definitely/not/here.json')).toThrow(/could not read/);
  });

  it('samples k claimable canaries with injectable randomness', () => {
    expect(DEFAULT_SAMPLE_COUNT).toBe(3);
    const samplable = manifest();
    expect(sampleCanaries(samplable, 3, () => 0)).toHaveLength(3);
    // Deterministic: the same injected random sequence gives the same picks.
    const picksA = sampleCanaries(samplable, 2, () => 0.5).map((entry) => entry.cid);
    const picksB = sampleCanaries(samplable, 2, () => 0.5).map((entry) => entry.cid);
    expect(picksA).toEqual(picksB);
    // Only claimable (non-null CID) entries are eligible.
    expect(sampleCanaries(manifest(4, false), 3, () => 0)).toEqual([]);
    // Asking for more than available returns everything eligible.
    expect(sampleCanaries(samplable, 10, () => 0)).toHaveLength(4);
    expect(() => sampleCanaries(samplable, 0)).toThrow(/positive integer/);
  });
});

describe('measure — composite over collected metrics', () => {
  it('assembles schema-v2 metrics and a matching composite', async () => {
    const fetched: string[] = [];
    const measurement = await measureTarget({
      target: TARGET,
      now: NOW,
      epochHours: 1,
      receiptLines: receiptLines(),
      peerId: PEER,
      restUrl: 'http://node.test/ipfs',
      manifest: manifest(),
      sampleCount: 2,
      random: () => 0,
      probeRestFn: async () => restProbe(),
      fetchFromPeerFn: async (cid, peerId) => {
        fetched.push(`${cid}@${peerId}`);
        return fetchResult(cid, cid === CIDS[0]);
      },
    });

    expect(measurement.target).toBe(TARGET);
    expect(fetched).toHaveLength(2);
    expect(fetched[0]).toBe(`${CIDS[0]}@${PEER}`);
    expect(measurement.metrics.availability).toEqual({ uptimeHours: 1, epochHours: 1 });
    expect(measurement.metrics.service).toEqual({
      successRate: 1,
      probeCount: 2,
      probePassCount: 2,
    });
    expect(measurement.metrics.pinIntegrity.sampledCount).toBe(2);
    expect(measurement.metrics.pinIntegrity.retrievedCount).toBe(1);
    expect(measurement.metrics.pinIntegrity.results).toEqual([
      { cid: CIDS[0], retrieved: true, hasBlock: null, hasBlockProofValid: null },
      { cid: CIDS[1], retrieved: false, hasBlock: null, hasBlockProofValid: null },
    ]);
    expect(measurement.metrics.selfReport).toEqual({
      claimedPinned: true,
      matchesRetrieval: true,
    });
    // 50*1/2 + 30*1 + 15*1 + 5 = 75
    expect(measurement.composite).toBe(75);
    expect(computeComposite(measurement.metrics)).toBe(measurement.composite);
    expect(validateMetrics(measurement.metrics)).toEqual([]);
  });

  it('scores 0 when the node claims a pin but serves nothing', async () => {
    const measurement = await measureTarget({
      target: TARGET,
      now: NOW,
      epochHours: 1,
      receiptLines: receiptLines(),
      peerId: PEER,
      restUrl: 'http://node.test/ipfs',
      manifest: manifest(),
      sampleCount: 2,
      random: () => 0,
      probeRestFn: async () => restProbe(),
      fetchFromPeerFn: async (cid) => fetchResult(cid, false),
    });
    expect(measurement.metrics.pinIntegrity.retrievedCount).toBe(0);
    // Claim says pinned, retrieval failed: inconsistency costs the 5 points.
    expect(measurement.metrics.selfReport.matchesRetrieval).toBe(false);
    // 0 + 30 (full uptime) + 15 (probes) + 0 = 45
    expect(measurement.composite).toBe(45);
  });

  it('scores availability 0 and service 0 when those sources are absent', async () => {
    const measurement = await measureTarget({
      target: TARGET,
      now: NOW,
      epochHours: 1,
      peerId: PEER,
      manifest: manifest(),
      sampleCount: 1,
      random: () => 0,
      fetchFromPeerFn: async (cid) => fetchResult(cid, true),
    });
    expect(measurement.metrics.availability).toEqual({ uptimeHours: 0, epochHours: 1 });
    expect(measurement.metrics.service.probeCount).toBe(0);
    // 50 + 0 + 0 + 0 (claimedPinned false, retrieved true -> mismatch) = 50
    expect(measurement.composite).toBe(50);
  });

  it('defaults to the weekly epoch length', () => {
    expect(DEFAULT_EPOCH_HOURS).toBe(168);
  });

  it('NEGATIVE: requires samples and a T2 peer', async () => {
    await expect(
      measureTarget({
        target: TARGET,
        now: NOW,
        peerId: PEER,
        manifest: manifest(2, false),
        fetchFromPeerFn: async (cid) => fetchResult(cid, true),
      }),
    ).rejects.toThrow(/no canary samples/);
    await expect(
      measureTarget({
        target: TARGET,
        now: NOW,
        manifest: manifest(),
        fetchFromPeerFn: async (cid) => fetchResult(cid, true),
      }),
    ).rejects.toThrow(/--rpc/);
    await expect(
      measureTarget({
        target: '   ',
        now: NOW,
        peerId: PEER,
        manifest: manifest(),
        fetchFromPeerFn: async (cid) => fetchResult(cid, true),
      }),
    ).rejects.toThrow(/target/);
  });

  it('serialises to the attestation-ready { target, metrics, composite } shape', async () => {
    const measurement = await measureTarget({
      target: TARGET,
      now: NOW,
      epochHours: 1,
      peerId: PEER,
      manifest: manifest(),
      sampleCount: 1,
      random: () => 0,
      fetchFromPeerFn: async (cid) => fetchResult(cid, true),
    });
    const doc = JSON.parse(measurementToJson(measurement)) as Record<string, unknown>;
    expect(Object.keys(doc).sort()).toEqual(['composite', 'metrics', 'target']);
    expect(doc.target).toBe(TARGET);
    expect(doc.composite).toBe(measurement.composite);
    // The metrics block is directly pasteable as an attestation `metrics` field.
    expect(JSON.stringify(doc.metrics)).toContain('pinIntegrity');
  });
});
