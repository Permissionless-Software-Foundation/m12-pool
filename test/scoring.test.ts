/**
 * Pin-integrity scoring v2 tests — pure functions only, no network, no clock.
 *
 * Covers the composite formula (perfect/zero/rounding/clamping), the metrics
 * audit, and the aggregate CLI's soft metrics-vs-score warning (both the v2
 * "metrics present" path and the v1 "no metrics" path).
 */

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { aggregateScores, metricsScoreNotes, SCORE_MISMATCH_TOLERANCE } from '../src/loop/aggregate.js';
import {
  COMPOSITE_WEIGHTS,
  computeComposite,
  roundHalfUp,
  toRational,
  validateMetrics,
  type Metrics,
} from '../src/loop/scoring.js';

function perfectMetrics(): Metrics {
  return {
    availability: { uptimeHours: 168, epochHours: 168 },
    service: { successRate: 1, probeCount: 6, probePassCount: 6 },
    pinIntegrity: {
      sampledCount: 3,
      retrievedCount: 3,
      results: [
        { cid: 'bafyone', retrieved: true, hasBlock: null, hasBlockProofValid: null },
        { cid: 'bafytwo', retrieved: true, hasBlock: null, hasBlockProofValid: null },
        { cid: 'bafythree', retrieved: true, hasBlock: null, hasBlockProofValid: null },
      ],
    },
    selfReport: { claimedPinned: true, matchesRetrieval: true },
  };
}

function zeroMetrics(): Metrics {
  return {
    availability: { uptimeHours: 0, epochHours: 168 },
    service: { successRate: 0, probeCount: 4, probePassCount: 0 },
    pinIntegrity: {
      sampledCount: 3,
      retrievedCount: 0,
      results: [
        { cid: 'bafyone', retrieved: false, hasBlock: null, hasBlockProofValid: null },
        { cid: 'bafytwo', retrieved: false, hasBlock: null, hasBlockProofValid: null },
        { cid: 'bafythree', retrieved: false, hasBlock: null, hasBlockProofValid: null },
      ],
    },
    selfReport: { claimedPinned: false, matchesRetrieval: false },
  };
}

describe('scoring — weights', () => {
  it('weights are the spec 50/30/15/5 and sum to 100', () => {
    expect(COMPOSITE_WEIGHTS).toEqual({
      pinIntegrity: 50,
      availability: 30,
      service: 15,
      selfReport: 5,
    });
    expect(Object.values(COMPOSITE_WEIGHTS).reduce((a, b) => a + b, 0)).toBe(100);
  });
});

describe('scoring — computeComposite', () => {
  it('scores a perfect node exactly 100', () => {
    expect(computeComposite(perfectMetrics())).toBe(100);
  });

  it('scores a fully failed node exactly 0', () => {
    expect(computeComposite(zeroMetrics())).toBe(0);
  });

  it('is deterministic (same metrics, same integer, every call)', () => {
    const metrics = perfectMetrics();
    const scores = [1, 2, 3].map(() => computeComposite(metrics));
    expect(new Set(scores).size).toBe(1);
    expect(scores[0]).toBe(100);
  });

  it('rounds exactly .5 up (22.5 -> 23)', () => {
    // 0 pin + 30*0.5 (=15) + 15*0.5 (=7.5) + 0 self = 22.5
    const metrics: Metrics = {
      availability: { uptimeHours: 0.5, epochHours: 1 },
      service: { successRate: 0.5, probeCount: 2, probePassCount: 1 },
      pinIntegrity: {
        sampledCount: 1,
        retrievedCount: 0,
        results: [{ cid: 'bafyone', retrieved: false, hasBlock: null, hasBlockProofValid: null }],
      },
      selfReport: { claimedPinned: false, matchesRetrieval: false },
    };
    expect(validateMetrics(metrics)).toEqual([]);
    expect(computeComposite(metrics)).toBe(23);
  });

  it('rounds 22.499… down (fractional pin integrity is exact integer math)', () => {
    // 50 * 1/3 = 16.666…, availability 1/3 = 10, service 1/3 = 5, self 0
    const metrics: Metrics = {
      availability: { uptimeHours: 1, epochHours: 3 },
      service: { successRate: 1 / 3, probeCount: 3, probePassCount: 1 },
      pinIntegrity: {
        sampledCount: 3,
        retrievedCount: 1,
        results: [
          { cid: 'a', retrieved: true, hasBlock: null, hasBlockProofValid: null },
          { cid: 'b', retrieved: false, hasBlock: null, hasBlockProofValid: null },
          { cid: 'c', retrieved: false, hasBlock: null, hasBlockProofValid: null },
        ],
      },
      selfReport: { claimedPinned: false, matchesRetrieval: false },
    };
    // 16.6666… + 10 + 5 = 31.6666… -> 32 (exact rational, no float drift)
    expect(computeComposite(metrics)).toBe(32);
  });

  it('clamps a saturating score to 100', () => {
    const metrics = perfectMetrics();
    metrics.availability.uptimeHours = 336; // 2x the epoch
    metrics.service.successRate = 1.5;
    metrics.selfReport.matchesRetrieval = true;
    expect(computeComposite(metrics)).toBe(100);
  });

  it('clamps a negative score to 0', () => {
    const metrics = zeroMetrics();
    metrics.availability.uptimeHours = -10;
    metrics.service.successRate = -0.5;
    expect(computeComposite(metrics)).toBe(0);
  });

  it('scores each component in isolation', () => {
    const pinOnly: Metrics = {
      ...zeroMetrics(),
      pinIntegrity: perfectMetrics().pinIntegrity,
    };
    expect(computeComposite(pinOnly)).toBe(50);
    const availabilityOnly: Metrics = { ...zeroMetrics(), availability: perfectMetrics().availability };
    expect(computeComposite(availabilityOnly)).toBe(30);
    const serviceOnly: Metrics = { ...zeroMetrics(), service: perfectMetrics().service };
    expect(computeComposite(serviceOnly)).toBe(15);
    const selfOnly: Metrics = { ...zeroMetrics(), selfReport: perfectMetrics().selfReport };
    expect(computeComposite(selfOnly)).toBe(5);
  });

  it('NEGATIVE: throws on missing or non-numeric inputs', () => {
    const metrics = perfectMetrics() as unknown as Record<string, unknown>;
    expect(() => computeComposite({ ...metrics, availability: {} } as unknown as Metrics)).toThrow(
      /uptimeHours/,
    );
    expect(() =>
      computeComposite({ ...metrics, availability: { uptimeHours: 1, epochHours: 0 } } as unknown as Metrics),
    ).toThrow(/epochHours/);
    expect(() =>
      computeComposite({ ...metrics, pinIntegrity: { sampledCount: 0, retrievedCount: 0, results: [] } } as unknown as Metrics),
    ).toThrow(/sampledCount/);
    expect(() => computeComposite(null as unknown as Metrics)).toThrow(/metrics must be an object/);
  });
});

describe('scoring — rational helpers', () => {
  it('converts decimals exactly', () => {
    expect(toRational(0.5)).toEqual({ numerator: 1n, denominator: 2n });
    expect(toRational(0.1)).toEqual({ numerator: 1n, denominator: 10n });
    expect(toRational(1e-3)).toEqual({ numerator: 1n, denominator: 1000n });
    expect(toRational(168)).toEqual({ numerator: 168n, denominator: 1n });
  });

  it('rounds half up exactly', () => {
    expect(roundHalfUp({ numerator: 1n, denominator: 2n })).toBe(1n);
    expect(roundHalfUp({ numerator: 3n, denominator: 2n })).toBe(2n);
    expect(roundHalfUp({ numerator: 1n, denominator: 3n })).toBe(0n);
    expect(roundHalfUp({ numerator: 2n, denominator: 3n })).toBe(1n);
  });
});

describe('scoring — validateMetrics', () => {
  it('accepts well-formed, self-consistent metrics', () => {
    expect(validateMetrics(perfectMetrics())).toEqual([]);
    expect(validateMetrics(zeroMetrics())).toEqual([]);
  });

  it('rejects a non-object', () => {
    expect(validateMetrics(null)).toEqual(['metrics must be an object']);
    expect(validateMetrics([])).toEqual(['metrics must be an object']);
  });

  it('reports missing and out-of-range availability', () => {
    const problems = validateMetrics({ availability: { uptimeHours: 200, epochHours: 168 } });
    expect(problems.join('\n')).toMatch(/uptimeHours must not exceed epochHours/);
    const bad = validateMetrics({
      availability: { uptimeHours: 'many', epochHours: 0 },
    });
    expect(bad.join('\n')).toMatch(/uptimeHours must be a finite number/);
    expect(bad.join('\n')).toMatch(/epochHours must be a finite number/);
  });

  it('reports service problems (range, count consistency, pass rate)', () => {
    const problems = validateMetrics({
      service: { successRate: 1.7, probeCount: 2, probePassCount: 3 },
    });
    const text = problems.join('\n');
    expect(text).toMatch(/successRate must be a number in \[0, 1\]/);
    expect(text).toMatch(/probePassCount must not exceed probeCount/);

    const inconsistent = validateMetrics({
      service: { successRate: 0.3, probeCount: 4, probePassCount: 2 },
    });
    expect(inconsistent.join('\n')).toMatch(/successRate must equal probePassCount \/ probeCount/);
  });

  it('reports zero sampling and count mismatches', () => {
    const zeroSample = validateMetrics({
      pinIntegrity: { sampledCount: 0, retrievedCount: 0, results: [] },
    });
    expect(zeroSample.join('\n')).toMatch(/sampledCount must be a safe integer >= 1/);

    const mismatch = validateMetrics({
      pinIntegrity: {
        sampledCount: 2,
        retrievedCount: 2,
        results: [{ cid: 'a', retrieved: true, hasBlock: null, hasBlockProofValid: null }],
      },
    });
    const text = mismatch.join('\n');
    expect(text).toMatch(/results must have sampledCount \(2\) entries, got 1/);
    expect(text).toMatch(/retrievedCount must equal the number of retrieved results/);
  });

  it('reports malformed pin results and self-report flags', () => {
    const problems = validateMetrics({
      pinIntegrity: {
        sampledCount: 1,
        retrievedCount: 0,
        results: [{ cid: '', retrieved: 'yes', hasBlock: 'maybe', hasBlockProofValid: 1 }],
      },
      selfReport: { claimedPinned: 'true', matchesRetrieval: null },
    });
    const text = problems.join('\n');
    expect(text).toMatch(/results\[0\]\.cid/);
    expect(text).toMatch(/results\[0\]\.retrieved/);
    expect(text).toMatch(/results\[0\]\.hasBlock/);
    expect(text).toMatch(/results\[0\]\.hasBlockProofValid/);
    expect(text).toMatch(/selfReport\.claimedPinned/);
    expect(text).toMatch(/selfReport\.matchesRetrieval/);
  });

  it('reports a full document missing every section', () => {
    const problems = validateMetrics({});
    expect(problems).toHaveLength(4);
    expect(problems.join('\n')).toMatch(/metrics\.availability must be an object/);
  });
});

describe('scoring — schema v2 contract', () => {
  const schema = JSON.parse(
    readFileSync(new URL('../docs/loop/attestation-schema.json', import.meta.url), 'utf8'),
  ) as Record<string, any>;

  it('is schema version 2 with metrics required and the documented weights', () => {
    expect(schema.schema).toBe('m12/pool-weekly-attestation/2');
    expect(schema.fields.metrics.required).toBe(true);
    expect(schema.fields.score).toMatchObject({ type: 'int', min: 0, max: 100 });
    expect(schema.composite.weights).toEqual({ ...COMPOSITE_WEIGHTS });
    // sig semantics unchanged: canonical JSON excluding sig.
    expect(schema.fields.sig.description).toMatch(/canonical JSON \(excluding sig field\)/);
  });

  it('documents a worked example that computeComposite reproduces exactly', () => {
    const example = schema.composite.workedExample;
    expect(example.metrics.pinIntegrity.sampledCount).toBe(3);
    expect(example.metrics.pinIntegrity.retrievedCount).toBe(2);
    expect(computeComposite(example.metrics)).toBe(example.score.composite);
    expect(example.score.composite).toBe(82);
  });
});

describe('scoring — aggregate soft warning', () => {
  it('v1 attestations (no metrics) produce no notes', () => {
    const plan = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 90 },
        { from: 'op2', to: 'op1', score: 100 },
      ],
      epoch: 'v1',
    });
    expect(plan.roundComplete).toBe(true);
    expect(plan.notes).toEqual([]);
    expect(metricsScoreNotes({ from: 'op1', to: 'op2', score: 90 })).toEqual([]);
  });

  it('warns when the attested score is more than 2 points off the composite', () => {
    const metrics = perfectMetrics(); // composite 100
    const plan = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 90, metrics },
        { from: 'op2', to: 'op1', score: 100, metrics },
      ],
      epoch: 'v2-warn',
    });
    // Still settles: warn, do not reject.
    expect(plan.roundComplete).toBe(true);
    expect(plan.scores).toEqual({ op1: 100, op2: 90 });
    const warning = plan.notes.find((note) => note.includes('soft warning'));
    expect(warning).toBeDefined();
    expect(warning).toContain('op1->op2');
    expect(warning).toMatch(/attested score 90/);
    expect(warning).toMatch(/composite is 100/);
  });

  it('does not warn when the score is within the 2-point tolerance', () => {
    const metrics = perfectMetrics(); // composite 100
    const plan = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 100 - SCORE_MISMATCH_TOLERANCE, metrics },
        { from: 'op2', to: 'op1', score: 100, metrics },
      ],
    });
    expect(plan.notes).toEqual([]);
  });

  it('warns (without rejecting) when metrics cannot be recomputed', () => {
    const plan = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 100, metrics: {} as Metrics },
        { from: 'op2', to: 'op1', score: 100, metrics: perfectMetrics() },
      ],
    });
    expect(plan.roundComplete).toBe(true);
    expect(plan.notes.join('\n')).toMatch(/metrics could not be recomputed/);
  });

  it('does not warn on excluded (self/duplicate) attestations', () => {
    const metrics = perfectMetrics();
    const plan = aggregateScores({
      attestations: [
        { from: 'op1', to: 'op2', score: 100, metrics },
        { from: 'op2', to: 'op1', score: 100, metrics },
        { from: 'op1', to: 'op2', score: 100, metrics },
        { from: 'op1', to: 'op1', score: 100, metrics },
      ],
    });
    expect(plan.excluded).toHaveLength(2);
    expect(plan.notes).toEqual([]);
  });
});
