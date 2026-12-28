/**
 * Deterministic payout aggregation for the synthetic-week loop.
 *
 * Input: operators' score attestations for the *other* operators. Gen-0..3
 * rounds are 2-operator (Sam <-> devops); Gen-4 adds the human operator op3:
 *
 *   { "from": "op1", "to": "op2", "score": 100 }   // Sam scores devops
 *   { "from": "op2", "to": "op1", "score": 100 }   // devops scores Sam
 *   { "from": "op3", "to": "op1", "score": 100 }   // op3 scores Sam (3-op)
 *
 * Rules (all pure functions — no I/O, no clock, no randomness):
 *
 *  - Self-scores are excluded. So are attestations from/to unknown operators
 *    and duplicate (from,to) pairs.
 *  - A round only counts if *every* required submitter submitted and every
 *    subject got one score from every other submitter. If a submitter is
 *    missing, the whole round is excluded: no personnel payout, and the
 *    distributable amount goes to treasury.
 *  - Each subject's weight is the mean of its scores. Because a complete round
 *    gives every subject the same number of scores, the mean is exactly the
 *    score sum divided by that common count, so allocation is done with exact
 *    integer arithmetic on the score sums.
 *  - `poolValue - feeBudget` is the distributable amount. Operators receive it
 *    by weight with **largest-remainder rounding** to whole satoshis. Exact
 *    fractional ties are broken by the operator declaration order (op1 first),
 *    which makes the result stable across runs and platforms.
 *  - Gen-5 (direct-to-contract) reserves a treasury share of the distributable
 *    amount, 20% = 2000 basis points (`treasuryShareBps: 2000`). That slice is
 *    rounded half-up using the same `roundHalfUp` arithmetic as scoring; the
 *    remaining 80% is split across operators by weight. Legacy Gen-1..4
 *    rounds leave `treasuryShareBps` at 0 (operators get the whole
 *    distributable amount; treasury only receives the rounding remainder and
 *    excluded rounds).
 *  - Everything left over (largest-remainder remainder and any unallocated
 *    amount) goes to treasury. A sub-dust treasury remainder is absorbed into
 *    the miner fee so the settle stays relayable.
 *
 * CLI:
 *   npm run aggregate -- [--attestations <file>] [--fee <sats>] [--epoch <name>]
 *                         [--pool-value <sats>] [--out <plan.json>]
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { fail, isEntrypoint, parseCli } from './cli.js';
import { GEN0_LOOP } from './config.js';
import { computeComposite, roundHalfUp, type Metrics } from './scoring.js';

export type OperatorRole = 'op1' | 'op2' | 'op3';

const KNOWN_OPERATORS: readonly OperatorRole[] = ['op1', 'op2', 'op3'];

export interface Attestation {
  /** Operator submitting the score. */
  from: string;
  /** Operator being scored. */
  to: string;
  /** Non-negative integer score. */
  score: number;
  /**
   * Schema v2 signed metrics — the source of truth the score is supposed to be
   * derived from. Optional so v1-style attestations keep working unchanged.
   * When present, aggregation recomputes the composite and soft-warns on a
   * mismatch; it never rejects (see {@link metricsScoreNotes}).
   */
  metrics?: Metrics;
}

/** A score may drift this far from the metrics composite before we warn. */
export const SCORE_MISMATCH_TOLERANCE = 2;

/**
 * Soft metric/score consistency check (spec §5: "soft rule initially — the
 * aggregate CLI warns"). Returns zero or more notes; an empty array means
 * "nothing to say" (no metrics, or the score matches the recomputation).
 *
 * Never throws: an attestation with malformed metrics is reported as a note so
 * the round still settles, exactly as the spec requires.
 */
export function metricsScoreNotes(attestation: Attestation): string[] {
  const label = `${attestation.from}->${attestation.to}`;
  const metrics = attestation.metrics;
  if (metrics === undefined || metrics === null) return [];
  let composite: number;
  try {
    composite = computeComposite(metrics);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return [`soft warning: ${label} metrics could not be recomputed (${detail})`];
  }
  const diff = Math.abs(composite - attestation.score);
  if (diff <= SCORE_MISMATCH_TOLERANCE) return [];
  return [
    `soft warning: ${label} attested score ${attestation.score} but the metrics composite is ` +
      `${composite} (diff ${diff} > ${SCORE_MISMATCH_TOLERANCE}; metrics are the source of truth, ` +
      'do not reject the round)',
  ];
}

export interface ExcludedAttestation {
  attestation: Attestation;
  reason: string;
}

export interface OperatorWeight {
  /** Sum of the counted scores for this operator. */
  sumScores: string;
  count: number;
  /** Arithmetic mean of the counted scores. */
  mean: number;
}

export interface PayoutPlan {
  epoch: string;
  operators: OperatorRole[];
  poolValueSats: bigint;
  feeSats: bigint;
  samSats: bigint;
  devopsSats: bigint;
  /** op3 (human slot) payout; always 0n for 2-operator rounds. */
  op3Sats: bigint;
  treasurySats: bigint;
  /**
   * Treasury share of the distributable amount in basis points (2000 = Gen-5
   * 80/20 split; 0 = legacy Gen-1..4 operator split).
   */
  treasuryShareBps?: number;
  roundComplete: boolean;
  submitters: string[];
  missingSubmitters: string[];
  scores: Record<string, number>;
  weights: Record<string, OperatorWeight>;
  excluded: ExcludedAttestation[];
  notes: string[];
}

export interface AggregateOptions {
  attestations: Attestation[];
  /** Default 50 000 (the funded pool UTXO). */
  poolValueSats?: bigint;
  /** Default 1 000 sats (comfortably covers the ~633-byte settle). */
  feeBudgetSats?: bigint;
  /**
   * Operators in the round: ['op1','op2'] (2-op default) or ['op1','op2','op3']
   * (3-op Gen-4). Duplicates and unknown op-ids are rejected. Declaration order
   * is the largest-remainder tie-break (op1 before op2 before op3).
   */
  operators?: readonly OperatorRole[];
  epoch?: string;
  /** Outputs below this value are non-standard dust. Default 546 sats (P2PKH). */
  dustSats?: bigint;
  /** Required submitters; defaults to every operator. */
  requiredSubmitters?: readonly string[];
  /**
   * Treasury share of the distributable amount in basis points (0..10000).
   * 0 (default) is the legacy Gen-1..4 split (operators get the whole
   * distributable amount). Gen-5 uses 2000 = 80% operators / 20% treasury.
   */
  treasuryShareBps?: number;
}

const DEFAULT_POOL_VALUE = 50_000n;
const DEFAULT_FEE_BUDGET = 1_000n;
const DEFAULT_DUST = 546n;

function assertNonNegativeInteger(value: unknown, field: string): asserts value is number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${field} must be a non-negative safe integer, got ${String(value)}`);
  }
}

function requireBigInt(value: unknown, field: string): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'string' && /^[0-9]+$/.test(value)) return BigInt(value);
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  throw new Error(`${field} must be a non-negative integer, got ${String(value)}`);
}

/**
 * Split `amount` across weights with largest-remainder rounding.
 * Ties on the fractional part are resolved by the index order of `weights`
 * (callers pass operators in declaration order, so op1 wins a tie over op2).
 */
export function largestRemainderAllocation(
  amount: bigint,
  weights: readonly bigint[],
): bigint[] {
  if (amount < 0n) throw new Error('amount must be >= 0');
  if (weights.some((weight) => weight < 0n)) throw new Error('weights must be >= 0');
  const total = weights.reduce((sum, weight) => sum + weight, 0n);
  if (total === 0n) return weights.map(() => 0n);
  const floors = weights.map((weight) => (amount * weight) / total);
  const fractions = weights.map((weight) => (amount * weight) % total);
  let remainder = amount - floors.reduce((sum, value) => sum + value, 0n);
  const order = weights
    .map((_, index) => index)
    .sort((a, b) => {
      if (fractions[a]! !== fractions[b]!) {
        return fractions[a]! > fractions[b]! ? -1 : 1;
      }
      return a - b;
    });
  for (let i = 0; remainder > 0n && i < order.length; i += 1) {
    const index = order[i]!;
    floors[index] = floors[index]! + 1n;
    remainder -= 1n;
  }
  return floors;
}

/**
 * Treasury slice of `distributable` in satoshis, rounded half-up (same
 * arithmetic as scoring's `roundHalfUp`). `treasuryShareBps` is basis points
 * (2000 = 20%).
 */
export function treasuryShareSats(distributable: bigint, treasuryShareBps: number): bigint {
  if (
    typeof treasuryShareBps !== 'number' ||
    !Number.isInteger(treasuryShareBps) ||
    treasuryShareBps < 0 ||
    treasuryShareBps > 10_000
  ) {
    throw new Error(
      `treasuryShareBps must be an integer in 0..10000, got ${String(treasuryShareBps)}`,
    );
  }
  if (distributable < 0n) throw new Error('distributable amount must be >= 0');
  if (treasuryShareBps === 0) return 0n;
  return roundHalfUp({
    numerator: distributable * BigInt(treasuryShareBps),
    denominator: 10_000n,
  });
}

/** Pure aggregation. See the module header for the rules. */
export function aggregateScores(options: AggregateOptions): PayoutPlan {
  const operators = [...(options.operators ?? (['op1', 'op2'] as const))];
  const duplicate = operators.find((operator, index) => operators.indexOf(operator) !== index);
  if (duplicate !== undefined) {
    throw new Error(`duplicate operator id '${duplicate}' in operators`);
  }
  for (const operator of operators) {
    if (!KNOWN_OPERATORS.includes(operator)) {
      throw new Error(
        `unknown operator id '${operator}'; supported operators are op1, op2, op3`,
      );
    }
  }
  const opSet = new Set<string>(operators);
  const isTwoOp = operators.length === 2 && opSet.has('op1') && opSet.has('op2');
  const isThreeOp =
    operators.length === 3 && opSet.has('op1') && opSet.has('op2') && opSet.has('op3');
  if (!isTwoOp && !isThreeOp) {
    throw new Error(
      "loop aggregation supports exactly the operators ['op1','op2'] or ['op1','op2','op3']",
    );
  }
  const poolValueSats = options.poolValueSats ?? DEFAULT_POOL_VALUE;
  const feeBudgetSats = options.feeBudgetSats ?? DEFAULT_FEE_BUDGET;
  const dustSats = options.dustSats ?? DEFAULT_DUST;
  const treasuryShareBps = options.treasuryShareBps ?? 0;
  // Validate the basis points eagerly (0..10000 integer).
  treasuryShareSats(0n, treasuryShareBps);
  const epoch = options.epoch ?? 'unspecified';
  if (poolValueSats <= 0n) throw new Error('poolValueSats must be positive');
  if (feeBudgetSats < 0n) throw new Error('feeBudgetSats must be >= 0');
  if (feeBudgetSats >= poolValueSats) {
    throw new Error(`feeBudgetSats (${feeBudgetSats}) must be less than the pool value (${poolValueSats})`);
  }
  if (dustSats < 0n) throw new Error('dustSats must be >= 0');

  const excluded: ExcludedAttestation[] = [];
  const counted: Attestation[] = [];
  const seen = new Set<string>();
  const notes: string[] = [];

  for (const attestation of options.attestations) {
    if (!attestation || typeof attestation !== 'object') {
      throw new Error('every attestation must be an object');
    }
    const { from, to } = attestation;
    assertNonNegativeInteger(attestation.score, 'attestation score');
    if (typeof from !== 'string' || typeof to !== 'string') {
      throw new Error('attestation from/to must be strings');
    }
    if (!opSet.has(from)) {
      excluded.push({ attestation, reason: `unknown submitter ${from}` });
      continue;
    }
    if (!opSet.has(to)) {
      excluded.push({ attestation, reason: `unknown subject ${to}` });
      continue;
    }
    if (from === to) {
      excluded.push({ attestation, reason: 'self-score' });
      continue;
    }
    const key = `${from}->${to}`;
    if (seen.has(key)) {
      excluded.push({ attestation, reason: 'duplicate attestation for submitter/subject pair' });
      continue;
    }
    seen.add(key);
    // Soft metrics/score consistency check (never rejects; v1 attestations are silent).
    notes.push(...metricsScoreNotes(attestation));
    counted.push({ from, to, score: attestation.score });
  }

  const requiredSubmitters = [...(options.requiredSubmitters ?? operators)];
  const submitters = operators.filter((operator) => counted.some((a) => a.from === operator));
  const missingSubmitters = requiredSubmitters.filter(
    (operator) => !submitters.includes(operator as OperatorRole),
  );

  let roundComplete = missingSubmitters.length === 0;
  if (!roundComplete) {
    notes.push(`round excluded: missing submitter(s) ${missingSubmitters.join(', ')}`);
  }

  const scores: Record<string, number> = {};
  const weights: Record<string, OperatorWeight> = {};
  const sums: Record<string, bigint> = {};
  for (const operator of operators) {
    const values = counted.filter((a) => a.to === operator).map((a) => a.score);
    const expected = submitters.length - 1;
    if (roundComplete && values.length !== expected) {
      roundComplete = false;
      notes.push(
        `round excluded: ${operator} has ${values.length} score(s), expected ${expected} ` +
          `(one from each other submitter)`,
      );
    }
    const sum = values.reduce((total, value) => total + BigInt(value), 0n);
    sums[operator] = sum;
    scores[operator] = values.length === 0 ? 0 : values.reduce((total, value) => total + value, 0) / values.length;
    weights[operator] = {
      sumScores: sum.toString(),
      count: values.length,
      mean: values.length === 0 ? 0 : values.reduce((total, value) => total + value, 0) / values.length,
    };
  }

  const distributable = poolValueSats - feeBudgetSats;
  const allocations = new Map<string, bigint>(operators.map((operator) => [operator, 0n]));

  if (roundComplete) {
    const totalWeight = operators.reduce((sum, operator) => sum + sums[operator]!, 0n);
    if (totalWeight === 0n) {
      notes.push('all scores are zero: personnel share is empty, treasury receives the distributable amount');
    } else {
      // Gen-5 80/20: reserve the treasury share (half-up) first, then split the
      // operator pool by score weights with largest-remainder rounding. With
      // treasuryShareBps = 0 the operator pool is the whole distributable
      // amount, exactly as in Gen-1..4.
      const treasuryReserved = treasuryShareSats(distributable, treasuryShareBps);
      const operatorPool = distributable - treasuryReserved;
      const split = largestRemainderAllocation(
        operatorPool,
        operators.map((operator) => sums[operator]!),
      );
      operators.forEach((operator, index) => allocations.set(operator, split[index]!));
    }
  }

  const samSats = allocations.get('op1') ?? 0n;
  const devopsSats = allocations.get('op2') ?? 0n;
  const op3Sats = allocations.get('op3') ?? 0n;
  let treasurySats = distributable - samSats - devopsSats - op3Sats;
  let feeSats = feeBudgetSats;

  // A nonzero sub-dust output is non-standard and would not relay. Member
  // dust is a hard error (silently not paying someone is worse); treasury dust
  // is absorbed into the fee, which is already "unallocated" money.
  for (const [leg, value] of [
    ['sam', samSats],
    ['devops', devopsSats],
    ['op3', op3Sats],
  ] as const) {
    if (value > 0n && value < dustSats) {
      throw new Error(
        `${leg} payout ${value} sats is below the ${dustSats}-sat dust limit; ` +
          'adjust the pool value, fee budget or scores',
      );
    }
  }
  if (treasurySats > 0n && treasurySats < dustSats) {
    notes.push(
      `treasury remainder ${treasurySats} sats is below the ${dustSats}-sat dust limit; ` +
        'absorbed into the miner fee',
    );
    feeSats += treasurySats;
    treasurySats = 0n;
  }
  feeSats = poolValueSats - samSats - devopsSats - op3Sats - treasurySats;
  if (feeSats < 0n) throw new Error('internal error: negative fee');

  return {
    epoch,
    operators,
    poolValueSats,
    feeSats,
    samSats,
    devopsSats,
    op3Sats,
    treasurySats,
    treasuryShareBps,
    roundComplete,
    submitters,
    missingSubmitters,
    scores,
    weights,
    excluded,
    notes,
  };
}

export interface PlanJson {
  schema: 1;
  epoch: string;
  operators: string[];
  roundComplete: boolean;
  submitters: string[];
  missingSubmitters: string[];
  scores: Record<string, number>;
  weights: Record<string, OperatorWeight>;
  excluded: ExcludedAttestation[];
  notes: string[];
  poolValueSats: string;
  feeSats: string;
  samSats: string;
  devopsSats: string;
  /** Present only on 3-operator plans so 2-op plan JSON stays byte-identical. */
  op3Sats?: string;
  treasurySats: string;
  sumOutSats: string;
  /** Present only when a nonzero treasury share is configured (Gen-5: 2000). */
  treasuryShareBps?: number;
}

/** Machine-readable plan document (satoshis are decimal strings). */
export function planToJson(plan: PayoutPlan): PlanJson {
  const sumOut = plan.samSats + plan.devopsSats + plan.op3Sats + plan.treasurySats;
  const includeOp3 = plan.operators.includes('op3') || plan.op3Sats !== 0n;
  return {
    schema: 1,
    epoch: plan.epoch,
    operators: plan.operators,
    roundComplete: plan.roundComplete,
    submitters: plan.submitters,
    missingSubmitters: plan.missingSubmitters,
    scores: plan.scores,
    weights: plan.weights,
    excluded: plan.excluded,
    notes: plan.notes,
    poolValueSats: plan.poolValueSats.toString(),
    feeSats: plan.feeSats.toString(),
    samSats: plan.samSats.toString(),
    devopsSats: plan.devopsSats.toString(),
    // Conditional spread keeps the exact 2-op key order and byte output.
    ...(includeOp3 ? { op3Sats: plan.op3Sats.toString() } : {}),
    treasurySats: plan.treasurySats.toString(),
    sumOutSats: sumOut.toString(),
    ...(plan.treasuryShareBps ? { treasuryShareBps: plan.treasuryShareBps } : {}),
  };
}

/** Parse a committed/exported plan document back into bigint form. */
export function planFromJson(raw: unknown): PayoutPlan {
  if (!raw || typeof raw !== 'object') throw new Error('plan JSON must be an object');
  const doc = raw as Record<string, unknown>;
  const poolValueSats = requireBigInt(doc.poolValueSats, 'poolValueSats');
  const feeSats = requireBigInt(doc.feeSats, 'feeSats');
  const samSats = requireBigInt(doc.samSats, 'samSats');
  const devopsSats = requireBigInt(doc.devopsSats, 'devopsSats');
  const op3Sats = doc.op3Sats === undefined ? 0n : requireBigInt(doc.op3Sats, 'op3Sats');
  const treasurySats = requireBigInt(doc.treasurySats, 'treasurySats');
  const treasuryShareBps =
    doc.treasuryShareBps === undefined ? 0 : Number(doc.treasuryShareBps);
  if (!Number.isInteger(treasuryShareBps) || treasuryShareBps < 0 || treasuryShareBps > 10_000) {
    throw new Error(`plan treasuryShareBps must be an integer in 0..10000, got ${String(doc.treasuryShareBps)}`);
  }
  const total = samSats + devopsSats + op3Sats + treasurySats;
  if (poolValueSats !== total + feeSats) {
    throw new Error(
      `plan does not conserve value: payouts ${total} + fee ${feeSats} != pool ${poolValueSats}`,
    );
  }
  const strArray = (value: unknown): string[] =>
    Array.isArray(value) ? value.map((entry) => String(entry)) : [];
  return {
    epoch: typeof doc.epoch === 'string' ? doc.epoch : 'unspecified',
    operators: strArray(doc.operators) as OperatorRole[],
    poolValueSats,
    feeSats,
    samSats,
    devopsSats,
    op3Sats,
    treasurySats,
    treasuryShareBps,
    roundComplete: doc.roundComplete === true,
    submitters: strArray(doc.submitters),
    missingSubmitters: strArray(doc.missingSubmitters),
    scores: (doc.scores as Record<string, number>) ?? {},
    weights: (doc.weights as Record<string, OperatorWeight>) ?? {},
    excluded: (doc.excluded as ExcludedAttestation[]) ?? [],
    notes: strArray(doc.notes),
  };
}

/**
 * Attestations (legs) file shape: `{ epoch?, operators?, attestations: [...] }`
 * or a bare array. `operators` declares the round's operator set (default
 * ['op1','op2']; 3-op legs declare ['op1','op2','op3']).
 */
export function loadAttestationsFile(path: string | URL): {
  epoch?: string;
  operators?: OperatorRole[];
  attestations: Attestation[];
} {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  if (Array.isArray(raw)) return { attestations: raw as Attestation[] };
  if (!raw || typeof raw !== 'object') throw new Error('attestations file must be an object or array');
  const doc = raw as Record<string, unknown>;
  if (!Array.isArray(doc.attestations)) {
    throw new Error('attestations file must contain an `attestations` array');
  }
  if (doc.operators !== undefined && !Array.isArray(doc.operators)) {
    throw new Error('attestations file `operators` must be an array of op-ids');
  }
  return {
    epoch: typeof doc.epoch === 'string' ? doc.epoch : undefined,
    ...(Array.isArray(doc.operators)
      ? { operators: doc.operators.map((entry) => String(entry)) as OperatorRole[] }
      : {}),
    attestations: doc.attestations as Attestation[],
  };
}

export const DEFAULT_ATTESTATIONS_PATH = new URL(
  '../../docs/loop/attestations.gen0.json',
  import.meta.url,
);

const USAGE = `
M12 loop — deterministic payout aggregation

  npm run aggregate -- [options]

Options:
  --attestations <file>   score attestations/legs file (default docs/loop/attestations.gen0.json;
                          an 'operators' array in the file selects 2-op or 3-op)
  --fee <sats>            fee budget, default 1000
  --pool-value <sats>     pool value, default 50000
  --treasury-share-bps <n> treasury share in basis points (Gen-5: 2000 = 20%; default 0)
  --epoch <name>          round label
  --out <file>            also write the plan JSON to this path
  --help

Prints the plan JSON to stdout. No network, no keys, no broadcasting.
`.trim();

function main(argv: string[]): void {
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
  const attestationsPath =
    typeof cli.attestations === 'string' ? resolve(cli.attestations) : DEFAULT_ATTESTATIONS_PATH;
  const loaded = loadAttestationsFile(attestationsPath);
  const plan = aggregateScores({
    attestations: loaded.attestations,
    ...(loaded.operators ? { operators: loaded.operators } : {}),
    epoch: typeof cli.epoch === 'string' ? cli.epoch : loaded.epoch,
    feeBudgetSats: typeof cli.fee === 'string' ? BigInt(cli.fee) : undefined,
    poolValueSats:
      typeof cli['pool-value'] === 'string' ? BigInt(cli['pool-value']) : GEN0_LOOP.utxo.valueSatoshis,
    ...(typeof cli['treasury-share-bps'] === 'string'
      ? { treasuryShareBps: Number(cli['treasury-share-bps']) }
      : {}),
  });
  const doc = planToJson(plan);
  const json = `${JSON.stringify(doc, null, 2)}\n`;
  if (typeof cli.out === 'string') {
    const outPath = isAbsolute(cli.out) ? cli.out : resolve(cli.out);
    writeFileSync(outPath, json);
    console.error(`plan written to ${outPath}`);
  }
  console.error(
    `round ${plan.epoch}: complete=${plan.roundComplete} ` +
      `sam=${plan.samSats} devops=${plan.devopsSats}` +
      (plan.operators.includes('op3') ? ` op3=${plan.op3Sats}` : '') +
      ` treasury=${plan.treasurySats} fee=${plan.feeSats}`,
  );
  process.stdout.write(json);
}

if (isEntrypoint(import.meta.url)) {
  main(process.argv.slice(2));
}
