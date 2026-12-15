/**
 * Pin-integrity scoring v2 — the composite score, as a pure function.
 *
 * Spec: docs/requirements-pin-integrity-scoring.md §2 and
 * docs/loop/attestation-schema.json (schema m12/pool-weekly-attestation/2).
 *
 *   composite = 50 × retrievedCount / sampledCount        (pin integrity, T2/T3)
 *             + 30 × uptimeHours  / epochHours            (availability, T0)
 *             + 15 × successRate                          (service success, T1)
 *             + 5  × (matchesRetrieval ? 1 : 0)           (self-report consistency, T1+T2)
 *
 * rounded to the nearest integer (half up) and clamped to 0–100.
 *
 * Everything here is deterministic: no clock, no randomness, no I/O. The
 * arithmetic is exact rational arithmetic over BigInt, so `computeComposite`
 * gives the same answer on every platform and for every caller (the spec
 * requires anyone to be able to recompute a signed score from signed metrics).
 * Numbers are converted to rationals from their canonical shortest decimal
 * form (`String(value)`), which is what JSON serialisation round-trips.
 *
 * `computeComposite` implements the *formula*; `validateMetrics` implements
 * the *audit* (ranges, consistency, zero-sampling). Keeping them separate lets
 * a reviewer recompute a score from sloppy-but-parseable metrics and still see
 * the validation complaints — the aggregate CLI soft-warns, it never rejects.
 */

/** Weights from the spec. They sum to 100, so a perfect node scores 100. */
export const COMPOSITE_WEIGHTS = {
  pinIntegrity: 50,
  availability: 30,
  service: 15,
  selfReport: 5,
} as const;

export interface AvailabilityMetrics {
  /** Hours the node was reachable in the epoch. */
  uptimeHours: number;
  /** Epoch length in hours (> 0). */
  epochHours: number;
}

export interface ServiceMetrics {
  /** Successful probe fraction, 0–1. */
  successRate: number;
  probeCount: number;
  probePassCount: number;
}

export interface PinIntegrityResult {
  cid: string;
  retrieved: boolean;
  /** T3 possession proof result; `null` until `hasBlock` is deployed. */
  hasBlock: boolean | null;
  /** Verification of the T3 proof against locally cached canary bytes; `null` when not probed. */
  hasBlockProofValid: boolean | null;
}

export interface PinIntegrityMetrics {
  sampledCount: number;
  retrievedCount: number;
  results: PinIntegrityResult[];
}

export interface SelfReportMetrics {
  /** The node's own getPinStatus/pin-status claim: "I have this CID pinned". */
  claimedPinned: boolean;
  /** Claim and T2 retrieval agree (both true or both false). */
  matchesRetrieval: boolean;
}

/** The signed source of truth in an attestation (schema v2). */
export interface Metrics {
  availability: AvailabilityMetrics;
  service: ServiceMetrics;
  pinIntegrity: PinIntegrityMetrics;
  selfReport: SelfReportMetrics;
}

/** A non-negative rational number. `denominator` is always > 0. */
interface Rational {
  numerator: bigint;
  denominator: bigint;
}

const ZERO: Rational = { numerator: 0n, denominator: 1n };

/**
 * Convert a JS number to an exact rational from its canonical decimal string.
 * `0.5` -> 1/2, `0.1` -> 1/10, `1e-3` -> 1/1000. No floating-point drift.
 */
export function toRational(value: number): Rational {
  if (!Number.isFinite(value)) {
    throw new Error(`cannot convert non-finite number ${String(value)} to a rational`);
  }
  const text = String(value);
  const match = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match) throw new Error(`cannot parse number ${text}`);
  const [, sign, whole, fraction = '', exponentText = '0'] = match;
  const digits = `${whole}${fraction}`;
  let numerator = BigInt(`${sign === '-' ? '-' : ''}${digits}`);
  let denominator = 10n ** BigInt(fraction.length);
  const exponent = Number(exponentText);
  if (exponent > 0) numerator *= 10n ** BigInt(exponent);
  if (exponent < 0) denominator *= 10n ** BigInt(-exponent);
  const divisor = gcd(numerator < 0n ? -numerator : numerator, denominator);
  return { numerator: numerator / divisor, denominator: denominator / divisor };
}

function gcd(a: bigint, b: bigint): bigint {
  let x = a;
  let y = b;
  while (y !== 0n) {
    const remainder = x % y;
    x = y;
    y = remainder;
  }
  return x === 0n ? 1n : x;
}

function addRational(a: Rational, b: Rational): Rational {
  return {
    numerator: a.numerator * b.denominator + b.numerator * a.denominator,
    denominator: a.denominator * b.denominator,
  };
}

/** a / b with the sign normalised onto the numerator. */
function divideRationals(a: Rational, b: Rational): Rational {
  if (b.numerator === 0n) throw new Error('division by zero rational');
  const numerator = a.numerator * b.denominator;
  const denominator = a.denominator * b.numerator;
  return denominator < 0n
    ? { numerator: -numerator, denominator: -denominator }
    : { numerator, denominator };
}

function scaleRational(value: Rational, factor: number): Rational {
  return { numerator: value.numerator * BigInt(factor), denominator: value.denominator };
}

/** Round a non-negative rational to the nearest integer, halves up. */
export function roundHalfUp(value: Rational): bigint {
  if (value.numerator < 0n) throw new Error('roundHalfUp expects a non-negative rational');
  // floor(n/d + 1/2) === floor((2n + d) / 2d)
  return (value.numerator * 2n + value.denominator) / (value.denominator * 2n);
}

function requireFinite(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Error(`${field} must be a finite number, got ${String(value)}`);
  }
  return value;
}

function requireInteger(value: unknown, field: string, min = 0): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min) {
    throw new Error(`${field} must be an integer >= ${min}, got ${String(value)}`);
  }
  return value;
}

function requireObject(value: unknown, field: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${field} must be an object`);
  }
  return value as Record<string, unknown>;
}

/**
 * Compute the 0–100 integer composite from signed metrics.
 *
 * Deterministic and pure. Missing/mistyped fields throw (a score cannot be
 * computed from nothing); out-of-range values are *not* rejected because the
 * formula is then clamped to 0–100 — use {@link validateMetrics} to report
 * them. That is deliberate: recomputation must always yield a number so the
 * aggregate CLI can compare it against the attested score.
 */
export function computeComposite(metrics: Metrics): number {
  const root = requireObject(metrics, 'metrics');
  const availability = requireObject(root.availability, 'metrics.availability');
  const service = requireObject(root.service, 'metrics.service');
  const pin = requireObject(root.pinIntegrity, 'metrics.pinIntegrity');
  const selfReport = requireObject(root.selfReport, 'metrics.selfReport');

  const uptimeHours = requireFinite(availability.uptimeHours, 'metrics.availability.uptimeHours');
  const epochHours = requireFinite(availability.epochHours, 'metrics.availability.epochHours');
  if (epochHours <= 0) throw new Error('metrics.availability.epochHours must be > 0');

  const successRate = requireFinite(service.successRate, 'metrics.service.successRate');

  const sampledCount = requireInteger(pin.sampledCount, 'metrics.pinIntegrity.sampledCount', 1);
  const retrievedCount = requireInteger(pin.retrievedCount, 'metrics.pinIntegrity.retrievedCount');

  const matchesRetrieval = selfReport.matchesRetrieval;
  if (typeof matchesRetrieval !== 'boolean') {
    throw new Error('metrics.selfReport.matchesRetrieval must be a boolean');
  }

  const pinFraction: Rational = {
    numerator: BigInt(retrievedCount),
    denominator: BigInt(sampledCount),
  };
  // (uptime / epoch) as an exact rational. Both may be fractional (e.g. 167.5).
  const availabilityRatio = divideRationals(toRational(uptimeHours), toRational(epochHours));

  const total = [
    scaleRational(pinFraction, COMPOSITE_WEIGHTS.pinIntegrity),
    scaleRational(availabilityRatio, COMPOSITE_WEIGHTS.availability),
    scaleRational(toRational(successRate), COMPOSITE_WEIGHTS.service),
    scaleRational({ numerator: matchesRetrieval ? 1n : 0n, denominator: 1n }, COMPOSITE_WEIGHTS.selfReport),
  ].reduce(addRational, ZERO);

  // Clamp before rounding so a negative composite never reaches roundHalfUp.
  if (total.numerator <= 0n) return 0;
  const rounded = Number(roundHalfUp(total));
  return Math.min(100, rounded);
}

function checkCount(value: unknown, field: string, problems: string[], min = 0): value is number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min) {
    problems.push(`${field} must be a safe integer >= ${min}, got ${String(value)}`);
    return false;
  }
  return true;
}

/**
 * Audit signed metrics. Returns a list of human-readable problems; an empty
 * array means the metrics are well formed and self-consistent.
 */
export function validateMetrics(metrics: unknown): string[] {
  const problems: string[] = [];
  if (!metrics || typeof metrics !== 'object' || Array.isArray(metrics)) {
    return ['metrics must be an object'];
  }
  const root = metrics as Record<string, unknown>;

  // availability ---------------------------------------------------------
  const availability = root.availability;
  if (!availability || typeof availability !== 'object' || Array.isArray(availability)) {
    problems.push('metrics.availability must be an object');
  } else {
    const a = availability as Record<string, unknown>;
    const uptimeHours = a.uptimeHours;
    const epochHours = a.epochHours;
    const uptimeOk =
      typeof uptimeHours === 'number' && Number.isFinite(uptimeHours) && uptimeHours >= 0;
    const epochOk = typeof epochHours === 'number' && Number.isFinite(epochHours) && epochHours > 0;
    if (!uptimeOk) problems.push('metrics.availability.uptimeHours must be a finite number >= 0');
    if (!epochOk) problems.push('metrics.availability.epochHours must be a finite number > 0');
    if (uptimeOk && epochOk && uptimeHours > epochHours + 1e-9) {
      problems.push('metrics.availability.uptimeHours must not exceed epochHours');
    }
  }

  // service --------------------------------------------------------------
  const service = root.service;
  if (!service || typeof service !== 'object' || Array.isArray(service)) {
    problems.push('metrics.service must be an object');
  } else {
    const s = service as Record<string, unknown>;
    const successRate = s.successRate;
    if (
      typeof successRate !== 'number' ||
      !Number.isFinite(successRate) ||
      successRate < 0 ||
      successRate > 1
    ) {
      problems.push('metrics.service.successRate must be a number in [0, 1]');
    }
    const probeCount = s.probeCount;
    const probePassCount = s.probePassCount;
    const probeCountOk = checkCount(probeCount, 'metrics.service.probeCount', problems);
    const probePassOk = checkCount(probePassCount, 'metrics.service.probePassCount', problems);
    if (probeCountOk && probePassOk) {
      if (probePassCount > probeCount) {
        problems.push('metrics.service.probePassCount must not exceed probeCount');
      }
      if (probeCount > 0) {
        const implied = probePassCount / probeCount;
        if (
          typeof successRate === 'number' &&
          Number.isFinite(successRate) &&
          Math.abs(implied - successRate) > 1e-6
        ) {
          problems.push(
            'metrics.service.successRate must equal probePassCount / probeCount ' +
              `(got ${successRate}, implied ${implied})`,
          );
        }
      } else if (s.successRate !== 0) {
        problems.push('metrics.service.successRate must be 0 when probeCount is 0');
      }
    }
  }

  // pin integrity --------------------------------------------------------
  const pin = root.pinIntegrity;
  if (!pin || typeof pin !== 'object' || Array.isArray(pin)) {
    problems.push('metrics.pinIntegrity must be an object');
  } else {
    const p = pin as Record<string, unknown>;
    const sampledCount = p.sampledCount;
    const retrievedCount = p.retrievedCount;
    const sampledOk = checkCount(sampledCount, 'metrics.pinIntegrity.sampledCount', problems, 1);
    const retrievedOk = checkCount(retrievedCount, 'metrics.pinIntegrity.retrievedCount', problems);
    if (sampledOk && retrievedOk && retrievedCount > sampledCount) {
      problems.push('metrics.pinIntegrity.retrievedCount must not exceed sampledCount');
    }
    const results = p.results;
    if (!Array.isArray(results)) {
      problems.push('metrics.pinIntegrity.results must be an array');
    } else {
      if (sampledOk && results.length !== sampledCount) {
        problems.push(
          `metrics.pinIntegrity.results must have sampledCount (${String(sampledCount)}) entries, ` +
            `got ${results.length}`,
        );
      }
      let retrievedEntries = 0;
      results.forEach((entry, index) => {
        const prefix = `metrics.pinIntegrity.results[${index}]`;
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          problems.push(`${prefix} must be an object`);
          return;
        }
        const r = entry as Record<string, unknown>;
        if (typeof r.cid !== 'string' || r.cid.trim().length === 0) {
          problems.push(`${prefix}.cid must be a non-empty string`);
        }
        if (typeof r.retrieved !== 'boolean') {
          problems.push(`${prefix}.retrieved must be a boolean`);
        } else if (r.retrieved) {
          retrievedEntries += 1;
        }
        if (!(r.hasBlock === null || typeof r.hasBlock === 'boolean')) {
          problems.push(`${prefix}.hasBlock must be a boolean or null`);
        }
        if (!(r.hasBlockProofValid === null || typeof r.hasBlockProofValid === 'boolean')) {
          problems.push(`${prefix}.hasBlockProofValid must be a boolean or null`);
        }
      });
      if (retrievedOk && retrievedEntries !== retrievedCount) {
        problems.push(
          'metrics.pinIntegrity.retrievedCount must equal the number of retrieved results ' +
            `(got ${String(retrievedCount)}, results say ${retrievedEntries})`,
        );
      }
    }
  }

  // self report ----------------------------------------------------------
  const selfReport = root.selfReport;
  if (!selfReport || typeof selfReport !== 'object' || Array.isArray(selfReport)) {
    problems.push('metrics.selfReport must be an object');
  } else {
    const s = selfReport as Record<string, unknown>;
    if (typeof s.claimedPinned !== 'boolean') {
      problems.push('metrics.selfReport.claimedPinned must be a boolean');
    }
    if (typeof s.matchesRetrieval !== 'boolean') {
      problems.push('metrics.selfReport.matchesRetrieval must be a boolean');
    }
  }

  return problems;
}
