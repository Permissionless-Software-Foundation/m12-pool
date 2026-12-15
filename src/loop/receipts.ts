/**
 * T0 availability from mesh announcement receipts.
 *
 * The mesh logs one line per announcement cycle, e.g.
 *
 *   2026-12-20T00:02:11.482Z announcement recieved from 12D3KooW…  (peerId)
 *
 * (the historical log text misspells "received"; both spellings parse).
 *
 * Uptime methodology (requirements doc §3 T0), identical for every operator:
 *
 *   - the epoch window is `[now - epochHours, now]`;
 *   - only receipts from the scored peer count (see `peerId`);
 *   - any gap longer than 10 minutes between consecutive receipts is an
 *     *offline interval* — including the gap from the window start to the
 *     first receipt and from the last receipt to `now`;
 *   - uptimeHours = epochHours - offlineMinutes / 60, clamped to [0, epochHours].
 *
 * Pure and clock-free: `now` is always passed in, so the same log + `now`
 * always yields the same result. No I/O here (the CLI reads the file).
 */

/** A gap longer than this between receipts means the node was offline. */
export const OFFLINE_GAP_MINUTES = 10;

export interface OfflineInterval {
  /** ISO 8601 start of the offline interval. */
  start: string;
  /** ISO 8601 end of the offline interval. */
  end: string;
  minutes: number;
}

export interface UptimeResult {
  uptimeHours: number;
  epochHours: number;
  offlineIntervals: OfflineInterval[];
  receiptCount: number;
  totalMinutes: number;
  offlineMinutes: number;
  /** Peer filter applied, when one was requested. */
  peerId?: string;
}

export interface ComputeUptimeOptions {
  /** End of the epoch window (the measurement instant). Required: no hidden clock. */
  now: Date | number | string;
  /** Epoch length in hours (> 0). */
  epochHours: number;
  /** Only count receipts from this peer id. */
  peerId?: string;
  /** Override the offline gap threshold (minutes). Default {@link OFFLINE_GAP_MINUTES}. */
  offlineGapMinutes?: number;
}

const TIMESTAMP_LINE_RE =
  /^\s*(?:\[)?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)(?:\])?\s+(.*)$/;
const ANNOUNCEMENT_RE = /announcement\s+rec(?:ei|ie)ved\s+from\s+(\S+)/i;

/** Normalise a timestamp: bare local-looking timestamps are read as UTC. */
function parseTimestamp(text: string): number | undefined {
  const normalised = /(?:Z|[+-]\d{2}:?\d{2})$/.test(text) ? text : `${text}Z`;
  const ms = Date.parse(normalised.replace(' ', 'T'));
  return Number.isFinite(ms) ? ms : undefined;
}

/** Strip trailing punctuation from a peer id token in a log line. */
function cleanPeerId(token: string): string {
  return token.replace(/[),;:'"]+$/g, '').trim();
}

export interface ParsedReceipt {
  timestampMs: number;
  peerId: string;
  line: string;
}

/** Parse every `announcement received from <peerId>` line into a receipt. */
export function parseAnnouncementReceipts(lines: readonly string[]): ParsedReceipt[] {
  const receipts: ParsedReceipt[] = [];
  for (const line of lines) {
    if (typeof line !== 'string' || line.length === 0) continue;
    const stamped = TIMESTAMP_LINE_RE.exec(line);
    if (!stamped) continue;
    const timestampMs = parseTimestamp(stamped[1]!);
    if (timestampMs === undefined) continue;
    const announcement = ANNOUNCEMENT_RE.exec(stamped[2]!);
    if (!announcement) continue;
    receipts.push({ timestampMs, peerId: cleanPeerId(announcement[1]!), line });
  }
  return receipts;
}

function toDate(value: Date | number | string): Date {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) throw new Error(`invalid "now" value: ${String(value)}`);
  return date;
}

function round(value: number, places = 3): number {
  const factor = 10 ** places;
  return Math.round(value * factor) / factor;
}

/**
 * Compute the uptime fraction for one peer over one epoch window.
 * `lines` may be the raw log lines or the whole file contents.
 */
export function computeUptime(
  lines: readonly string[] | string,
  options: ComputeUptimeOptions,
): UptimeResult {
  const { epochHours, peerId } = options;
  if (typeof epochHours !== 'number' || !Number.isFinite(epochHours) || epochHours <= 0) {
    throw new Error(`epochHours must be a finite number > 0, got ${String(epochHours)}`);
  }
  const gapMinutes = options.offlineGapMinutes ?? OFFLINE_GAP_MINUTES;
  if (!Number.isFinite(gapMinutes) || gapMinutes < 0) {
    throw new Error(`offlineGapMinutes must be >= 0, got ${String(gapMinutes)}`);
  }

  const now = toDate(options.now).getTime();
  const totalMinutes = epochHours * 60;
  const epochStart = now - Math.round(epochHours * 3_600_000);
  const gapMs = gapMinutes * 60_000;

  const inputLines = typeof lines === 'string' ? lines.split(/\r?\n/) : lines;
  const receipts = parseAnnouncementReceipts(inputLines)
    .filter((receipt) => peerId === undefined || receipt.peerId === peerId)
    .filter((receipt) => receipt.timestampMs >= epochStart && receipt.timestampMs <= now)
    .sort((a, b) => a.timestampMs - b.timestampMs);

  const offlineIntervals: OfflineInterval[] = [];
  let offlineMinutes = 0;
  const recordGap = (startMs: number, endMs: number): void => {
    const gap = endMs - startMs;
    if (gap <= gapMs) return;
    const minutes = gap / 60_000;
    offlineMinutes += minutes;
    offlineIntervals.push({
      start: new Date(startMs).toISOString(),
      end: new Date(endMs).toISOString(),
      minutes: round(minutes),
    });
  };

  let cursor = epochStart;
  for (const receipt of receipts) {
    recordGap(cursor, receipt.timestampMs);
    cursor = receipt.timestampMs;
  }
  recordGap(cursor, now);

  const uptimeHours = Math.max(0, Math.min(epochHours, epochHours - offlineMinutes / 60));
  return {
    uptimeHours: round(uptimeHours),
    epochHours,
    offlineIntervals,
    receiptCount: receipts.length,
    totalMinutes: round(totalMinutes),
    offlineMinutes: round(offlineMinutes),
    ...(peerId === undefined ? {} : { peerId }),
  };
}
