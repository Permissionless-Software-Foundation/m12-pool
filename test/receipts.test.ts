/**
 * T0 availability tests — synthetic mesh logs, fixed `now`, no clock/network.
 */

import { describe, expect, it } from 'vitest';
import {
  OFFLINE_GAP_MINUTES,
  computeUptime,
  parseAnnouncementReceipts,
} from '../src/loop/receipts.js';

const PEER = '12D3KooWPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

function logLine(iso: string, peer = PEER): string {
  return `${iso} announcement recieved from ${peer}`;
}

/** ISO timestamps inside 2026-12-20T00:00 → 01:00, every `stepMinutes`. */
function everyMinutes(fromMinute: number, toMinute: number, stepMinutes: number): string[] {
  const lines: string[] = [];
  for (let minute = fromMinute; minute <= toMinute; minute += stepMinutes) {
    const hh = String(Math.floor(minute / 60)).padStart(2, '0');
    const mm = String(minute % 60).padStart(2, '0');
    lines.push(logLine(`2026-12-20T${hh}:${mm}:00.000Z`));
  }
  return lines;
}

const NOW = '2026-12-20T01:00:00.000Z';

describe('receipts — parsing', () => {
  it('parses both the historical misspelling and the correct spelling', () => {
    const lines = [
      '2026-12-20T00:00:00.000Z announcement recieved from peerA',
      '2026-12-20T00:02:00.000Z announcement received from peerB',
    ];
    const receipts = parseAnnouncementReceipts(lines);
    expect(receipts).toHaveLength(2);
    expect(receipts[0]!.peerId).toBe('peerA');
    expect(receipts[1]!.peerId).toBe('peerB');
    expect(receipts[0]!.timestampMs).toBe(Date.parse('2026-12-20T00:00:00.000Z'));
  });

  it('ignores non-announcement and unstamped lines', () => {
    const receipts = parseAnnouncementReceipts([
      'starting mesh service',
      '2026-12-20T00:00:00.000Z mesh heartbeat ok',
      '2026-12-20T00:01:00.000Z announcement recieved from op2 (12D3KooW)',
      '2026-12-20T00:02:00.000Z announcement recieved from',
      '',
    ]);
    expect(receipts).toHaveLength(1);
    // Trailing punctuation is trimmed from the peer token.
    expect(receipts[0]!.peerId).toBe('op2');
  });

  it('parses timestamps without an explicit zone as UTC', () => {
    const receipts = parseAnnouncementReceipts([
      '2026-12-20T00:00:00 announcement recieved from peerA',
      '2026-12-20 00:00:00 announcement recieved from peerA',
    ]);
    expect(receipts[0]!.timestampMs).toBe(Date.parse('2026-12-20T00:00:00Z'));
  });
});

describe('receipts — uptime', () => {
  it('counts a 30-minute gap in a 1-hour epoch as 0.5 uptime', () => {
    const lines = [
      ...everyMinutes(0, 20, 2), // 00:00 … 00:20
      ...everyMinutes(50, 60, 2), // 00:50 … 01:00
    ];
    const result = computeUptime(lines, { now: NOW, epochHours: 1, peerId: PEER });
    expect(result.receiptCount).toBe(11 + 6);
    expect(result.totalMinutes).toBe(60);
    expect(result.offlineMinutes).toBe(30);
    expect(result.offlineIntervals).toHaveLength(1);
    expect(result.offlineIntervals[0]!.minutes).toBe(30);
    expect(result.offlineIntervals[0]!.start).toBe('2026-12-20T00:20:00.000Z');
    expect(result.offlineIntervals[0]!.end).toBe('2026-12-20T00:50:00.000Z');
    expect(result.uptimeHours).toBe(0.5);
  });

  it('treats a continuous 2-minute cadence as full uptime', () => {
    const result = computeUptime(everyMinutes(0, 60, 2), { now: NOW, epochHours: 1, peerId: PEER });
    expect(result.offlineIntervals).toEqual([]);
    expect(result.offlineMinutes).toBe(0);
    expect(result.uptimeHours).toBe(1);
  });

  it(`does not count a gap of exactly ${OFFLINE_GAP_MINUTES} minutes as offline`, () => {
    const result = computeUptime(everyMinutes(0, 60, OFFLINE_GAP_MINUTES), {
      now: NOW,
      epochHours: 1,
      peerId: PEER,
    });
    expect(result.offlineIntervals).toEqual([]);
    expect(result.uptimeHours).toBe(1);
  });

  it('counts the leading and trailing edges of the window', () => {
    // First receipt 30 min into the epoch; last one 30 min before `now`.
    // Window is 60 min, both edge gaps are > 10 min.
    const lines = everyMinutes(30, 30, 2);
    const result = computeUptime(lines, { now: NOW, epochHours: 1, peerId: PEER });
    expect(result.offlineIntervals.map((interval) => interval.minutes)).toEqual([30, 30]);
    expect(result.uptimeHours).toBe(0);
  });

  it('scores 0 uptime with one offline interval when there are no receipts', () => {
    const result = computeUptime([], { now: NOW, epochHours: 1, peerId: PEER });
    expect(result.receiptCount).toBe(0);
    expect(result.offlineIntervals).toHaveLength(1);
    expect(result.offlineIntervals[0]!.minutes).toBe(60);
    expect(result.uptimeHours).toBe(0);
  });

  it('filters by peer id', () => {
    const other = '12D3KooWOther';
    const lines = [
      ...everyMinutes(0, 60, 2).map((line) => line.replace(PEER, other)),
      ...everyMinutes(0, 20, 2),
    ];
    const result = computeUptime(lines, { now: NOW, epochHours: 1, peerId: PEER });
    expect(result.peerId).toBe(PEER);
    // Only the scored peer's receipts count: the 40-minute trailing gap remains.
    expect(result.receiptCount).toBe(11);
    expect(result.offlineMinutes).toBe(40);
    expect(result.uptimeHours).toBe(0.333);
    const withoutFilter = computeUptime(lines, { now: NOW, epochHours: 1 });
    expect(withoutFilter.receiptCount).toBe(42);
    expect(withoutFilter.uptimeHours).toBe(1);
  });

  it('ignores receipts outside the epoch window', () => {
    const lines = [
      '2026-12-19T23:00:00.000Z announcement recieved from ' + PEER, // before
      '2026-12-20T02:00:00.000Z announcement recieved from ' + PEER, // after
      ...everyMinutes(0, 60, 2),
    ];
    const result = computeUptime(lines, { now: NOW, epochHours: 1, peerId: PEER });
    expect(result.receiptCount).toBe(31);
    expect(result.uptimeHours).toBe(1);
  });

  it('accepts whole-file contents (string) as input', () => {
    const file = ['mesh booting', ...everyMinutes(0, 60, 2), ''].join('\n');
    const result = computeUptime(file, { now: NOW, epochHours: 1, peerId: PEER });
    expect(result.uptimeHours).toBe(1);
  });

  it('handles a multi-day epoch (weekly window)', () => {
    // Two solid hours of receipts ending at `now`: full uptime in a 2-hour
    // epoch, and exactly 2 hours of uptime in the 168-hour Gen-1 weekly epoch
    // (the other 166 hours are a single offline interval).
    const lines: string[] = [];
    for (let minute = 0; minute <= 120; minute += 2) {
      const date = new Date(Date.parse(NOW) - (120 - minute) * 60_000);
      lines.push(logLine(date.toISOString()));
    }
    const twoHours = computeUptime(lines, { now: NOW, epochHours: 2, peerId: PEER });
    expect(twoHours.offlineIntervals).toEqual([]);
    expect(twoHours.uptimeHours).toBe(2);

    const weekly = computeUptime(lines, { now: NOW, epochHours: 168, peerId: PEER });
    expect(weekly.offlineIntervals).toHaveLength(1);
    expect(weekly.offlineMinutes).toBe(166 * 60);
    expect(weekly.uptimeHours).toBe(2);
  });

  it('NEGATIVE: rejects a bad epoch length or now', () => {
    expect(() => computeUptime([], { now: NOW, epochHours: 0 })).toThrow(/epochHours/);
    expect(() => computeUptime([], { now: 'not-a-date', epochHours: 1 })).toThrow(/invalid "now"/);
  });
});
