/**
 * `canary` tests — plan generation (offline) and the spend guard.
 *
 * The execute path is exercised only with injected upload/claim doubles, and
 * the guard tests assert the loud refusals. Nothing here touches the network,
 * a wallet or a key.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  CANARY_SCHEMA,
  CANARY_SIZES,
  DEFAULT_CANARY_COUNT,
  assertExecuteAllowed,
  executeCanaryPlan,
  loadCanaryPlan,
  planCanaries,
  planToJson,
  runClaimCommand,
} from '../src/loop/canary.js';

const NOW = '2026-12-20T12:00:00.000Z';

describe('canary — plan generation (offline)', () => {
  it('plans 6 canaries across the 64–256 KB range with null CIDs', () => {
    const plan = planCanaries({ now: NOW });
    expect(plan.schema).toBe(CANARY_SCHEMA);
    expect(plan.canaries).toHaveLength(DEFAULT_CANARY_COUNT);
    expect(plan.canaries.map((entry) => entry.sizeBytes)).toEqual([...CANARY_SIZES]);
    for (const entry of plan.canaries) {
      expect(entry.cid).toBeNull();
      expect(entry.eligibility).toEqual({});
      expect(entry.sizeBytes).toBeGreaterThanOrEqual(64 * 1024);
      expect(entry.sizeBytes).toBeLessThanOrEqual(256 * 1024);
      expect(entry.name).toMatch(/^canary-2026-12-20-\d{2}\.bin$/);
    }
    expect(plan.epoch).toBe('canary-2026-12-20');
    expect(plan.createdAt).toBe(NOW);
    expect(plan.note).toMatch(/no spend/i);
  });

  it('is deterministic for the same inputs (plan bytes are reviewable)', () => {
    expect(planToJson(planCanaries({ now: NOW }))).toBe(planToJson(planCanaries({ now: NOW })));
  });

  it('honours --count and --epoch, cycling sizes for large counts', () => {
    const plan = planCanaries({ now: NOW, count: 8, epoch: 'epoch-2' });
    expect(plan.canaries).toHaveLength(8);
    expect(plan.canaries[6]!.sizeBytes).toBe(CANARY_SIZES[0]);
    expect(plan.canaries[0]!.name).toBe('epoch-2-01.bin');
    expect(plan.canaries[7]!.name).toBe('epoch-2-08.bin');
  });

  it('NEGATIVE: rejects an out-of-range count or an invalid now', () => {
    expect(() => planCanaries({ now: NOW, count: 0 })).toThrow(/between 1 and 32/);
    expect(() => planCanaries({ now: NOW, count: 33 })).toThrow(/between 1 and 32/);
    expect(() => planCanaries({ now: 'nonsense', count: 1 })).toThrow(/invalid "now"/);
  });

  it('round-trips a plan through a temp file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'm12-canary-'));
    try {
      const path = join(dir, 'plan.json');
      const plan = planCanaries({ now: NOW, count: 3 });
      writeFileSync(path, planToJson(plan));
      const loaded = loadCanaryPlan(path);
      expect(loaded).toEqual(plan);
      // The file is a plan: no CID and no claim txid.
      expect(readFileSync(path, 'utf8')).not.toMatch(/pinClaimTxid/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('NEGATIVE: rejects malformed plan documents', () => {
    const dir = mkdtempSync(join(tmpdir(), 'm12-canary-'));
    try {
      const path = join(dir, 'bad.json');
      writeFileSync(path, JSON.stringify({ canaries: [{ name: 'x', sizeBytes: 0 }] }));
      expect(() => loadCanaryPlan(path)).toThrow(/sizeBytes/);
      writeFileSync(path, JSON.stringify({ canaries: [] }));
      expect(() => loadCanaryPlan(path)).toThrow(/non-empty/);
      expect(() => loadCanaryPlan(join(dir, 'missing.json'))).toThrow(/could not read/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('canary — spend guard', () => {
  const complete = {
    execute: 'plan.json',
    allowSpend: true,
    stagerUrl: 'http://stager.test:5001/ipfs',
    walletDir: '/tmp/wallets',
    claimCommand: 'claim --cid {cid}',
  };

  it('accepts a fully specified, explicitly allowed execute', () => {
    expect(() => assertExecuteAllowed(complete)).not.toThrow();
  });

  it('REFUSES unless --execute was requested', () => {
    expect(() => assertExecuteAllowed({ ...complete, execute: undefined })).toThrow(
      /requires --execute/,
    );
  });

  it('REFUSES to spend without --allow-spend (loudly, with the cost)', () => {
    expect(() => assertExecuteAllowed({ ...complete, allowSpend: false })).toThrow(
      /REFUSING TO SPEND/,
    );
    expect(() => assertExecuteAllowed({ ...complete, allowSpend: undefined })).toThrow(
      /allow-spend/,
    );
  });

  it('REFUSES without a stager, wallet dir or claim command', () => {
    expect(() => assertExecuteAllowed({ ...complete, stagerUrl: '' })).toThrow(/stager-url/);
    expect(() => assertExecuteAllowed({ ...complete, walletDir: '' })).toThrow(/wallet directory/);
    expect(() => assertExecuteAllowed({ ...complete, claimCommand: '' })).toThrow(/claim-cmd/);
  });

  it('does not print any key material in the guard error', () => {
    try {
      assertExecuteAllowed({ ...complete, allowSpend: false });
    } catch (error) {
      const text = String(error);
      expect(text).not.toMatch(/privateKey|mnemonic|WIF|wif/);
    }
  });
});

describe('canary — execute path (injected, no network/spend)', () => {
  it('uploads each canary, records the CID + claim txid and the count', async () => {
    const plan = planCanaries({ now: NOW, count: 2 });
    const uploads: Array<{ name: string; size: number }> = [];
    const claims: string[] = [];
    const generated: number[] = [];
    const logs: string[] = [];

    const result = await executeCanaryPlan(plan, {
      stagerUrl: 'http://stager.test:5001/ipfs',
      walletDir: '/tmp/wallets',
      claimCommand: 'claim --cid {cid} --wallet-dir {walletDir}',
      generateBytes: (size) => {
        generated.push(size);
        return new Uint8Array(size);
      },
      fetchFn: (async (_input: string | URL | Request, init?: RequestInit) => {
        const file = (init?.body as FormData).get('file') as File;
        uploads.push({ name: file.name, size: (file as unknown as { size: number }).size });
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ cid: 'bafycanaryfakecid', size: file.size }),
        } as unknown as Response;
      }) as unknown as typeof fetch,
      runClaim: async ({ cid, walletDir, claimCommand }) => {
        claims.push(`${cid}|${walletDir}|${claimCommand}`);
        return { txid: 'ab'.repeat(32) };
      },
      log: (message) => logs.push(message),
    });

    expect(result.claimed).toBe(2);
    expect(generated).toEqual(plan.canaries.map((entry) => entry.sizeBytes));
    expect(uploads).toEqual(plan.canaries.map((entry) => ({ name: entry.name, size: entry.sizeBytes })));
    expect(claims).toHaveLength(2);
    expect(claims[0]).toContain('bafycanaryfakecid|/tmp/wallets|claim --cid {cid}');
    expect(result.plan.canaries.every((entry) => entry.cid === 'bafycanaryfakecid')).toBe(true);
    expect(result.plan.canaries.every((entry) => entry.pinClaimTxid === 'ab'.repeat(32))).toBe(true);
    expect(logs.join('\n')).toMatch(/uploading/);
    expect(logs.join('\n')).toMatch(/claimed/);
  });

  it('NEGATIVE: execute is blocked by a missing claim command before any upload', async () => {
    const plan = planCanaries({ now: NOW, count: 1 });
    let uploaded = false;
    await expect(
      executeCanaryPlan(plan, {
        stagerUrl: 'http://stager.test:5001/ipfs',
        walletDir: '/tmp/wallets',
        claimCommand: '',
        generateBytes: (size) => new Uint8Array(size),
        fetchFn: (async () => {
          uploaded = true;
          throw new Error('must not upload without a claim command');
        }) as unknown as typeof fetch,
      }),
    ).rejects.toThrow(/claim-cmd/);
    expect(uploaded).toBe(false);
  });

  it('surfaces a stager upload failure instead of claiming', async () => {
    const plan = planCanaries({ now: NOW, count: 1 });
    let claimed = false;
    await expect(
      executeCanaryPlan(plan, {
        stagerUrl: 'http://stager.test:5001/ipfs',
        walletDir: '/tmp/wallets',
        claimCommand: 'claim {cid}',
        generateBytes: (size) => new Uint8Array(size),
        fetchFn: (async () => ({
          ok: false,
          status: 500,
          text: async () => 'stager down',
        })) as unknown as typeof fetch,
        runClaim: async () => {
          claimed = true;
          return { txid: 'cd'.repeat(32) };
        },
      }),
    ).rejects.toThrow(/stager upload failed \(500\)/);
    expect(claimed).toBe(false);
  });

  it('renders {cid}/{walletDir} into the claim command and rejects output without a txid', async () => {
    await expect(
      runClaimCommand({
        cid: 'bafycanaryfakecid',
        walletDir: '/tmp/wallets',
        claimCommand: `node -e "process.stdout.write('{cid}|{walletDir}')"`,
      }),
    ).rejects.toThrow(/did not print a 64-hex claim txid/);
  });

  it('runs a claim command that prints a txid (execFile, no shell)', async () => {
    const txid = 'ab'.repeat(32);
    const result = await runClaimCommand({
      cid: 'bafycanaryfakecid',
      walletDir: '/tmp/wallets',
      claimCommand: `node -e "process.stdout.write('claim {cid} -> ${txid}')"`,
    });
    expect(result.txid).toBe(txid);
  });
});
