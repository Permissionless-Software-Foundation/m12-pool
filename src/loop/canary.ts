/**
 * `npm run canary` — generate / refresh the canary manifest (requirements doc §4).
 *
 *   npm run canary -- --plan [--count 6] [--out docs/loop/canary-manifest.json]
 *   npm run canary -- --execute <plan.json> --allow-spend --stager-url <url> \
 *                     --claim-cmd '<claim command with {cid} {walletDir}>'
 *
 * `--plan` is completely offline: it writes sizes, names and CID placeholders.
 * Nothing is uploaded, claimed or paid.
 *
 * `--execute` is the real path (stager upload → paid pin-claim). It refuses to
 * run unless `--allow-spend` is also passed, and it reads the wallet location
 * from `--wallet-dir` / `M12_WALLET_DIR` (defaults to the repo-parent `.wallets`
 * directory, the same convention as `npm run sign`). No wallet, key, WIF or
 * mnemonic is hardcoded or printed anywhere in this module.
 *
 * The upload and claim steps are injectable (`executeCanaryPlan` deps) so unit
 * tests exercise the plan + the guard without any network or spend.
 */

import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { promisify } from 'node:util';
import { fail, isEntrypoint, parseCli } from './cli.js';
import { DEFAULT_WALLET_DIR } from './sign.js';

const execFileAsync = promisify(execFile);

export const CANARY_SCHEMA = 'm12/canary-manifest/1';
export const DEFAULT_CANARY_COUNT = 6;

/** Canary sizes from the spec: 64–256 KB, 1–2 blocks. */
export const CANARY_SIZES = [
  65_536, 98_304, 131_072, 163_840, 196_608, 262_144,
] as const;

export interface CanaryPlanEntry {
  name: string;
  sizeBytes: number;
  /** Filled in by `--execute` once the file is uploaded + claimed. */
  cid: string | null;
  /** Per-node eligibility (mirror-lag grace, spec §9.4); filled in by the scorer. */
  eligibility: Record<string, boolean>;
  pinClaimTxid?: string;
}

export interface CanaryPlan {
  schema: string;
  epoch: string;
  createdAt: string;
  note: string;
  canaries: CanaryPlanEntry[];
}

export interface PlanCanariesOptions {
  /** Number of canaries, default 6 (spec: 6–8). */
  count?: number;
  /** Epoch label; default `canary-<YYYY-MM-DD>` derived from `now`. */
  epoch?: string;
  /** Plan creation instant. Required: no hidden clock. */
  now: Date | number | string;
}

function toDate(value: Date | number | string): Date {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) throw new Error(`invalid "now" value: ${String(value)}`);
  return date;
}

/**
 * Build the plan document. Pure and deterministic: same inputs, same bytes.
 * Sizes cycle through {@link CANARY_SIZES} so a 6-canary plan covers the full
 * 64 KB–256 KB range exactly once.
 */
export function planCanaries(options: PlanCanariesOptions): CanaryPlan {
  const count = options.count ?? DEFAULT_CANARY_COUNT;
  if (!Number.isSafeInteger(count) || count < 1 || count > 32) {
    throw new Error(`count must be an integer between 1 and 32, got ${String(count)}`);
  }
  const now = toDate(options.now);
  const epoch = options.epoch ?? `canary-${now.toISOString().slice(0, 10)}`;
  const canaries: CanaryPlanEntry[] = [];
  for (let i = 0; i < count; i += 1) {
    const sizeBytes = CANARY_SIZES[i % CANARY_SIZES.length]!;
    canaries.push({
      name: `${epoch}-${String(i + 1).padStart(2, '0')}.bin`,
      sizeBytes,
      cid: null,
      eligibility: {},
    });
  }
  return {
    schema: CANARY_SCHEMA,
    epoch,
    createdAt: now.toISOString(),
    note:
      'Plan only — no upload, no claim, no spend. CIDs stay null until ' +
      '`npm run canary -- --execute <plan> --allow-spend` uploads and pins each file.',
    canaries,
  };
}

export function planToJson(plan: CanaryPlan): string {
  return `${JSON.stringify(plan, null, 2)}\n`;
}

export function loadCanaryPlan(path: string | URL): CanaryPlan {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  } catch (error) {
    throw new Error(
      `could not read canary plan ${String(path)}: ` +
        (error instanceof Error ? error.message : String(error)),
    );
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('canary plan must be a JSON object');
  }
  const doc = raw as Record<string, unknown>;
  if (!Array.isArray(doc.canaries) || doc.canaries.length === 0) {
    throw new Error('canary plan must contain a non-empty `canaries` array');
  }
  const canaries = doc.canaries.map((entry, index) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`canaries[${index}] must be an object`);
    }
    const record = entry as Record<string, unknown>;
    if (typeof record.name !== 'string' || record.name.length === 0) {
      throw new Error(`canaries[${index}].name must be a non-empty string`);
    }
    if (typeof record.sizeBytes !== 'number' || !Number.isSafeInteger(record.sizeBytes) || record.sizeBytes <= 0) {
      throw new Error(`canaries[${index}].sizeBytes must be a positive integer`);
    }
    return {
      name: record.name,
      sizeBytes: record.sizeBytes,
      cid: typeof record.cid === 'string' ? record.cid : null,
      eligibility:
        record.eligibility && typeof record.eligibility === 'object'
          ? (record.eligibility as Record<string, boolean>)
          : {},
      pinClaimTxid: typeof record.pinClaimTxid === 'string' ? record.pinClaimTxid : undefined,
    } satisfies CanaryPlanEntry;
  });
  return {
    schema: typeof doc.schema === 'string' ? doc.schema : CANARY_SCHEMA,
    epoch: typeof doc.epoch === 'string' ? doc.epoch : 'unspecified',
    createdAt: typeof doc.createdAt === 'string' ? doc.createdAt : '',
    note: typeof doc.note === 'string' ? doc.note : '',
    canaries,
  };
}

// ---------------------------------------------------------------------------
// execute path (real upload + paid claim) — guarded and injectable
// ---------------------------------------------------------------------------

export interface ExecuteArgs {
  /** Path (or flag) that selects the execute path. */
  execute?: string | boolean;
  allowSpend?: boolean;
  stagerUrl?: string;
  walletDir?: string;
  claimCommand?: string;
}

/**
 * Hard guard in front of the spend path. Throws loudly with the exact missing
 * flag; never falls back to a default wallet or a silent no-op.
 */
export function assertExecuteAllowed(args: ExecuteArgs): void {
  if (args.execute === undefined || args.execute === false) {
    throw new Error('canary execution requires --execute <plan.json>');
  }
  if (args.allowSpend !== true) {
    throw new Error(
      'REFUSING TO SPEND: canary execution uploads and pins files through the paid claim path ' +
        '(~4–5k sats, one-time + monthly rotation). Re-run with --allow-spend only after ' +
        'funding is approved (see requirements doc §8).',
    );
  }
  if (typeof args.stagerUrl !== 'string' || args.stagerUrl.trim().length === 0) {
    throw new Error('--stager-url <url> is required to upload canaries (e.g. http://host:5001/ipfs)');
  }
  if (typeof args.walletDir !== 'string' || args.walletDir.trim().length === 0) {
    throw new Error(
      'a wallet directory is required (--wallet-dir <dir> or M12_WALLET_DIR); ' +
        'keys are never read from the repo or hardcoded',
    );
  }
  if (typeof args.claimCommand !== 'string' || args.claimCommand.trim().length === 0) {
    throw new Error(
      '--claim-cmd <command> (or M12_PIN_CLAIM_CMD) is required: it must print the claim txid ' +
        'and may use {cid} and {walletDir} placeholders',
    );
  }
}

export interface ClaimResult {
  txid: string;
}

export interface ExecuteCanaryDeps {
  stagerUrl: string;
  walletDir: string;
  /** Command template for the paid pin-claim; `{cid}` / `{walletDir}` are substituted. */
  claimCommand: string;
  fetchFn?: typeof fetch;
  /** Injectable file-content generator (default: crypto.randomBytes). */
  generateBytes?: (sizeBytes: number) => Uint8Array;
  /** Injectable claim runner (default: execFile of the rendered command). */
  runClaim?: (context: {
    cid: string;
    walletDir: string;
    claimCommand: string;
  }) => Promise<ClaimResult>;
  /** Progress sink (default: stderr). */
  log?: (message: string) => void;
}

export interface ExecuteCanaryResult {
  plan: CanaryPlan;
  claimed: number;
}

const TXID_RE = /[0-9a-fA-F]{64}/;

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, '')}/${path.replace(/^\/+/, '')}`;
}

/**
 * Upload one canary to the stager and return its CID. The stager's
 * `/ipfs/upload` endpoint takes a multipart `file` field and returns the CID
 * plus size metadata.
 */
export async function uploadCanaryToStager(
  context: { stagerUrl: string; name: string; bytes: Uint8Array },
  fetchFn: typeof fetch = fetch,
): Promise<string> {
  const form = new FormData();
  const body = new Uint8Array(context.bytes);
  form.append('file', new Blob([body]), context.name);
  const response = await fetchFn(joinUrl(context.stagerUrl, '/upload'), {
    method: 'POST',
    body: form,
  });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`stager upload failed (${response.status}): ${text.slice(0, 200)}`);
  }
  let doc: unknown;
  try {
    doc = JSON.parse(text) as unknown;
  } catch {
    throw new Error(`stager upload returned non-JSON: ${text.slice(0, 200)}`);
  }
  const record = (doc ?? {}) as Record<string, unknown>;
  const data = (record.data ?? {}) as Record<string, unknown>;
  const result = (record.result ?? {}) as Record<string, unknown>;
  const cid = [record.cid, data.cid, result.cid].find(
    (value): value is string => typeof value === 'string' && value.startsWith('b'),
  );
  if (!cid) throw new Error(`stager upload response did not contain a CID: ${text.slice(0, 200)}`);
  return cid;
}

/** Default claim runner: render the command template and execFile it (no shell). */
export async function runClaimCommand(context: {
  cid: string;
  walletDir: string;
  claimCommand: string;
}): Promise<ClaimResult> {
  const rendered = context.claimCommand
    .replaceAll('{cid}', context.cid)
    .replaceAll('{walletDir}', context.walletDir);
  const parts = rendered.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
  const argv = parts.map((part) => part.replace(/^["']|["']$/g, ''));
  if (argv.length === 0) throw new Error('claim command is empty');
  const { stdout } = await execFileAsync(argv[0]!, argv.slice(1), { timeout: 180_000 });
  const match = TXID_RE.exec(stdout);
  if (!match) {
    throw new Error('claim command did not print a 64-hex claim txid on stdout');
  }
  return { txid: match[0].toLowerCase() };
}

/**
 * Execute a plan: generate the file, upload it to the stager, pin-claim it and
 * record the CID + claim txid in the manifest. Guarded by
 * {@link assertExecuteAllowed} semantics (deps must all be present).
 */
export async function executeCanaryPlan(
  plan: CanaryPlan,
  deps: ExecuteCanaryDeps,
): Promise<ExecuteCanaryResult> {
  const fetchFn = deps.fetchFn ?? fetch;
  const generateBytes = deps.generateBytes ?? ((size: number) => new Uint8Array(randomBytes(size)));
  const runClaim = deps.runClaim ?? runClaimCommand;
  const log = deps.log ?? ((message: string) => console.error(message));

  assertExecuteAllowed({
    execute: true,
    allowSpend: true,
    stagerUrl: deps.stagerUrl,
    walletDir: deps.walletDir,
    claimCommand: deps.claimCommand,
  });

  const canaries: CanaryPlanEntry[] = [];
  let claimed = 0;
  for (const entry of plan.canaries) {
    const bytes = generateBytes(entry.sizeBytes);
    log(`uploading ${entry.name} (${entry.sizeBytes} bytes) to ${deps.stagerUrl}`);
    const cid = await uploadCanaryToStager(
      { stagerUrl: deps.stagerUrl, name: entry.name, bytes },
      fetchFn,
    );
    log(`uploaded ${entry.name} -> ${cid}; submitting paid pin-claim`);
    const claim = await runClaim({ cid, walletDir: deps.walletDir, claimCommand: deps.claimCommand });
    claimed += 1;
    canaries.push({ ...entry, cid, pinClaimTxid: claim.txid });
    log(`claimed ${cid} in ${claim.txid}`);
  }
  return {
    plan: { ...plan, canaries },
    claimed,
  };
}

const USAGE = `
M12 loop — canary manifest (plan offline; --execute spends)

  npm run canary -- --plan [--count 6] [--epoch <label>] [--out <file>]
  npm run canary -- --execute <plan.json> --allow-spend --stager-url <url>
                     --claim-cmd '<command {cid} {walletDir}>'
                     [--wallet-dir <dir>] [--out <file>]

Options:
  --plan                 write a plan (sizes, names, CID placeholders). Offline.
  --count <n>            number of canaries, default 6 (sizes 64–256 KB)
  --epoch <label>        epoch label, default canary-<YYYY-MM-DD>
  --execute <plan.json>  real path: upload to the stager, then paid pin-claim
  --allow-spend          required with --execute (pin-claims cost sats)
  --stager-url <url>     stager REST base, e.g. http://host:5001/ipfs
  --claim-cmd <command>  claim command; {cid}/{walletDir} substituted; must print the txid
  --wallet-dir <dir>     wallet dir (default: M12_WALLET_DIR or <repo-parent>/.wallets)
  --out <file>           write the manifest here (default docs/loop/canary-manifest.json for --plan)
  --help

No key material is read, printed or hardcoded by this command.
`.trim();


async function main(argv: string[]): Promise<void> {
  let cli: Record<string, string | boolean>;
  try {
    cli = parseCli(argv, ['help', 'plan', 'allow-spend']);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), USAGE);
  }
  if (cli.help) {
    console.log(USAGE);
    return;
  }
  const walletDir =
    typeof cli['wallet-dir'] === 'string'
      ? resolve(cli['wallet-dir'])
      : process.env.M12_WALLET_DIR
        ? resolve(process.env.M12_WALLET_DIR)
        : DEFAULT_WALLET_DIR;
  const claimCommand =
    typeof cli['claim-cmd'] === 'string' ? cli['claim-cmd'] : process.env.M12_PIN_CLAIM_CMD;

  if (cli.execute !== undefined) {
    try {
      assertExecuteAllowed({
        execute: typeof cli.execute === 'string' ? cli.execute : false,
        allowSpend: cli['allow-spend'] === true,
        stagerUrl: typeof cli['stager-url'] === 'string' ? cli['stager-url'] : undefined,
        walletDir,
        claimCommand,
      });
    } catch (error) {
      fail(error instanceof Error ? error.message : String(error), USAGE);
    }
    let plan: CanaryPlan;
    let executed: ExecuteCanaryResult;
    try {
      plan = loadCanaryPlan(resolve(String(cli.execute)));
      executed = await executeCanaryPlan(plan, {
        stagerUrl: String(cli['stager-url']),
        walletDir,
        claimCommand: String(claimCommand),
      });
    } catch (error) {
      fail(error instanceof Error ? error.message : String(error), USAGE);
    }
    const outPath = resolve(typeof cli.out === 'string' ? cli.out : String(cli.execute));
    writeFileSync(outPath, planToJson(executed!.plan));
    console.error(`executed ${executed!.claimed} canary claim(s); manifest written to ${outPath}`);
    process.stdout.write(planToJson(executed!.plan));
    return;
  }

  if (cli.plan === true) {
    let plan: CanaryPlan;
    try {
      plan = planCanaries({
        now: new Date(),
        ...(typeof cli.count === 'string' ? { count: Number(cli.count) } : {}),
        ...(typeof cli.epoch === 'string' ? { epoch: cli.epoch } : {}),
      });
    } catch (error) {
      fail(error instanceof Error ? error.message : String(error), USAGE);
    }
    const json = planToJson(plan);
    if (typeof cli.out === 'string') {
      const outPath = isAbsolute(cli.out) ? cli.out : resolve(cli.out);
      writeFileSync(outPath, json);
      console.error(`canary plan written to ${outPath} (offline; nothing uploaded or spent)`);
    }
    process.stdout.write(json);
    return;
  }

  fail('nothing to do: pass --plan or --execute <plan.json>', USAGE);
}

if (isEntrypoint(import.meta.url)) {
  void main(process.argv.slice(2));
}
