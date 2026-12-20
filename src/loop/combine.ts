/**
 * Combine the two operator signatures into the final settlement transaction.
 *
 *   npm run combine -- --tx <hex> --sig1 <hex> --sig2 <hex>
 *   npm run combine -- --tx-file out/loop/unsigned-tx.hex --sig1 … --sig2 …
 *
 * Default behaviour PRINTS the final raw transaction hex for manual review and
 * does NOT broadcast. Broadcasting requires the explicit `--broadcast` flag,
 * which POSTs to the fullstack.cash full-node route:
 *
 *   POST https://bch.fullstack.cash/v6/full-node/rawtransactions/sendRawTransaction
 *   body: {"hexes":["<rawtx>"]}
 *
 * Signature order is fixed: `--sig1` must be op1 (Sam), `--sig2` must be op2
 * (devops). Both are verified against the embedded pubkeys before the tx is
 * assembled, and the finished tx is evaluated with the BCH 2026 VM offline
 * before anything is printed or sent.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { fail, isEntrypoint, parseCli, splitList } from './cli.js';
import { loadGen0Config, type LoopConfig } from './config.js';
import { planFromJson, type PayoutPlan } from './aggregate.js';
import { combineSettlement, type CombineResult, type SettlementSignatureInput } from './tx.js';

export const DEFAULT_API_BASE = 'https://bch.fullstack.cash/v6/full-node';
export const DEFAULT_PLAN_PATH = 'out/loop/plan.json';

export interface BroadcastResult {
  txid: string;
  raw: string;
}

/**
 * POST a raw transaction to the fullstack.cash sendRawTransaction route.
 * The v6 route expects `{hexes:[hex]}` and returns a JSON array of txids (a
 * single-object/string response is also tolerated).
 */
export async function broadcastRawTransaction(
  txHex: string,
  options: { apiBase?: string; fetchFn?: typeof fetch } = {},
): Promise<BroadcastResult> {
  const apiBase = (options.apiBase ?? DEFAULT_API_BASE).replace(/\/+$/, '');
  const fetchFn = options.fetchFn ?? fetch;
  const response = await fetchFn(`${apiBase}/rawtransactions/sendRawTransaction`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ hexes: [txHex] }),
  });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`broadcast failed (HTTP ${response.status}): ${text.slice(0, 500)}`);
  }
  let txid: string | undefined;
  try {
    const parsed = JSON.parse(text) as unknown;
    if (Array.isArray(parsed)) txid = typeof parsed[0] === 'string' ? parsed[0] : undefined;
    else if (typeof parsed === 'string') txid = parsed;
    else if (parsed && typeof parsed === 'object') {
      const doc = parsed as Record<string, unknown>;
      const candidate = doc.txid ?? doc.result;
      if (typeof candidate === 'string') txid = candidate;
    }
  } catch {
    txid = text.trim();
  }
  if (!txid || !/^[0-9a-f]{64}$/i.test(txid)) {
    throw new Error(`broadcast response did not contain a txid: ${text.slice(0, 500)}`);
  }
  return { txid: txid.toLowerCase(), raw: text };
}

export interface CombineOptions {
  apiBase?: string;
  fetchFn?: typeof fetch;
  broadcast?: boolean;
}

export interface CombineRun extends CombineResult {
  broadcast?: BroadcastResult;
}

/** Combine, optionally broadcast. Throws if the VM or the network rejects it. */
export async function runCombine(
  config: LoopConfig,
  unsignedTxHex: string,
  sig1Hex: SettlementSignatureInput,
  sig2Hex: SettlementSignatureInput,
  plan?: PayoutPlan,
  options: CombineOptions = {},
): Promise<CombineRun> {
  const combined = combineSettlement(config, unsignedTxHex, sig1Hex, sig2Hex, plan);
  if (!options.broadcast) return combined;
  const broadcast = await broadcastRawTransaction(combined.txHex, options);
  if (broadcast.txid !== combined.txid) {
    throw new Error(
      `node returned txid ${broadcast.txid}, locally computed ${combined.txid}; ` +
        'refusing to report a mismatch (the transaction WAS broadcast — check the raw tx)',
    );
  }
  return { ...combined, broadcast };
}

const USAGE = `
M12 loop — combine signatures into the final settlement

  npm run combine -- --tx <hex> --sig1 <hex> --sig2 <hex> [options]

Required:
  --tx <hex>            unsigned settlement (or use --tx-file)
  --sig1 <hex>          65-byte signature from op1 (Sam); comma-separated list
                        with one signature per input for a multi-input gather
  --sig2 <hex>          65-byte signature from op2 (devops); same multi-input rule

Optional:
  --tx-file <file>      read the unsigned tx from a file instead of --tx
  --plan <file>         plan JSON to compare against (default out/loop/plan.json if present)
  --out <file>          also write the final raw tx hex to a file
  --broadcast           EXPLICITLY broadcast via ${DEFAULT_API_BASE}/rawtransactions/sendRawTransaction
  --api <url>           override the full-node API base
  --help

Without --broadcast this command only prints the final raw tx hex for manual
review. It never broadcasts by default.
`.trim();

/** Async CLI entry point (fetch is async). */
export async function runCombineCliAsync(argv: string[]): Promise<void> {
  let cli: Record<string, string | boolean>;
  try {
    cli = parseCli(argv, ['broadcast', 'help']);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), USAGE);
  }
  if (cli.help) {
    console.log(USAGE);
    return;
  }
  if (typeof cli.sig1 !== 'string') fail('--sig1 <hex> is required', USAGE);
  if (typeof cli.sig2 !== 'string') fail('--sig2 <hex> is required', USAGE);
  if (typeof cli.tx !== 'string' && typeof cli['tx-file'] !== 'string') {
    fail('--tx <hex> or --tx-file <file> is required', USAGE);
  }

  const unsignedTxHex =
    typeof cli['tx-file'] === 'string'
      ? readFileSync(resolve(cli['tx-file']), 'utf8').trim()
      : (cli.tx as string).trim();

  const config = loadGen0Config();
  let plan: PayoutPlan | undefined;
  const planPath =
    typeof cli.plan === 'string' ? resolve(cli.plan) : resolve(process.cwd(), DEFAULT_PLAN_PATH);
  try {
    plan = planFromJson(JSON.parse(readFileSync(planPath, 'utf8')));
    console.error(`plan loaded from ${planPath}`);
  } catch (error) {
    if (typeof cli.plan === 'string') {
      fail(
        `could not load plan ${planPath}: ${error instanceof Error ? error.message : String(error)}`,
        USAGE,
      );
    }
    console.error(`no plan at ${planPath} — combining without plan comparison`);
  }

  const broadcast = cli.broadcast === true;
  if (broadcast) {
    console.error('--broadcast given: this WILL submit the transaction to the network.');
  }

  const sig1List = splitList(cli.sig1);
  const sig2List = splitList(cli.sig2);
  // A single signature stays a plain string (legacy single-input path); a
  // comma-separated list becomes one signature per tx input (Gen-5 gather).
  const sig1: SettlementSignatureInput = sig1List.length === 1 ? sig1List[0]! : sig1List;
  const sig2: SettlementSignatureInput = sig2List.length === 1 ? sig2List[0]! : sig2List;

  let result: CombineRun;
  try {
    result = await runCombine(config, unsignedTxHex, sig1, sig2, plan, {
      broadcast,
      apiBase: typeof cli.api === 'string' ? cli.api : undefined,
    });
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), USAGE);
  }

  if (typeof cli.out === 'string') {
    const outPath = isAbsolute(cli.out) ? cli.out : resolve(cli.out);
    writeFileSync(outPath, `${result.txHex}\n`);
    console.error(`final tx written to ${outPath}`);
  }

  console.error('');
  console.error(`txid        ${result.txid}`);
  console.error(`size        ${result.sizeBytes} bytes`);
  console.error(`fee         ${result.validation.feeSats} sats (ceiling ${config.feeCeilingSats})`);
  for (const output of result.validation.outputs) {
    console.error(`  output ${output.index}  ${output.valueSats} sats  ${output.address}`);
  }
  console.error('BCH 2026 VM: ACCEPT (offline evaluation passed)');
  if (result.broadcast) {
    console.error('BROADCAST: transaction submitted.');
    console.error(`raw tx      ${result.txHex}`);
    process.stdout.write(`${result.broadcast.txid}\n`);
  } else {
    console.error('NOT BROADCAST. Review the hex below, then re-run with --broadcast.');
    console.error('');
    process.stdout.write(`${result.txHex}\n`);
  }
}

if (isEntrypoint(import.meta.url)) {
  // Top-level await is available (ESM + tsx).
  await runCombineCliAsync(process.argv.slice(2));
}
