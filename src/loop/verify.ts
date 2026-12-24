/**
 * On-chain settlement verifier.
 *
 *   npm run verify -- --txid <txid> [--plan out/loop/plan.json] [--api <url>]
 *
 * Fetches the raw transaction from the fullstack.cash full-node API:
 *
 *   GET https://bch.fullstack.cash/v6/full-node/rawtransactions/getRawTransaction/<txid>
 *
 * decodes it locally, prints every output (value, P2PKH/P2SH address derived
 * from the locking script) and compares the payouts and fee against the plan
 * JSON produced by `npm run build`.
 *
 * The route returns a JSON string containing the hex (i.e. `"0200…"`) on this
 * deployment; some routes/verbose calls return an object with a `hex`/`result`
 * field and some return bare hex. All three shapes are handled.
 *
 * Confirmations are reported when available: from `confirmations` in a verbose
 * response, or computed as `tip - height + 1` when the verbose response has a
 * `height` and `getBlockCount` succeeds. A transaction absent from a block is
 * reported as unconfirmed (0 confirmations, in the mempool).
 *
 * Read-only: this command never broadcasts.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { binToHex } from '@bitauth/libauth';
import { fail, isEntrypoint, parseCli } from './cli.js';
import { loadGen0Config, maxFeeSats, operatorPayoutTarget, type LoopConfig } from './config.js';
import { planFromJson, type PayoutPlan } from './aggregate.js';
import {
  decodeSettlementTx,
  evaluateConsolidationVm,
  planOutputs,
  summarizeOutputs,
  validatePermissionlessConsolidationTx,
  type OutputSummary,
} from './tx.js';

export const DEFAULT_API_BASE = 'https://bch.fullstack.cash/v6/full-node';
export const DEFAULT_PLAN_PATH = 'out/loop/plan.json';

const HEX_RE = /^[0-9a-fA-F]+$/;

function validateRawHex(value: string, context: string): string {
  const clean = value.trim().replace(/^0x/i, '');
  if (!HEX_RE.test(clean) || clean.length % 2 !== 0 || clean.length === 0) {
    throw new Error(`${context} did not contain a raw transaction hex`);
  }
  return clean.toLowerCase();
}

/**
 * Normalise the getRawTransaction response into raw hex. Accepts:
 *  - a JSON string literal: `"02000000…"`
 *  - a verbose/JSON object with `hex`, `result` or `txHex`
 *  - bare hex
 */
export function parseRawTransactionResponse(text: string): string {
  const trimmed = text.trim();
  if (trimmed.length === 0) throw new Error('getRawTransaction returned an empty response');
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('getRawTransaction returned malformed JSON');
    }
    if (Array.isArray(parsed) && typeof parsed[0] === 'string') {
      return validateRawHex(parsed[0], 'getRawTransaction result');
    }
    if (parsed && typeof parsed === 'object') {
      const doc = parsed as Record<string, unknown>;
      if (typeof doc.error === 'string') throw new Error(`getRawTransaction error: ${doc.error}`);
      for (const key of ['hex', 'result', 'txHex']) {
        if (typeof doc[key] === 'string') {
          return validateRawHex(doc[key] as string, `getRawTransaction ${key}`);
        }
      }
    }
    throw new Error('getRawTransaction JSON contained no raw hex field');
  }
  // A JSON string literal is a common shape: "0200…"
  const unquoted = trimmed.replace(/^"+|"+$/g, '');
  return validateRawHex(unquoted, 'getRawTransaction response');
}

export interface PlanComparison {
  ok: boolean;
  errors: string[];
  feeSats: bigint;
  sumOutSats: bigint;
  outputs: OutputSummary[];
}

/**
 * Compare decoded on-chain outputs against the plan: same number of outputs,
 * same amount to the same locking bytecode, and the same fee. Also rejects any
 * token-bearing output.
 */
export function compareOutputsToPlan(
  outputs: OutputSummary[],
  config: LoopConfig,
  plan: PayoutPlan,
): PlanComparison {
  const errors: string[] = [];
  const expected = planOutputs(config, plan);
  const sumOutSats = outputs.reduce((sum, output) => sum + output.valueSats, 0n);
  const feeSats = plan.poolValueSats - sumOutSats;

  for (const output of outputs) {
    if (output.tokenCategoryHex) {
      errors.push(`output ${output.index} carries token category ${output.tokenCategoryHex}`);
    }
    if (output.scriptType === 'other') {
      errors.push(`output ${output.index} is not a standard P2PKH/P2SH script`);
    }
  }
  if (outputs.length !== expected.length) {
    errors.push(`transaction has ${outputs.length} output(s), plan expects ${expected.length}`);
  }
  const seen = new Set<number>();
  for (const leg of expected) {
    const lockHex = binToHex(leg.lockingBytecode);
    const match = outputs.find(
      (output, index) =>
        !seen.has(index) &&
        output.valueSats === leg.valueSatoshis &&
        output.lockingBytecodeHex === lockHex,
    );
    if (!match) {
      const address =
        leg.leg === 'op3'
          ? operatorPayoutTarget(config, 'op3').cashAddress
          : config.payout[leg.leg].cashAddress;
      errors.push(
        `missing plan payout: ${leg.valueSatoshis} sats to ${leg.leg} ` +
          `(${address}, locking ${lockHex})`,
      );
      continue;
    }
    seen.add(outputs.indexOf(match));
  }
  for (let index = 0; index < outputs.length; index += 1) {
    if (!seen.has(index)) {
      const output = outputs[index]!;
      errors.push(
        `unexpected output ${index}: ${output.valueSats} sats to ${output.address ?? output.lockingBytecodeHex}`,
      );
    }
  }
  if (feeSats !== plan.feeSats) {
    errors.push(`on-chain fee is ${feeSats} sats, plan says ${plan.feeSats}`);
  }

  return { ok: errors.length === 0, errors, feeSats, sumOutSats, outputs };
}

export interface PermissionlessCarryOverVerification {
  ok: true;
  /** True == signatureless permissionless carry-over (M12Pool33). */
  permissionless: true;
  txHex: string;
  inputCount: number;
  sumInSats: bigint;
  sumOutSats: bigint;
  feeSats: bigint;
  /** In-script formula bound that applied: 600 * nInputs + 2000. */
  feeBoundSats: bigint;
  outputs: OutputSummary[];
  poolAddress: string;
  /** undefined == BCH 2026 VM ACCEPT on the real M12Pool33 instance. */
  vmVerdict: 'ACCEPT';
}

/**
 * Verify a PERMISSIONLESS carry-over transaction (M12Pool33 / Gen-6) offline:
 * no signatures in any unlock script, >= 2 pool inputs (merge-only), exactly
 * ONE output back to the same P2SH32 pool locking bytecode, no tokens, CLTV
 * floor locktime, conservation and the formula bound fee <= 600*n + 2000.
 * Also evaluates the transaction with the BCH 2026 VM (the permissionless
 * path has no signatures, so the real tx can be evaluated directly).
 *
 * Throws on any violation; returns the verified summary on success.
 */
export function verifyPermissionlessCarryOverTx(
  txHex: string,
  config: LoopConfig,
  expectedFeeSats?: bigint,
): PermissionlessCarryOverVerification {
  const validation = validatePermissionlessConsolidationTx(txHex, config, expectedFeeSats);
  const vmError = evaluateConsolidationVm(validation.tx, config);
  if (vmError) {
    throw new Error(`permissionless carry-over fails BCH 2026 VM evaluation: ${vmError}`);
  }
  return {
    ok: true,
    permissionless: true,
    txHex: txHex.trim().replace(/^0x/i, ''),
    inputCount: validation.tx.inputs.length,
    sumInSats: validation.sumInSats,
    sumOutSats: validation.sumOutSats,
    feeSats: validation.feeSats,
    feeBoundSats: validation.feeBoundSats,
    outputs: validation.outputs,
    poolAddress: config.poolAddress,
    vmVerdict: 'ACCEPT',
  };
}

export interface ConfirmationInfo {
  confirmations?: number;
  height?: number;
  blockHash?: string;
  /** True when the verbose response exists but has no block information. */
  confirmedUnknownDepth?: boolean;
}

/** Interpret a verbose getRawTransaction response (or `{}`) for confirmation info. */
export function parseConfirmations(verbose: unknown, tipHeight?: number): ConfirmationInfo {
  if (!verbose || typeof verbose !== 'object') return {};
  const doc = verbose as Record<string, unknown>;
  const info: ConfirmationInfo = {};
  if (typeof doc.blockhash === 'string') info.blockHash = doc.blockhash;
  const height = typeof doc.height === 'number' ? doc.height : undefined;
  if (height !== undefined && height > 0) info.height = height;
  if (typeof doc.confirmations === 'number') {
    info.confirmations = doc.confirmations;
  } else if (info.height !== undefined && tipHeight !== undefined) {
    info.confirmations = Math.max(0, tipHeight - info.height + 1);
  } else if (info.blockHash !== undefined) {
    info.confirmedUnknownDepth = true;
  } else if (!info.blockHash && info.height === undefined) {
    info.confirmations = 0; // not in a block: mempool
  }
  return info;
}

export interface VerifyOptions {
  txid: string;
  plan?: PayoutPlan;
  config?: LoopConfig;
  apiBase?: string;
  fetchFn?: typeof fetch;
}

export interface VerifyResult {
  txid: string;
  rawHex: string;
  outputs: OutputSummary[];
  comparison?: PlanComparison;
  confirmations: ConfirmationInfo;
  tipHeight?: number;
  blockHash?: string;
  warnings: string[];
}

async function getText(url: string, fetchFn: typeof fetch): Promise<string> {
  const response = await fetchFn(url, { headers: { accept: 'application/json' } });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`GET ${url} failed (HTTP ${response.status}): ${text.slice(0, 300)}`);
  }
  return text;
}

/** Fetch + decode + compare a settlement transaction. Read-only. */
export async function verifyTransaction(options: VerifyOptions): Promise<VerifyResult> {
  const apiBase = (options.apiBase ?? DEFAULT_API_BASE).replace(/\/+$/, '');
  const fetchFn = options.fetchFn ?? fetch;
  const txid = options.txid.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error(`txid must be 64 hex chars, got '${options.txid}'`);
  const warnings: string[] = [];

  const rawText = await getText(`${apiBase}/rawtransactions/getRawTransaction/${txid}`, fetchFn);
  const rawHex = parseRawTransactionResponse(rawText);
  const tx = decodeSettlementTx(rawHex);
  const outputs = summarizeOutputs(tx);

  let verbose: unknown;
  try {
    verbose = JSON.parse(
      await getText(`${apiBase}/rawtransactions/getRawTransaction/${txid}?verbose=true`, fetchFn),
    );
  } catch (error) {
    warnings.push(
      `verbose lookup unavailable: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  let tipHeight: number | undefined;
  try {
    const countText = (await getText(`${apiBase}/blockchain/getBlockCount`, fetchFn)).trim();
    const parsed = JSON.parse(countText) as unknown;
    const count = typeof parsed === 'number' ? parsed : Number(countText);
    if (Number.isFinite(count)) tipHeight = count;
  } catch (error) {
    warnings.push(
      `block count unavailable: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  const confirmations = parseConfirmations(verbose, tipHeight);
  const comparison =
    options.plan && options.config
      ? compareOutputsToPlan(outputs, options.config, options.plan)
      : undefined;

  return {
    txid,
    rawHex,
    outputs,
    comparison,
    confirmations,
    tipHeight,
    blockHash: confirmations.blockHash,
    warnings,
  };
}

const USAGE = `
M12 loop — verify a settlement on chain (read-only)

  npm run verify -- --txid <txid> [options]

Required:
  --txid <txid>        settlement transaction id

Optional:
  --plan <file>        plan JSON to compare against (default out/loop/plan.json)
  --api <url>          full-node API base (default ${DEFAULT_API_BASE})
  --help

Fetches the raw transaction, decodes it locally, prints every output and
compares amounts/addresses/fee with the plan. Never broadcasts.
`.trim();

export async function runVerifyCliAsync(argv: string[]): Promise<void> {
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
  if (typeof cli.txid !== 'string') fail('--txid <txid> is required', USAGE);

  const config = loadGen0Config();
  let plan: PayoutPlan | undefined;
  const planPath =
    typeof cli.plan === 'string' ? resolve(cli.plan) : resolve(process.cwd(), DEFAULT_PLAN_PATH);
  try {
    plan = planFromJson(JSON.parse(readFileSync(planPath, 'utf8')));
  } catch (error) {
    if (typeof cli.plan === 'string') {
      fail(
        `could not load plan ${planPath}: ${error instanceof Error ? error.message : String(error)}`,
        USAGE,
      );
    }
    console.error(`no plan at ${planPath} — verifying the transaction shape only`);
  }

  let result: VerifyResult;
  try {
    result = await verifyTransaction({
      txid: cli.txid,
      plan,
      config,
      apiBase: typeof cli.api === 'string' ? cli.api : undefined,
    });
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), USAGE);
  }

  const tx = decodeSettlementTx(result.rawHex);
  console.log(`txid          ${result.txid}`);
  console.log(`raw bytes     ${result.rawHex.length / 2}`);
  console.log(`inputs        ${tx.inputs.length}`);
  console.log(`outputs       ${result.outputs.length}`);
  console.log('');
  for (const output of result.outputs) {
    console.log(
      `output ${output.index}  ${output.valueSats.toString().padStart(6)} sats  ` +
        `${output.scriptType.padEnd(7)} ${output.address ?? output.lockingBytecodeHex}`,
    );
  }
  console.log('');
  if (result.comparison) {
    console.log(`sum outputs   ${result.comparison.sumOutSats} sats`);
    console.log(
      `fee           ${result.comparison.feeSats} sats (ceiling ${maxFeeSats(config, tx.inputs.length)})`,
    );
    if (result.comparison.ok) {
      console.log('PLAN MATCH    yes — every payout, address and the fee match the plan');
    } else {
      console.log('PLAN MATCH    NO');
      for (const error of result.comparison.errors) console.log(`  - ${error}`);
    }
  } else {
    console.log('PLAN MATCH    skipped (no plan supplied)');
  }
  const conf = result.confirmations;
  if (conf.confirmations !== undefined) {
    console.log(`confirmations ${conf.confirmations}${conf.confirmations === 0 ? ' (mempool / unconfirmed)' : ''}`);
  } else if (conf.confirmedUnknownDepth) {
    console.log(`confirmations unknown (confirmed in block ${conf.blockHash})`);
  } else {
    console.log('confirmations unknown (route returned no block data)');
  }
  if (conf.height !== undefined) console.log(`block height  ${conf.height}`);
  if (result.tipHeight !== undefined) console.log(`chain tip     ${result.tipHeight}`);
  for (const warning of result.warnings) console.log(`warning       ${warning}`);

  if (result.comparison && !result.comparison.ok) {
    process.exitCode = 1;
  }
}

if (isEntrypoint(import.meta.url)) {
  await runVerifyCliAsync(process.argv.slice(2));
}
