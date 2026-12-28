/**
 * Pool UTXO discovery for Gen-5 direct-to-contract funding.
 *
 * In Gen-5 every user pin fee is paid straight to the shared M12Pool P2SH
 * address, so the pool is no longer a single UTXO: there may be any number of
 * covenant UTXOs at that address when the epoch settles. The aggregator
 * gathers ALL of them into one settlement transaction.
 *
 * The UTXO list comes from the fulcrum-style endpoint already used by the
 * fullstack.cash stack:
 *
 *   GET https://bch.fullstack.cash/v6/fulcrum/utxos/<cashaddr>
 *   -> { "utxos": [ { "tx_hash": "<64 hex>", "tx_pos": 0, "value": 12345, "height": 982700 }, ... ] }
 *
 * The response is parsed into plain {@link LoopUtxo} values in a deterministic
 * order (oldest height first, then txid, then vout) so the composed
 * transaction — and therefore every operator's 0x61 sighash — is reproducible
 * across runs and machines.
 *
 * Read-only: this module only fetches UTXO lists; it never broadcasts.
 */

import { fail, isEntrypoint, parseCli } from './cli.js';
import type { LoopUtxo } from './config.js';

export const DEFAULT_FULCRUM_API_BASE = 'https://bch.fullstack.cash/v6/fulcrum';

export interface FulcrumUtxoEntry {
  tx_hash: string;
  tx_pos: number;
  value: number | string;
  height?: number | string;
  /** Fulcrum may annotate token-bearing UTXOs; the pool is BCH-only. */
  token_data?: unknown;
  token?: unknown;
}

export interface FetchUtxosOptions {
  apiBase?: string;
  fetchFn?: typeof fetch;
}

function requireTxid(value: unknown, label: string): string {
  if (typeof value !== 'string' || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new Error(`${label} tx_hash must be 64 hex chars, got ${String(value)}`);
  }
  return value.toLowerCase();
}

function requireVout(value: unknown, label: string): number {
  const vout = typeof value === 'string' && /^[0-9]+$/.test(value) ? Number(value) : value;
  if (typeof vout !== 'number' || !Number.isSafeInteger(vout) || vout < 0) {
    throw new Error(`${label} tx_pos must be a non-negative safe integer, got ${String(value)}`);
  }
  return vout;
}

function requireValue(value: unknown, label: string): bigint {
  let sats: bigint;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    sats = BigInt(value);
  } else if (typeof value === 'string' && /^[0-9]+$/.test(value)) {
    sats = BigInt(value);
  } else {
    throw new Error(`${label} value must be a non-negative integer, got ${String(value)}`);
  }
  if (sats <= 0n) throw new Error(`${label} value must be positive, got ${sats}`);
  return sats;
}

function sortUtxos(entries: Array<LoopUtxo & { height: number }>): LoopUtxo[] {
  return entries
    .sort((a, b) => {
      if (a.height !== b.height) return a.height - b.height;
      if (a.txid !== b.txid) return a.txid < b.txid ? -1 : 1;
      return a.vout - b.vout;
    })
    .map(({ txid, vout, valueSatoshis }) => ({ txid, vout, valueSatoshis }));
}

/**
 * Parse a fulcrum `/utxos/<address>` response into {@link LoopUtxo} values.
 * Accepts `{ utxos: [...] }` and a bare array; rejects malformed, duplicate,
 * zero/negative-value or token-bearing entries (fail closed — the pool never
 * holds tokens).
 */
export function parseFulcrumUtxosResponse(raw: unknown): LoopUtxo[] {
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === 'object' && Array.isArray((raw as { utxos?: unknown }).utxos)
      ? ((raw as { utxos: unknown[] }).utxos)
      : undefined;
  if (!list) throw new Error('fulcrum utxos response must contain a `utxos` array');
  const parsed: Array<LoopUtxo & { height: number }> = [];
  const seen = new Set<string>();
  for (let i = 0; i < list.length; i += 1) {
    const entry = list[i] as Partial<FulcrumUtxoEntry> | undefined;
    const label = `utxo[${i}]`;
    if (!entry || typeof entry !== 'object') throw new Error(`${label} must be an object`);
    if (entry.token_data !== undefined && entry.token_data !== null) {
      throw new Error(`${label} carries token data; the M12 pool is BCH-only`);
    }
    if (entry.token !== undefined && entry.token !== null) {
      throw new Error(`${label} carries a token; the M12 pool is BCH-only`);
    }
    const txid = requireTxid(entry.tx_hash, label);
    const vout = requireVout(entry.tx_pos, label);
    const valueSatoshis = requireValue(entry.value, label);
    const outpoint = `${txid}:${vout}`;
    if (seen.has(outpoint)) throw new Error(`duplicate ${label} outpoint ${outpoint}`);
    seen.add(outpoint);
    let height = 0;
    if (entry.height !== undefined && entry.height !== null) {
      const parsedHeight =
        typeof entry.height === 'string' && /^[0-9]+$/.test(entry.height)
          ? Number(entry.height)
          : entry.height;
      if (typeof parsedHeight !== 'number' || !Number.isSafeInteger(parsedHeight) || parsedHeight < 0) {
        throw new Error(`${label} height must be a non-negative integer, got ${String(entry.height)}`);
      }
      height = parsedHeight;
    }
    parsed.push({ txid, vout, valueSatoshis, height });
  }
  return sortUtxos(parsed);
}

/** Fetch the raw `/utxos/<address>` JSON from a fulcrum-style API base. */
export async function fetchFulcrumUtxos(
  address: string,
  options: FetchUtxosOptions = {},
): Promise<LoopUtxo[]> {
  const apiBase = (options.apiBase ?? DEFAULT_FULCRUM_API_BASE).replace(/\/+$/, '');
  const fetchFn = options.fetchFn ?? fetch;
  const url = `${apiBase}/utxos/${address}`;
  const response = await fetchFn(url, { headers: { accept: 'application/json' } });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`fulcrum utxos request failed (HTTP ${response.status}): ${text.slice(0, 300)}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`fulcrum utxos response for ${address} is not valid JSON`);
  }
  return parseFulcrumUtxosResponse(parsed);
}

/** Total satoshis across a UTXO list. */
export function sumUtxoValues(utxos: readonly LoopUtxo[]): bigint {
  return utxos.reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n);
}

const USAGE = `
M12 loop — list pool UTXOs (fulcrum, read-only)

  tsx src/loop/utxos.ts --address <cashaddr> [--api <url>]

Options:
  --address <cashaddr>  address to list UTXOs for (required)
  --api <url>           fulcrum API base, default ${DEFAULT_FULCRUM_API_BASE}
  --help

Prints a JSON array of {txid, vout, valueSatoshis} in deterministic order.
Read-only: nothing is signed or broadcast.
`.trim();

async function main(argv: string[]): Promise<void> {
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
  if (typeof cli.address !== 'string') fail('--address <cashaddr> is required', USAGE);
  const utxos = await fetchFulcrumUtxos(cli.address, {
    apiBase: typeof cli.api === 'string' ? cli.api : undefined,
  });
  process.stdout.write(
    `${JSON.stringify(
      utxos.map((utxo) => ({
        txid: utxo.txid,
        vout: utxo.vout,
        valueSatoshis: utxo.valueSatoshis.toString(),
      })),
      null,
      2,
    )}\n`,
  );
}

if (isEntrypoint(import.meta.url)) {
  await main(process.argv.slice(2));
}
