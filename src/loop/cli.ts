/**
 * Tiny CLI helpers shared by the loop harness commands.
 *
 * Every `src/loop/*.ts` CLI is also an importable module (so the unit tests
 * can exercise the same code paths). The top-level `main()` call is guarded by
 * {@link isEntrypoint}, which compares the resolved script path rather than
 * relying on `require.main` (this package is ESM and runs under tsx).
 */

import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export type CliArgs = Record<string, string | boolean>;

/** Parse `--name value`, `--name=value` and boolean `--flag` arguments. */
export function parseCli(argv: string[], booleanFlags: readonly string[] = []): CliArgs {
  const parsed: CliArgs = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (!arg.startsWith('--')) throw new Error(`unexpected argument: ${arg}`);
    const body = arg.slice(2);
    const eq = body.indexOf('=');
    const name = eq === -1 ? body : body.slice(0, eq);
    const inline = eq === -1 ? undefined : body.slice(eq + 1);
    if (inline === undefined && booleanFlags.includes(name)) {
      parsed[name] = true;
      continue;
    }
    const value = inline ?? argv[i + 1];
    if (value === undefined || value.startsWith('--')) {
      throw new Error(`missing value for --${name}`);
    }
    if (inline === undefined) i += 1;
    parsed[name] = value;
  }
  return parsed;
}

/** True when the module described by `metaUrl` is the process entry point. */
export function isEntrypoint(metaUrl: string): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(resolve(entry)) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return false;
  }
}

/** Print an error and exit non-zero. Never include key material in `message`. */
export function fail(message: string, usage?: string): never {
  console.error(`\nERROR: ${message}`);
  if (usage) console.error(`\n${usage}\n`);
  process.exit(1);
}

/** Split comma-separated CLI values, trimming empties. */
export function splitList(value: string | boolean | undefined): string[] {
  if (typeof value !== 'string') return [];
  return value
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}
