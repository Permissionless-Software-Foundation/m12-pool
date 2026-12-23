/**
 * Operator-side signing command (Sam's leg in the loop, op1).
 *
 *   npm run sign -- --wallet <name> --tx <hex> --key op1|op2|op3
 *
 * Reads `<repo-parent>/.wallets/<name>.json` (psf-bch-wallet format:
 * `{ "wallet": { "privateKey": "<WIF or hex>" } }`), signs the pool input with
 * SIGHASH_ALL|UTXOS|FORKID (0x61) and prints ONLY the 65-byte
 * signature-with-sighash hex on stdout. Diagnostics go to stderr.
 *
 * Safety properties:
 *  - the wallet file is opened READ ONLY and is never written;
 *  - no key, WIF, mnemonic or wallet field is ever printed or included in an
 *    error;
 *  - signing is refused unless the key is the contract's embedded key for
 *    `--key`, so a wrong wallet cannot produce an unusable signature;
 *  - the transaction is structurally validated first (single pool input, exact
 *    locktime/sequence, whitelisted outputs, fee inside the ceiling), so the
 *    command will not sign an arbitrary transaction.
 *
 * This is the exact command devops runs on their Pi against their `ops2`
 * wallet (with `--key op2`).
 */

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SignatureTemplate } from 'cashscript';
import { binToHex } from '@bitauth/libauth';
import { fail, isEntrypoint, parseCli } from './cli.js';
import { loadGen0Config, type LoopConfig } from './config.js';
import { signSettlementForRole, signSettlementForRoleAllInputs, signConsolidationForRoleAllInputs, validateSettlementTx, decodeSettlementTx } from './tx.js';

export type SigningRole = 'op1' | 'op2' | 'op3';

/** Repo root (`…/m12-pool`), so the wallet dir is its parent by default. */
export const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
export const DEFAULT_WALLET_DIR = resolve(REPO_ROOT, '..', '.wallets');

export interface LoadedWallet {
  name: string;
  path: string;
  /** 32-byte private key. Never print this. */
  privateKey: Uint8Array;
  /** 33-byte compressed public key. */
  publicKey: Uint8Array;
}

/**
 * Read a psf-bch-wallet JSON wallet. Accepts the nested
 * `{wallet:{privateKey}}` format and a bare `{privateKey}`. The key may be a
 * WIF or hex string (SignatureTemplate handles both).
 */
export function loadWallet(walletDir: string, name: string): LoadedWallet {
  if (!/^[A-Za-z0-9._-]+$/.test(name)) {
    throw new Error(`wallet name '${name}' contains unsupported characters`);
  }
  const path = join(walletDir, `${name}.json`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(
      `could not read wallet file ${path}: ` +
        (error instanceof Error ? error.message : String(error)),
    );
  }
  const doc = parsed as Record<string, unknown>;
  const nested = (doc?.wallet ?? doc) as Record<string, unknown> | undefined;
  const key = nested?.privateKey;
  if (typeof key !== 'string' || key.trim().length === 0) {
    throw new Error(`wallet file ${path} has no wallet.privateKey`);
  }
  let template: SignatureTemplate;
  try {
    template = new SignatureTemplate(key.trim());
  } catch {
    // Deliberately do not echo the constructor error: it may quote the input.
    throw new Error(`wallet file ${path} does not contain a valid private key`);
  }
  return {
    name,
    path,
    privateKey: template.privateKey,
    publicKey: template.publicKey,
  };
}

/** Sign one built settlement input (default 0) and return only the 65-byte signature hex. */
export function signSettlementWithWallet(
  config: LoopConfig,
  txHex: string,
  wallet: LoadedWallet,
  role: SigningRole,
  inputIndex = 0,
): string {
  const embedded = binToHex(config.params[role]);
  if (binToHex(wallet.publicKey) !== embedded) {
    throw new Error(
      `wallet '${wallet.name}' is not the contract's ${role} key; refusing to sign`,
    );
  }
  return binToHex(signSettlementForRole(config, txHex, wallet.privateKey, role, inputIndex));
}

/**
 * Sign EVERY input of a multi-input (Gen-5 gather) settlement for `role`.
 * Returns one 65-byte signature hex per input, in tx input order.
 */
export function signSettlementWithWalletAllInputs(
  config: LoopConfig,
  txHex: string,
  wallet: LoadedWallet,
  role: SigningRole,
): string[] {
  const embedded = binToHex(config.params[role]);
  if (binToHex(wallet.publicKey) !== embedded) {
    throw new Error(
      `wallet '${wallet.name}' is not the contract's ${role} key; refusing to sign`,
    );
  }
  return signSettlementForRoleAllInputs(config, txHex, wallet.privateKey, role).map((sig) =>
    binToHex(sig),
  );
}

/**
 * Sign EVERY input of a carry-over consolidation for `role` (same 0x61
 * sighash / scriptCode as a settle, carryOver selection encoded at combine).
 * Returns one 65-byte signature hex per input, in tx input order.
 */
export function signConsolidationWithWalletAllInputs(
  config: LoopConfig,
  txHex: string,
  wallet: LoadedWallet,
  role: SigningRole,
): string[] {
  const embedded = binToHex(config.params[role]);
  if (binToHex(wallet.publicKey) !== embedded) {
    throw new Error(
      `wallet '${wallet.name}' is not the contract's ${role} key; refusing to sign`,
    );
  }
  return signConsolidationForRoleAllInputs(config, txHex, wallet.privateKey, role).map(
    (sig) => binToHex(sig),
  );
}

const USAGE = `
M12 loop — sign the settlement input (operator leg)

  npm run sign -- --wallet <name> --tx <hex> --key op1|op2|op3 [--wallet-dir <dir>]

Required:
  --wallet <name>     wallet file name (without .json) in the wallet directory
  --tx <hex>          unsigned settlement hex (from \`npm run build\`)
  --key <role>        op1 (Sam) | op2 (devops) | op3 (Chris, standby)

Optional:
  --input <index>     sign only this input (default: all inputs; a single-input
                      settlement prints one signature line, a multi-input gather
                      prints one comma-separated line with a signature per input)
  --wallet-dir <dir>  default <repo-parent>/.wallets
  --help

Prints ONLY the 65-byte signature hex (or comma-separated list for a gather) to
stdout. The wallet is read, never written; no key material is ever printed.
Nothing is broadcast.
`.trim();

export function runSignCli(argv: string[]): void {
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
  if (typeof cli.wallet !== 'string') fail('--wallet <name> is required', USAGE);
  if (typeof cli.tx !== 'string') fail('--tx <hex> is required', USAGE);
  if (typeof cli.key !== 'string') fail('--key op1|op2|op3 is required', USAGE);
  const role = cli.key as SigningRole;
  if (!['op1', 'op2', 'op3'].includes(role)) {
    fail(`--key must be op1, op2 or op3 (got '${cli.key}')`, USAGE);
  }
  const walletDir =
    typeof cli['wallet-dir'] === 'string' ? resolve(cli['wallet-dir']) : DEFAULT_WALLET_DIR;

  let config: LoopConfig;
  let wallet: LoadedWallet;
  let signatureLines: string[];
  let inputCount = 0;
  try {
    config = loadGen0Config();
    validateSettlementTx(cli.tx, config);
    inputCount = decodeSettlementTx(cli.tx).inputs.length;
    wallet = loadWallet(walletDir, cli.wallet);
    if (typeof cli.input === 'string') {
      const inputIndex = Number(cli.input);
      if (!Number.isInteger(inputIndex) || inputIndex < 0 || inputIndex >= inputCount) {
        throw new Error(`--input must be an integer in 0..${inputCount - 1} (got '${cli.input}')`);
      }
      signatureLines = [signSettlementWithWallet(config, cli.tx, wallet, role, inputIndex)];
    } else if (inputCount === 1) {
      // Legacy single-input path: byte-identical one-signature output.
      signatureLines = [signSettlementWithWallet(config, cli.tx, wallet, role)];
    } else {
      signatureLines = signSettlementWithWalletAllInputs(config, cli.tx, wallet, role);
    }
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), USAGE);
  }

  const roleNames: Record<SigningRole, string> = { op1: 'Sam', op2: 'devops', op3: 'Chris' };
  const printed = signatureLines!.join(',');
  console.error(
    `signed ${role} (${roleNames[role]}) ${inputCount} input(s) with ${wallet!.path} ` +
      `-> ${signatureLines!.length} x ${printed.split(',')[0]!.length / 2} bytes, sighash 0x61`,
  );
  console.error('share the signature with the aggregator; NOTHING WAS BROADCAST.');
  // The one and only stdout line: the signature(s). No key material.
  process.stdout.write(`${printed}\n`);
}

if (isEntrypoint(import.meta.url)) {
  runSignCli(process.argv.slice(2));
}
