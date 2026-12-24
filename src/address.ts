/**
 * Derive and record the pool's P2SH20 mainnet address.
 *
 *   npm run address -- --treasury <40-hex> --window-start <height> --current-height <height>
 *
 * or via the environment:
 *
 *   M12_TREASURY=<40-hex> M12_WINDOW_START=<height> M12_CURRENT_HEIGHT=<height> npm run address
 *
 * `treasury`, `windowStart` and `currentHeight` are REQUIRED. There is no
 * placeholder fallback: the command fails loudly if any is missing, if the
 * treasury is the old placeholder, or if windowStart + window is already open
 * at `currentHeight` (that would make the CLTV guard vacuous).
 *
 * Optional: `--window <n>`, `--fee-ceiling <sats>`, `--allow-test-treasury`.
 * The all-zero treasury is TEST ONLY and is rejected unless explicitly allowed.
 *
 * Reads the *committed* artifact (run `npm run compile` after editing the
 * contract). No network access, no keys: all inputs are public data.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Artifact } from 'cashscript';
import { binToHex } from '@bitauth/libauth';
import {
  ARTIFACT_PATH,
  GEN0_DEFAULTS,
  REAL_PUBKEYS,
  VM_TARGET,
  ZERO_TREASURY_HASH160,
  addressInfo,
  instantiatePool,
  offlineProvider,
  realKeyParams,
} from './lib/pool.js';

const USAGE = `
M12 pool deploy-address generator

Required:
  --treasury <40-hex>        real treasury P2PKH hash160 (0x prefix optional)
  --window-start <height>    absolute height the CLTV window is measured from
  --current-height <height>  current chain height (rejects an already-open window)

Optional:
  --window <blocks>          default ${GEN0_DEFAULTS.weeklyWindow} (weekly)
  --fee-ceiling <sats>       default ${GEN0_DEFAULTS.feeCeiling}
  --allow-test-treasury      allow the all-zero hash160 (TEST ONLY, never deploy)
  --help

Environment equivalents: M12_TREASURY, M12_WINDOW_START, M12_CURRENT_HEIGHT,
M12_WINDOW, M12_FEE_CEILING, M12_ALLOW_TEST_TREASURY=1
`.trim();

function fail(message: string): never {
  console.error(`\nERROR: ${message}\n\n${USAGE}\n`);
  process.exit(1);
}

function parseCli(argv: string[]): Record<string, string | boolean> {
  const parsed: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (!arg.startsWith('--')) fail(`unexpected argument: ${arg}`);
    const body = arg.slice(2);
    const eq = body.indexOf('=');
    const name = eq === -1 ? body : body.slice(0, eq);
    const inline = eq === -1 ? undefined : body.slice(eq + 1);
    if (name === 'allow-test-treasury' || name === 'help') {
      parsed[name] = true;
      continue;
    }
    const value = inline ?? argv[i + 1];
    if (value === undefined || value.startsWith('--')) fail(`missing value for --${name}`);
    if (inline === undefined) i += 1;
    parsed[name] = value;
  }
  return parsed;
}

const cli = parseCli(process.argv.slice(2));
if (cli.help) {
  console.log(USAGE);
  process.exit(0);
}

function pick(cliName: string, envName: string): string | undefined {
  const cliValue = cli[cliName];
  if (typeof cliValue === 'string') return cliValue;
  return process.env[envName];
}

const treasury = pick('treasury', 'M12_TREASURY');
if (!treasury) fail('treasury is required (--treasury <40-hex> or M12_TREASURY)');

const windowStart = pick('window-start', 'M12_WINDOW_START');
if (!windowStart) fail('windowStart is required (--window-start <height> or M12_WINDOW_START)');

const currentHeight = pick('current-height', 'M12_CURRENT_HEIGHT');
if (!currentHeight) fail('currentHeight is required (--current-height <height> or M12_CURRENT_HEIGHT)');

const window = pick('window', 'M12_WINDOW');
const feeCeiling = pick('fee-ceiling', 'M12_FEE_CEILING');
const allowTestTreasury =
  cli['allow-test-treasury'] === true || /^(1|true|yes)$/i.test(process.env.M12_ALLOW_TEST_TREASURY ?? '');

const artifact: Artifact = JSON.parse(readFileSync(fileURLToPath(ARTIFACT_PATH), 'utf8'));
const provider = offlineProvider();

const variants = [
  { label: 'gen0-weekly', window: window ?? GEN0_DEFAULTS.weeklyWindow },
  { label: 'gen0-synthetic-week', window: GEN0_DEFAULTS.syntheticWeekWindow },
];

let built: Array<{
  label: string;
  params: ReturnType<typeof realKeyParams>;
  info: ReturnType<typeof addressInfo>;
}>;
try {
  built = variants.map(({ label, window: variantWindow }) => {
    const params = realKeyParams({
      treasury,
      windowStart,
      currentHeight,
      window: variantWindow,
      feeCeiling,
      allowTestTreasury,
    });
    const info = addressInfo(artifact, params, provider);

    // Echo+assert the derived address instead of trusting a single code path.
    // CashScript's own instance uses the mock provider's testnet prefix, so
    // cross-check the network-independent binding: the P2SH20 locking bytecode.
    const crossCheck = instantiatePool(artifact, params, provider).lockingBytecode;
    if (info.lockingBytecodeHex !== crossCheck) {
      fail(`derived locking bytecode mismatch for ${label}: ${info.lockingBytecodeHex} != ${crossCheck}`);
    }
    if (info.lockingBytecodeHex !== `a914${info.scriptHash}87`) {
      fail(`derived locking bytecode does not match P2SH20 script hash for ${label}`);
    }
    if (!info.mainnet.startsWith('bitcoincash:')) {
      fail(`derived address is not a mainnet cash address for ${label}: ${info.mainnet}`);
    }

    return { label, params, info };
  });
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}

const treasuryHex = binToHex(built[0]!.params.treasury);
const testParams = allowTestTreasury || treasuryHex === ZERO_TREASURY_HASH160;

console.log('M12 pool — deploy address derivation');
for (const [role, pubkey] of Object.entries(REAL_PUBKEYS)) {
  console.log(`  ${role}: ${pubkey}`);
}
console.log(`  treasury: ${treasuryHex}${testParams ? '  <-- TEST VALUE, NOT FOR DEPLOY' : ''}`);
console.log('  threshold: 2 of 3 (any two keys can settle)');
console.log(`  vmTarget: ${VM_TARGET}`);
console.log(`  current height at generation: ${currentHeight}`);
console.log('  P2SH20, mainnet (bitcoincash:)');
console.log('');

for (const { label, params, info } of built) {
  console.log(`--- ${label} ---`);
  console.log(`  windowStart   ${params.windowStart}`);
  console.log(`  window        ${params.window}`);
  console.log(`  window opens  ${params.windowStart + params.window}`);
  console.log(`  feeCeiling    ${params.feeCeiling}`);
  console.log(`  scriptHash    ${info.scriptHash}`);
  console.log(`  address       ${info.mainnet}`);
  console.log(`  locking       ${info.lockingBytecodeHex}`);
  console.log(`  redeem bytes  ${info.redeemScriptHex.length / 2}`);
  console.log('');
}

/** Deploy record, so the exact parameters behind an address are always auditable. */
const record = {
  schema: 2,
  note: testParams
    ? 'TEST-ONLY parameters (all-zero treasury and/or test window). NOT deployable. ' +
      'Regenerate with the real treasury hash and real windowStart before funding.'
    : 'Gen-0 deploy parameters. treasury and windowStart are the real values supplied ' +
      'when this record was generated.',
  warning:
    `DO NOT FUND before confirming the ${VM_TARGET} VM is active on the target network ` +
    'and the treasury hash, windowStart and window below are final. Any parameter change ' +
    'produces a different address.',
  generatedBy: 'npm run address',
  vmTarget: VM_TARGET,
  network: 'mainnet',
  contractType: 'p2sh20',
  threshold: '2-of-3 (any two embedded keys)',
  testParams,
  treasury: treasuryHex,
  treasuryIsTestValue: treasuryHex === ZERO_TREASURY_HASH160,
  currentHeightAtGeneration: BigInt(currentHeight).toString(),
  keySet: { ...REAL_PUBKEYS },
  contract: {
    source: 'src/contracts/M12Pool.cash',
    artifact: 'src/contracts/artifacts/M12Pool.json',
    artifactFingerprint:
      (artifact as unknown as { fingerprint?: string }).fingerprint ?? null,
    compiler: artifact.compiler,
    network: 'mainnet',
    contractType: 'p2sh20',
    threshold: '2-of-3 (any two embedded keys)',
  },
  instances: built.map(({ label, params, info }) => ({
    label,
    params: {
      op1: binToHex(params.op1),
      op2: binToHex(params.op2),
      op3: binToHex(params.op3),
      treasury: binToHex(params.treasury),
      windowStart: params.windowStart.toString(),
      window: params.window.toString(),
      feeCeiling: (params.feeCeiling ?? GEN0_DEFAULTS.feeCeiling).toString(),
    },
    windowOpensAtHeight: (params.windowStart + params.window).toString(),
    scriptHash: info.scriptHash,
    address: info.mainnet,
    lockingBytecode: info.lockingBytecodeHex,
    redeemScriptHex: info.redeemScriptHex,
    redeemBytes: info.redeemScriptHex.length / 2,
  })),
};

const recordPath = new URL('../docs/gen0-params.json', import.meta.url);
mkdirSync(new URL('../docs/', import.meta.url), { recursive: true });
writeFileSync(recordPath, `${JSON.stringify(record, null, 2)}\n`);
console.log(`deploy record written to ${fileURLToPath(recordPath)}`);
if (testParams) {
  console.log('WARNING: TEST PARAMS recorded — regenerate with real treasury/windowStart before deploy.');
}
