/**
 * Print the pool's P2SH20 mainnet address for the Gen-0 key set.
 *
 *   npm run address
 *
 * Reads the *committed* artifact (run `npm run compile` after editing the
 * contract). No network access, no keys: the three pubkeys and the treasury
 * hash are public data.
 *
 * NOTE: the address is a function of every constructor argument. Changing the
 * treasury hash, the key set, `windowStart`, `window` or `feeCeiling` produces
 * a different address, so the address must be fixed (and recorded) at deploy
 * time.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Artifact } from 'cashscript';
import { binToHex } from '@bitauth/libauth';
import {
  ARTIFACT_PATH,
  GEN0_DEFAULTS,
  REAL_PUBKEYS,
  TREASURY_PLACEHOLDER_HASH160,
  addressInfo,
  realKeyParams,
} from './lib/pool.js';

const artifact: Artifact = JSON.parse(readFileSync(fileURLToPath(ARTIFACT_PATH), 'utf8'));

console.log('M12 pool — Gen-0 key set (public keys only)');
for (const [role, pubkey] of Object.entries(REAL_PUBKEYS)) {
  console.log(`  ${role}: ${pubkey}`);
}
console.log(`  treasury (PLACEHOLDER hash160): 0x${TREASURY_PLACEHOLDER_HASH160}`);
console.log('  threshold: 2 of 3 (any two keys can settle)');
console.log('  P2SH20, mainnet (bitcoincash:)');
console.log('');

const variants = [
  { label: 'gen0-weekly', window: GEN0_DEFAULTS.weeklyWindow },
  { label: 'gen0-synthetic-week', window: GEN0_DEFAULTS.syntheticWeekWindow },
];

/** Deploy record, so the exact parameters behind an address are always auditable. */
const record: Record<string, unknown> = {
  note:
    'Gen-0 candidate parameters. treasury and windowStart are PLACEHOLDERS — ' +
    'regenerate (npm run address) after the real treasury hash and deploy height are fixed.',
  generatedBy: 'npm run address',
  contract: {
    source: 'src/contracts/M12Pool.cash',
    artifact: 'src/contracts/artifacts/M12Pool.json',
    artifactFingerprint: (artifact as unknown as { fingerprint?: string }).fingerprint ?? null,
    compiler: artifact.compiler,
    network: 'mainnet',
    contractType: 'p2sh20',
    threshold: '2-of-3 (any two embedded keys)',
  },
  keySet: { ...REAL_PUBKEYS },
  treasuryPlaceholderHash160: TREASURY_PLACEHOLDER_HASH160,
  instances: [] as unknown[],
};

for (const { label, window } of variants) {
  const params = realKeyParams({ window });
  const info = addressInfo(artifact, params);
  console.log(`--- ${label} ---`);
  console.log(`  windowStart  ${params.windowStart} (PLACEHOLDER block height — set at deploy)`);
  console.log(`  window       ${params.window}`);
  console.log(`  feeCeiling   ${params.feeCeiling}`);
  console.log(`  window opens ${params.windowStart + params.window}`);
  console.log(`  scriptHash   ${info.scriptHash}`);
  console.log(`  address      ${info.mainnet}`);
  console.log(`  locking      ${info.lockingBytecodeHex}`);
  console.log(`  redeem bytes ${info.redeemScriptHex.length / 2} (${binToHex(params.op1).slice(0, 8)}… key set)`);
  console.log('');

  (record.instances as unknown[]).push({
    label,
    params: {
      op1: binToHex(params.op1),
      op2: binToHex(params.op2),
      op3: binToHex(params.op3),
      treasury: binToHex(params.treasury),
      windowStart: params.windowStart.toString(),
      window: params.window.toString(),
      feeCeiling: params.feeCeiling.toString(),
    },
    windowOpensAtHeight: (params.windowStart + params.window).toString(),
    scriptHash: info.scriptHash,
    address: info.mainnet,
    lockingBytecode: info.lockingBytecodeHex,
    redeemScriptHex: info.redeemScriptHex,
    redeemBytes: info.redeemScriptHex.length / 2,
  });
}

const recordPath = new URL('../docs/gen0-params.json', import.meta.url);
mkdirSync(new URL('../docs/', import.meta.url), { recursive: true });
writeFileSync(recordPath, `${JSON.stringify(record, null, 2)}\n`);
console.log(`deploy record written to ${fileURLToPath(recordPath)}`);
