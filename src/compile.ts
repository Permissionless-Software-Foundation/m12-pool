/**
 * Compile src/contracts/M12Pool.cash  -> src/contracts/artifacts/M12Pool.json
 *         src/contracts/M12Pool32.cash -> src/contracts/artifacts/M12Pool32.json
 *         src/contracts/M12Pool33.cash -> src/contracts/artifacts/M12Pool33.json
 *
 *   npm run compile
 *
 * The artifact is committed, so CI / other machines do not need to compile
 * before testing (the test suite also checks that the committed artifact
 * matches the source). This command deliberately needs no deploy parameters;
 * the printed size probe is not a deploy address.
 */

import { compileFile } from 'cashc';
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  ARTIFACT33_PATH,
  ARTIFACT32_PATH,
  ARTIFACT_PATH,
  CONTRACT33_SOURCE,
  CONTRACT32_SOURCE,
  CONTRACT_SOURCE,
  addressInfo,
  addressInfo32,
  addressInfo33,
  compileProbeParams,
  offlineProvider,
  type ContractType,
} from './lib/pool.js';

mkdirSync(new URL('./contracts/artifacts/', import.meta.url), { recursive: true });

/** Compile one contract + write its committed artifact, echoing its size probe. */
function compileVariant(
  sourceUrl: URL,
  artifactUrl: URL,
  contractType: ContractType,
): void {
  const artifact = compileFile(fileURLToPath(sourceUrl));
  writeFileSync(fileURLToPath(artifactUrl), `${JSON.stringify(artifact, null, 2)}\n`);

  // Probe params are intentionally NOT deployable: compile only measures size.
  const info =
    contractType === 'p2sh32-gen6'
      ? addressInfo33(artifact, compileProbeParams(), offlineProvider())
      : contractType === 'p2sh32'
        ? addressInfo32(artifact, compileProbeParams(), offlineProvider())
        : addressInfo(artifact, compileProbeParams(), offlineProvider());

  console.log(`compiled ${artifact.contractName} (${contractType})`);
  console.log(`  source        ${fileURLToPath(sourceUrl)}`);
  console.log(`  artifact      ${fileURLToPath(artifactUrl)}`);
  console.log(`  abi           ${artifact.abi.map((f) => `${f.name}(${f.inputs.map((i) => i.type).join(', ')})`).join(' | ')}`);
  // NOTE: `artifact.bytecode` is an opcode-name ASM string in cashc 0.14, not hex.
  // What matters for P2SH20 / P2SH32 / fee budgeting is the instantiated redeem script.
  console.log(`  redeem script ${info.redeemScriptHex.length / 2} bytes (optimised, incl. constructor args)`);
  console.log(`  script hash   ${info.scriptHash} (${contractType})`);
  console.log(`  locking       ${info.lockingBytecodeHex}`);
  console.log('');
}

compileVariant(CONTRACT_SOURCE, ARTIFACT_PATH, 'p2sh20');
compileVariant(CONTRACT32_SOURCE, ARTIFACT32_PATH, 'p2sh32');
compileVariant(CONTRACT33_SOURCE, ARTIFACT33_PATH, 'p2sh32-gen6');
console.log('run `npm run address` (with treasury/window-start/current-height) for the deploy address.');
