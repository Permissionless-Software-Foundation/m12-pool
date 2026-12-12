/**
 * Compile src/contracts/M12Pool.cash -> src/contracts/artifacts/M12Pool.json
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
import { ARTIFACT_PATH, CONTRACT_SOURCE, offlineProvider, compileProbeParams, addressInfo } from './lib/pool.js';

const artifact = compileFile(fileURLToPath(CONTRACT_SOURCE));

mkdirSync(new URL('./contracts/artifacts/', import.meta.url), { recursive: true });
writeFileSync(fileURLToPath(ARTIFACT_PATH), `${JSON.stringify(artifact, null, 2)}\n`);

// Probe params are intentionally NOT deployable: compile only measures size.
const info = addressInfo(artifact, compileProbeParams(), offlineProvider());

console.log('compiled M12Pool');
console.log(`  source        ${fileURLToPath(CONTRACT_SOURCE)}`);
console.log(`  artifact      ${fileURLToPath(ARTIFACT_PATH)}`);
console.log(`  abi           ${artifact.abi.map((f) => `${f.name}(${f.inputs.map((i) => i.type).join(', ')})`).join(' | ')}`);
// NOTE: `artifact.bytecode` is an opcode-name ASM string in cashc 0.14, not hex.
// What matters for P2SH20 / fee budgeting is the instantiated redeem script.
console.log(`  redeem script ${info.redeemScriptHex.length / 2} bytes (optimised, incl. constructor args)`);
console.log(`  script hash   ${info.scriptHash}`);
console.log('');
console.log('run `npm run address` (with treasury/window-start/current-height) for the deploy address.');
