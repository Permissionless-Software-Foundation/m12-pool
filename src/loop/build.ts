/**
 * Compose the synthetic-week settlement spend (unsigned, with placeholder
 * empty signatures) plus a machine-readable plan document.
 *
 *   npm run build -- [--attestations <file> | --plan <plan.json>]
 *                    [--fee <sats>] [--out-dir <dir>]
 *
 * Outputs:
 *   <out-dir>/unsigned-tx.hex   raw tx hex with empty sig placeholders
 *   <out-dir>/plan.json         payout plan + settlement metadata
 *
 * The unsigned tx already carries the correct outpoint, non-final sequence,
 * locktime (windowStart + window) and P2PKH outputs, so each operator can sign
 * it independently: the 0x61 signature commits to the source output, outputs
 * and locktime — not to the scriptSig, so filling the signatures later does
 * not invalidate them.
 *
 * NOTHING IS BROADCAST HERE. There is no network access in this command at all.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { binToHex } from '@bitauth/libauth';
import { fail, isEntrypoint, parseCli } from './cli.js';
import {
  DEFAULT_ATTESTATIONS_PATH,
  aggregateScores,
  loadAttestationsFile,
  planFromJson,
  planToJson,
  type PayoutPlan,
} from './aggregate.js';
import {
  GEN0_LOOP,
  isGen6Config,
  loadGen0Config,
  maxFeeSats,
  poolInputValueSatoshis,
  poolUtxos,
  type LoopConfig,
} from './config.js';
import {
  buildConsolidation,
  type BuildConsolidationOptions,
  type ConsolidationBuildResult,
} from './consolidate.js';
import {
  NON_FINAL_SEQUENCE,
  SIGHASH_ALL_UTXOS_FORKID,
  composeSettlementTx,
  estimateFinalTxSize,
  planOutputs,
  validateSettlementTx,
  type SettlementValidation,
} from './tx.js';

export interface BuildResult {
  unsignedTxHex: string;
  plan: PayoutPlan;
  planDocument: Record<string, unknown>;
  validation: SettlementValidation;
  estimatedFinalSizeBytes: number;
}

/**
 * Build the settlement and validate it offline. Throws when the plan and the
 * contract disagree, when the fee cannot relay, or when the fee exceeds the
 * contract's ceiling.
 */
export function buildSettlement(config: LoopConfig, plan: PayoutPlan): BuildResult {
  const sumInSats = poolInputValueSatoshis(config);
  if (plan.poolValueSats !== sumInSats) {
    throw new Error(
      `plan pool value ${plan.poolValueSats} != pool UTXO value ${sumInSats}`,
    );
  }
  const feeBound = maxFeeSats(config, poolUtxos(config).length);
  if (plan.feeSats > feeBound) {
    throw new Error(
      isGen6Config(config)
        ? `plan fee ${plan.feeSats} exceeds the contract fee bound ${feeBound} ` +
            `(600 * ${poolUtxos(config).length} + 2000)`
        : `plan fee ${plan.feeSats} exceeds the contract fee ceiling ${feeBound}`,
    );
  }
  const outputs = planOutputs(config, plan);
  const unsignedTxHex = composeSettlementTx(config, plan, { outputs });
  const validation = validateSettlementTx(unsignedTxHex, config, plan);
  const estimatedFinalSizeBytes = estimateFinalTxSize(config, unsignedTxHex);
  // BCH standard relay minimum is 1 sat/byte. A 2-of-3 P2SH settle is ~633 B,
  // so the default 1000-sat budget clears this with headroom.
  if (plan.feeSats < BigInt(estimatedFinalSizeBytes)) {
    throw new Error(
      `fee ${plan.feeSats} sats is below the 1 sat/B relay minimum for the ` +
        `${estimatedFinalSizeBytes}-byte final tx; raise --fee`,
    );
  }
  const settlementMeta = {
    network: 'mainnet',
    poolAddress: config.poolAddress,
    poolLockingBytecode: config.lockingBytecodeHex,
    poolRedeemScript: config.redeemScriptHex,
    input: {
      txid: poolUtxos(config)[0]!.txid,
      vout: poolUtxos(config)[0]!.vout,
      valueSats: poolUtxos(config)[0]!.valueSatoshis.toString(),
    },
    // Gen-5 gather: present only when the settle spends more than one pool
    // UTXO, so legacy single-input plan JSON stays byte-identical.
    ...(poolUtxos(config).length > 1
      ? {
          inputCount: poolUtxos(config).length,
          inputs: poolUtxos(config).map((utxo) => ({
            txid: utxo.txid,
            vout: utxo.vout,
            valueSats: utxo.valueSatoshis.toString(),
          })),
        }
      : {}),
    locktime: Number(config.windowOpenHeight),
    sequence: NON_FINAL_SEQUENCE,
    sighashType: `0x${SIGHASH_ALL_UTXOS_FORKID.toString(16)}`,
    estimatedFinalSizeBytes,
    outputs: planOutputs(config, plan).map((output) => ({
      leg: output.leg,
      valueSats: output.valueSatoshis.toString(),
      lockingBytecode: binToHex(output.lockingBytecode),
    })),
    broadcast: false,
  };
  const planDocument = { ...planToJson(plan), settlement: settlementMeta };

  return {
    unsignedTxHex,
    plan,
    planDocument,
    validation,
    estimatedFinalSizeBytes,
  };
}


/**
 * Build the SIGNATURELESS permissionless carry-over consolidation (M12Pool33 /
 * Gen-6 only): no op signatures, carryOver=true, nInputs >= 2 gate, fee =
 * exact serialized size by default (<= 600*n + 2000). Thin wrapper over
 * buildConsolidation({ permissionless: true }) so the carry-over builder has
 * the same entry point here as the settle builder. The settle path above is
 * untouched.
 */
export function buildPermissionlessCarryOver(
  config: LoopConfig,
  options: Omit<BuildConsolidationOptions, 'permissionless'> = {},
): ConsolidationBuildResult {
  return buildConsolidation(config, { ...options, permissionless: true });
}

const USAGE = `
M12 loop — build the unsigned settlement + payout plan

  npm run build -- [options]

Options:
  --attestations <file>   attestations/legs to aggregate (default docs/loop/attestations.gen0.json;
                          an 'operators' array in the file selects 2-op or 3-op)
  --plan <file>           use an existing plan JSON instead of aggregating
  --fee <sats>            fee budget when aggregating, default 1000
  --epoch <name>          round label when aggregating
  --out-dir <dir>         output directory, default out/loop
  --help

Writes <out-dir>/unsigned-tx.hex and <out-dir>/plan.json, and prints the
unsigned tx hex to stdout. No network, no keys, no broadcast.
`.trim();

export function runBuildCli(argv: string[]): void {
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

  const config = loadGen0Config();
  let plan: PayoutPlan;
  if (typeof cli.plan === 'string') {
    const planPath = isAbsolute(cli.plan) ? cli.plan : resolve(cli.plan);
    plan = planFromJson(JSON.parse(readFileSync(planPath, 'utf8')));
    console.error(`plan loaded from ${planPath}`);
  } else {
    const attestationsPath =
      typeof cli.attestations === 'string' ? resolve(cli.attestations) : DEFAULT_ATTESTATIONS_PATH;
    const loaded = loadAttestationsFile(attestationsPath);
    plan = aggregateScores({
      attestations: loaded.attestations,
      ...(loaded.operators ? { operators: loaded.operators } : {}),
      epoch: typeof cli.epoch === 'string' ? cli.epoch : loaded.epoch,
      feeBudgetSats: typeof cli.fee === 'string' ? BigInt(cli.fee) : undefined,
      poolValueSats: GEN0_LOOP.utxo.valueSatoshis,
    });
    console.error(`attestations loaded from ${attestationsPath.toString()}`);
  }

  let built: BuildResult;
  try {
    built = buildSettlement(config, plan);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), USAGE);
  }

  const outDir = typeof cli['out-dir'] === 'string' ? resolve(cli['out-dir']) : resolve(process.cwd(), 'out/loop');
  mkdirSync(outDir, { recursive: true });
  const txPath = resolve(outDir, 'unsigned-tx.hex');
  const planPath = resolve(outDir, 'plan.json');
  writeFileSync(txPath, `${built.unsignedTxHex}\n`);
  writeFileSync(planPath, `${JSON.stringify(built.planDocument, null, 2)}\n`);

  console.error('');
  console.error(`pool           ${config.poolAddress}`);
  if (poolUtxos(config).length === 1) {
    console.error(
      `spending       ${config.utxo.txid}:${config.utxo.vout} (${config.utxo.valueSatoshis} sats)`,
    );
  } else {
    console.error(
      `spending       ${poolUtxos(config).length} pool UTXOs ` +
        `(${poolInputValueSatoshis(config)} sats total)`,
    );
  }
  console.error(`locktime       ${config.windowOpenHeight} (absolute height = windowStart + window)`);
  console.error(`sequence       0x${NON_FINAL_SEQUENCE.toString(16)} (non-final)`);
  console.error(`sighash        0x61 (ALL|UTXOS|FORKID)`);
  console.error(
    `payouts        sam=${plan.samSats} devops=${plan.devopsSats} ` +
      (plan.operators.includes('op3') ? `op3=${plan.op3Sats} ` : '') +
      `treasury=${plan.treasurySats} fee=${plan.feeSats}`,
  );
  for (const output of built.validation.outputs) {
    console.error(`  output ${output.index}  ${output.valueSats} sats  ${output.address}`);
  }
  console.error(`est. final tx  ${built.estimatedFinalSizeBytes} bytes (fee ${plan.feeSats} sats)`);
  console.error('');
  console.error(`unsigned tx -> ${txPath}`);
  console.error(`plan        -> ${planPath}`);
  console.error('NOT BROADCAST. Next: each operator signs with `npm run sign`.');
  console.error('');
  process.stdout.write(`${built.unsignedTxHex}\n`);
}

if (isEntrypoint(import.meta.url)) {
  runBuildCli(process.argv.slice(2));
}
