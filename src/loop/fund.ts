/**
 * Gen-5 funding helper: a plain P2PKH -> P2SH transaction that pays pin fees
 * directly into the shared M12Pool contract address.
 *
 * In Gen-5 there is no per-epoch pool funding tx from treasury to a freshly
 * parameterised contract for every user fee: users pay the pool address
 * directly and the fees accumulate there as covenant UTXOs. This builder is
 * for the treasury top-up / bootstrap payment (and for moving a batch of fees
 * in one go):
 *
 *   treasury P2PKH UTXOs  ->  amount sats to the M12 pool P2SH address
 *                             (+ change back to the treasury P2PKH)
 *
 * Everything here is offline: the transaction is built and evaluated with the
 * BCH VM through cashscript's MockNetworkProvider (never a real network call).
 * Broadcasting is the caller's explicit opt-in.
 */

import { MockNetworkProvider, SighashType, SignatureTemplate, TransactionBuilder } from 'cashscript';
import { binToHex, decodeCashAddress, hash160, hexToBin, secp256k1 } from '@bitauth/libauth';
import { hash160ToP2pkhLock, p2pkhAddress, type LoopUtxo } from './config.js';

/** BCH standard relay fee floor used by the funding builder. */
export const DEFAULT_FUNDING_FEE_RATE = 1;

export interface PoolFundingOptions {
  /** Treasury P2PKH UTXOs available to spend (fetched from fulcrum). */
  treasuryUtxos: readonly LoopUtxo[];
  /** M12Pool P2SH cash address that receives the funding amount. */
  poolAddress: string;
  /** Satoshis to pay into the pool. */
  amountSatoshis: bigint;
  /** 32-byte treasury private key (never logged or returned). */
  privateKey: Uint8Array;
  /** Fee rate in sat/byte. Default 1 (BCH standard relay minimum). */
  feeRate?: number;
}

export interface PoolFundingResult {
  txHex: string;
  txid: string;
  feeSats: bigint;
  feeSatsPerByte: number;
  changeSats: bigint;
  amountSatoshis: bigint;
  inputsUsed: LoopUtxo[];
  /** Treasury P2PKH cash address the change/inputs belong to. */
  fundingAddress: string;
  poolAddress: string;
  /** True when the offline BCH VM accepted every input. */
  localVmValidated: boolean;
}

/**
 * Decode a P2SH pool cash address to its locking bytecode.
 *
 * Both forms are accepted and distinguished by the payload length:
 *  - P2SH20 (20-byte hash160): OP_HASH160 <20B> OP_EQUAL = a914<20B>87
 *  - P2SH32 (32-byte hash256): OP_HASH256 <32B> OP_EQUAL = aa20<32B>87
 * The Gen-5 pool is P2SH32; P2SH20 stays for the legacy Gen-0..4 pools.
 */
export function poolLockingBytecodeFromAddress(poolAddress: string): Uint8Array {
  const decoded = decodeCashAddress(poolAddress);
  if (typeof decoded === 'string') throw new Error(`invalid pool address: ${decoded}`);
  if (!String(decoded.type).startsWith('p2sh')) {
    throw new Error(`pool address must be P2SH, got type ${String(decoded.type)}`);
  }
  if (decoded.payload.length === 20) {
    return Uint8Array.from([0xa9, 0x14, ...decoded.payload, 0x87]);
  }
  if (decoded.payload.length === 32) {
    return Uint8Array.from([0xaa, 0x20, ...decoded.payload, 0x87]);
  }
  throw new Error(
    `pool P2SH address must carry a 20-byte (P2SH20) or 32-byte (P2SH32) hash, ` +
      `got ${decoded.payload.length}`,
  );
}

/** Derive the compressed public key + P2PKH target for a private key. */
export function treasuryFundingTarget(privateKey: Uint8Array): {
  publicKey: Uint8Array;
  hash160Hex: string;
  cashAddress: string;
  lockingBytecodeHex: string;
} {
  const publicKey = secp256k1.derivePublicKeyCompressed(privateKey);
  if (typeof publicKey === 'string') throw new Error('private key is invalid');
  const hash160Hex = binToHex(hash160(publicKey));
  return {
    publicKey,
    hash160Hex,
    cashAddress: p2pkhAddress(hash160Hex),
    lockingBytecodeHex: binToHex(hash160ToP2pkhLock(hash160Hex)),
  };
}

function sortFundingUtxos(utxos: readonly LoopUtxo[]): LoopUtxo[] {
  return [...utxos].sort((a, b) => {
    if (a.valueSatoshis !== b.valueSatoshis) return a.valueSatoshis > b.valueSatoshis ? -1 : 1;
    if (a.txid !== b.txid) return a.txid < b.txid ? -1 : 1;
    return a.vout - b.vout;
  });
}

/**
 * Build (and offline-validate) a P2PKH -> P2SH funding transaction.
 * Selects the fewest treasury UTXOs (largest first, deterministic) that cover
 * the amount plus the 1 sat/B fee, and returns the change to the treasury.
 */
export async function buildPoolFundingTx(
  options: PoolFundingOptions,
): Promise<PoolFundingResult> {
  const feeRate = options.feeRate ?? DEFAULT_FUNDING_FEE_RATE;
  if (!Number.isFinite(feeRate) || feeRate < 1) {
    throw new Error(`fee rate must be >= 1 sat/byte, got ${String(feeRate)}`);
  }
  if (options.amountSatoshis <= 0n) throw new Error('funding amount must be positive');
  if (options.treasuryUtxos.length === 0) {
    throw new Error('treasury has no UTXOs to fund the pool with');
  }
  const poolLock = poolLockingBytecodeFromAddress(options.poolAddress);
  const target = treasuryFundingTarget(options.privateKey);
  const candidates = sortFundingUtxos(options.treasuryUtxos);
  const template = new SignatureTemplate(options.privateKey, SighashType.SIGHASH_ALL);
  if (binToHex(template.publicKey) !== binToHex(target.publicKey)) {
    throw new Error('internal error: signing key does not match the treasury target');
  }

  let lastError: unknown;
  for (let count = 1; count <= candidates.length; count += 1) {
    const selected = candidates.slice(0, count);
    const provider = new MockNetworkProvider({
      updateUtxoSet: false,
      validateTransactions: true,
    });
    const spendable = selected.map((utxo) => {
      provider.addUtxo(target.lockingBytecodeHex, {
        txid: utxo.txid,
        vout: utxo.vout,
        satoshis: utxo.valueSatoshis,
      });
      return {
        txid: utxo.txid,
        vout: utxo.vout,
        satoshis: utxo.valueSatoshis,
        lockingBytecode: target.lockingBytecodeHex,
      };
    });

    try {
      const builder = new TransactionBuilder({ provider });
      builder.addInputs(spendable, template.unlockP2PKH());
      builder.addOutput({ to: poolLock, amount: options.amountSatoshis });
      builder.addBchChangeOutputIfNeeded({ to: treasuryLock(target.lockingBytecodeHex), feeRate });
      const txHex = builder.build();
      // Local VM validation through the mock provider (in-memory only).
      const txid = await provider.sendRawTransaction(txHex);
      const { feeSats, feeSatsPerByte } = builder.calculateTransactionFee();
      const totalIn = selected.reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n);
      const changeSats = totalIn - options.amountSatoshis - feeSats;
      return {
        txHex,
        txid,
        feeSats,
        feeSatsPerByte,
        changeSats,
        amountSatoshis: options.amountSatoshis,
        inputsUsed: selected,
        fundingAddress: target.cashAddress,
        poolAddress: options.poolAddress,
        localVmValidated: true,
      };
    } catch (error) {
      lastError = error;
    }
  }
  throw new Error(
    `could not build funding tx from ${candidates.length} treasury UTXO(s) ` +
      `(total ${candidates.reduce((sum, utxo) => sum + utxo.valueSatoshis, 0n)} sats) ` +
      `to pay ${options.amountSatoshis} sats at ${feeRate} sat/B: ` +
      (lastError instanceof Error ? lastError.message : String(lastError)),
  );
}

function treasuryLock(lockingBytecodeHex: string): Uint8Array {
  return hexToBin(lockingBytecodeHex);
}
