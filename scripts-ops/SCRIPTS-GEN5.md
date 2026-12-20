# Gen-5 direct-to-contract — gather settlement scripts

Gen-5 changes how the M12 pool is funded. Instead of one treasury-funded UTXO
per epoch's fresh contract instance, user pin fees are paid **directly to the
shared M12Pool contract address**. Fees therefore accumulate there as multiple
covenant UTXOs. At settlement time the aggregator gathers **all** pool UTXOs
into a single transaction:

```
sumIn  = value of EVERY pool UTXO (all tx.inputs, all unlocked by M12Pool)
sumOut = 80% of (sumIn - fee) to operators by score, 20% to treasury
fee    = sumIn - sumOut  (must clear 1 sat/B and stay <= feeCeiling 10,000)
```

The contract already enforces the gather rules (`src/contracts/M12Pool.cash`:
every input must be this exact pool, `sumIn`/`sumOut` are computed over all
inputs/outputs, fee `0 <= fee <= feeCeiling`). **No contract change was needed**
— only the settlement builder and aggregation split were extended.

## Flow

```
fund  ──►  fees accumulate  ──►  gather settle  ──►  80% ops / 20% treasury
```

### 1. Fund (bootstrap / treasury top-up)

```bash
tsx scripts-ops/gen5-address.mjs docs/loop/gen5-pool.TEMPLATE.json
#   -> scriptHash, poolAddress, windowOpenHeight (fill template / pass flags)

tsx scripts-ops/fund-gen5-pool.mjs m12-treasury <pool-address> <amount-sats> \
    --wallet-dir ../.wallets \
    --script-hash <scriptHash> \
    [--out out/gen5/fund.hex] [--broadcast]
```

- Plain **P2PKH -> P2SH** tx from the treasury key
  (`m12-treasury.json` in `/home/sam/work/repos/.wallets` by default, read-only)
  paying `<amount-sats>` to the Gen-5 M12Pool P2SH address; change goes back to
  the treasury P2PKH.
- Treasury UTXOs are fetched from the fulcrum endpoint
  `https://bch.fullstack.cash/v6/fulcrum/utxos/<cashaddr>`
  (`--utxos <file>` reads a cached response instead, for offline dry runs).
- Asserts the wallet hash160 is the documented treasury hash160
  `22c8565e056cccf3f859aeda15484d7b2604a5fa` (override with `--expect-hash160`).
- **Dry run by default**: builds + validates with the offline BCH 2026 VM and
  prints the raw hex. `--broadcast` is required to submit.

### 2. Fees accumulate

Each user pin fee is a plain payment to the same pool address, adding one more
covenant UTXO. There is no per-fee coordination; at settlement the builder
fetches the full list.

### 3. Gather settle (build -> sign every input -> combine)

```bash
# (a) build: fetch ALL pool UTXOs, aggregate 80/20, compose the gather tx
tsx scripts-ops/build-gen5-pool.mjs <plan.json|legs.json> out/gen5 \
    --params docs/loop/gen5-pool.TEMPLATE.json \
    --pool-address <pool-address> --script-hash <scriptHash> \
    [--operators op1,op2,op3] [--fee <sats>] [--treasury-share-bps 2000] \
    [--utxos <cached-fulcrum.json>]

# (b) each operator signs EVERY input (prints comma-separated sigs)
tsx scripts-ops/sign-gen5-pool.mjs out/gen5 <wallet-name> op1 \
    --params <params.json> --pool-address <pool-address> --script-hash <scriptHash>
tsx scripts-ops/sign-gen5-pool.mjs out/gen5 <wallet-name> op2 \
    --params <params.json> --pool-address <pool-address> --script-hash <scriptHash>

# (c) combine: verify both signature sets per input, evaluate VM, print final tx
tsx scripts-ops/combine-gen5-pool.mjs out/gen5 <sig1-list> <sig2-list> \
    --params <params.json> --pool-address <pool-address> --script-hash <scriptHash> \
    [--out out/gen5/final.hex] [--broadcast]
```

- `build-gen5-pool.mjs`:
  - (a) fetches ALL UTXOs at the pool address via fulcrum
    (`/v6/fulcrum/utxos/<cashaddr>`); rejects token-bearing entries.
  - (b) aggregates the epoch with `treasuryShareBps: 2000`
    (80% operators by score weights, 20% treasury, half-up treasury slice,
    largest-remainder operator split; ties op1 -> op2 -> op3).
  - (c) builds ONE settlement tx spending every pool UTXO; each input carries
    the same 2-of-3 unlock (`op1+op2`, `0x61` ALL|UTXOS|FORKID sighash).
  - (d) hard-asserts derived `scriptHash` + `poolAddress` (same ASSERTION
    FAILED pattern as `build-gen3-982587.mjs`) and optionally
    `--window-open-height`.
  - (e) re-reads the written `unsigned-tx.hex` and runs
    `validateSettlementTx` — PASS required. **Never broadcasts.**
- `sign-gen5-pool.mjs`: reads `unsigned-tx.hex` + `plan.json` (the plan's
  `settlement.inputs` carry every gathered UTXO outpoint + value), validates
  offline, signs **all inputs** for one role, prints one comma-separated line of
  65-byte `sig||0x61` signatures. Wallet read-only, no key printed, no broadcast.
- `combine-gen5-pool.mjs`: verifies each input's op1/op2 signatures against the
  embedded keys (per-input sighashes differ because `0x61` commits to the input
  index + all source outputs), evaluates the finished tx with the offline BCH
  2026 VM, prints the final hex. **Broadcast requires explicit `--broadcast`.**

### 4. Payout split (80/20)

- Distributable = `sumIn - feeBudget`.
- Treasury slice = `roundHalfUp(distributable * treasuryShareBps / 10000)`
  (`2000` bps = 20%, same half-up arithmetic as scoring).
- Operator pool = distributable - treasury slice, split by score weights with
  largest-remainder rounding; exact ties break in declaration order
  `op1 -> op2 -> op3`.
- Example: pool 50 000 sats, fee 1 000 -> distributable 49 000 ->
  operators 39 200 (by score weights) / treasury 9 800.
- Legacy Gen-1..4 rounds keep `treasuryShareBps: 0` (100% of distributable to
  operators, treasury only gets remainder/excluded-round funds), so their plan
  JSON and unsigned tx bytes are unchanged.

## Fee budget note (important for gathers)

Each gather input's signed unlocking script is ~516 bytes; the signed tx grows
by ~570-600 bytes per extra pool input (single-input settle ~633 bytes,
3-input ~1823 bytes, 5-input ~2907 bytes, 17-input just under the 10 000-sat
ceiling at 1 sat/B). Because the builder enforces the 1 sat/B relay minimum,
**`--fee` must be raised as the pool accumulates UTXOs** (roughly
`700 + 600 * N` sats). The contract's 10 000-sat `feeCeiling` caps a single
gather at ~16-17 inputs; consolidate earlier if the pool approaches that.

## Parameterisation

`docs/loop/gen5-pool.TEMPLATE.json` holds PUBLIC deploy params only
(`op1/op2/op3` pubkeys, treasury hash160, `windowStart`, `window`,
`feeCeiling`) plus expected `poolAddress`/`scriptHash`. Fill in the epoch's
window, derive the address with `gen5-address.mjs`, then pass the file via
`--params` to build/sign/combine. No keys, wallets, or signed real transactions
are ever committed or broadcast by these scripts unless `--broadcast` is passed
explicitly.
