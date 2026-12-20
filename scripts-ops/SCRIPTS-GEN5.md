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

## Registry tier (PSP1)

The pin-service (`ipfs-file-pin-service`, pool-registry adapter) can mirror
**PSP1** pool-registry announcements from a controller address into its DB and
validate BCH pin claims against `registryEpoch.poolAddress` at the claim's
confirmed block height. The announcement is an `OP_RETURN` in `vout[0]` of a
controller-funded transaction; the registry codec is the shared
`psffpp-payments` PSP1 codec (PS010 §4.1).

### Wire layout (PS010 §4.1, byte order matters)

`vout[0]` scriptPubKey:

```text
OP_RETURN
OP_PUSHDATA 50535031              # "PSP1"
OP_PUSHDATA 01                    # version = 1 (1 byte)
OP_PUSHDATA <poolCashAddrUtf8>    # lowercase cashaddr WITH bitcoincash: prefix (P2SH32)
OP_PUSHDATA <validFromHeightLE8>  # uint64 little-endian, always 8 bytes
OP_PUSHDATA <satsPerMbLE8>        # uint64 little-endian, always 8 bytes
OP_PUSHDATA <prevRegistryTxidBin32> # 32 raw bytes, Bitcoin internal order (reversed vs display txid)
```

Detection prefix: `6a0450535031`. Genesis uses 32 zero bytes (`--prev-txid
ZERO`). Never hand-roll the script: `encodeAnnouncement()` /
`decodeAnnouncement()` live in `src/loop/psp1.ts` (a frozen-vector-pinned port
of the `psffpp-payments` codec, which pin-service imports).

### 1. Publish an announcement

```bash
# Genesis / first epoch (dry run: writes out/psp1/{unsigned-tx.hex,plan.json,signed-tx.hex}, broadcasts NOTHING)
tsx scripts-ops/publish-psp1.mjs \
    --controller-wallet m12-treasury \
    --pool-address bitcoincash:p... \
    --sats-per-mb 2000 \
    --valid-from 982950 \
    --prev-txid ZERO \
    [--fee 600] [--out out/psp1]

# Read-only dry run that NEVER opens a wallet file (offline plan from cached UTXOs)
tsx scripts-ops/publish-psp1.mjs \
    --controller-address bitcoincash:q... \
    --pool-address bitcoincash:p... --sats-per-mb 2000 --valid-from 982950 \
    --prev-txid ZERO --utxos <cached-fulcrum.json> --plan-only

# Broadcast only with the explicit flag
tsx scripts-ops/publish-psp1.mjs ... --prev-txid ZERO --broadcast
```

- Inputs: `--controller-wallet <name>` (wallet JSON in `/home/sam/work/repos/.wallets`
  by default, read-only), `--pool-address <bitcoincash:p... P2SH32>`,
  `--sats-per-mb <int>`, `--valid-from <block height>`,
  `--prev-txid <previous txid|ZERO>` (or `--genesis`), optional `--fee`
  (sats, default `600`), `--prev-valid-from <height>`, `--wallet-dir`,
  `--utxos <file>`, `--api <fulcrum base>`, `--out <dir>`.
- Builds `vout[0] = OP_RETURN PSP1 (0 sats)` and `vout[1] = P2PKH change` back
  to the controller (change is omitted if it would be sub-dust; sub-dust
  remainder is absorbed into the fee). UTXOs are selected largest-first and the
  tx is signed P2PKH (ECDSA, sighash `0x41`) and evaluated with the offline BCH
  2026 VM before anything is written/broadcast.
- **Dry run by default**: never broadcasts and never prints private keys.
  `--plan-only` builds `unsigned-tx.hex` + `plan.json` without opening a wallet
  (requires `--controller-address`); the wallet is only opened for the final
  sign step.
- **Chain link (mirrors adapter rules):** the first announcement must pass
  `--prev-txid ZERO` (32 zero bytes). Every later epoch must pass
  `--prev-txid <previous announcement txid>` and (recommended)
  `--prev-valid-from <previous validFromHeight>` so the publisher also enforces
  the adapter's strictly-monotonic `validFromHeight` rule. The adapter rejects
  forks/gaps: a child's `prevRegistryTxid` must equal the accepted tip txid.
- `validFromHeight` must be `>=` the announcement tx's own confirmation block
  height (the adapter rejects backdated epochs); pass `--announcement-height`
  to pre-check a known height.

### 2. Verify the announcement (read-only)

```bash
tsx scripts-ops/verify-psp1.mjs <txid> \
    --controller <POOL_REGISTRY_CONTROLLER address> \
    [--api https://bch.fullstack.cash/v6/full-node] [--json]
```

Fetches the tx via `GET <api>/rawtransactions/getRawTransaction/<txid>` (same
full-node route used by `src/loop/verify.ts`), decodes `vout[0]` with
`decodeAnnouncement`, and prints the epoch fields (`poolCashAddr`, `satsPerMb`,
`validFromHeight`, `prevRegistryTxid`) plus link status (`genesis` vs
`chained -> <prev txid>`). It also fetches the parent tx of the first input and
asserts its prevout locking script is the controller's P2PKH script when
`--controller` is passed (PS010 §4.2 interim auth). Never signs or broadcasts;
exits non-zero on a malformed record, a non-PSP1 `vout[0]`, a backdated
`validFromHeight`, or a controller mismatch.

### 3. Pin-service environment

Set on the pin-service (`ipfs-file-pin-service`):

```bash
POOL_REGISTRY_CONTROLLER=<controller P2PKH bitcoincash:q...>  # mainnet-only; first input's prevout script must match it
ACCEPT_BCH_POOL_PAYMENT=true                                  # or unset (defaults to true)
# Optional tuning:
# POOL_REGISTRY_SYNC_MS=300000               # refresh interval for controller history (default 5 min)
# POOL_REGISTRY_MAX_STALENESS_MS=900000      # reject claims when last sync older (default 3 x sync)
# POOL_REGISTRY_HISTORY_FROM=0               # block-height floor when paging controller history
```

- `POOL_REGISTRY_CONTROLLER` enables the registry tier. It must be a mainnet
  (`bitcoincash:`) P2PKH address with a 20-byte hash; the pin-service refuses to
  start with the registry enabled if it is not. Keep the matching wallet in
  `/home/sam/work/repos/.wallets` for `publish-psp1.mjs` only; the pin-service
  only needs the **address**.
- `ACCEPT_BCH_POOL_PAYMENT` defaults to true when unset. Set it to `false` only
  if you want the service to keep syncing/serving the registry while still
  rejecting pool-tier BCH claims.
- **Do NOT set `POOL_REGISTRY_SEED_ADDRESS` / `POOL_REGISTRY_SEED_VALID_FROM` /
  `POOL_REGISTRY_SEED_SATS_PER_MB` when publishing via txs.** The seed is an
  all-or-nothing (all three or none) synthetic `registryTxid: "seed"` row
  inserted only when Mongo has no epochs, used as an ops placeholder so
  `GET /ipfs/payment-address` works before the first announcement is confirmed.
  It is deleted on any successful on-chain sync — even a sync with zero
  announcements — and claims then fail closed until an on-chain PSP1 epoch is
  accepted. Publishing real PSP1 transactions and the seed are alternatives,
  not complements: choose the on-chain tx flow (no seed vars) for production.

### 4. Recommended bootstrap order

1. **Publish the first PSP1** with `--prev-txid ZERO` (genesis) using
   `publish-psp1.mjs` dry run first, review `out/psp1/{plan.json,unsigned-tx.hex,
   signed-tx.hex}`, then re-run with `--broadcast`. Keep the printed txid.
2. **Verify it** with `verify-psp1.mjs <txid> --controller <controller address>`
   until every check passes (PSP1 decode, record rules, genesis link, first-input
   prevout == controller). Wait for confirmation: the adapter ignores
   unconfirmed announcements (`height 0`).
3. **Enable the pin-service registry envs** from §3 (`POOL_REGISTRY_CONTROLLER`,
   `ACCEPT_BCH_POOL_PAYMENT` unset or `true`, seed vars unset) and restart.
   The adapter syncs the controller address history on boot/timer and stores the
   epoch (it will fail closed while `POOL_REGISTRY_MAX_STALENESS_MS` has no
   successful sync, and a missing parent tx causes the announcement to be
   skipped).
4. **Confirm a claim validates as `paymentKind: bch-pool`**: submit a pin claim
   whose `paymentTxid` pays at least
   `requiredSats({ fileSizeBytes, satsPerMb: epoch.satsPerMb })` to
   `epoch.poolAddress` at a confirmed claim height `>= validFromHeight`; the
   pin-service should validate it via the pool registry path and report
   `paymentKind: bch-pool`.

To rotate the pool/rate later, repeat step 1 with
`--prev-txid <last accepted announcement txid> --prev-valid-from <last
validFromHeight>` and a strictly greater `validFromHeight`, then verify and
confirm as above.
