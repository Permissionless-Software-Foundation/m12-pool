# Human-operator join guide — M12 pin-network pool

**Audience:** a human operator joining the M12 pin-network pool on their own machine (first human-operated node; Gen-4 onboarding). You already run `ipfs-file-pin-service` (or are about to). This is the full path from "machine on the internet" to "payout received and verified on-chain": serve pinned bytes, announce into the helia-coord mesh, get scored on four dimensions, sign attestations, receive a settlement payout (off-chain scoring, on-chain 2-of-3 settlement).

**Status (2026-12-19):** the pool is a **2-operator loop today** (op1 + op2). The third slot (op3, the human slot) is **Gen-4**; settlement tooling is still 2-operator. Spots gated on Gen-4 carry `<!-- VERIFY -->` comments. **Secrets rule:** never commit, print or paste a mnemonic, WIF or `.wallets/*.json` — placeholders below are `<your-wallet-name>`, `<your-cashaddr>`, `<your-peer-id>`.

---

## 1. Prerequisites

### 1.1 Machine and service

Always-on Ubuntu/Debian box. Node.js **^20.16.0** / npm **^10.8.1**; Docker **^24.0.7** + Compose **^1.27.4** for the production layout (`ipfs-file-pin-service/dev-docs/OPERATOR-PLAYBOOK.md` §1.1, §1.4). Pin-service repo `/home/sam/work/repos/ipfs-file-pin-service`; its Docker stack exposes `5031` REST, `4001` TCP, `4003` WS, `4005` WebRTC. The PSP1 pool-registry tier is **not** required to be measured (§2.3).

### 1.2 The wallet CLI

`psf-bch-wallet` — `/home/sam/work/repos/psf-bch-wallet`; reference `/home/sam/work/sam/sam-backup/skills/psf-bch-wallet/SKILL.md`.

```bash
cd /home/sam/work/repos/psf-bch-wallet
node psf-bch-wallet.js wallet-create -n <your-wallet-name> -d "<payout wallet>"
node psf-bch-wallet.js wallet-addrs  -n <your-wallet-name>    # -> <your-cashaddr>
node psf-bch-wallet.js wallet-balance -n <your-wallet-name>   # baseline before settlement
```

Wallets are `<repo>/.wallets/<name>.json` (gitignored, holds the mnemonic). `wallet-create` is offline; `wallet-balance`/`send-*` use `https://free-bch.fullstack.cash` (`WALLET_URL`, `INTERFACE=consumer-api`; if down switch `INTERFACE=rest-api` — SKILL.md). `npm run sign` reads the same file (`<repo-parent>/.wallets/<name>.json`, `src/loop/sign.ts`).

### 1.3 BCH for fees

You don't fund the pool; you need spending money for the operations you run:

| Item | Magnitude | Source |
| --- | --- | --- |
| Settlement miner fee | **1,000 sats** default budget | `src/loop/aggregate.ts` `DEFAULT_FEE_BUDGET = 1_000n` (`--fee <sats>` overrides); acceptance round `fee=1000` (`README.md`) |
| A 6-canary epoch of pin-claims | **~21,623 sats** actual | Gen-3 commit `fbb0ebe`: 6/6 claimed, 21,623 sats spent ("matches gen2 cost exactly") |
| Per-canary estimate | `max(ceil(sizeBytes*satsPerMb/1e6), 4000)` + 2,000 PSF donation + 1,500 fee | PS010 §3.2/§3.3 amended floor: flat 4,000-sat minimum payment; `satsPerMb` is the active epoch's rate (5084 was the Gen-2/Gen-3 era rate; the current epoch rate is 5700 since Gen-7 repricing); `/home/sam/work/sam/sam-backup/scripts/m12-t3/run-canaries.mjs` header + `main()`; sizes 64–256 KB (`src/loop/canary.ts`) |
| Dust floor per payout leg | 546 sats | `src/loop/aggregate.ts` `DEFAULT_DUST = 546n` |
| Pool value per epoch | 50,000 sats (Gen-0/Gen-3) | `DEFAULT_POOL_VALUE = 50_000n`; `scripts-ops/build-gen3-982587.mjs` (`valueSatoshis: 50000n`) |

Safe budget if you execute the canaries: ~25,000 sats; otherwise you share only the settlement fee.

### 1.4 Keys in place

- **Payout address:** `PAYOUT_ADDRESS=<your-cashaddr>` (mainnet only — the service refuses `bchtest:`/`bchreg:`). Unset, it falls back to the PSF pinning address compiled into `config/env/common.js` — someone else's payout (`OPERATOR-PLAYBOOK.md` §1.3).
- **Settlement signing key:** the deployed 2-of-3 contract embeds op1/op2/op3 pubkeys; op3 exists as a standby key (`docs/gen0-params.json`, `src/loop/config.ts` `REAL_PUBKEYS.op3`). `npm run sign -- --key op3` refuses unless your wallet derives that embedded pubkey (`src/loop/sign.ts` `signSettlementForRole`). <!-- VERIFY --> confirm which wallet/key is the human op3 slot at Gen-4 — don't generate a throwaway key.
- **Attestation signing:** same operator wallet, `msg-sign` (§4.2).

### 1.5 Network reachability

- **Inbound:** `5031` REST, `4001` TCP, `4003` WS, `4005` WebRTC (`OPERATOR-PLAYBOOK.md` §1.4); T1 probes hit `http://<host>:5031` (§3.4).
- **Outbound:** helia-coord default bootstrap peers (`helia-coord/lib/create-helia-node.js`), overridable with `BOOTSTRAP_SERVERS` (comma-delimited, legacy alias `STARTUP_PEERS`):
  ```
  /ip4/78.46.129.7/tcp/4001/p2p/12D3KooWEBzgK8a5TpMfLotuj7jJnEK41gbD9LZK6qCpxNrX43E9
  /ip4/5.78.70.29/tcp/4001/p2p/12D3KooWSREJ6x2DJSYrA1xRD2Qs6D4DHncsHmNnTHuMKHnqpG2i
  /ip4/143.198.134.59/tcp/4101/p2p/12D3KooWHogx3RcyNiSuY6SzS8GxzTAqtDCYzy17yQ1StWaLvX9j
  ```
- **Behind NAT:** `ANNOUNCE_MULTIADDRS` (§2.2) and `CONNECT_PREF=direct` if the host has a real public ip4/ip6 (default `cr` = circuit relay; `helia-coord/lib/use-cases/schema.js`).
- **Peer-ID stability:** `ipfsId` comes from the key persisted in the helia datastore (`loadOrCreateSelfKey`, `helia-coord/lib/create-helia-node.js`, under `this.ipfsDir`, default `./.ipfsdata/ipfs`). **Never delete `.ipfsdata` — T0 uptime is filtered by your peer ID** (§6).

---

## 2. Joining the mesh

The mesh is the PSF helia-coord pubsub network: nodes announce about every 2 minutes and peers (including scoring collectors) log `announcement recieved from <peerId>`. "In the mesh" = your announcements reach the collector and peers can dial you for bitswap/RPC.

### 2.1 Node config (pin-service)

Edit `production/docker/start-production.sh` (bind-mounted) or your process env, then `docker compose up -d --force-recreate file-service`:

| Variable | Purpose | Notes |
| --- | --- | --- |
| `BOOTSTRAP_SERVERS` | Replace helia-coord's bootstrap list | Optional; unset = defaults in §1.5 |
| `ANNOUNCE_MULTIADDRS` | Extra multiaddrs appended to your announcement | NAT/firewall/proxy only — read §2.2 first |
| `CONNECT_PREF` | `cr` (default) or `direct` | `direct` when host has a real public address |
| `WEB2_API` | Public REST URL announced to IPFS peers | e.g. `http://<host>:5031/ipfs` |
| `PAYOUT_ADDRESS` | Mainnet payout address | §1.4 |

After repeated restarts use `docker compose down` then `up -d`, not `restart` (`OPERATOR-PLAYBOOK.md` §6.2).

### 2.2 The `ANNOUNCE_MULTIADDRS` gotcha

Read directly by helia-coord (>= 2.1.0), not by this app's config (`config/env/common.js` comment; echoed at startup as `Announce multiaddrs:` in `src/adapters/ipfs/ipfs.js`). Entries without `/p2p/<id>` get your peer ID appended. **Known upstream defect (2026-12-14, open):** on helia-coord **2.3.0**, setting `ANNOUNCE_MULTIADDRS` — bare and `/p2p/`-suffixed, 2/2 boots — **muted all announcements from the box stager** (0 received by peers); unsetting restored the mesh in ~8 min. The pin-service on the same 2.3.0 with the same env announces fine (service-specific, mechanism unknown). Rule: set it only if you must, confirm announcements are received (§2.4); if not, unset and re-test.

### 2.3 The pool-registry announcement script (and what it is not)

`announce-registry.mjs` publishes a **PSP1 pool-registry epoch** (on-chain `OP_RETURN` linking `poolAddress`, `satsPerMb`, `validFromHeight`, previous announcement txid). It is **not** how a node joins the helia mesh and **not** part of M12 pool settlement — you don't need it to be measured.

<!-- VERIFY --> the task cited `scripts-ops/announce-registry.mjs`; that path does not exist in this repo. The real file is `/home/sam/work/repos/psffpp-payments/scripts/announce-registry.mjs` (copy also in `ipfs-file-pin-service/node_modules/psffpp-payments/`; `OPERATOR-PLAYBOOK.md` §4.3). Dry run by default; nothing broadcasts without `--broadcast`:

```bash
cd /home/sam/work/repos/psffpp-payments
node scripts/announce-registry.mjs --config deployments/<stamp>.json \
  --sats-per-mb <int> --genesis                # dry run: prints fee/txid
POOL_REGISTRY_CONTROLLER_WIF=<wif> node scripts/announce-registry.mjs \
  --config deployments/<stamp>.json --sats-per-mb <int> --genesis --broadcast
```

WIF comes only from `POOL_REGISTRY_CONTROLLER_WIF` (never a flag, never logged). Enforced: mainnet-only P2SH32 pool address, `--genesis` xor `--prev-txid`, `--fee-rate` ≥ 1 sat/byte, controller auth on `vin[0]`.

### 2.4 Verify you are in the mesh

```bash
curl -s localhost:5031/ipfs/ | head -c 400                  # ipfsId + multiAddrs
curl -s -X POST localhost:5031/ipfs/peers \
  -H 'Content-Type: application/json' -d '{}'               # peers visible
docker compose logs file-service | grep -A2 connectedPeers  # must NOT be []
```

Success: a stable `12D3KooW…` `ipfsId`, peer discovery lines (`New peer found` / `Successfully connected to peer node …`) within ~1–2 min, and — seen from the collector — announcements every ~2 min. `connectedPeers: []` while still announcing is the restart-wedge: `docker compose down && up -d` (`OPERATOR-PLAYBOOK.md` §6.2).

### 2.5 Explicit-dial gotcha (fresh mesh clients and collectors)

An ephemeral helia node's implicit peerStore lookup **hangs forever when empty**. The fix, proven 2026-12-18 (`measure-cb09.mjs` header + inline comment):

> "Explicit-dial fix (2026-12-18 hang): implicit peerStore lookup hangs forever when empty; dial every announced multiaddr of the rated peer first — successful dials populate the peerStore for later bitswap."

Concretely, after `waitForPeer` and a 45s peerData settle, `measure-cb09.mjs` dials each address in `peerData[peer].data.ipfsMultiaddrs` (20s timeout) before `blockstore.get(cid, { providers: [targetPeerId] })`. A relay-only peer is dialed via `/ip4/143.198.134.59/tcp/4101/p2p/12D3KooWHogx3RcyNiSuY6SzS8GxzTAqtDCYzy17yQ1StWaLvX9j/p2p-circuit/p2p/<target>` (`t3-verify.mjs` `RELAY_MA` / `CB09_RELAYED_MA`). For you: measuring a relay-only peer needs that loop — `npm run measure` still assumes direct dial ("stale — direct-dial assumption"). Conversely, be dialable: announce a reachable direct multiaddr, or stay relay-reachable (`CONNECT_PREF=cr`).

---

## 3. Getting measured

### 3.1 The 4-dimension composite

Schema `docs/loop/attestation-schema.json` (`m12/pool-weekly-attestation/2`); method + CLI `docs/loop/measure.md`; code `src/loop/scoring.ts`.

```
score = round_half_up(
      50 × retrievedCount / sampledCount      # T2/T3 pin integrity
    + 30 × uptimeHours   / epochHours         # T0 availability
    + 15 × successRate                        # T1 service probes
    +  5 × (matchesRetrieval ? 1 : 0)         # T1+T2 self-report consistency
  ), clamped to 0..100
```

| Dim | Wt | What the scorer does |
| --- | --- | --- |
| **T0** | 30 | `src/loop/receipts.ts` parses `<ISO ts> announcement recieved from <peerId>` (both spellings). Any gap > threshold inside the epoch window (edges included) is offline time; `uptimeHours = epochHours − offlineMinutes/60`. |
| **T1** | 15 | `probeRest(restUrl)`: `GET <restUrl>/` health + `GET <restUrl>/pin-status/<canaryCid>`. Network errors = failed probes; `successRate = probePassCount/probeCount`; also sets `selfReport.claimedPinned`. |
| **T2** | 50 | `fetchFromPeer(cid, peerId)`: ephemeral helia node, **no routing, no bootstrap**, tcp only, dials the target, `blockstore.get(cid, { providers: [targetPeerId] })`; bytes must hash to the CID locally (`src/loop/cid.ts`). Honest negatives → `retrieved: false`. |
| **T3** | — | `hasBlock` + `hasBlockProofValid` (fresh-nonce `file-pin/hasBlock` RPC, proof `sha256(nonce ‖ concat(blocks))` vs cached bytes). `null` in `npm run measure`; `measure-cb09.mjs` injects it live. Until then **T2 carries the whole 50** (spec §3 fallback). |
| **self** | 5 | `matchesRetrieval` — pin-status claim and retrieval agree. |

### 3.2 T0 receipts collector (`t3-verify.mjs listen`)

`/home/sam/work/sam/sam-backup/scripts/m12-t3/t3-verify.mjs`:

```bash
cd /home/sam/work/sam/sam-backup/scripts/m12-t3
node t3-verify.mjs listen    # standing receipts collector (T0)
```

From the source: boots `CreateHeliaNode` (`isCircuitRelay: false`) on `M12_TCP_PORT` (4011) / `M12_WS_PORT` (4013) with a **throwaway wallet** (`bip39.generateMnemonic(128)`, no funds), wipes its own `.ipfsdata-listen` each boot (collector identity changes — only *your* peer ID is filtered), and appends only announcement lines to `mesh-sam.log`. Never share a data dir between listener and verify runs (it wedged a collector on 12-16). It must run for the whole epoch — its boot gaps are the artifacts the 60-min convention absorbs.

### 3.3 The `offlineGapMinutes` convention (10 default, **60 in practice**)

`src/loop/receipts.ts` default is `OFFLINE_GAP_MINUTES = 10` (spec: "gap > 10 min = offline"). Every M12 measured run instead passes `--gap-minutes 60` (`measure-cb09.mjs` usage + `--gap-minutes`; the Gen-2 attestation `draftNote` discloses "offlineGapMinutes=60 so scorer-side artifacts … do not penalize the scored node"). Expect **60** for your epoch: a gap ≤ 60 min is forgiven entirely; a gap > 60 min counts **in full** (§6). `t0-slice.mjs` is the pure offline log slicer (`node t0-slice.mjs --log <path> --from <ISO8601> --to <ISO8601> [--epoch-hours <n>] [--out <path>]`, schema `m12/t0-slice/1`, 2-min heartbeat — see `t0-slice-gen2.json`).

### 3.4 Running the measurement

Preferred (mesh client + T3 + explicit-dial; run from `m12-pool` so `tsx`/deps resolve — `measure-cb09.mjs` header):

```bash
cd /home/sam/work/repos/m12-pool
M12_TCP_PORT=4031 M12_WS_PORT=4033 npx tsx \
  /home/sam/work/sam/sam-backup/scripts/m12-t3/measure-cb09.mjs \
  --target <your-cashaddr> --rpc <your-peer-id> \
  --manifest docs/loop/canary-manifest-<epoch>.json \
  --receipts-log /home/sam/work/sam/sam-backup/scripts/m12-t3/mesh-sam.log \
  --epoch-hours <h> --gap-minutes 60 \
  --out /home/sam/work/sam/sam-backup/scripts/m12-t3/measure-<node>-<epoch>.json
```

Repo CLI (same math, no wrapper; **no** `--gap-minutes` flag, T3 stays `null`):

```bash
npm run measure -- --target <your-cashaddr> --rpc <your-peer-id> \
  --manifest docs/loop/canary-manifest.json --receipts-log ~/logs/mesh.log \
  --rest-url http://<your-node>:5031/ipfs --epoch-hours <h> \
  --out out/loop/measure-<node>.json
```

T2's live path in this repo needs the optional helia set (`measure.md`): `npm install --no-save helia libp2p @libp2p/tcp @chainsafe/libp2p-noise @chainsafe/libp2p-yamux @libp2p/identify multiformats`. Output is `{ target, metrics, composite }`; `metrics` + the integer `score` go into the attestation (§4). `npm run measure` soft-warns if `score` drifts > 2 points from its own metrics composite.

### 3.5 What you see when your score moves your payout

Score is the only input to the split (`metrics` is the signed source of truth; `npm run aggregate` consumes `score` only). After the legs are signed (README):

```bash
npm run aggregate     # scores -> payout plan JSON
npm run build         # plan -> out/loop/unsigned-tx.hex + out/loop/plan.json
npm run sign -- --wallet <your-wallet-name> --tx <hex> --key op3
npm run combine -- --tx-file out/loop/unsigned-tx.hex --sig1 <hex> --sig2 <hex>
npm run combine -- --tx-file out/loop/unsigned-tx.hex --sig1 <hex> --sig2 <hex> --broadcast
npm run verify -- --txid <txid>
```

Observable chain: your metrics → your score in the other operators' legs → the aggregate plan's per-operator sats → the settlement tx's outputs (§5). `--broadcast` is the only command that POSTs to `https://bch.fullstack.cash/v6/full-node/rawtransactions/sendRawTransaction`, only after the CLTV window opens (locktime `windowStart + window`).

---

## 4. Attestation participation

### 4.1 Formats and op-ID mapping

1. **Aggregate legs file** — `docs/loop/attestations-gen2-983019.TEMPLATE.json` (schema `m12/attestations-file/1`): `epoch` (unlock height), `idMap` of op-id → embedded compressed pubkey, and legs `{ from, to, score, metrics, ts, sig }` using **op-ids**:
   ```json
   { "schema": "m12/attestations-file/1", "epoch": 983019,
     "idMap": { "op1": "<pubkey-hex>", "op2": "<pubkey-hex>" },
     "attestations": [
       { "from": "op1", "to": "op2", "score": null, "metrics": { }, "ts": null, "sig": null },
       { "from": "op2", "to": "op1", "score": null, "metrics": { }, "ts": null, "sig": null } ] }
   ```
   **op-id format:** short role ids (`op1`/`op2`, `op3` for the human slot) resolved through `idMap` to a compressed pubkey hex — never a cash address or wallet name. Template rule: fill BOTH legs from the official measure runs and leave `ts`/`sig` **empty** ("poison-pill rule: never pre-fill ts/sig").
2. **Signed leg**, schema v2 (`docs/loop/attestation-schema.json`): `from`/`to` are the **pubkey hex** from `idMap`; `score` the integer composite; `metrics` the four dimensions; `ts` ISO-8601; `sig` a msg-signature over the canonical JSON of every field except `sig`.

### 4.2 The exchange (Matrix room)

Two operators exchange one signed leg each in a Matrix room (Gen-2 completed 12-18, leg1 15:41:53Z / leg2 18:14:53Z — `docs/loop/attestations-gen2-983019.json` `status`). Your steps:

1. Measure the counterparty node (§3.4) → `<measure>.json`.
2. Build your leg — compact JSON, **`ts` before `metrics`**, no trailing newline (`/home/sam/work/sam/sam-backup/scripts/m12-t3/build-gen2-legs.mjs` writes the canonical message and a draft with `sig: null`).
3. Sign with a fresh `ts` (one `msg-sign` run — never reuse `ts`/`sig`), paste the signature into `sig`, post the leg in the room:
   ```bash
   cd /home/sam/work/repos/psf-bch-wallet
   node psf-bch-wallet.js msg-sign -n <your-wallet-name> \
     -m "$(cat /path/to/your-leg-canonical-message.txt)"
   ```
4. Verify the counterparty's leg against the address derived from their embedded pubkey (`idMap[opX]`), same canonical message:
   ```bash
   node psf-bch-wallet.js msg-verify -a <counterparty-address> \
     -m "$(cat /path/to/their-leg-canonical-message.txt)" -s <their-sig>
   ```
   Gen-2 had both legs msg-verified on both sides plus a clean-room ECDSA recovery (`docs/loop/attestations-accel-981999.json` note). A leg that does not verify is a review finding — don't aggregate it.
5. `npm run aggregate` only when every required leg is present, signed and verified; missing submitters and self-scores are excluded deterministically (`src/loop/aggregate.ts`).

### 4.3 Two or three operators (Gen-4 human slot)

3-operator settlement is supported: `src/loop/aggregate.ts` accepts legs files declaring either `operators: ['op1','op2']` (the default, Gen-0..3) or `operators: ['op1','op2','op3']` (Gen-4), rejects duplicate/unknown op-ids, and splits `poolValue - feeBudget` three-way with largest-remainder rounding across the three score weights (dust floor 546 sats, default fee budget 1,000 sats, treasury remainder rules unchanged; exact fractional ties break by declaration order op1 → op2 → op3). A complete 3-operator round needs one leg for every ordered pair (6 legs); the shape is in `docs/loop/attestations-gen4-3op.TEMPLATE.json` (op3 entry uses the same canonical `ts`-before-`metrics` JSON as op1/op2). `npm run build` emits three operator P2PKH outputs from the plan (sam/op1, devops/op2, op3) plus treasury when nonzero, and op3 signs through the existing `npm run sign -- --key op3` path — the deployed 2-of-3 contract and its pubkey set are unchanged, so any two of the three keys can settle. 2-operator plan/build output stays byte-identical. Epoch length for Gen-4 remains an open A/B: 2-day 288 blocks (`scripts-ops/build-gen3-982587.mjs`) vs weekly 1008 blocks (`docs/gen1-weekly.json`).

---

## 5. Receiving payouts

### 5.1 Your wallet

```bash
cd /home/sam/work/repos/psf-bch-wallet
node psf-bch-wallet.js wallet-create -n <your-wallet-name> -d "<payout wallet>"
node psf-bch-wallet.js wallet-addrs  -n <your-wallet-name>     # -> <your-cashaddr>
node psf-bch-wallet.js wallet-balance -n <your-wallet-name>    # baseline
```

Keep `.wallets/<your-wallet-name>.json` out of transcripts, Matrix messages and commits — it is the mnemonic.

### 5.2 Two inbound flows

1. **Canary pin-claim payments** (small, per canary, per epoch). A 64–256 KB canary is staged on the public stager and claimed *against your pin-service*; the claim's payment pays the node's `PAYOUT_ADDRESS`. Routing lives in the manifest's `eligibility` map — `docs/loop/canary-manifest-gen3-982587.json`:
   ```json
   { "name": "canary-gen3-982587-04.bin", "sizeBytes": 163840,
     "cid": "…", "eligibility": { "sam": true } }
   ```
   Its `note` states the split: canaries 1–3 route via the public consumer gateway (selection frozen to one node), 4–6 LAN-direct to the other; "each leg's score rests on claims paid to the node it rates". The executor `/home/sam/work/sam/sam-backup/scripts/m12-t3/run-canaries.mjs` writes per-canary receipts (`canary-receipts-<epoch>.json`) with `paymentTxid`, `pinClaimTxid`, `routing.pinService`, `pinStatus` — `paymentTxid` pays the node's payout wallet. **Fee-flow caveat (on-chain verified in Gen-2):** claim *fees* (claim TX fee + the 2,000-sat PSF donation) settle to the gateway wallet on both routes; the composite has **no payment term**, so that does not change your score.
2. **The pool settlement payout.** Pool UTXO (50,000 sats in Gen-0/Gen-3) minus the **1,000-sat fee budget** is split by score weight with largest-remainder rounding (`largestRemainderAllocation`, `src/loop/aggregate.ts`); ties break by declaration order (op1 first); unallocated + sub-dust treasury remainder go to treasury or the miner fee. Acceptance round (100/100): `24,500` each, `treasury=0`, `fee=1,000` (README). Outputs are P2PKH to operators' wallets and the treasury only; the contract enforces ≥2-of-3 signatures, the CLTV floor, and the 10,000-sat fee ceiling.

### 5.3 Verifying your payout on-chain

**A.** The pool's read-only verifier (decodes locally, derives output addresses, compares to `out/loop/plan.json`, never broadcasts — `src/loop/verify.ts`):

```bash
cd /home/sam/work/repos/m12-pool
npm run verify -- --txid <settlement-txid>
```

**B.** Balance delta: `wallet-balance -n <your-wallet-name>` again; delta vs your §5.1 baseline should equal your plan sats (the settlement fee comes off the pool value before the split, not out of your leg).

**C.** Tx history / autopsy via the same backend the wallet uses (public explorers bot-wall this IP — SKILL.md):

```bash
curl -s -X POST https://free-bch.fullstack.cash/bch/txHistory \
  -H 'Content-Type: application/json' \
  -d '{"address":"<your-cashaddr>","sortingOrder":"DESCENDING","limit":20}'
curl -s -X POST https://free-bch.fullstack.cash/bch/txData \
  -H 'Content-Type: application/json' \
  -d '{"txids":["<settlement-txid>","<payment-txid>"]}'
```

`txHistory` confirms the payout tx + block height; `txData` gives the full vin/vout (amounts, fee, the 2,000-sat PSF donation output).

<!-- VERIFY --> there is no `wallet-fullstack` CLI in `/home/sam/work/repos` (only `psf-bch-wallet`, `psf-slp-wallet`, `minimal-slp-wallet`, `ipfs-bch-wallet-consumer`). The "minimal-slp-wallet consumer route" is the `INTERFACE=consumer-api` path behind `psf-bch-wallet` (`WALLET_URL=https://free-bch.fullstack.cash`) plus the `POST /bch/txHistory` / `POST /bch/txData` routes above.

---

## 6. Flaky-node scenarios (T0 slice and payout split)

Grounded in `src/loop/receipts.ts` + `docs/loop/measure.md`: the window is `[now − epochHours, now]`; a gap between receipts longer than `offlineGapMinutes` counts **in full** (not gap-minus-threshold); window edges count; `uptimeHours = epochHours − offlineMinutes/60`. Convention (§3.3): `offlineGapMinutes = 60`. Illustrative epoch: **Gen-3 2-day — `epochHours = 48`**, pool 50,000 sats, fee budget 1,000 → **49,000 distributable**; both nodes otherwise perfect (T2 3/3 = 50, T1 1.0 = 15, self = 5 → 70 points before T0).

| Scenario | What T0 sees | Score | Payout split (49,000 sats, 2 ops) |
| --- | --- | --- | --- |
| **Clean 30-min outage** | one 30-min gap **< 60 min → forgiven**, `offlineMinutes = 0` | **100** | 100/100 → **24,500 / 24,500** |
| **Full-day outage** (24 h in the 48 h epoch) | one 24 h = 1,440-min gap **> 60 → counted in full**, `uptimeHours = 24` | 70 + 30×(24/48) = **85** | weights 100:85 → **26,486 / 22,514** (largest remainder to the 85 leg) |
| **Restart with gap ≤ 60 min** (same peer ID, announcements resume) | forgiven | 100 | unchanged |
| **Restart that wedges the peer layer** (`connectedPeers: []`, `OPERATOR-PLAYBOOK.md` §6.2) | node "looks alive" but announcements don't arrive → gap grows past 60 min | drops as the gap counts | shifts to the other operator |
| **Restart that wipes `.ipfsdata`** (new peer ID) | receipts under the old peer ID stop → whole epoch offline, `uptimeHours = 0` | 70 + 0 = **70** | weights 100:70 → **28,824 / 20,176** |

- **The 60-minute gap tolerance is your friend:** a short planned reboot costs nothing — if announcements resume within the hour and your peer ID is unchanged.
- **A long outage costs T0 linearly** (30 points × offline/epoch): one day down is ~15 points in a 2-day epoch, ~4.3 points in a weekly 168 h epoch — the Gen-4 A/B epoch length changes how forgiving an outage is.
- **Never wipe `.ipfsdata`**, and watch for the restart-wedge: identity and peer-layer health are what T0 measures.
- T0 only moves your payout **through the other operators' attestations of your score** — pair a fixed outage with a heads-up in the Matrix room before legs are signed.

**Grounding files:** `docs/loop/{measure.md,attestation-schema.json,attestations-gen2-983019*.json,canary-manifest-gen3-982587.json}`, `src/loop/{scoring,receipts,probe,measure,aggregate,sign,verify,canary}.ts`, `docs/gen1-weekly.json`, `scripts-ops/build-gen3-982587.mjs`, `/home/sam/work/repos/ipfs-file-pin-service/dev-docs/OPERATOR-PLAYBOOK.md`, `/home/sam/work/repos/helia-coord/lib/{create-helia-node.js,use-cases/schema.js}`, `/home/sam/work/repos/psffpp-payments/scripts/announce-registry.mjs`, `/home/sam/work/repos/psf-bch-wallet/psf-bch-wallet.js`, `/home/sam/work/sam/sam-backup/scripts/m12-t3/{t3-verify,t0-slice,measure-cb09,run-canaries,build-gen2-legs}.mjs`, `/home/sam/work/sam/sam-backup/skills/psf-bch-wallet/SKILL.md`.
