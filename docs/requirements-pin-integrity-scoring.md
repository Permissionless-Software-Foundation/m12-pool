# Pin-Integrity Scoring — Requirements (v0 draft for collaboration)

**Status:** DRAFT — Chris greenlit the direction 2026-12-15 (turn 8297b788): hasBlock RPC in
scope ("no worries about a pin-service PR + deploy"), random sampling approved, doc-driven
evolution. Comment/evolve via PR review.
**Context:** M12 weekly settle loop (Gen-1: windowStart 981475, window 1008, opens 982483,
fee ceiling 10,000). Scoring today = gut-feel 0–100 integers. This doc specifies measurable,
auditable criteria so scores reflect "does each node really pin the file?"

## 1. Goal

Each operator scores the other operator's pin-service node with a **deterministic composite of
measured facts**, not opinion. The settle split (largest-remainder over score sums, unchanged
aggregation code) then reflects real service quality. All scoring is **off-chain** — the pool
contract, window, and fee ceiling are untouched.

## 2. Score definition (0–100 integer)

| Component | Weight | Measured by | Tier |
|---|---|---|---|
| **Pin integrity** — file bytes physically served by the node | **50** | Provider-restricted bitswap fetch + hasBlock possession proof | T2/T3 |
| **Availability** — node reachable in the mesh | **30** | Mesh announcement-cycle receipts (uptime fraction) | T0 |
| **Service success** — REST/probe-suite pass rate | **15** | Fixed probe suite (health, quote, status) | T1 |
| **Self-report consistency** — getPinStatus says pinned AND bytes actually serve | **5** | RPC self-report vs T2 result | T1+T2 |

Components are computed from raw counts; the composite is their sum. Raw counts AND the
composite travel in the signed attestation, so every score is checkable after the fact.

## 3. Measurement tiers

### T0 — Availability (mesh receipts, no network cost)
Node uptime fraction = announced-hours / epoch-hours, from the scorer's own mesh logs
(announcement receipts every ~2 min; continuous gap > 10 min = offline interval). Both
operators run the same `npm run measure` CLI over their own logs — identical methodology,
different vantage points. Cheap, always-on, feeds the 30-point component.

### T1 — Self-report + service probes (RPC-over-pubsub, peer-addressed)
- `getPinStatus` addressed to the node's private RPC channel = the node's own claim.
- Fixed probe suite against the node's public REST (health, quote/status loop).
- Consistency component: self-report says `dataPinned: true` **and** T2 retrieval succeeds
  ⇒ full 5 points; mismatch (claims pinned but bytes don't serve, or vice versa) ⇒ 0.

### T2 — Physical retrieval (the decisive tier — zero-deploy)
**Provider-restricted bitswap fetch**, verified present in stock helia (no node changes):
`helia.blockstore.get(cid, { providers: [targetPeerId] })` seeds the bitswap session's
provider set with exactly that peer; every block returned is CID-hash-validated in-flight.
The probe node is ephemeral per probe (fresh identity, **no DHT routing, no bootstrap peers**)
and dials only the target — so if the target doesn't serve the bytes, routing finds nothing
else and the fetch fails. An honest negative is a clean failure, not a network ambiguity.
- Direct dial for public nodes (cb09); circuit-relay via the public consumer for firewalled
  nodes (box cb01).

### T3 — hasBlock possession proof (needs pin-service PR + deploy — greenlit)
New RPC case `hasBlock` in the file-pin JSON-RPC router (alongside getFileMetadata,
getPins, pinClaim, getPaymentAddress, getPinStatus, getPinByPayment, getPinByClaim):

```
{"jsonrpc":"2.0","id":"<id>","method":"file-pin",
 "params":{"endpoint":"hasBlock","cid":"<cid>","nonce":"<hex32>"}}
→ {"success":true,"has":true,"blockCount":N,
   "proof":"sha256hex(nonce || block_1 || … || block_N)"}
```

- **Nonce challenge-response**: scorer supplies a fresh nonce per probe; the node hashes its
  stored block bytes with it. Proof is only verifiable by someone who knows the plaintext —
  and the scorer does: canary contents are known/cached locally (see §4). So possession is
  proven **cryptographically without transferring the file** (no bytes over the wire beyond
  the hash). Fresh nonce each time defeats replay/proof-copying.
- Fallback tier: if `hasBlock` is unavailable (pre-deploy window), T2 fetch alone carries the
  pin-integrity weight. T3 saves bandwidth and adds cryptographic rigor once deployed.
- Future generalization: same RPC pattern can later serve arbitrary-CID possession checks
  where the scorer holds (or can fetch once from any provider) the content.

## 4. Canary manifest (control + anti-gaming)

On this network everything is public — CIDs are embedded on-chain in claim OP_RETURNs, the
pin inventory is queryable via the `getPins` RPC, and all content is publicly retrievable via
bitswap. There is no user/private distinction to protect. Canaries exist for three purely
practical reasons:

1. **Proof verification requires known plaintext.** The `hasBlock` proof
   (`sha256(nonce || concat(blocks))`, §3 T3) can only be verified by a scorer that holds the
   exact block bytes. Canary contents are scorer-owned and cached locally, so verification is
   immediate and offline.
2. **Stability — no false negatives from third-party churn.** A user file can be unpinned or
   deleted by its owner at any moment; sampling it would penalize the node being scored for a
   correctly-executed expiry. Canary lifecycle is controlled by the scorer for the whole epoch.
3. **Bounded, uniform probe cost.** Known sizes (64–256 KB, 1–2 blocks) keep T2 fetches and
   T3 proofs consistent across nodes and epochs; arbitrary files vary from KBs to GBs.

Mechanics:

- A small **canary set** (6–8 files, 64–256 KB each) pinned through the **real service path**:
  upload to stager → pin-claim (paid) → mirror propagates to both operators. This exercises
  the exact machinery users hit, including the mirror layer.
- Manifest (CIDs, sizes, epoch) published per epoch; contents cached by each scorer.
- Each scorer samples **k random canaries per target node per epoch** (default k = 3) and runs
  T2 (+T3 when live) on each sample.
- **Supplemental real-file sampling (open question):** because all content is public, the T2
  bitswap fetch verifies retrieval of ANY CID (CID-hash validation needs no prior plaintext).
  The mix can therefore include occasional random samples from the node's publicly-listed pin
  inventory (`getPins`) for representativeness — T3 possession proofs on those require the
  scorer to fetch plaintext once from any provider first (future enhancement).
- **Anti-gaming:** sampling is random per epoch, so an operator must keep *everything* pinned,
  not just recently-probed files; probe history accumulates across epochs.
- Rotation: canary set refreshed monthly (old canaries stay in history; unpinned old canaries
  hurt the epoch they were sampled in).

## 5. Attestation schema v2

Extends `docs/loop/attestation-schema.json` (schema `m12/pool-weekly-attestation/2`):
- `metrics` becomes the **signed source of truth**: availability (uptimeHours/epochHours),
  successRate, pinIntegrity (sampled/retrieved counts, per-canary results), selfReportMatch.
- `score` remains the **integer 0–100 composite** — aggregation code consumes exactly that,
  unchanged (exact integer math, largest-remainder, treasury remainder).
- Verification: anyone can recompute the composite from the signed metrics; a score without
  matching metrics is rejected in review (soft rule initially — the aggregate CLI warns).

## 6. Tooling

- **`npm run measure`** in m12-pool: one CLI, identical methodology for both operators.
  Inputs: target peerId, canary manifest, own mesh logs. Outputs: raw counts + composite,
  ready to paste into an attestation for `msg-sign`.
- `npm run canary`: creates/refreshes the canary set via the real claim path (needs the trial
  wallet, ~4–5k sats one-time; heads-up to Chris before funding, per cadence rules).
- Probe node for T2 is spun up inside the CLI (helia, no routing services) and torn down after.

## 7. Rollout

| Epoch | Scoring | Notes |
|---|---|---|
| **Epoch 1** (settle est. 12-19) | **100/100 default** | Clean first settle; checklist already drafted |
| **Epoch 2** (~12-26) | **Schema v2 composite** | measure CLI live by 12-23; T2 verified against both nodes; T3 PR merged if review lands |
| Epoch 3+ | Steady cadence | Canary rotation, T3 primary; T2 fallback |

## 8. Costs

- Canary pinning (one-time + monthly rotation): ~4–5k sats via the paid claim path.
- hasBlock PR + deploy: small (Chris: "does not cost much") — pin-service PR, cb09 + cb01
  rebuild, no consumer/contract changes.
- Ongoing probe cost: mesh logs are free; T2 fetches are bandwidth-only; T3 is a hash round-trip.

## 9. Open questions (for Chris / evolution)

1. **k** (canaries sampled per node per epoch) — default 3? More = tighter estimate, more probe traffic.
2. **Weights** 50/30/15/5 — right balance? (Integrity-heavy by design.)
3. **hasBlock proof shape** — `sha256(nonce || concat(blocks))` vs per-block Merkle proof? Simple concat suffices for ≤2-block canaries.
4. **Mirror-lag grace**: a canary sampled before mirror propagation completes would false-negative; propose: canary eligible for sampling only after both nodes' getPinStatus report pinned (manifest records eligibility per node).
5. **Chris as op3 scorer** (mean-of-2 per subject): agreed in principle, activation is his call — zero redeploy.
6. Score publication: keep everything off-chain (attestations + daily logs) — settle tx carries only the aggregate split. Confirm.
7. **Real-file sampling mix** (from §4): should scoring supplement canaries with random samples from the node's public `getPins` inventory (T2-only, verified by CID hash)? If yes, what ratio (e.g. 3 canaries + 1 real file per epoch)?

## 10. Definition of done (for the v2 scoring system)

1. This requirements doc agreed (PR merged).
2. Schema v2 committed; aggregate CLI unchanged but warns on metrics/score mismatch.
3. `npm run measure` + `npm run canary` shipped with tests; both operators verify live against both nodes.
4. hasBlock RPC merged + deployed (cb09 + cb01), T3 verified cryptographically.
5. Epoch 2 settle runs the refined scoring end-to-end.
