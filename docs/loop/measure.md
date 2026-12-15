# Pin-integrity measurement and canaries

Implements [`docs/requirements-pin-integrity-scoring.md`](../requirements-pin-integrity-scoring.md)
§2–§6 for the weekly settle loop. Off-chain only: no contract, window, key or
broadcast changes. Attestation format: [`attestation-schema.json`](./attestation-schema.json)
(schema `m12/pool-weekly-attestation/2`).

## Composite score

```
score = round_half_up(
      50 × retrievedCount / sampledCount      # T2/T3 pin integrity
    + 30 × uptimeHours   / epochHours         # T0 availability
    + 15 × successRate                        # T1 service probes
    +  5 × (matchesRetrieval ? 1 : 0)         # T1+T2 self-report consistency
  ), clamped to 0..100
```

Pure implementation: `src/loop/scoring.ts` (`computeComposite`, `validateMetrics`).
Exact rational arithmetic over the decimal values in `metrics`, so every
operator recomputes the same integer. Aggregation is unchanged: it still
consumes `score` only, but `npm run aggregate` appends a note to the plan when
an attestation's score differs from its metrics composite by more than 2 points
(soft warning — the round still settles).

## `npm run canary`

```bash
# offline plan: sizes, names, CID placeholders — nothing uploaded, nothing spent
npm run canary -- --plan --count 6 --out docs/loop/canary-manifest.json

# real path (needs funding approval, ~4–5k sats): upload to stager + paid pin-claim
npm run canary -- --execute docs/loop/canary-manifest.json \
  --allow-spend \
  --stager-url http://<stager>:5001/ipfs \
  --claim-cmd 'psf-claim --cid {cid} --wallet-dir {walletDir}' \
  --out docs/loop/canary-manifest.json
```

* `--execute` **refuses to run** unless `--allow-spend` is also passed.
* The wallet location comes from `--wallet-dir` or `M12_WALLET_DIR`, defaulting
  to `<repo-parent>/.wallets` (the same convention as `npm run sign`). No key,
  WIF, mnemonic or wallet file is hardcoded, printed or read by the plan path.
* The claim command is executed with `execFile` (no shell) and must print the
  64-hex claim txid on stdout; `{cid}` and `{walletDir}` are substituted.

Canary files are 64–256 KB (1–2 blocks) and pinned through the real user path
(stager upload → pin-claim → mirror propagation), per §4 of the requirements.

## `npm run measure`

```bash
npm run measure -- \
  --target bitcoincash:q…          # node being scored
  --rpc 12D3KooW…                  # its mesh peer id (T0 filter + T2 target)
  --manifest docs/loop/canary-manifest.json \
  --receipts-log ~/logs/mesh.log \
  --rest-url http://<node>:5030/ipfs \
  --out out/loop/measure-devops.json
```

Output on stdout (also `--out`):

```json
{
  "target": "bitcoincash:q…",
  "metrics": {
    "availability": { "uptimeHours": 166.5, "epochHours": 168 },
    "service": { "successRate": 0.95, "probeCount": 40, "probePassCount": 38 },
    "pinIntegrity": {
      "sampledCount": 3,
      "retrievedCount": 2,
      "results": [
        { "cid": "bafy…", "retrieved": true, "hasBlock": null, "hasBlockProofValid": null }
      ]
    },
    "selfReport": { "claimedPinned": true, "matchesRetrieval": true }
  },
  "composite": 82
}
```

Paste `metrics` next to the attested `score` (the `composite` field) into the
attestation JSON and sign it with `msg-sign`.

### Tiers

* **T0 availability** — `src/loop/receipts.ts` parses the mesh announcement
  receipts (`<ISO timestamp> announcement recieved from <peerId>`, both
  spellings accepted). Any gap > 10 minutes between receipts inside the epoch
  window — including the window edges — is offline time.
  `uptimeHours = epochHours − offlineMinutes / 60`.
* **T1 service** — `probeRest(restUrl)`: one health GET and one pin-status GET
  on a sampled canary. Network errors count as failed probes, never throw.
  The pubsub `getPinStatus` RPC is out of scope for this CLI today; the REST
  pin-status round supplies the node's self-report.
* **T2 pin integrity** — `fetchFromPeer(cid, peerId)`: ephemeral helia node
  with **no routing services and no bootstrap peers**, tcp only; it dials the
  target (bitswap protocol) and calls
  `blockstore.get(cid, { providers: [targetPeerId] })`. Returned bytes must
  hash to the CID (checked locally with `src/loop/cid.ts`, no dependency).
  Honest negatives (no block, timeout, wrong bytes) are `retrieved: false`.
* **T3 hasBlock** — not deployed yet; `hasBlock` and `hasBlockProofValid` stay
  `null` and T2 carries the 50-point weight (spec §3 fallback).

### Optional helia dependencies

T2's live path needs `helia` + `libp2p` + transports. This repo keeps them
**optional** so the settlement harness stays dependency-light, and every test
injects a fake node. Install them when running a live measurement:

```bash
npm install --no-save helia libp2p @libp2p/tcp @chainsafe/libp2p-noise \
  @chainsafe/libp2p-yamux @libp2p/identify multiformats
```

Without them, `fetchFromPeer` returns `retrieved: false` with an install hint
(it never silently scores a node as unresponsive because of a missing package —
check stderr).

## Tests

`npm test` — all offline: `test/scoring.test.ts`, `test/receipts.test.ts`,
`test/probe.test.ts`, `test/measure.test.ts`, `test/canary.test.ts`.
No network, no wallet, no spend, no clock.
