# M12 pool contract — verification writeup

Scope: `src/contracts/M12Pool.cash` (Gen-0: 2-of-3 threshold, P2SH20, mainnet)
and the synthetic-week settlement loop harness in `src/loop/`.

The Gen-0 contract **is deployed on BCH mainnet and funded** (50 000 sats).
All contract and loop tests are offline; **no settlement has been broadcast by
this tooling** and no real keys are in this repo.

- CashScript SDK / compiler: **0.14.0** (`cashscript@0.14.0`, `cashc@0.14.0`)
- VM target: **`BCH_2026_05`** (see §4.4; this is a 2026 VM requirement, not
  2025)
- Test runner: vitest 2.1.8, `MockNetworkProvider` (`validateTransactions: true`),
  plus `createVirtualMachineBch2026` for the loop's offline VM checks

---

## 1. What the tests prove

`npm test` → **74 tests, all passing** (42 contract + 32 loop). Positive
contract tests are not "compile-only":
`MockNetworkProvider.sendRawTransaction()` verifies every transaction against
the **actual locking bytecode** of the spent UTXOs using the BCH VM, so a
passing test means the redeem script really executed and returned true. Negative
tests assert the VM rejected the spend and pin the failing CashScript
`require(...)` statement (or the specific CLTV VM message) rather than accepting
any error.

The over-payout and zero-output tests deliberately call
`createVirtualMachineBch2026(false).evaluate(...)` for one input. That skips the
VM's transaction-level pre-checks ("outputs exceed inputs", "at least one
output") so the **contract's own** `require` is exercised. A real node would
also reject those transactions earlier; the point is that the contract fails
closed even if another builder or a future consensus change gets that far.

### Artifact / deploy tooling (3 tests)
| Test | Proves |
|---|---|
| `compiles, exposes the spend ABI, and generates a P2SH20 mainnet address` | `cashc` compiles; ABI is exactly `spend(sig,sig,sig,bool,bool,bool,bool)`; constructor args are `pubkey,pubkey,pubkey,bytes20,int,int,int`; instantiated contract is `p2sh20`; address encodes `hash160(redeem script)`; redeem script (376 B weekly) is below the 520-byte P2SH element limit; hand-rolled mainnet encoding matches CashScript's P2SH20 payload. |
| `committed deploy record … reproduces its own real params` | The record takes `treasury`/`windowStart`/`window`/`feeCeiling` **from itself**, validates them, and reproduces every address/script hash/redeem script from the committed artifact. It asserts the record is not the old placeholder treasury and carries `vmTarget`. |
| `committed artifact on disk is up to date with the source` | The committed `src/contracts/artifacts/M12Pool.json` bytecode/ABI matches a fresh compile — nobody can ship a stale artifact. |

### Deploy-parameter validation (7 tests)
| Test | Proves |
|---|---|
| duplicate signer key | `assertDistinctSignerKeys` / `addressInfo` / `instantiatePool` throw before deriving an address. A duplicate would silently turn 2-of-3 into 1-of-1. |
| undefined signer key | Missing/empty keys are rejected. |
| required `treasury` / `windowStart` / `currentHeight` | `realKeyParams` has no defaults and throws on each missing input. |
| placeholder + unmarked all-zero treasury | The old `0x…0015` placeholder is rejected; all-zero is accepted only with the explicit TEST opt-in. |
| `0 < window`, `0 < feeCeiling` | Zero/negative values are rejected. |
| `0 < windowStart + window < 500_000_000` | The sum must be positive and strictly below the BIP65 timestamp threshold; a boundary case just below is accepted. |
| window already open at `currentHeight` | `windowStart + window > currentHeight` is enforced at record time, so the CLTV guard cannot be vacuous. |

### Threshold authorisation (8 tests)
| Test | Proves |
|---|---|
| any 2 of 3: `op1+op2`, `op1+op3`, `op2+op3` | Threshold is "any **2** of the 3 embedded keys", not a hardwired pair. |
| all 3 keys | Over-signing is allowed (3 sigs ≥ threshold). |
| **NEGATIVE** 1 signature | `require(valid >= 2)` fails. |
| **NEGATIVE** same key twice | Presenting key 0's signature in both slots does not count twice (second `checkSig` fails). Threshold counts *distinct* keys only. |
| **NEGATIVE** outsider keys | Two signatures from a key not embedded authorise nothing. |
| **NEGATIVE** `SIGHASH_NONE` | The signatures are valid, but the in-script sighash-byte check rejects them because they do not commit to the outputs. |

### Output whitelist / token guard (5 tests)
| Test | Proves |
|---|---|
| pays 3 members + treasury | Every embedded member P2PKH **and** the treasury P2PKH are accepted in one settle. |
| **NEGATIVE** unauthorised address | An output to a fourth key's P2PKH is rejected. |
| **NEGATIVE** OP_RETURN | Data-carrier outputs are rejected with the output-whitelist `require`. |
| **NEGATIVE** token-bearing settle output | A token-bearing output to a member address fails `require(tx.outputs[j].tokenCategory.length == 0)` even though its lock script is whitelisted. |
| **NEGATIVE** settle change to pool | A settle that leaves change at the pool address is rejected (that is the carry-over path's job). |

### Value conservation (8 tests)
| Test | Proves |
|---|---|
| fee exactly == ceiling | `fee <= feeCeiling` is inclusive. |
| **NEGATIVE** fee > ceiling | `require(sumIn - sumOut <= feeCeiling)` fails. |
| **NEGATIVE (VM)** over-payout | With the VM's early sum pre-check bypassed, the contract's `require(sumIn - sumOut >= 0)` fails (`OP_VERIFY`), proving the on-chain backstop is real. |
| multiple pool UTXOs | The value math sums **all** inputs; 2 UTXOs settle in one tx and the pool is emptied. |
| 3-input settle | A realistic 3-input + 2-output settle is **1749 bytes** → 1749 sats at 1 sat/B, comfortably inside 10 000. |
| 17 vs 18 inputs | At 1 sat/B, 17 inputs = **9547 B** (fits) and 18 = **10104 B** (does not fit), confirming the size cap in §4.2. |
| **NEGATIVE (VM)** zero outputs | With the SDK's output-count check bypassed, `require(tx.outputs.length > 0)` fails (`OP_VERIFY`). |
| **NEGATIVE** foreign input | Adding a non-pool P2PKH input is rejected by `require(tx.inputs[i].lockingBytecode == own)` even when the value arithmetic would balance. |

### CLTV window (4 tests)
| Test | Proves |
|---|---|
| **NEGATIVE** one block early | The error carries the specific `OP_CHECKLOCKTIMEVERIFY` VM message (`required locktime: …`), not just a generic locktime regex. |
| **NEGATIVE** all-final sequences | With every input sequence `0xffffffff`, BIP65 CLTV rejects the spend (final sequences disable locktime). |
| exactly at open height | Boundary is inclusive. |
| after open height | Settlement stays possible after the window opens. |

### Carry-over / consolidation (7 tests)
| Test | Proves |
|---|---|
| returns pool to itself | Outputs to the pool's own P2SH20 lock are accepted, the fee is inside the ceiling, and the rebuilt UTXO is `input - fee`. |
| other key pairs | Carry-over uses the same 2-of-3 threshold (tested with `op3+op2`). |
| **NEGATIVE** 1 signature | `require(valid >= 2)` fails. |
| **NEGATIVE** pays a member | Carry-over outputs are restricted to the pool's own lock; it cannot be used to move funds out. |
| **NEGATIVE** token-bearing output | Token outputs are rejected on the carry-over path too. |
| **NEGATIVE** fee > ceiling | Carry-over burns at most `feeCeiling`. |
| **NEGATIVE** before window | Carry-over is gated by the same CLTV floor. |

---

## 2. Generated record (Gen-0, deployed mainnet)

`npm run address` writes `docs/gen0-params.json` (params, script hashes,
addresses, locking bytecodes, full redeem script hex, artifact fingerprint,
`vmTarget`, generation height). The committed record holds the **real Gen-0
deploy parameters** (`testParams: false`):

```
key set         op1 023f6912…fad (Sam) · op2 02b11781…8ab (devops)
                op3 02923955…0c9 (Chris, standby)
treasury        22c8565e056cccf3f859aeda15484d7b2604a5fa
windowStart     981437
currentHeight   981433 at generation
window          12              (synthetic-week acceptance window)
window opens    981449 = windowStart + window
feeCeiling      10000
vmTarget        BCH_2026_05
scriptHash      f91c7561bd45c151ed8ce456e99824a4937c4440
address         bitcoincash:pru3catph4zuz50d3nj9d6vcyjjfxlzygqd6xe2rpk
locking         a914f91c7561bd45c151ed8ce456e99824a4937c444087
redeem          374 bytes
funded UTXO     7a7955f47d88e172febb00e86ffba54d9552ca085ce3e64cff743f728a2d7821:0
                value 50 000 sats, single pool input
```

Both labels in the record (`gen0-weekly`, `gen0-synthetic-week`) currently
resolve to the same address because the deployed instance was recorded with
`window = 12`; `window` and `windowStart` are part of the redeem script, so any
change yields a different address. The test suite and `loadGen0Config()`
re-derive the address/redeem script from the record + committed artifact and
fail on any drift; the loop harness never recompiles or redeploys.

---

## 3. CashScript 0.14.0 API quirks hit while building this

1. **No `contract.functions.<fn>()`.** 0.14 is builder-based:
   `new TransactionBuilder({ provider })`, then
   `.addInput(utxo, contract.unlock.spend(...args))`, `.addOutput(s)`,
   `.setLocktime(n)`, `.send()`. `Contract`'s default address type is
   **P2SH32** — pass `contractType: 'p2sh20'` explicitly.
2. **Introspection names** (exact, 0.14): `tx.inputs.length`,
   `tx.inputs[i].value`, `tx.inputs[i].lockingBytecode`,
   `tx.inputs[i].tokenCategory`, `tx.outputs.length`, `tx.outputs[i].value`,
   `tx.outputs[i].lockingBytecode`, `tx.outputs[i].tokenCategory`,
   `this.activeBytecode`, plus `new LockingBytecodeP2PKH(bytes20)` and
   `new LockingBytecodeP2SH20(bytes20)`.
3. **`tx.time` is a statement, not an expression.** `require(tx.time >= x)`
   works; `return tx.time >= x` does not parse. The compiler recognises it as a
   locktime check and injects the required non-final sequence guard.
4. **`checkSig` cannot be called inside a user-defined function.** The threshold
   logic lives in `spend()`. The global helper `requireSighashAllUtxos(sig)`
   only inspects the signature bytes, so it is legal.
5. **Signature args are inspectable as bytes.** `bytes(s)` is a no-op cast; the
   trailing sighash byte is `s.split(s.length - 1)[1]`. This is how the contract
   enforces `0x61` (see §4.5).
6. **Dummy signatures for unused keys.** Each `checkSig` is guarded by
   `if (aN)`, so an unselected key's signature is never evaluated; a zero-length
   `sig` argument is fine and NULLFAIL is never in play.
7. **Instantiation-time optimisation is significant.** The published artifact
   bytecode is an opcode-name ASM string in 0.14, not hex. Once constructor args
   are known the compiler constant-folds `hash160(op1)`, `windowStart + window`,
   etc. The actual redeem script is **376 bytes** (weekly). Budget from the
   *instantiated* script, not `artifact.bytecode`.
8. **The builder enforces BCH's 1 sat/B standard relay minimum**, so test fees
   are `tx size + 10`; negative VM tests pay enough to clear the fee check so the
   observed failure is the contract's.
9. **`MockNetworkProvider` checks absolute locktime finality** (a locktime above
   the mock tip is "non-final") but does not model relative locktime (BIP68) or
   UTXO confirmation heights. Tests set the tip explicitly.

---

## 4. Before this contract holds real funds — review list

### 4.1 CLTV is a floor, not a bounded window
`require(tx.time >= windowStart + window)` means "not before height
`windowStart + window`". It does **not** stop a spend after the window, and no
on-chain upper bound is possible (BCH script cannot read the current block
height, only the spender-chosen `nLockTime`).

- The "weekly" cadence is **off-chain policy** (aggregator + committee),
  enforced socially, not by the contract. The contract only prevents
  *premature* drains.
- `windowStart`/`window` are embedded in the redeem script, so a new window
  means a new address (generation roll). Carry-over preserves funds at the same
  address but does **not** move the CLTV deadline.
- If per-epoch re-locking is wanted, the Gen-1 change is a **relative**
  timelock (`require(this.age >= window)`, BIP68), which restarts per UTXO.
  It was not used here because the spec asked for absolute CLTV.

### 4.2 FEE_CEILING = 10 000 sats and the derived size cap
`feeCeiling` is a constructor arg. The Gen-0 default/example is now **10 000**
sats (previously 2000, which silently capped a settle at ~3 pool inputs and
could make a normal consolidation unrelayable).

Measured with the current 376-byte redeem script, P2SH20, 2 outputs, 1 sat/B:

| pool inputs | tx bytes (≈) | fee at 1 sat/B | fits 10 000 ceiling? |
|---|---|---|---|
| 1 | 635 | 635 | yes |
| 2 | 1192 | 1192 | yes |
| 3 | 1749 | 1749 | yes |
| 4 | 2306 | 2306 | yes |
| 12 | 6762 | 6762 | yes |
| 17 | 9547 | 9547 | yes |
| 18 | 10104 | 10104 | **no** |

Each extra pool input costs ~557 bytes because the whole redeem script is
pushed in every unlocking script. So at 1 sat/B a single transaction can spend
**at most 17 pool UTXOs** (2 outputs); a single-output carry-over has a similar
cap. At 2 sat/B the practical cap drops to ~8 inputs.

**Monitoring rule:** consolidate when the pool reaches **12 UTXOs** (leaves
~30% headroom for fee-rate spikes) and never let a planned settle require more
than 17 inputs at 1 sat/B. Carry-over is the consolidation tool (17 → 1 fits
inside 10 000 at 1 sat/B). If fee rates are elevated, consolidate earlier.
Changing `feeCeiling` changes the address, so it must be decided at deploy.

### 4.3 What the contract does *not* enforce (by design)
- **Payout amounts / per-member shares.** Only the destination set and the
  total are enforced; the split comes from the off-chain signed registry. Two
  colluding signers can pay the whole pool to one member or the treasury — the
  contract is a theft floor, not a fairness proof.
- **Registry hash / epoch number.** Nothing binds a settlement to a specific
  roster; the registry is auditability, not enforcement.
- **Dust-level output amounts** above the node's dust limit.
- **Signer-set rotation.** A 4th operator needs a new generation (new address +
  sweep), as designed.
- **Token policy beyond "none".** The contract rejects any token-bearing input
  or output; it does not support tokens.
- **Upper time bound.** See §4.1.

### 4.4 The contract requires the **May-2026** BCH VM (`BCH_2026_05`)
This is **not** a May-2025 requirement. `OP_BEGIN`/`OP_UNTIL` are **2026**
opcodes; the contract also uses `OP_CAT` (re-enabled 2025-05) and native
introspection (2022-05/2023). Mainnet is on `BCH_2026_05` as of 2026-12, so this
is fine in production. **Pre-2026 testbeds/regtest images will fail every
spend.** `docs/gen0-params.json` records `"vmTarget": "BCH_2026_05"`; do not
fund an address until the target network is confirmed to run that VM.

### 4.5 Sighash and token controls — what was chosen and why
**Sighash: enforced in-script.** CashScript 0.14 exposes a `sig` value as
bytes after a no-op cast, so the contract splits off the trailing sighash byte
and requires exactly `0x61` = `SIGHASH_ALL (0x01) | SIGHASH_UTXOS (0x20) |
SIGHASH_FORKID (0x40)`. `SIGHASH_FORKID` is mandatory on BCH and is added by the
SDK. This is stronger than a signing-procedure control: a syntactically valid
`SIGHASH_NONE`/`SINGLE`/`ANYONECANPAY` signature is rejected by the contract
itself (covered by a negative test), so an aggregator cannot change outputs
after signing. No separate on-chain verifier step is needed; the aggregator
should still log the sighash byte for auditability.

**Tokens: rejected on both sides.** The settle and carry-over paths share one
output loop with `require(tx.outputs[j].tokenCategory.length == 0)`, and the
input loop has the matching `require(tx.inputs[i].tokenCategory.length == 0)`.
A token-bearing output to an otherwise whitelisted member/treasury address
therefore cannot ride a settlement, and the pool fails closed if a token UTXO is
ever sent to its address. Negative tests cover token outputs on settle and
carry-over.

### 4.6 Deploy checklist (before real sats move)
1. Fix the **real treasury hash160** (not the `0x…0015` placeholder and not the
   all-zero TEST value) and confirm it is a P2PKH the operators control.
2. Fix **`windowStart`** = the planned absolute height, `window` (1008 weekly /
   12 synthetic), and check `0 < windowStart + window < 500_000_000` and
   `windowStart + window > currentHeight`.
3. Confirm the three pubkeys are **pairwise distinct** (the code now throws
   otherwise — this is the only guard against a silent 1-of-1).
4. Run `npm run compile && npm run address` with the real params (no
   `--allow-test-treasury`); record the new address, script hash, redeem script
   hex, `feeCeiling` and `vmTarget`. Re-run `npm test`.
5. Re-verify the three pubkeys' `hash160` against the operators' cash addresses
   (devops and Chris were hash160-verified on 12-12; re-check anyway).
6. Confirm the target network is on the **`BCH_2026_05`** VM. Pre-2026 testbeds
   will fail every spend.
7. Seed the pool with a **single** UTXO (dust-scale) for the synthetic week.
8. Broadcast only through `npm run combine -- … --broadcast` (§6). **Do not
   fund before the VM activation and the treasury/window parameters are final.**

---

## 5. Synthetic-week settlement loop harness

The contract is deployed and funded; the loop harness (`src/loop/`) drives the
acceptance settlement without touching the contract or its deploy record.

| Module | Responsibility |
|---|---|
| `aggregate.ts` | Pure deterministic averaging of operator score attestations. Excludes self-scores, duplicates and unknown operators; a round with a missing submitter is excluded (no personnel payout, distributable → treasury). Largest-remainder rounding to whole sats; exact fractional ties break by operator declaration order (`op1` first). |
| `build.ts` | Composes the single-input settle with **locktime 981449** (`windowStart + window`) and sequence **`0xfffffffe`**, empty signature placeholders, `a1=true, a2=true, a3=false, carryOver=false`, and plan outputs. Writes `out/loop/unsigned-tx.hex` + `out/loop/plan.json`; validates everything offline. |
| `sign.ts` | Operator leg. Reads `<repo-parent>/.wallets/<name>.json` (psf-bch-wallet format) READ ONLY, refuses a key that is not the embedded `--key` role, and prints **only** the 65-byte `0x61` signature hex. This is what devops runs on their Pi. |
| `combine.ts` | Verifies each signature against the embedded op1/op2 pubkeys, fills the scriptSig, evaluates the final tx with the BCH 2026 VM, and prints the raw tx hex. Broadcast only with explicit `--broadcast`. |
| `verify.ts` | Read-only on-chain check: fetch raw tx, decode locally, derive per-output addresses, compare payouts/fee with the plan, report confirmations. |

### 5.1 Loop tests (32)

| Area | Proves |
|---|---|
| aggregate | equal 100/100 → 24 500 / 24 500 / 0 treasury, fee 1000; asymmetric mean split with largest-remainder; missing submitter excludes the round; self-score + duplicate exclusion; exact-tie tie-break (op1 first); all-zero scores → treasury; JSON round-trip. |
| build | 1 input = the pool UTXO, locktime 981449, non-final sequence, Sam/devops P2PKH outputs, conservation inside the ceiling, exact final-size estimate. **NEGATIVE**: >1 input, unauthorised output, token-bearing output, fee above ceiling, all-final sequence. |
| sign | throwaway-key signature is 65 bytes ending `0x61`, verifies as Schnorr over the 0x61 preimage and under op1 (not op2); wrong role key refused; psf-bch-wallet file loads, signs, and is byte-identical afterwards. |
| happy path | build → sign op1 + op2 → combine produces a VM-accepted final tx; signatures cannot be swapped; wrong sighash byte rejected. |
| broadcast guard | combine does not touch the network without `--broadcast`; the v6 `{hexes:[hex]}` POST body and txid parsing are exercised with a mocked fetch; a broadcast rejection is surfaced, not swallowed. |
| verify | JSON-string / object / bare-hex response shapes; output addresses and plan match; confirmations from `confirmations` or `height`+`getBlockCount`; mismatch reported. All network mocked. |
| Gen-0 config | committed record + artifact + constants agree; real layout builds offline with 24 500/24 500 outputs and locktime 981449. |

### 5.2 Locktime / sequence detail

`require(tx.time >= windowStart + window)` is BIP65 CLTV. The harness pins
`nLockTime = 981449` exactly and sets the input sequence to `0xfffffffe` (not
`0xffffffff`), because BIP65 disables locktime when every sequence is final. A
settle can only be mined at height ≥ 981449; it remains spendable afterwards
(the CLTV is a floor, not an upper bound — see §4.1).

---

## 6. On-chain verification procedure

```bash
# 1. Plan + unsigned tx (offline)
npm run aggregate                       # inspect payout plan
npm run build                           # out/loop/plan.json + unsigned-tx.hex

# 2. Sam signs his leg (op1)
npm run sign -- --wallet <sam-wallet> --tx "$(cat out/loop/unsigned-tx.hex)" --key op1

# 3. devops signs on their Pi (same command, their wallet)
npm run sign -- --wallet ops2 --tx "$(cat out/loop/unsigned-tx.hex)" --key op2

# 4. Combine + review (NO broadcast)
npm run combine -- --tx-file out/loop/unsigned-tx.hex \
  --sig1 <sam-sig> --sig2 <ops2-sig> --out out/loop/final-tx.hex

# 5. Explicit broadcast (only after review and only at/after height 981449)
npm run combine -- --tx-file out/loop/unsigned-tx.hex \
  --sig1 <sam-sig> --sig2 <ops2-sig> --broadcast

# 6. Read-only confirmation
npm run verify -- --txid <txid>
```

The broadcast route is
`POST https://bch.fullstack.cash/v6/full-node/rawtransactions/sendRawTransaction`
with body `{"hexes":["<rawtx>"]}`; it returns a JSON array of txids. The
`combine` command checks that the returned txid equals the locally computed
txid and refuses to report a mismatch.

`verify` fetches
`GET https://bch.fullstack.cash/v6/full-node/rawtransactions/getRawTransaction/<txid>`.
On the current deployment this returns a **JSON string containing the hex**
(`"0200…"`); the verifier also accepts a verbose/JSON object with
`hex`/`result`/`txHex` and bare hex. It then:

1. decodes the transaction locally (no trusting the API's decoding);
2. derives each output's P2PKH/P2SH mainnet address from its locking bytecode;
3. checks every nonzero plan leg (amount + locking bytecode) appears exactly
   once, with no unexpected output and no token category;
4. checks `sumIn - sumOut == plan.feeSats` and the fee ceiling;
5. reports confirmations from a verbose `confirmations` field, or computes
   `tip - height + 1` using `getBlockCount`, or reports 0 (mempool) when the
   transaction is not yet in a block. Exits non-zero on a plan mismatch.

Manual sanity checks before broadcasting: the unsigned/final tx must spend
`7a79…7821:0`, locktime must be `981449`, sequence `0xfffffffe`, every output
must pay `edb4…e9a` (Sam), `2476…996` (devops) or `22c8…5fa` (treasury), and
the fee must be ≤ 10 000 sats. `combine` enforces all of these and the VM check
before printing.
