# M12 pool contract — verification writeup

Scope: `src/contracts/M12Pool.cash` (Gen-0: 2-of-3 threshold, P2SH20, mainnet).
Everything below was produced locally. **Nothing was deployed or broadcast; no
real keys are in this repo.**

- CashScript SDK / compiler: **0.14.0** (`cashscript@0.14.0`, `cashc@0.14.0`)
- VM target: **`BCH_2026_05`** (see §4.4; this is a 2026 VM requirement, not
  2025)
- Test runner: vitest 2.1.8, `MockNetworkProvider` (`validateTransactions: true`)

---

## 1. What the tests prove

`npm test` → **42 tests, all passing**. Positive tests are not "compile-only":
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

## 2. Generated record (currently TEST params)

`npm run address` writes `docs/gen0-params.json` (params, script hashes,
addresses, locking bytecodes, full redeem script hex, artifact fingerprint,
`vmTarget`, generation height). The committed record is deliberately marked
**`testParams: true`** and uses an all-zero TEST treasury:

```
treasury        0000000000000000000000000000000000000000   <- TEST ONLY
windowStart     950000
currentHeight   949000 at generation
feeCeiling      10000
vmTarget        BCH_2026_05
weekly          window 1008  →  scriptHash bbc7877b7224ec2696e0be9c02f4f90069dd3cd3
                                address    bitcoincash:pzau0pmmwgjwcf5kuzlfcqh5lyqxnhfu6vazvx3tdh
synthetic       window 12    →  scriptHash 67c10bb073afade1b8bc5de39e9c068f0679a683
                                address    bitcoincash:ppnuzzaswwh6mcdch3w7885uq68sv7dxsvl7cdaw28
redeem          376 bytes (weekly)
```

**These addresses are not deployable.** Regenerate with the real treasury hash,
real `windowStart` and current height, and without
`--allow-test-treasury`. Because `windowStart` is part of the redeem script,
each window value yields a different address.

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
8. Only then broadcast; nothing in this repo does that. **Do not fund before the
   VM activation and the treasury/window parameters are final.**
