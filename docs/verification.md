# M12 pool contract — verification writeup

Scope: `src/contracts/M12Pool.cash` (Gen-0: 2-of-3 threshold, P2SH20, mainnet).
Everything below was produced locally. **Nothing was deployed or broadcast; no
real keys are in this repo.**

- CashScript SDK / compiler: **0.14.0** (`cashscript@0.14.0`, `cashc@0.14.0`)
- VM target used by the test harness: libauth default for cashscript 0.14 —
  `BCH_2026_05` (requires the May-2025 BCH upgrades: native introspection and
  re-enabled `OP_CAT`; see "Contract requires the 2025 VM" below)
- Test runner: vitest 2.1.8, `MockNetworkProvider` (`validateTransactions: true`)

---

## 1. What the tests prove

`npm test` → **29 tests, all passing**. Positive tests are not "compile-only":
`MockNetworkProvider.sendRawTransaction()` verifies every transaction against
the **actual locking bytecode** of the spent UTXOs using the BCH VM
(`vm.verify(...)`), so a passing test means the redeem script really executed
and returned true. Negative tests assert the VM rejected the spend, and most
assert the message contains `Require statement failed` (VM errors also carry
`M12Pool.cash:<line>` from the artifact's debug info), i.e. the *contract*
rejected it rather than the fee/size sanity checks.

### Artifact (2 tests)
| Test | Proves |
|---|---|
| `compiles, exposes the spend ABI, and generates a P2SH20 mainnet address` | `cashc` compiles the source; ABI is exactly `spend(sig,sig,sig,bool,bool,bool,bool)`; constructor args are `pubkey,pubkey,pubkey,bytes20,int,int,int`; the instantiated contract is `p2sh20`; the mainnet cash address encodes `hash160(redeem script)`; the redeem script (342 B) is far below the 520-byte legacy P2SH element limit; and the hand-rolled mainnet encoding matches CashScript's own address derivation for the same instance (same 20-byte P2SH20 payload). |
| `committed deploy record (docs/gen0-params.json) matches the artifact and key set` | The recorded Gen-0 params/addresses/script hashes/redeem scripts reproduce from the committed artifact, and the recorded artifact fingerprint matches — a deploy record that cannot silently drift from the code. |
| `committed artifact on disk is up to date with the source` | The committed `src/contracts/artifacts/M12Pool.json` bytecode/ABI matches a fresh compile — nobody can ship a stale artifact. |

### Threshold authorisation (7 tests) — requirement 1 & 3
| Test | Proves |
|---|---|
| any 2 of 3: `op1+op2`, `op1+op3`, `op2+op3` | Threshold is "any **2** of the 3 embedded keys", not a hardwired pair. All three pairs settle. |
| all 3 keys | Over-signing is allowed (3 sigs ≥ threshold). |
| **NEGATIVE** 1 signature | `require(valid >= 2)` fails. |
| **NEGATIVE** same key twice | Presenting key 0's signature in both slots does not count twice: the second `checkSig` against `op2` fails (NULLFAIL). Threshold counts *distinct* keys only. |
| **NEGATIVE** outsider keys | Two signatures from a key that is not embedded authorise nothing. |

### Output whitelist (4 tests) — requirement 2
| Test | Proves |
|---|---|
| pays 3 members + treasury | Every embedded member's P2PKH **and** the treasury P2PKH are accepted in one settle. |
| **NEGATIVE** unauthorised address | An output to a fourth key's P2PKH is rejected. No arbitrary destinations, no attacker change output. |
| **NEGATIVE** OP_RETURN | Data-carrier outputs are rejected — the registry stays off-chain, the pool cannot be used as a carrier. |
| **NEGATIVE** change back to the pool | A settle that leaves change at the pool address is rejected (that is the carry-over path's job, and mixing modes would let a settle hide undistributed funds). |

### Value conservation (6 tests) — requirement 4
| Test | Proves |
|---|---|
| fee exactly == ceiling | `fee <= feeCeiling` is inclusive: 2000 sats burns are allowed. |
| **NEGATIVE** fee > ceiling | `require(sumIn - sumOut <= feeCeiling)` fails at 2001. |
| **NEGATIVE** over-payout | A transaction paying out more than the pool holds is refused (by the SDK before broadcast: negative fee). Documented as a backstop, not a VM test — see notes. |
| multiple pool UTXOs | The value math sums **all** inputs; 2 UTXOs (60k + 40k) settle in one tx and the pool is emptied. |
| 3-input settle fits the ceiling | A realistic 3-input + 2-output settle is **1647 bytes** → 1647 sats at the 1 sat/B relay minimum, inside the 2000-sat ceiling. |
| **NEGATIVE** foreign input | Adding a non-pool P2PKH input is rejected by `require(tx.inputs[i].lockingBytecode == own)` even when the value arithmetic would balance, so no foreign UTXO can be mixed into the pool's conservation check. |

### CLTV window (3 tests) — requirement 4
| Test | Proves |
|---|---|
| **NEGATIVE** one block early | `require(tx.time >= windowStart + window)` rejects `nLockTime = open - 1`; the mempool/mock node also refuses non-final locktimes above the tip. |
| exactly at open height | Boundary is inclusive. |
| after open height | Settlement stays possible after the window opens. |

### Carry-over / liveness (6 tests) — requirement 7
| Test | Proves |
|---|---|
| returns pool to itself | Outputs to the pool's own P2SH20 lock are accepted, the fee is inside the ceiling, and the rebuilt UTXO is measured to be `input - fee`. |
| other key pairs | Carry-over uses the same 2-of-3 threshold (tested with `op3+op2`). |
| **NEGATIVE** 1 signature | `require(valid >= 2)` fails. |
| **NEGATIVE** pays a member | Carry-over outputs are restricted to the pool's own lock; it cannot be used as a back door to move funds out. |
| **NEGATIVE** fee > ceiling | Carry-over burns at most `feeCeiling` too. |
| **NEGATIVE** before window | Carry-over is also gated by CLTV. |

---

## 2. Generated Gen-0 address (P2SH20, mainnet)

Key set (public keys only, from `m12-bootstrap-runbook.md` §0):

```
op1 Sam     023f69127cbfa511ab771bd7ee7930739106a733755da0f096a34c0859b91c4fad
op2 devops  02b11781201b6fe79ff547258b5cbf8cb313d9e21ea1731e4da7209ec8c3e708ab
op3 Chris   029239557ed505f04c8558cff804f8dca9ffe29d3bf0cc0104af6e2769bf6560c9
```

Placeholder treasury hash160 for address computation only:
`0x0000000000000000000000000000000000000015` (**real treasury hash is picked
before deploy — it changes the address**).

`windowStart = 900000` (placeholder height), `window = 1008`, `feeCeiling = 2000`:

```
scriptHash (hash160 of redeem script)  1ab1e34be64b5a216862b678663f5c1558e478ae
P2SH20 mainnet address                 bitcoincash:pqdtrc6tue945gtgv2m8se3lts243erc4c5296ms5c
locking bytecode                       a9141ab1e34be64b5a216862b678663f5c1558e478ae87
redeem script                          342 bytes (incl. constructor args)
```

Synthetic-week variant (`window = 12`, everything else identical):

```
scriptHash   988d334a88340e61a6e89201afe07bf60250a379
address      bitcoincash:pzvg6v623q6qucdxazfqrtlq00mqy59r0ytawazdh9
redeem       340 bytes
```

Reproduce with `npm run address`, which also rewrites `docs/gen0-params.json`
(the machine-readable deploy record: params, script hashes, addresses,
locking bytecodes, full redeem script hex, artifact fingerprint). Because `windowStart` is an absolute height
and part of the redeem script, **each window value yields a different address**;
see the caveat in §4.1 before treating the address above as "the" pool address.

---

## 3. CashScript 0.14.0 API quirks hit while building this

1. **No `contract.functions.<fn>()` any more.** 0.14 is builder-based:
   `new TransactionBuilder({ provider })`, then
   `.addInput(utxo, contract.unlock.spend(...args))`, `.addOutput(s)`,
   `.setLocktime(n)`, `.send()`. `Contract`'s default address type is
   **P2SH32** — you must pass `contractType: 'p2sh20'` explicitly (runbook §6.4
   wants P2SH20).
2. **Introspection names** (exact, 0.14):
   `tx.inputs.length`, `tx.inputs[i].value`, `tx.inputs[i].lockingBytecode`,
   `tx.outputs.length`, `tx.outputs[i].value`, `tx.outputs[i].lockingBytecode`,
   `this.activeInputIndex`, `this.activeBytecode`, and the helpers
   `new LockingBytecodeP2PKH(bytes20)` (25-byte `OP_DUP OP_HASH160 … 88ac`) and
   `new LockingBytecodeP2SH20(bytes20)` (`a914…87`). There are no
   `outputs.opOutputValue`-style names in this version; those map to
   `tx.outputs[i].value` / `tx.outputs[i].lockingBytecode`
   (`OP_OUTPUTVALUE` / `OP_OUTPUTBYTECODE`).
3. **`tx.time` is a statement, not an expression.** `require(tx.time >= x)`
   works; `return tx.time >= x` or `if (tx.time >= x)` does not parse. So the
   CLTV check is inline in the contract function, not in a shared global helper
   (the compiler also recognises it as a locktime check and injects the required
   non-final sequence guard into the unlocking path).
4. **`checkSig` cannot be called inside a user-defined (global) function** —
   compiler error `'checkSig' cannot be used inside a user-defined function`.
   The threshold logic therefore lives in `spend()` directly, which is also why
   the contract has a single entry point with a `carryOver` flag instead of one
   function per signer pair (that would duplicate the payout logic 6×).
5. **Dummy signatures for unused keys.** Because each `checkSig` is guarded by
   `if (aN)`, an unselected key's signature is never evaluated, so a zero-length
   `sig` argument is fine and BCH's NULLFAIL rule is never in play. (If you ever
   rewrite this as `checkSig(s1,op1) && checkSig(s2,op2) || …`, unused sigs must
   be *empty* — a non-empty invalid signature triggers NULLFAIL.)
6. **Instantiation-time optimisation is significant.** The published artifact
   bytecode (an opcode-name ASM string in 0.14, not hex) covers the generic
   script; once the constructor arguments are known the compiler constant-folds
   `hash160(op1)`, `windowStart + window`, etc. The actual redeem script is
   **342 bytes**. Budget size from the *instantiated* script
   (`contract.bytecode`), not from `artifact.bytecode`.
7. **The builder enforces BCH's 1 sat/B standard relay minimum** (`checkFee`), so
   a transaction must pay at least its own byte size. Test fees are therefore
   `tx size + 10`, and negative VM tests deliberately pay enough to clear the fee
   check so the observed failure is the contract's.
8. **`MockNetworkProvider` does check absolute locktime finality** (a locktime
   above the mock tip is "non-final") but does **not** model relative locktime
   (BIP68) or UTXO confirmation heights. Tests set the tip explicitly.

---

## 4. Before this contract holds real funds — review list

### 4.1 CLTV is a floor, not a window (design consequence)
`require(tx.time >= windowStart + window)` means "not before height
`windowStart + window`". It does **not** stop a spend after the window, and no
on-chain upper bound is possible (BCH script cannot read the current block
height, only the spender-chosen `nLockTime`). Consequences:

- The "weekly" cadence is **off-chain policy** (aggregator + committee), enforced
  socially, not by the contract. The contract only prevents *premature* drains.
- `windowStart`/`window` are embedded in the redeem script, so a *new* window
  means a *new* address (generation roll). Carry-over to "re-lock a fresh
  window" (runbook §6.1) therefore preserves funds at the same address but does
  **not** move the CLTV deadline.
- If true per-epoch re-locking is wanted, the Gen-1 change is a **relative**
  timelock: `require(this.age >= window)` (BIP68, sequence-based), which
  restarts per UTXO — including the carry-over UTXO. It was not used here
  because the spec asked for `windowStart + window` absolute CLTV, and because
  the mock provider does not model relative locktime.

### 4.2 FEE_CEILING = 2000 sats caps the number of pool UTXOs per spend
Measured (P2SH20, 2 outputs, 1 sat/B):

| pool inputs | tx bytes | fee at 1 sat/B | fits 2000 ceiling? |
|---|---|---|---|
| 1 | 601 | 601 | yes |
| 2 | 1124 | 1124 | yes |
| 3 | 1647 | 1647 | yes |
| 4 | 2170 | 2170 | **no** |

Each extra pool input costs ~503 bytes because the whole redeem script is
pushed in every unlocking script. With `feeCeiling = 2000`, **a single
transaction can spend at most 3 pool UTXOs**. Users paying per-pin sats create
one UTXO each, so this will be hit quickly. Funds are not lost — the carry-over
path can consolidate 3 → 1 at 1611 sats (also under the ceiling) — but the
aggregator must consolidate before it reaches 4 UTXOs, and each settle/consolidate
step costs a real fee. Options for Chris/Sam:

- keep 2000 and require the aggregator to consolidate at ≥3 UTXOs (adds an
  on-chain tx per week), or
- raise `FEE_CEILING` at deploy (e.g. 10 000 → ~19 inputs) — it is a
  constructor arg, so this only needs a decision, not a code change, and it
  changes the address.

### 4.3 What the contract does *not* enforce (by design)
- **Payout amounts / per-member shares.** Only the destination set and the
  total are enforced; the split comes from the off-chain signed registry and
  aggregated scores. Two colluding signers can therefore pay the whole pool to
  one member or to the treasury — the contract is a theft floor, not a fairness
  proof. (Matches design §1/§3.)
- **Registry hash / epoch number.** Nothing binds a settlement to a specific
  roster; the registry is auditability, not enforcement.
- **Dust-level output amounts.** Any amount ≥ the node's dust limit is fine.
- **Signer-set rotation.** A 4th operator needs a new generation (new address +
  sweep), as designed.
- **Signature hash flags.** The contract does not inspect the sighash byte, so
  an operator could sign `SIGHASH_NONE` and not commit to the payout outputs.
  The SDK default (`SIGHASH_ALL | SIGHASH_UTXOS`) commits to all inputs' values
  and all outputs — keep it, and verify it on the aggregator side, because two
  `SIGHASH_NONE` signatures would let an aggregator re-route outputs *within*
  the whitelist after signing.
- **Zero-output transactions** are consensus-invalid; `require(tx.outputs.length > 0)`
  additionally makes the script independent of that consensus rule. It cannot
  easily be exercised through the SDK builder (which refuses 0-output txs), so
  it is a belt-and-braces line rather than a covered test.

### 4.4 Contract requires the 2025 BCH VM
`LockingBytecodeP2PKH` / `LockingBytecodeP2SH20` compile to `OP_CAT`
(re-enabled 2025-05) and the logic relies on native introspection (2022-05).
Fine for current mainnet (2026), and `OP_CAT` also means the redeem script is
not byte-for-byte reproducible on pre-2025 nodes — irrelevant on mainnet but
worth knowing before anyone replays this on an old regtest image.

### 4.5 Deploy checklist (before real sats move)
1. Fix the **real treasury hash160** (not `0x00…0015`) and confirm it is a
   P2PKH the operators control.
2. Fix **`windowStart`** = the block height the window is measured from, and
   `window` (1008 weekly / ~12 synthetic).
3. Re-run `npm run compile && npm run address`; record the new address,
   script hash and redeem script hex in the runbook. Re-run `npm test`
   (tests are parameterised on random keys/params, so they stay valid).
4. Re-verify the three pubkeys' `hash160` against the operators' cash addresses
   (both devops and Chris were hash160-verified on 12-12; re-check anyway).
5. Seed the pool with a **single** UTXO (dust-scale) for the synthetic week.
6. Only then broadcast; nothing in this repo does that.
