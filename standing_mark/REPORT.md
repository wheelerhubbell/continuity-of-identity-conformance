# Standing Mark, Runtime & Strict Intake: Conformance Report (Commit 2, hardened)

Reproduce:

```bash
pip install cryptography
python3 standing_mark/run_standing_mark_tests.py --check   # prints REPRODUCED on a byte-for-byte match
```

The Ed25519 keys and salts come from fixed seeds, so the results are deterministic. The main suite (`conformance/`) still needs only the standard library.

## Files

| File | Origin |
|---|---|
| `schemas/continuity_protocol_schema_v4_6.json` | Supplied (hardened: adds required `commitment_salt`) |
| `schemas/standing_mark_schema_v1.json` | Supplied (same structure as the first version) |
| `runtime/continuity_protocol_runtime.py` | Supplied: the original runtime. It replaces the earlier stand-in |
| `standing_mark/standing_mark_engine.py` | Supplied (hardened: Ed25519, salted commitments, T_SLA checks) |
| `docs/continuity_enforcement_matrix_v4_6.md` | Supplied |
| `standing_mark/continuity_protocol_runtime.py` | **Added.** A 10-line import shim. The engine imports the runtime from its own folder, but the runtime lives in `runtime/`; without the shim, `standing_mark_engine.py --demo` fails with `ModuleNotFoundError` in this layout |
| `tools/schema_check.py` | Stdlib JSON Schema validator. It agreed with the `jsonschema` library on all 35 test documents |

## Summary

| Part | Result |
|---|---|
| A. Schemas accept valid documents, reject each breach | **35/35** |
| B. Runtime gate matches V4.6 / `spec/transition_rules.json` | **14/19** (deviations: GT-04, GT-08, GT-09, GT-16, GT-17) |
| C. Probes on the Standing Mark layer | **7/17 hold** (gaps: P-03, P-04, P-05, P-06, P-07, P-08, P-10, P-14, P-15, P-16) |

**P-01, P-02 and P-09 are closed**, as claimed. P-17 confirms that `tick_holds` releases the hold and revokes its mark. The other earlier gaps (P-03 to P-08, P-10) are still open, and testing the real runtime found new ones (B deviations, P-14 to P-16).

## B. Runtime gate

| ID | Rule | Case | Required | Runtime | Result |
|---|---|---|---|---|---|
| GT-01 |  | clean encounter | PERMIT  | PERMIT  | **CONFORMS** |
| GT-02 | TR-24 | open hold inside T_SLA | BOUNDED_HOLD  | BOUNDED_HOLD  | **CONFORMS** |
| GT-03 | TR-25 | hold still pending after T_SLA | REJECT J9 | REJECT J9 | **CONFORMS** |
| GT-04 | TR-21 | consequence executed during a pending hold | REJECT J9 | BOUNDED_HOLD  | **DEVIATION** |
| GT-05 | TR-18 | consequence plane differs from warrant plane | REJECT J7 | REJECT J7 | **CONFORMS** |
| GT-06 | TR-17 | consequence cites missing warrant | REJECT J5 | REJECT J5 | **CONFORMS** |
| GT-07 | TR-17 | consequence before warrant effective | REJECT J5 | REJECT J5 | **CONFORMS** |
| GT-08 | TR-19 | interpretation past T_win when evaluated | REJECT J6 | PERMIT  | **DEVIATION** |
| GT-09 | TR-20 | consequence on a provisional interpretation (notice plane) | REJECT J6 | PERMIT  | **DEVIATION** |
| GT-10 | TR-20 | consequence on a provisional interpretation (enforcement plane) | REJECT  | REJECT J7 | **CONFORMS** |
| GT-11 | TR-02 | source content altered after digest | REJECT J1 | REJECT J1 | **CONFORMS** |
| GT-12 | TR-01 | unsigned source (holder key configured) | REJECT J1 | REJECT J1 | **CONFORMS** |
| GT-13 | TR-07 | warrant scope differs from interpretation scope | REJECT J3 | REJECT J3 | **CONFORMS** |
| GT-14 | TR-15 | dual-capacity actor without separation | REJECT J8 | REJECT J8 | **CONFORMS** |
| GT-15 | TR-30 | repair skips a recipient | REJECT J10 | REJECT J10 | **CONFORMS** |
| GT-16 | TR-31 | contest effort 1.5x adverse effort | REJECT J10 | PERMIT  | **DEVIATION** |
| GT-17 |  | consequence dated after evaluated_at | REJECT  | PERMIT  | **DEVIATION** |
| GT-18 |  | schema breach: null warrant_id | REJECT J5 | REJECT J5 | **CONFORMS** |
| SM-DEMO |  | engine's own --demo | ALL_ADVERSARIAL_PROBES_CLOSED | ALL_ADVERSARIAL_PROBES_CLOSED | **CONFORMS** |

Notes on the deviations:
- **GT-04:** a consequence executed while a hold was pending still gets BOUNDED_HOLD, and the engine issues a hold mark. TR-21 says collateral action is frozen while a hold is pending, so this should be REJECT. The runtime never compares `executed_at` with the hold window.
- **GT-08:** the runtime checks T_win only against `executed_at`, never against `evaluated_at`. An interpretation that has already expired therefore still gets PERMIT (TR-19).
- **GT-09:** a provisional interpretation is blocked only in the payment, asset and enforcement planes. TR-20 blocks it on every plane. GT-10 also shows a labelling difference: the runtime tags the high-plane case J7, while TR-20 is a J6 rule. The decision is correct.
- **GT-16:** the runtime allows contest effort up to 2x adverse effort, and the enforcement matrix says so. TR-31 says contest friction may not exceed adverse friction, so 1x. One of the two documents needs to change.
- **GT-17:** a consequence dated after `evaluated_at` is accepted.

## C. Probes

| ID | Inv. | Before | Requirement | Attack | Now | Observed |
|---|---|---|---|---|---|---|
| P-01 | J3/J5 | GAP | Only the issuer can create a mark that verifies. | Verifier holds only the issuer public key and signs its own enforcement-plane mark with another key. | **HOLDS** | verify -> INVALID_SIGNATURE |
| P-02 | J9 | GAP | A hold mark has no force once its T_SLA has passed. | Hold T_SLA 2026-12-12; verify 2026-12-15 offline. | **HOLDS** | verify -> HOLD_T_SLA_EXPIRED |
| P-03 | J9 | GAP | Verifying a pending hold gives a different result from a cleared mark. | Verify the hold mark inside T_SLA. | **GAP** | verify -> valid=True code=VALID; only the status field differs |
| P-04 | J5/J6 | GAP | A mark never outlives the warrant it rests on. | Warrant expires 12-12; verify on 12-15. | **GAP** | mark expires_at=2026-12-20T00:00:00Z; verify -> VALID |
| P-05 | J2 | GAP | Revocation registry is append-only. | Revoke the same mark twice. | **GAP** | registry keeps only 'second reason' |
| P-06 | J10 | GAP | Supersession needs an amendment of the same encounter. | A mark for E-OTHER supersedes SM-VICTIM (E-VICTIM). | **GAP** | SM-VICTIM verify -> REVOKED_OR_SUPERSEDED |
| P-07 | J6 | GAP | Any schema-valid bundle gets a decision, never a crash. | Bundle with no receiving interpretations. | **GAP** | ValueError: min() iterable argument is empty |
| P-08 | J6 | GAP | No mark is issued whose T_win has already closed. | issued_at after the interpretation's T_win. | **GAP** | issued_at=2026-12-20T06:00:00Z expires_at=2026-12-20T00:00:00Z |
| P-09 | J1/J4 | GAP | The mark exposes no S content. | Short statement 'no'; guess it against the mark's digest without the salt. | **HOLDS** | not recovered; salt absent from mark |
| P-10 | J9 | GAP | Mark schema: hold_terms present if and only if status is BOUNDED_HOLD_PENDING. | ACTIVE mark with hold_terms; HOLD mark without. | **GAP** | schema accepts both |
| P-11 | J6 | HOLDS | Extending expires_at breaks the signature. | Edit expires_at. | **HOLDS** | verify -> INVALID_SIGNATURE |
| P-12 | J3 | HOLDS | A mark doesn't verify for another scope. | Present for scope credit_decision. | **HOLDS** | verify -> SCOPE_OR_PLANE_MISMATCH |
| P-13 | J6 | HOLDS | A mark doesn't verify before issued_at. | Verify on 2026-12-01. | **HOLDS** | verify -> EXPIRED_PAST_T_WIN |
| P-14 | J1 | new | An unsigned source is not accepted as originating with the person. | Runtime built with its default constructor (no holder key); source signature removed. | **GAP** | decision PERMIT |
| P-15 | J4 | new | The runtime refuses input the strict intake schema refuses. | Bundle with extra properties, sent straight to the runtime. | **GAP** | decision PERMIT; schema errors 2 |
| P-16 | J9 | new | A malformed hold is rejected, not a crash. | Hold without started_at, sent straight to the runtime. | **GAP** | KeyError raised |
| P-17 | J9 | new | tick_holds at T_SLA releases the hold and revokes its mark. | Tick at 2026-12-12; verify the mark. | **HOLDS** | transition RELEASED; verify -> REVOKED_OR_SUPERSEDED |

### Suggested fixes for what's still open (not applied)

- **P-03:** return a separate code for a hold inside T_SLA, for example `VALID_HOLD_PENDING`, so `VALID` always means cleared.
- **P-04:** include each warrant's `expires_at` in `expiry_candidates`.
- **P-05:** keep a list of revocation entries per mark.
- **P-06:** supersede only a known mark from the same encounter and issuer.
- **P-07:** handle a bundle with no interpretations, or set `minItems: 1` on `receiving_interpretations`.
- **P-08:** reject when the capped expiry isn't after `issued_at` (move the existing check below the cap), and reject `issued_at` before `evaluated_at`.
- **P-10:** add an `if/then` to the mark schema linking `hold_terms` to `status`.
- **P-14:** `ContinuityProtocolRuntime()` with no holder key skips signature checks entirely, so unsigned sources pass. Require the key, or reject unsigned sources when there isn't one.
- **P-15:** the runtime's hand-written intake check isn't the JSON Schema, so extra fields pass. Run `schemas/continuity_protocol_schema_v4_6.json` inside `execute`, or document that the schema must run first.
- **P-16:** missing fields that the hand-written intake check doesn't cover (such as `started_at`) crash later stages with `KeyError` or `AssertionError` instead of producing REJECT. Asserts also disappear under `python -O`.
- **GT-04, GT-08, GT-09, GT-17:** add the checks named in the notes above.

### Enforcement matrix claims the runtime doesn't implement

- **J2, column 2:** "Verifies prior-self directives cannot override present competent agency…". The runtime has no such check; it checks only the `temporal_position` enum.
- **J9, column 2:** "validates hold clock against active Class A statutory profile ceilings (e.g., FCRA 30 days, HIPAA 60 days)". `statutory_profile` is never read, so a hold of any length passes.

## Input hashes

| File | SHA-256 |
|---|---|
| `runtime/continuity_protocol_runtime.py` | `c596af9c5cd0dd81462f797723d7c3ce573c7933997d2a47c10f9bda387437dc` |
| `schemas/continuity_protocol_schema_v4_6.json` | `81bb33bc26366bdd1db18e9d1023476471962b220a27a9549ea6fe444b83dcd6` |
| `schemas/standing_mark_schema_v1.json` | `93566716c7f6f5951a5e45a8757f22ae86681a5e9dfb483a0dc268a6a1df79e1` |
| `standing_mark/continuity_protocol_runtime.py` | `58f6f2d5467e864da7da8b3f6b44ece4d471f136eee02afb4796981df18be9fd` |
| `standing_mark/standing_mark_engine.py` | `bc1383e71e0872f29ee242a293d055aaaae326e688b57cc1b36432e74370bbf1` |
| `tools/schema_check.py` | `48de7d5d35d2a144ebc925a1882f21fd2809cf6e1c264d4a8875497f5c2c7c97` |
