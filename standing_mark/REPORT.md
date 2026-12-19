# Standing Mark & Strict Intake: Conformance Report

Reproduce: `python3 standing_mark/run_standing_mark_tests.py --check` (prints `REPRODUCED` on a byte-for-byte match with `results.json`). Standard library only.

## What was added

| File | Origin |
|---|---|
| `schemas/continuity_protocol_schema_v4_6.json` | Supplied, unchanged |
| `schemas/standing_mark_schema_v1.json` | Supplied, unchanged |
| `standing_mark/Standing_Mark_Engine.py` | Supplied, unchanged |
| `standing_mark/continuity_protocol_runtime.py` | **Stand-in, written for this package.** The engine imports this module but the original wasn't supplied. It implements only the interface the engine calls, and each check is tagged with a rule from `spec/transition_rules.json`. Swap in the original to test that instead |
| `tools/schema_check.py` | Stdlib JSON Schema validator covering every keyword these schemas use. It agreed with the `jsonschema` library (Draft 2020-12, format checking on) on all 32 test documents |
| `standing_mark/run_standing_mark_tests.py`, `results.json` | Test runner and committed results |

## Summary

| Part | Result |
|---|---|
| A. Schemas accept valid documents and reject each listed breach | **32/32** |
| B. Runtime gate and engine (issue / hold / refuse, zero raw S in mark, schema-valid marks, engine's own demo) | **17/17** |
| C. Attack probes on the Standing Mark layer | **3/13 hold, 10 gaps** |

Parts A and B pass. Part C finds gaps in the engine and mark schema, which are listed below. They are recorded, not fixed: the supplied files are unchanged.

## C. Probes

| ID | Inv. | Requirement | Attack | Result | Observed |
|---|---|---|---|---|---|
| P-01 | J3/J5 | Only the issuer can create a mark that verifies. | A verifier holds the shared HMAC key (verify_standing_mark needs it) and signs its own enforcement-plane mark. | **GAP** | verify -> VALID |
| P-02 | J9 | A BOUNDED_HOLD_PENDING mark has no force once its hold's T_SLA has passed. | Hold T_SLA is 2026-12-12; counterparty verifies on 2026-12-15. | **GAP** | verify -> VALID (status BOUNDED_HOLD_PENDING) |
| P-03 | J9 | A counterparty can't mistake a pending hold for cleared integrity: verification must differ. | Verify the hold mark inside T_SLA. | **GAP** | verify -> valid=True code=VALID; only the status field differs |
| P-04 | J5/J6 | A mark never outlives the warrant it rests on. | Warrant expires 2026-12-12; mark requested to 2026-12-20; verify on 2026-12-15. | **GAP** | mark expires_at=2026-12-20T00:00:00Z; verify on 12-15 -> VALID |
| P-05 | J2 | Revocation registry is append-only: earlier entries survive. | Revoke the same mark twice. | **GAP** | registry keeps only: 'second reason' |
| P-06 | J10 | Supersession needs an amendment of the same encounter. | A mark for encounter E-OTHER names SM-VICTIM (encounter E-VICTIM) as superseded. | **GAP** | SM-VICTIM verify -> REVOKED_OR_SUPERSEDED |
| P-07 | J6 | Any bundle the intake schema admits gets a decision, never a crash. | Schema-valid bundle with no receiving interpretations. | **GAP** | ValueError: min() iterable argument is empty |
| P-08 | J6 | No mark is issued whose T_win has already closed. | issued_at 2026-12-20T06:00 is after the interpretation's T_win (2026-12-20T00:00). | **GAP** | issued: issued_at=2026-12-20T06:00:00Z expires_at=2026-12-20T00:00:00Z |
| P-09 | J1/J4 | The mark exposes no S content. | Source statement is a short answer; guess it against commitments.source_digests. | **GAP** | recovered 'no' from the unsalted digest |
| P-10 | J9 | Mark schema: hold_terms present if and only if status is BOUNDED_HOLD_PENDING. | ACTIVE_VERIFIED mark carrying hold_terms; BOUNDED_HOLD_PENDING mark with hold_terms null. | **GAP** | schema accepts both |
| P-11 | J6 | Extending expires_at breaks the signature. | Edit expires_at on a signed mark. | **HOLDS** | verify -> INVALID_SIGNATURE |
| P-12 | J3 | A mark does not verify for another scope. | Present the mark for scope 'credit_decision'. | **HOLDS** | verify -> SCOPE_OR_PLANE_MISMATCH |
| P-13 | J6 | A mark does not verify before issued_at. | Verify on 2026-12-01. | **HOLDS** | verify -> EXPIRED_PAST_T_WIN |

### Suggested fixes (not applied)

- **P-01:** Sign marks with an asymmetric key, for example Ed25519, so verifiers hold only the public key. With HMAC, anyone who can verify can also forge.
- **P-02, P-03:** In `verify_standing_mark`, give a hold its own result code (for example `VALID_HOLD_PENDING`), and reject once `hold_terms.t_sla_expires_at` has passed.
- **P-04:** Cap `expires_at` at the earliest of: requested expiry, each interpretation's T_win, each warrant's `expires_at` and, for holds, T_SLA.
- **P-05:** Keep a list of revocation entries per mark instead of one overwritten dict entry.
- **P-06:** Supersede a mark only if the registry knows it and it belongs to the same encounter and issuer.
- **P-07:** Handle bundles with no interpretation, or require `minItems: 1` for `receiving_interpretations` in the intake schema.
- **P-08:** Refuse to issue when `issued_at` is before `evaluated_at`, or when the capped expiry isn't after `issued_at`. Run the existing check after the cap, not before.
- **P-09:** Commit with a salted or keyed hash, such as HMAC(holder key, content), instead of the bare SHA-256 of S.
- **P-10:** Add an `if/then` to the mark schema that requires `hold_terms` to be an object when status is `BOUNDED_HOLD_PENDING` and null otherwise.

## Part A and B detail

Every case, with its expected and actual outcome, is in `results.json`.

## Input hashes

| File | SHA-256 |
|---|---|
| `schemas/continuity_protocol_schema_v4_6.json` | `954c88737cd8585c77ab05561351b4bc320fd6f16b9cd5e227942d219cca009a` |
| `schemas/standing_mark_schema_v1.json` | `93566716c7f6f5951a5e45a8757f22ae86681a5e9dfb483a0dc268a6a1df79e1` |
| `standing_mark/Standing_Mark_Engine.py` | `267430db469c814f819443ac6a3a7089f16c40a427b643b7f30806a66dbb0e68` |
| `standing_mark/continuity_protocol_runtime.py` | `65170df3c613e8105fea9fcd8c8ada37054154a280f13e9eefa757f13bcce038` |
| `tools/schema_check.py` | `48de7d5d35d2a144ebc925a1882f21fd2809cf6e1c264d4a8875497f5c2c7c97` |
