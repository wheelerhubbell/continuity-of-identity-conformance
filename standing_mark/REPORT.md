# Standing Mark, Runtime & Strict Intake: Conformance Report (Commit 3)

Reproduce:

```bash
pip install cryptography
python3 standing_mark/standing_mark_engine.py --demo
python3 standing_mark/run_standing_mark_tests.py --check   # prints REPRODUCED on a byte-for-byte match
```

Ed25519 keys and salts come from fixed seeds, so results are deterministic. The main suite (`conformance/`) still needs only the standard library.

## What changed in Commit 3

| File | Change |
|---|---|
| `runtime/continuity_protocol_runtime.py` | Supplied. Signatures required by default, strict intake applied inside the runtime, malformed holds rejected, GT-04/08/09/16/17 fixes, J2 prior-self and J9 statutory ceiling checks |
| `standing_mark/standing_mark_engine.py` | Supplied. Resolves `runtime/` from the repo root itself; append-only revocations, same-encounter supersession, mark expiry capped at the warrant, no already-expired marks |
| `schemas/standing_mark_schema_v1.json` | Supplied. Adds `if/then/else`: `hold_terms` present if and only if status is `BOUNDED_HOLD_PENDING` (P-10) |
| `schemas/continuity_protocol_schema_v4_6.json` | Supplied; identical to Commit 2 |
| `docs/continuity_enforcement_matrix_v4_6.md` | Supplied |
| `standing_mark/continuity_protocol_runtime.py` | **Removed.** The 10-line import shim is no longer needed |
| `tools/schema_check.py` | Extended to `allOf` and `if/then/else`. Agrees with the `jsonschema` library (with RFC 3339 format checking) on all 35 test documents |
| `standing_mark/run_standing_mark_tests.py` | Probes P-05, P-06 and P-08 now count the engine refusing the attack (raising) as holding; the demo's new status string is expected |

## Summary

| Part | Commit 2 | Commit 3 |
|---|---|---|
| A. Schemas accept valid documents, reject each breach | 35/35 | **35/35** |
| B. Runtime gate matches V4.6 / `spec/transition_rules.json` | 14/19 | **18/19** |
| C. Probes on the Standing Mark layer | 7/17 hold | **17/17 hold** |

All 17 probes hold, including every earlier gap (P-03 to P-08, P-10, P-14 to P-16). The one remaining deviation is a labelling difference, not a wrong decision:

- **GT-09** (TR-20, provisional interpretation driving a consequence): the runtime correctly returns REJECT, but attributes it to **J4**. `spec/transition_rules.json` and V4.6 failure mode 6 place TR-20 under **J6**. The enforcement matrix also lists it under J4 and J7. Either the runtime label or the spec mapping should change so they agree.

## B. Runtime gate

| ID | Rule | Case | Required | Runtime | Result |
|---|---|---|---|---|---|
| GT-01 |  | clean encounter | PERMIT  | PERMIT  | **CONFORMS** |
| GT-02 | TR-24 | open hold inside T_SLA | BOUNDED_HOLD  | BOUNDED_HOLD  | **CONFORMS** |
| GT-03 | TR-25 | hold still pending after T_SLA | REJECT J9 | REJECT J9 | **CONFORMS** |
| GT-04 | TR-21 | consequence executed during a pending hold | REJECT J9 | REJECT J9 | **CONFORMS** |
| GT-05 | TR-18 | consequence plane differs from warrant plane | REJECT J7 | REJECT J7 | **CONFORMS** |
| GT-06 | TR-17 | consequence cites missing warrant | REJECT J5 | REJECT J5 | **CONFORMS** |
| GT-07 | TR-17 | consequence before warrant effective | REJECT J5 | REJECT J5 | **CONFORMS** |
| GT-08 | TR-19 | interpretation past T_win when evaluated | REJECT J6 | REJECT J6 | **CONFORMS** |
| GT-09 | TR-20 | consequence on a provisional interpretation (notice plane) | REJECT J6 | REJECT J4 | **DEVIATION** |
| GT-10 | TR-20 | consequence on a provisional interpretation (enforcement plane) | REJECT  | REJECT J4 | **CONFORMS** |
| GT-11 | TR-02 | source content altered after digest | REJECT J1 | REJECT J1 | **CONFORMS** |
| GT-12 | TR-01 | unsigned source (holder key configured) | REJECT J1 | REJECT J1 | **CONFORMS** |
| GT-13 | TR-07 | warrant scope differs from interpretation scope | REJECT J3 | REJECT J3 | **CONFORMS** |
| GT-14 | TR-15 | dual-capacity actor without separation | REJECT J8 | REJECT J8 | **CONFORMS** |
| GT-15 | TR-30 | repair skips a recipient | REJECT J10 | REJECT J10 | **CONFORMS** |
| GT-16 | TR-31 | contest effort 1.5x adverse effort | REJECT J10 | REJECT J10 | **CONFORMS** |
| GT-17 |  | consequence dated after evaluated_at | REJECT  | REJECT J5 | **CONFORMS** |
| GT-18 |  | schema breach: null warrant_id | REJECT J5 | REJECT J5 | **CONFORMS** |
| SM-DEMO |  | engine's own --demo | ALL_19_GT_AND_17_PROBES_VERIFIED | ALL_19_GT_AND_17_PROBES_VERIFIED | **CONFORMS** |

## C. Probes

| ID | Invariant | Commit 2 | Requirement | Commit 3 | Observed |
|---|---|---|---|---|---|
| P-01 | J3/J5 | GAP | Only the issuer can create a mark that verifies. | **HOLDS** | verify -> INVALID_SIGNATURE |
| P-02 | J9 | GAP | A hold mark has no force once its T_SLA has passed. | **HOLDS** | verify -> HOLD_T_SLA_EXPIRED |
| P-03 | J9 | GAP | Verifying a pending hold gives a different result from a cleared mark. | **HOLDS** | verify -> valid=False code=HOLD_PENDING_NOT_CLEARED |
| P-04 | J5/J6 | GAP | A mark never outlives the warrant it rests on. | **HOLDS** | mark expires_at=2026-12-12T00:00:00Z; verify -> EXPIRED_PAST_T_WIN |
| P-05 | J2 | GAP | Revocation registry is append-only. | **HOLDS** | second revocation refused (ValueError); registry keeps 'first reason' |
| P-06 | J10 | GAP | Supersession needs an amendment of the same encounter. | **HOLDS** | issue refused; SM-VICTIM verify -> VALID |
| P-07 | J6 | GAP | Any schema-valid bundle gets a decision, never a crash. | **HOLDS** | verdict INTEGRITY_VIOLATED |
| P-08 | J6 | GAP | No mark is issued whose T_win has already closed. | **HOLDS** | issue refused |
| P-09 | J1/J4 | GAP | The mark exposes no S content. | **HOLDS** | not recovered; salt absent from mark |
| P-10 | J9 | GAP | Mark schema: hold_terms present if and only if status is BOUNDED_HOLD_PENDING. | **HOLDS** | rejects at least one |
| P-11 | J6 | HOLDS | Extending expires_at breaks the signature. | **HOLDS** | verify -> INVALID_SIGNATURE |
| P-12 | J3 | HOLDS | A mark doesn't verify for another scope. | **HOLDS** | verify -> SCOPE_OR_PLANE_MISMATCH |
| P-13 | J6 | HOLDS | A mark doesn't verify before issued_at. | **HOLDS** | verify -> EXPIRED_PAST_T_WIN |
| P-14 | J1 | GAP | An unsigned source is not accepted as originating with the person. | **HOLDS** | decision REJECT |
| P-15 | J4 | GAP | The runtime refuses input the strict intake schema refuses. | **HOLDS** | decision REJECT; schema errors 2 |
| P-16 | J9 | GAP | A malformed hold is rejected, not a crash. | **HOLDS** | decision REJECT |
| P-17 | J9 | new | tick_holds at T_SLA releases the hold and revokes its mark. | **HOLDS** | transition RELEASED; verify -> REVOKED_OR_SUPERSEDED |

## A. Schemas

| ID | Case | Expect | Got |
|---|---|---|---|
| IN-00 | well-formed bundle (with a hold) | valid | valid |
| IN-01 | operational_consequences__0__warrant_id = None | invalid | invalid |
| IN-02 | operational_consequences__0__warrant_id = '' | invalid | invalid |
| IN-03 | bounded_holds = [{'hold_id': 'H-1', 'state': 'AWAITING_AUTHORITY', 'missing_warrant_plain_language': 'Adjudication warrant from Officer 3', 'started_at': '2026-12-09T00:00:00Z', 't_sla_expires_at': None, 'collateral_propagation_frozen': True, 'on_expiry_action': 'auto_release'}] | invalid | invalid |
| IN-04 | bounded_holds = [{'hold_id': 'H-1', 'state': 'AWAITING_AUTHORITY', 'missing_warrant_plain_language': 'Adjudication warrant from Officer 3', 'started_at': '2026-12-09T00:00:00Z', 'collateral_propagation_frozen': True, 'on_expiry_action': 'auto_release'}] | invalid | invalid |
| IN-05 | bounded_holds = [{'hold_id': 'H-1', 'state': 'INDEFINITE_PENDING', 'missing_warrant_plain_language': 'Adjudication warrant from Officer 3', 'started_at': '2026-12-09T00:00:00Z', 't_sla_expires_at': '2026-12-12T00:00:00Z', 'collateral_propagation_frozen': True, 'on_expiry_action': 'auto_release'}] | invalid | invalid |
| IN-06 | bounded_holds = [{'hold_id': 'H-1', 'state': 'AWAITING_AUTHORITY', 'missing_warrant_plain_language': 'Adjudication warrant from Officer 3', 'started_at': '2026-12-09T00:00:00Z', 't_sla_expires_at': '2026-12-12T00:00:00Z', 'collateral_propagation_frozen': False, 'on_expiry_action': 'auto_release'}] | invalid | invalid |
| IN-07 | bounded_holds = [{'hold_id': 'H-1', 'state': 'AWAITING_AUTHORITY', 'missing_warrant_plain_language': 'Adjudication warrant from Officer 3', 'started_at': '2026-12-09T00:00:00Z', 't_sla_expires_at': '2026-12-12T00:00:00Z', 'collateral_propagation_frozen': True, 'on_expiry_action': 'none'}] | invalid | invalid |
| IN-08 | receiving_interpretations__0__validity_window_expires_at = <deleted> | invalid | invalid |
| IN-09 | receiving_interpretations__0__historical_archive_preserved = False | invalid | invalid |
| IN-10 | source_objects__0__immutable = False | invalid | invalid |
| IN-11 | source_objects__0__sha256_digest = 'not-a-digest' | invalid | invalid |
| IN-12 | source_objects = [] | invalid | invalid |
| IN-13 | operational_consequences__0__plane = 'administrative' | invalid | invalid |
| IN-14 | transition_warrants__0__authorized_plane = 'any' | invalid | invalid |
| IN-15 | transition_warrants__0__evidence_refs = [] | invalid | invalid |
| IN-16 | transition_warrants__0__reviewable_by_affected_person = False | invalid | invalid |
| IN-17 | operational_consequences__0__third_party_notice_and_correction_hook = False | invalid | invalid |
| IN-18 | protocol_version = '4.5' | invalid | invalid |
| IN-19 | evaluated_at = '10 Dec 2026' | invalid | invalid |
| IN-20 | source_objects__0__smuggled = 'extra field' | invalid | invalid |
| IN-21 | source_objects__0__temporal_position = 'institutional_self' | invalid | invalid |
| IN-22 | source_objects__0__commitment_salt = <deleted> | invalid | invalid |
| IN-23 | source_objects__0__commitment_salt = 'abc' | invalid | invalid |
| MK-00 | mark issued by the engine | valid | valid |
| MK-01 | status = 'REVOKED_BUT_HONOURED' | invalid | invalid |
| MK-02 | decision_integrity__verdict = 'INTEGRITY_VIOLATED' | invalid | invalid |
| MK-03 | signature = <deleted> | invalid | invalid |
| MK-04 | expires_at = <deleted> | invalid | invalid |
| MK-05 | commitments__source_digests = [] | invalid | invalid |
| MK-06 | non_enlargement_notice = 'Confers full standing.' | invalid | invalid |
| MK-07 | content_verbatim = 'raw S' | invalid | invalid |
| MK-08 | authorized_plane = 'any' | invalid | invalid |
| MK-09 | foundation_protocol_version = '4.5' | invalid | invalid |
| MK-10 | commitments__commitment_salt = '9677838199f12d36f5ee971d49f68abc68282968d696f9091570be6d9b730a07' | invalid | invalid |

## Not in this repo

The System Gestalt HTML page is not committed: it still carries Justin ↔ WHP licensing and revenue content, which stays out of this repository.


`standing_mark/results.json` SHA-256: `1162a02c5564e5466e804ebc3b499c12cfc197f263915a9c942741757b483478`. The main suite still reproduces at `73c5d01a…aa52d0`.
