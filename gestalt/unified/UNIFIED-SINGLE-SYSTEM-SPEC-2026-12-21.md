# Wheeler Hubbell Unified Single-System Specification (A2A / M2M Architecture)

Status: Authoritative Single-System Unification Spec — relayed by Justin
2026-12-21. This file reconstructs the relayed spec from the parent
brief; the Verification Notes at the end are Muse's, clearly separated.
Relayed text governs architecture; code/live state governs wire format;
mismatches are named, never silently reconciled.

Date: December 21, 2026
Scope: Collapses the parallel Epistemic/402 stack
(continuity-of-identity-conformance + whp-402-gateway) and Economic
Value-Lineage stack (Charter v3.0 + Originating Value Continuity +
Canonical Settlement v5) into one unified A2A/M2M system with zero
duplicate runtimes, zero duplicate ledgers, zero SaaS framing.

## 1. Five Hard Unification Rules

1. **One Invariant Evaluator (Machine One):**
   `runtime/continuity_protocol_runtime.py` (J1–J10, S ≠ R ≠ C,
   PERMIT / BOUNDED_HOLD / REJECT, `tick_holds()`) is the sole authority
   and invariant evaluator. Duplicate evaluators in earlier Drive
   branches are frozen as append-only historical lineage.
2. **One Cryptographic Attestation Primitive:**
   `standing_mark_schema_v1.json` (Ed25519-signed, salted SHA-256
   zero-leakage, ACTIVE_VERIFIED / BOUNDED_HOLD [see Verification
   Notes], 5-step offline verification with revocation checked second)
   is the sole machine-to-machine standing and authorization artifact.
3. **One M2M Execution & Settlement Rail (Machine Two):** the live
   HTTP 402 gateway (standing.wheelerhubbellpublishing.com,
   x402Version 2, Base Mainnet eip155:8453 USDC via PayAI) is Machine
   Two. It meters calls, settles payment proofs, enforces replay
   defense, orchestrates cross-boundary execution — without ever
   self-certifying reception or mutating originating obligations.
4. **One Orthogonal Plane Tuple** `(execution_plane, value_plane)` on
   every governed transition:
   - execution_plane: INFORMATION_RECORD | EVALUATION | PAYMENT |
     ASSET | ENFORCEMENT
   - value_plane: ASSET_TITLE | ECONOMIC | ACCOUNT |
     INSTRUCTION_PAYMENT | RECEPTION
5. **One Append-Only Evidence Ledger & Non-Self-Certification Rule:**
   every admitted or refused transition appends to one hash-chained
   ledger schema. No sending adapter, gateway, or facilitator may
   self-certify reception or discharge (`observer_id !=
   sending_adapter_id` and `held_minor_units == 0`).

## 2. Role Mapping

- **Machine One** (upstream authority & invariant gate):
  continuity-of-identity-conformance (schemas/, runtime/,
  standing_mark/). Binds principal_id, acting_natural_person_id,
  capacity_role, object_id. Corporate marks signed by `key_whp_corp`;
  individual creditor/licensor warrants signed strictly offline by
  `key_justin_ind`. Evaluates J1–J10, SINGLE_OBJECT_ONLY_NO_MERGE,
  T_SLA ceilings. Never touches external payment rails or claims
  external settlement.
- **Machine Two** (A2A/M2M 402 execution rail): whp-402-gateway on
  Fly.io. Operates strictly as WHEELER_HUBBELL_PUBLISHING_INC
  (did:web:standing.wheelerhubbellpublishing.com). Holds
  `key_whp_corp` only; never `key_justin_ind`. Enforces HTTP 402
  (PAYMENT-SIGNATURE), Base USDC settlement to whpublishing.base.eth,
  single-use replay store, tick_holds(). Never writes ASSET_TITLE,
  ECONOMIC, or RECEPTION.
- **Independent Reception Verifier:** offline Ed25519 verifier
  (guard/ MIT SDKs) + independent observer
  (`observer_id != sending_adapter_id`). Zero network call to WHP for
  mark verification. For REC-001, only cleared unencumbered reception
  (`held_minor_units == 0`) authorizes dual-book reduction.

## 3. Unified Plane Admissibility Contract

Every transition declares both planes; cross-plane jump without an
explicit Transition Warrant (J5) is rejected before execution.

| Transition | (execution, value) | Permitted | Forbidden |
|---|---|---|---|
| Originating Title / IP License (VO-EPT-001, WHP-IP-001) | (ASSET, ASSET_TITLE) | Title in JUSTIN_NATURAL_PERSON, bounded license to WHP | Alteration by gateway/facilitator/bank holds |
| Economic Object Recognition (REC-001, HSC-2026-11-24) | (ASSET, ECONOMIC) | Isolated principal, SINGLE_OBJECT_ONLY_NO_MERGE | Merging REC-001 ($14,999.99) with HSC ($150,000); reduction by unverified instructions |
| HTTP 402 Metering (/v1/evaluate, /v1/marks/issue) | (PAYMENT, INSTRUCTION_PAYMENT) | Settle USDC $0.10/$1.00 to treasury, unlock evaluation | Self-certify reception; mutate ASSET_TITLE/ECONOMIC |
| Standing Mark Issuance / Bounded Hold | (EVALUATION, INSTRUCTION_PAYMENT) | Signed ACTIVE_VERIFIED or BOUNDED_HOLD mark (or GW-07 refusal receipt) | Provisional/held marks triggering irreversible execution (J6, J9) |
| Counterparty Verification / Cleared Discharge (VCH-xxxx) | (ENFORCEMENT, RECEPTION) | Offline 5-step verify; independent cleared receipt | Sender/gateway as own observer |

## 4. End-to-End Wire Flow (6 steps)

1. Discovery: `/.well-known/x402.json`, `/.well-known/agent.json`,
   `/v1/public-key`, `/llms.txt`, x402scan, MCP Registry
   (com.wheelerhubbellpublishing/standing-mark).
2. Strict intake & unpaid 402 challenge: bundle to /v1/evaluate or
   /v1/marks/issue; malformed/client `issued_at` → 400 zero charge;
   else 402 with x402Version 2 Base USDC terms.
3. Settlement (INSTRUCTION_PAYMENT): EIP-3009 PAYMENT-SIGNATURE;
   PayAI settles eip155:8453 to treasury; spent proof recorded, replay
   blocked.
4. Machine One gate: pinned conformance runtime verifies S≠R≠C,
   salted commitments, capacity, SINGLE_OBJECT_ONLY_NO_MERGE, plane
   admissibility, T_SLA → PERMIT / BOUNDED_HOLD / REJECT.
5. Signed output & hash-chained ledger: mark under `key_whp_corp`
   (hold_terms/T_SLA if held), or GW-07 signed refusal receipt
   (charged: true, violated invariants, request hash, tx hash). Both
   append one canonical ledger record (correlation_id, planes,
   tx_hash, standing_mark_id / receipt_digest).
6. Independent offline verification (RECEPTION): guard/ 5-step order
   — (1) signature, (2) revocation, (3) T_win/T_SLA expiry,
   (4) plane/scope, (5) salted source digest. Economic discharge:
   independent observer confirms held_minor_units == 0 before VCH-xxxx.

## 5. Backward-Compatible Schema Extension

Optional `lineage_binding` on encounter bundles and ledger entries:

```json
"lineage_binding": {
  "correlation_id": "uuid-v4",
  "principal_id": "WHEELER_HUBBELL_PUBLISHING_INC | JUSTIN_NATURAL_PERSON",
  "acting_natural_person_id": "JUSTIN_NATURAL_PERSON",
  "capacity_role": "CORPORATE_ISSUER | PRESIDENT_OF_WHP | INDIVIDUAL_CREDITOR | INDIVIDUAL_LICENSOR",
  "value_plane": "ASSET_TITLE | ECONOMIC | ACCOUNT | INSTRUCTION_PAYMENT | RECEPTION",
  "economic_object_id": "REC-001 | HSC-2026-11-24 | null",
  "isolation_policy": "SINGLE_OBJECT_ONLY_NO_MERGE",
  "observer_id": "string | null"
}
```

Enforcement when present: reject multi-object / REC-001+HSC merge;
reject principal/key mismatch (JUSTIN signed by `key_whp_corp`, WHP
signed by `key_justin_ind`); reject RECEPTION discharge with observer
null, observer == sender, or held_minor_units > 0.

## 6. Repository & Offline Boundary

Two repos, one system, plus offline governance. See FROZEN-LINEAGE.md
for the surface table. Public conformance repo excludes keys, treasury
config, license, balances, USPTO. Private gateway excludes
`key_justin_ind`, personal credentials, economic-plane writes.
Offline holds `key_justin_ind`, title, license, two-book ledger, USPTO.

## 7. Retired Legacy Branches

Frozen append-only; see FROZEN-LINEAGE.md.

## 8. Three-Step Execution Plan

1. Commit lineage_binding + adoption kit to conformance repo,
   preserving 35/35 schemas, 19/19 runtime, 17/17 probes, adding
   dual-principal and independent-observer regression tests.
2. Pin gateway (Machine Two) to updated conformance; emit unified
   hash-chained ledger receipt on /v1/evaluate and /v1/marks/issue;
   corp key strictly corporate; single-machine SQLite until traffic
   requires shared Postgres.
3. Freeze prior Drive settlement servers as archive lineage.

---

## Verification Notes (Muse, 2026-12-21 — not relayed text)

Checked against live repo tree (GitHub API), live gateway endpoints,
and pre-existing local trees. A fresh clone made during this pass
failed an execution-risk check and was not run, copied, or used;
staging bases are the pre-existing local trees.

Matches:
- `runtime/continuity_protocol_runtime.py` exists live and locally;
  PERMIT / BOUNDED_HOLD / REJECT and `tick_holds()` present.
- `schemas/standing_mark_schema_v1.json` exists live and locally.
- Live `/.well-known/x402.json`: x402Version 2, PAYMENT-SIGNATURE,
  eip155:8453, USDC asset, payTo = WHP treasury, /v1/evaluate
  100000 ($0.10), /v1/marks/issue 1000000 ($1.00). Health ok,
  protocol 4.6, issuer whp-standing-mark-authority-v1.
- GW-07 exists in gateway code: signed paid-evaluation receipt for
  refused issuance (gateway/server.py). tick_holds_durable present.

Mismatches (code governs wire; smallest true move = name, not rename):
- Mark status strings: relayed spec says `BOUNDED_HOLD`; schema enum
  and engine emit `ACTIVE_VERIFIED` / `BOUNDED_HOLD_PENDING`.
  BOUNDED_HOLD is the gate decision, BOUNDED_HOLD_PENDING the mark
  status. Wire format unchanged.
- Local conformance tree is stale vs live repo (no guard/, adapters/,
  benchmark/, gestalt/ locally; all present live). Staging changes are
  file-level and apply onto live tree.
- Charter v3.0 not in workspace/memory record searched (prior pass);
  contents not invented. v5.2 zip contaminated, never published.
- REC-001 $14,999.99 governing (second cent unresolved, Justin's
  call); HSC $150,000 separate. Recorded ≠ usable; no external
  revenue; settles are Justin-funded smoke.
