# Wheeler Hubbell Unified Single-System Specification (A2A / M2M Architecture)

**Version:** v1.3 (precision fix, 2026-12-21; supersedes v1.2, which remains append-only lineage)
**Changes in v1.3 (append-only note):**
1. Gate decision and mark status separated explicitly everywhere: runtime gate decision `PERMIT / BOUNDED_HOLD / REJECT` vs wire mark status `ACTIVE_VERIFIED / BOUNDED_HOLD_PENDING`; decision↔status mapping table added (§1). Fixes v1.2 conflation in §1.1 and §4 steps 4–5.
2. `REC-001` remaining **$14,999.98** (Justin decided 2026-12-21, verified Dec 4 cent counts; see `BALANCE-DECISION-RECORD.md`); `HSC-2026-11-24` $150,000 separate. $14,999.99 appears only as the superseded Checkpoint figure.
3. `lineage_binding`, adapters, `WHP-Bench`, and GitHub Action stated in present tense as live (commits `ec49b00`, `087c00e`); §8 step 1 marked done.

**Status:** Authoritative Single-System Unification Spec  
**Date:** December 21, 2026 (v1.3)  
**Scope:** Collapses the parallel Epistemic/402 stack (`continuity-of-identity-conformance` + `whp-402-gateway`) and Economic Value-Lineage stack (*Charter v3.0* + *Originating Value Continuity* + *Canonical Settlement v5*) into **one unified A2A/M2M system** with zero duplicate runtimes, zero duplicate ledgers, and zero external product-category compression.

---

## 1. Five Hard Unification Rules (Eliminating Fragmentation)

1. **One Invariant Evaluator (Machine One):** `runtime/continuity_protocol_runtime.py` (`J1`–`J10`, `S ≠ R ≠ C`, `PERMIT / BOUNDED_HOLD / REJECT` gate decisions, `tick_holds()`) is the sole authority and invariant evaluator. Duplicate evaluators in earlier Drive branches are frozen as append-only historical lineage.
2. **One Cryptographic Attestation Primitive:** `standing_mark_schema_v1.json` (Ed25519-signed, salted SHA-256 zero-leakage, `ACTIVE_VERIFIED` / `BOUNDED_HOLD_PENDING`, 5-step offline verification with revocation checked second) is the sole machine-to-machine standing and authorization artifact.

   **Gate decision ↔ mark status (two fields, never conflated):**

   | Runtime gate decision (Machine One) | Wire mark status (`standing_mark_schema_v1.json`) | Signed output |
   | :--- | :--- | :--- |
   | `PERMIT` | `ACTIVE_VERIFIED` | Standing Mark |
   | `BOUNDED_HOLD` | `BOUNDED_HOLD_PENDING` | Standing Mark with `hold_terms` / `T_SLA` |
   | `REJECT` | — (no mark issued) | `GW-07` signed refusal receipt |
3. **One Machine-to-Machine Execution & Settlement Rail (Machine Two):** The live HTTP 402 gateway (`standing.wheelerhubbellpublishing.com`, `x402Version: 2`, Base Mainnet `eip155:8453` USDC via PayAI) **is** Machine Two. It meters calls, settles payment proofs, enforces replay defense, and orchestrates cross-boundary execution—without ever self-certifying reception or mutating originating economic obligations.
4. **One Orthogonal Plane Tuple `(execution_plane, value_plane)`:** Instead of two competing 5-plane lists, every governed transition carries an explicit ordered pair:
   - `execution_plane` (Continuity v4.6 `J7`): `INFORMATION_RECORD | EVALUATION | PAYMENT | ASSET | ENFORCEMENT`
   - `value_plane` (Originating Value Continuity): `ASSET_TITLE | ECONOMIC | ACCOUNT | INSTRUCTION_PAYMENT | RECEPTION`
5. **One Append-Only Evidence Ledger & Non-Self-Certification Rule:** Every admitted or refused transition appends to one hash-chained ledger schema. No sending adapter, gateway, or facilitator may self-certify reception or obligation discharge (`observer_id != sending_adapter_id` and `held_minor_units == 0`).

---

## 2. Role Mapping: Machine One, Machine Two, and Independent Reception

| Architectural Role | Single Canonical Implementation | Principal & Key Custody | Hard Architectural Boundary |
| :--- | :--- | :--- | :--- |
| **Machine One (Upstream Authority & Invariant Gate)** | `continuity-of-identity-conformance` (`schemas/`, `runtime/`, `standing_mark/`) | Binds `principal_id`, `acting_natural_person_id`, `capacity_role`, and `object_id`. Corporate marks signed by `key_whp_corp`; individual creditor/licensor warrants signed strictly offline by `key_justin_ind`. | Evaluates `J1`–`J10`, `SINGLE_OBJECT_ONLY_NO_MERGE`, and `T_SLA` ceilings. Never touches external payment rails or claims external settlement. |
| **Machine Two (A2A / M2M 402 Execution Rail)** | `whp-402-gateway` on Fly.io (`standing.wheelerhubbellpublishing.com`) | Operates strictly as `WHEELER_HUBBELL_PUBLISHING_INC` (`did:web:standing.wheelerhubbellpublishing.com`). Holds `key_whp_corp` only; never holds `key_justin_ind`. | Enforces `HTTP 402` (`PAYMENT-SIGNATURE`), Base Mainnet USDC settlement to `whpublishing.base.eth`, single-use replay store, and `tick_holds()`. Never writes to `ASSET_TITLE`, `ECONOMIC`, or `RECEPTION`. |
| **Independent Reception Verifier** | Offline Ed25519 Verifier (`guard/` MIT SDKs) + Independent Observer (`observer_id != sending_adapter_id`) | Run by receiving counterparty agents (for A2A Standing Marks) or independent ledger observer (for `VCH-xxxx` economic discharges). | Zero network call to WHP required for mark verification. For economic obligations (`REC-001`), only cleared, unencumbered reception (`held_minor_units == 0`) authorizes a dual-book reduction. |

---

## 3. Unified Plane Admissibility Contract

Every state transition in the unified system must declare both `execution_plane` and `value_plane`. Any cross-plane jump without an explicit Transition Warrant (`J5`) is rejected before execution:

| Transition Type | Allowed `(execution_plane, value_plane)` | Permitted Effect | Forbidden Effect |
| :--- | :--- | :--- | :--- |
| **Originating Title / IP License (`VO-EPT-001`, `WHP-IP-001`)** | `(ASSET, ASSET_TITLE)` | Anchors primary title in `JUSTIN_NATURAL_PERSON` and bounded license to WHP. | Cannot be altered by gateway traffic, facilitator events, or bank holds. |
| **Economic Object Recognition (`REC-001`, `HSC-2026-11-24`)** | `(ASSET, ECONOMIC)` | Records isolated principal under `SINGLE_OBJECT_ONLY_NO_MERGE`. | Cannot merge `REC-001` (\$14,999.98 remaining; Justin decided 2026-12-21 the verified Dec 4 cent counts — superseded Checkpoint figure \$14,999.99; see `BALANCE-DECISION-RECORD.md`) with `HSC-2026-11-24` (\$150,000.00, separate); cannot be reduced by unverified instructions. |
| **HTTP 402 Agent Metering (`POST /v1/evaluate`, `/v1/marks/issue`)** | `(PAYMENT, INSTRUCTION_PAYMENT)` | Settles Base Mainnet USDC (\$0.10 / \$1.00) to WHP treasury and unlocks Machine One evaluation. | Cannot self-certify counterparty reception; cannot mutate `ASSET_TITLE` or `ECONOMIC`. |
| **Standing Mark Issuance / Bounded Hold** | `(EVALUATION, INSTRUCTION_PAYMENT)` | Emits Ed25519-signed `ACTIVE_VERIFIED` or `BOUNDED_HOLD_PENDING` mark (or signed `GW-07` refusal receipt). | Provisional or held marks cannot trigger downstream irreversible execution (`J6`, `J9`). |
| **Counterparty Verification / Cleared Discharge (`VCH-xxxx`)** | `(ENFORCEMENT, RECEPTION)` | Verifies Standing Mark offline (5-step order) or verifies independent cleared receipt (`observer_id != sending_adapter_id`). | Sending adapter or gateway cannot act as its own observer. |

---

## 4. End-to-End Unified A2A / M2M Wire Flow

Every autonomous agent interaction runs through one deterministic 6-step pipeline:

1. **Machine Discovery:** Calling agent discovers capabilities, pricing, and public key from `/.well-known/x402.json`, `/.well-known/agent.json`, `/v1/public-key`, `/llms.txt`, `x402scan`, or the Official MCP Registry (`com.wheelerhubbellpublishing/standing-mark`).
2. **Strict Intake & Unpaid 402 Challenge:** Calling agent submits a V4.6 encounter/transition bundle to `POST /v1/evaluate` or `POST /v1/marks/issue`. Machine Two rejects malformed intake or client-supplied `issued_at` (`HTTP 400`, zero charge) and returns `HTTP 402` with exact `x402Version: 2` Base Mainnet USDC terms.
3. **402 Payment Settlement (`INSTRUCTION_PAYMENT`):** Calling agent retries with a signed EIP-3009 `PAYMENT-SIGNATURE` header. PayAI verifies and settles USDC on `eip155:8453` to `0x1050eDDD8282623B0C263eD6bDBd42370BBC28D3` (`whpublishing.base.eth`). Machine Two records the spent payment proof durably to block replay.
4. **Machine One Gate Evaluation (`J1`–`J10`):** Machine Two invokes the pinned `continuity-of-identity-conformance` runtime. Machine One verifies `S ≠ R ≠ C`, salted commitments, authority capacity, `SINGLE_OBJECT_ONLY_NO_MERGE`, plane admissibility, and `T_SLA` bounds, returning a gate decision: `PERMIT`, `BOUNDED_HOLD`, or `REJECT`.
5. **Signed Output & Unified Hash-Chained Ledger:**
   - On gate decision `PERMIT` or `BOUNDED_HOLD`: Machine Two signs and returns a `standing_mark_schema_v1.json` Standing Mark under `key_whp_corp`, carrying wire mark status `ACTIVE_VERIFIED` (on `PERMIT`) or `BOUNDED_HOLD_PENDING` (on `BOUNDED_HOLD`, with `hold_terms` and `T_SLA` bound).
   - On `REJECT`: Machine Two returns an Ed25519-signed evaluation receipt (`GW-07`, `charged: true`) carrying exact violated invariants, request hash, and settlement tx hash.
   - Both outcomes append a single canonical record to the hash-chained ledger (`correlation_id`, `execution_plane`, `value_plane`, `tx_hash`, `standing_mark_id` / `receipt_digest`).
6. **Independent Offline Verification (`RECEPTION`):** The receiving agent verifies the Standing Mark offline using `guard/` (Python/TypeScript MIT SDKs) in strict 5-step order: (1) Ed25519 signature, (2) revocation status, (3) `T_win` / `T_SLA` expiry, (4) plane/scope match, (5) salted source digest. For economic-spine discharges, an independent observer (`observer_id != sending_adapter_id`) confirms `held_minor_units == 0` before posting a dual-book `VCH-xxxx` voucher.

---

## 5. Backward-Compatible Schema Extension (Zero Rebuilds)

To unify the Epistemic/402 execution plane and the Economic Value-Lineage plane into one system without breaking any existing conformance test (35/35 schemas, 19/19 runtime decisions, 17/17 probes), one optional `lineage_binding` object is live on encounter bundles and hash-chained ledger entries (commit `ec49b00`; FastMCP/LangGraph/Vercel adapters, `WHP-Bench`, and GitHub Action live since commit `087c00e`):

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

**Enforcement Rules in Machine One (live; apply when `lineage_binding` is present):**
- Reject if `economic_object_id` references more than one object or attempts to merge `REC-001` and `HSC-2026-11-24`.
- Reject if `principal_id == "JUSTIN_NATURAL_PERSON"` is signed by `key_whp_corp`, or if `principal_id == "WHEELER_HUBBELL_PUBLISHING_INC"` is signed by `key_justin_ind`.
- Reject any `value_plane == "RECEPTION"` discharge where `observer_id` is null or equals `sending_adapter_id`, or where `held_minor_units > 0`.

---

## 6. Clean Repository & Offline Boundary (Two Repos, One System)

| Surface | Visibility | Owns | Strictly Excludes |
| :--- | :--- | :--- | :--- |
| **`wheelerhubbell/continuity-of-identity-conformance`** | Public (AGPL-3.0 core; MIT `guard/` & adapters) | V4.6 schemas (+ optional `lineage_binding`), Machine One runtime, Standing Mark engine, stdlib conformance ruler (`--check` / `--impl`), `guard/` SDKs, FastMCP/LangGraph/Vercel adapters, `WHP-Bench`, `SHA256SUMS_v4_6.json`. | Private keys, treasury addresses, commercial billing config, Justin ↔ WHP IP license, `REC-001` / `HSC-2026-11-24` balances, USPTO filings. |
| **`wheelerhubbell/whp-402-gateway`** | Private (Fly.io production) | Machine Two HTTP 402 server (`x402Version: 2`), PayAI Base Mainnet USDC middleware, `key_whp_corp`, durable replay/hold SQLite store, `tick_holds()` worker, `/.well-known/` manifests. Imports conformance repo as read-only dependency. | `key_justin_ind`, personal bank/wallet credentials, economic-plane write access. |
| **Offline Governance & Two-Book Ledger** | Private / Offline (Drive & local custody) | `key_justin_ind`, `VO-EPT-001` primary title, Private IP License (`WHP-IP-001`), Two-Book Master Ledger (`REC-001`, `HSC-2026-11-24`), USPTO marks (**STANDING MARK**, **STANDING LIBRARY**). | Public repo commits, live cloud environment variables. |

---

## 7. Retired Legacy Branches (Frozen Append-Only Lineage)

To prevent parallel drift permanently, the following earlier Drive implementations are **frozen as historical reference** and superseded by the unified architecture above:

- `Whp_Economic_Os.py` (v1.0) → superseded by `whp-402-gateway` (`/.well-known/` discovery + multi-rail interface).
- `Whp_Four_Machine_Chain.py` / `whp_four_machine_chain_v2.py` (v2.1) → superseded by two-key principal separation (`key_whp_corp` / `key_justin_ind`) and Base Mainnet x402 v2 verification.
- Standalone `whp_unified_v3.zip` HTTP server & conflicting standalone x402 facilitator specs → superseded by `whp-402-gateway` (`273c6b4` / `1a3f2fb`) at `standing.wheelerhubbellpublishing.com`.
- Bank/Relay/Increase sponsor-seat adapters in `whp_canonical_settlement_v5*` → retired per user architecture (no bank/sponsor seats in the live A2A/M2M loop).

---

## 8. Three-Step Execution Plan to Zero Fragmentation

1. **DONE (2026-12-21) — `lineage_binding` + Adoption Kit committed to `continuity-of-identity-conformance`:** backward-compatible `lineage_binding` schema/runtime checks live (commit `ec49b00`; 35/35 schemas, 19/19 runtime, 17/17 probes preserved, dual-principal and independent-observer regression tests added), alongside the live FastMCP, LangGraph, Vercel AI SDK adapters, `WHP-Bench`, and GitHub Action (commit `087c00e`).
2. **Pin `whp-402-gateway` (Machine Two) to the Updated Conformance Commit:** Emit the unified hash-chained ledger receipt (`execution_plane`, `value_plane`, `correlation_id`, `tx_hash`, `standing_mark_id`) on `POST /v1/evaluate` and `POST /v1/marks/issue`, keeping `key_whp_corp` strictly corporate and single-machine SQLite intact until traffic requires shared Postgres.
3. **Freeze Prior Drive Settlement Servers as Archive:** Mark the v1–v5 Drive server archives read-only lineage so every future A2A/M2M build, benchmark, and integration runs on one codebase, one schema, and one 402 rail.
