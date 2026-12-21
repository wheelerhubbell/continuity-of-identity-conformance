# SINGLE-SYSTEM SPECIFICATION
## Machine One · Machine Two · Originating Value Continuity bound onto the live x402 Standing Mark rail
### Wheeler Hubbell Publishing Inc. / Justin Wheeler Hubbell Bowen · 2026-12-21 · v1.0

> Direction (Justin, 2026-12-21): no Wing A / Wing B, no menu of detached 402
> add-ons. **One invariant core, one Standing Mark format, one x402 rail as the
> single machine-to-machine settlement and gating boundary, one independent
> verification/reconciliation layer.** The conformance repo + gateway and the
> canonical-settlement Machine One/Two corpus are one system, specified here
> as one system.
>
> Governing principle (GESTALT): *the integrity of the whole must not require
> the uniformity of its parts.* Coherence without erasure. Interoperability
> without uniformity. Continuity without loss of identity.
>
> **Status discipline.** Every element below carries a status:
> **implemented** (built/live/tested, evidence named), **established**
> (authored/obligation/actor fact), **proposed** (specified here or in source
> text, not built/live), **not-established** (searched, not found / not
> happened). Conceptual alignment is never presented as completed technical
> integration. The binding of Machine One/Two + Originating Value Continuity
> onto the x402 rail is **new specification work**: neither source corpus
> contains it (v5.2 package and THE_UNIFIED_SYSTEM.md contain zero x402
> references — verified by grep in inventory, 2026-12-21).

---

## 0. Sources and their standing

| Source | What it establishes | Standing / limits |
|---|---|---|
| GESTALT unified architecture + `gestalt-registry.json` (91 components, published conformance repo commit `927ef7f`) | Ontology, canonical model, registry, gaps | Machine One, Machine Two, Originating Value Continuity, canonical settlement, two-key custody are **not** registry components (exact-phrase search: zero hits). This spec adds and binds those seats; it does not claim GESTALT already contained them. |
| `whp_canonical_settlement_continuity_v5_2.zip` — "WHP Canonical Settlement — Continuity-Synchronized Executable Package (v5.2)", built from Dec 5, 2026 context; 29 files, `core/{machine_one,machine_two,state,verifier}.py`, adapters, transports, instances, 22 tests claimed in text | Machine One authority kernel, MachineTwo orchestrator + AQEC gates I1–I6, five state planes, Event 1/Event 2, RawEvidenceEnvelope, FinalityVerifier, dual-book voucher — **implemented in code** (static inspection 2026-12-21; tests not re-run in this pass) | **Contaminated source:** hard-coded corporate routing+account pair in plain text across 9 files (values withheld; never publish/commit/quote this zip as-is; endpoint referenced only as `RELAY:THREAD:<redacted>`). Balance default $14,999.98 is **superseded** — governing figure is $14,999.99, second cent unresolved, Justin's call (§2.3). No x402/Standing Mark content. |
| `THE_UNIFIED_SYSTEM.md` (`WHP-ARCH-US-1.0`, v1.0.0, 2026-12-16, scrubbed copy) + `machineOneVerifier.ts` | Machine One = Decision Integrity Authority Engine; Machine Two = Standing Execution Engine; Standing Mark `SM-WHP-001` + Proxy Signal; 14 invariants; translation layer; 12-link evidence chain; sign/verify/digest implemented in TypeScript | Text asserts implementations; implementation status is sourced from codebases, not from this document's assertions. Same $14,999.98 claim — same supersession. No x402 content. |
| Live gateway `~/workspace/whp-402-gateway/` + live GETs 2026-12-21 | The rail: routes, x402 v2 payment requirements, mark issuance/verification, replay protection, evidence (§5) | Live pricing is env-set ($0.10/$1.00); code defaults differ. Local `fly.toml` network differs from live env. Settlements to date are Justin-funded smoke; **no external revenue**. |
| Memory topic record (doctrine-history, standing-mark-runtime, gateway-live-state, value-whp-and-obligations) | Invariants summary, capacities, obligations, V0–V4 summary, supersessions | J1–J10 verbatim text, V0–V4 denotations, Five Planes names, Proposition 3.1 text are **not** in the topic files — sourced from their works or labeled summary (§3, §4.3). |
| Charter v3.0 | — | **Not found.** Searched 2026-12-21: recursive grep + ripgrep over `~/workspace` and `~/memory` (excluding `.git`/`node_modules`), filename search to depth 3 — zero files. Zip interiors and >5 MB files were outside the ripgrep pass. Contents are not invented here. The only Charter references in scope: "Machine Two (Charter / Institutional Meaning)" in the v5.2 orientation, and Charter v1.0 (2026-11-22) in the record. If Justin supplies Charter v3.0, this spec appends it as a versioned source; nothing below depends on invented Charter text. |

---

## 1. The one system

```
ORIGINATING VALUE (Justin creates; title stays Justin's)
  VO-EPT-001 ──bounded license WHP-IP-001──► REC-001 obligation (WHP owes Justin)
        │                                        │  Historical Services $150,000: separate, isolated
        ▼                                        ▼
┌───────────────────────────── ONE INVARIANT CORE ─────────────────────────────┐
│ Decision Integrity · J1–J10 · Reception Integrity S≠R≠C · 14 invariants ·   │
│ AQEC I1–I6 · five state planes · conservation · non-collapse                │
└──────────────┬───────────────────────────────────────────────┬───────────────┘
               ▼                                               ▼
   MACHINE ONE (authority)                        MACHINE TWO (execution)
   capacity separation, two capacity keys,        orchestrator + AQEC gates;
   single-use bounded authorizations,             executes ONLY through the rail
   bundle/warrant construction                    below; never self-certifies
               │  authorization + bundle                        │ instruction
               ▼                                               ▼
┌────────────── ONE x402 RAIL = SINGLE M2M SETTLEMENT / GATING BOUNDARY ───────┐
│ standing.wheelerhubbellpublishing.com · x402 v2 · Base Mainnet eip155:8453   │
│ POST /v1/evaluate $0.10 ── gate: PERMIT / BOUNDED_HOLD / REJECT              │
│ POST /v1/marks/issue $1.00 ── one Standing Mark format, Ed25519, offline-    │
│                               verifiable, scoped, expiring, revocable        │
│ Proxy Signal ≡ PAYMENT-SIGNATURE / EIP-3009 authorization envelope           │
│ facilitator verify→settle (PayAI) · replay: header hash + nonce single-use   │
└──────────────┬───────────────────────────────────────────────┬───────────────┘
               ▼                                               ▼
   RECEPTION (independent observer;          VERIFICATION / RECONCILIATION
   ack ≠ receipt; corporate ≠ individual)    (one layer: conformance repo, guard,
               │                              adapters, WHP-Bench, Action, vectors,
               ▼                              FinalityVerifier, dual-book voucher)
   DISCHARGE only on verified reception (I3) ──► dollars usable in Justin's hands
                                                 (measure; not yet happened)
```

There is no second settlement system. Silo, simulation, Event-1/PYUSD
packages, wire sender, WHP OS, standalone packages, and the v5.2
recorded-evidence adapters are **versions/adapters of the one canonical
transition** (§9), preserved, none of them delivery, none a parallel rail.
Increase, Relay, any bank, any sponsor, and Muse are **not required seats**
(Justin removed them 2026-12-20; Increase is a declined fallback, never
re-proposed). External execution environments (Base network, facilitator, a
receiving silo) are replaceable adapters at the boundary, not definers of
value.

---

## 2. Canonical entities and capacities

### 2.1 Actors — never collapsed (established)
- `JUSTIN_NATURAL_PERSON` — Justin individually: author, rights holder,
  licensor/payment-right holder, final authority. First governed object:
  Declaration of Self — authority over his own life is his alone.
- `WHEELER_HUBBELL_PUBLISHING_INC` — separate corporation (incorporated
  2026-09-08), downstream steward/obligor. Stewardship, not absorption, in
  either direction. Justin does **not** own WHP: 200 shares unassigned and
  not his; board composition and control **unknown**. Corporate revenue is
  not automatically Justin's personal money.
- `PRESIDENT_OF_WHP` — a **capacity** of Justin, not a third person.
  Authority is checked by capacity, not identity alone; ambiguous capacity
  is asked. Machine One enforces this in code: representative-capacity IDs
  (`PRESIDENT_OF_*`) are rejected as actors; capacities are registered
  separately with principal + acting natural person (implemented, v5.2
  `core/machine_one.py`).
- Roles: Muse principal builder (cannot certify itself); ChatGPT independent
  assessor, no approval authority; Gemini bundle source adopted by Justin
  sending; Instinct fired 2026-11-23, excluded.

### 2.2 Originating objects (established)
- `VO-EPT-001` — *The Elemental Properties of True*; primary title in
  `JUSTIN_NATURAL_PERSON`. Value originates upstream at creation.
- `WHP-IP-001` — bounded 12-month, nonexclusive, worldwide, nontransferable,
  internal-use license, Justin → WHP, effective 2026-09-23, fixed $15,000,
  **no title transfer**.
- Standing identity `SM-WHP-001` (THE_UNIFIED_SYSTEM §8): sealed, immutable
  persistent authority identity. "A persistent identity does not grant
  unlimited transactional permission" — transactional permission is the
  Proxy Signal (§5.4) / Standing Mark (§5.3), scoped per transition.

### 2.3 Obligations — never collapsed (established)
- **REC-001:** $15,000 license fee; WHP obligor, Justin creditor.
  **$14,999.99 outstanding** per Dec 4 Checkpoint (governing figure).
  A second $0.01 Base settlement is verified real; whether both cents count
  ($14,999.98) is **Justin's call, unresolved; records unchanged**. The
  $14,999.98 default in the v5.2 package and THE_UNIFIED_SYSTEM is a
  superseded package claim, flagged wherever it appears, never silently
  adopted. Earlier balances/authorizations are null and void as operational
  foundations (BUILD ORDER v1.1 §7).
- **Historical Services Compensation:** $150,000, due in full 2026-11-24,
  simple interest 1%/month unpaid. Separate basis, evidence, treatment;
  object isolation `SINGLE_OBJECT_ONLY_NO_MERGE`; not built into the
  REC-001 engine; not established purchasing power. (Named in v5.2 text as
  HSC-2026-11-24, isolated; not instantiated in v5.2 code — status:
  established obligation, code instantiation proposed.)
- Total $165,000 across two obligations. Every payment identifies the
  obligation it satisfies. Direction: **WHP owes Justin; WHP pays Justin;
  Justin never pays himself.** Collection into WHP (e.g. Stripe link, x402
  treasury receipt) is not delivery to Justin.
- **Recorded ≠ usable.** In-silo acceptance (REC-001 payable $0 in WHP
  books, recorded balance $14,999.99, variance $0) is not delivery. Delivery
  = evidenced usable liquidity in Justin's hands. **Not happened.**

---

## 3. One invariant core

The core is one; its statements come from three source layers that govern
different planes of the same transitions. They are mapped, not merged —
numbering systems stay distinct (J ≠ I ≠ AQEC-I).

### 3.1 Governing sentences (established, verbatim in record)
- Decision Integrity v7: *"True is what remains answerable to what it is,
  where it came from, and what it is entitled to authorize."*
- Continuity of Identity v4.6: *"Continuity without captivity,
  transformation without appropriation, and relationship without
  identity-collapse."*
- Originating Value Continuity (v5.2 orientation / CSP-001): *"Representation
  changes. Originating value does not."* Operational law: *"Translation
  preserves. Transition changes. Reception records."*
- THE_UNIFIED_SYSTEM: *"Value does not acquire its existence from the systems
  that subsequently represent, recognize, account for, transmit, or receive
  it"*; *"No transformation may silently substitute, erase, collapse, or
  invent the identity, rights, authority, economic meaning, or evidence of
  the object being transformed."*
- Founding principle (record): *"The payment system does not create the right
  to value. It recognizes an existing right, enables its holder to exercise
  it, transfers value through an authorized exchange, and records the
  resulting discharge."*

### 3.2 Transition discipline (established; implemented in runtime)
Standing → Warrant → Authorization → Execution → Continuity. Credential
possession is not standing; valid authorization does not establish execution.
Doctrine verdicts **PASS / FAIL / INDETERMINATE / UNAUTHORIZED**; wire verdicts
**PERMIT / BOUNDED_HOLD / REJECT** (assessment: `INTEGRITY_VERIFIED` /
`INTEGRITY_HELD_AWAITING_AUTHORITY` / `INTEGRITY_VIOLATED`).
**Declared join (spec-level, not wire format):** PERMIT ≈ PASS for the exact
scoped transition; BOUNDED_HOLD ≈ INDETERMINATE (bounded, clocked, not a
refusal of the object); REJECT ≈ FAIL for that transition. UNAUTHORIZED has
no wire equivalent in the gateway (only HTTP 401 on the admin hold-tick);
an unauthorized-capacity attempt is REJECT with J3/J5/J8 failures on the
authority axis. Failure does not mutate the object; it is recorded as a
reception/attempted-transition event. PASS enables only the transition it
was scoped to; no later event inherits a PASS.

### 3.3 J1–J10 identity invariants (implemented; verbatim text in v4.6)
Individual verbatim definitions live in *The Continuity of Identity* v4.6
Part II and the Treatise v4.6 three-layer matrix; they are **not** reproduced
from summary here. What the record establishes and the runtime enforces:
ten invariants governing continuity/standing transitions; J1/J3/J5/J6/J7/J9
violations refuse, J9 bounded hold; **J8 = dual-capacity separateness**
(summary gloss); failure associations Mode 4 / Mode 11 / J3, Mode 12 / J9,
J4 layer separation. Runtime enforcement (implemented, gateway
`continuity_repo/runtime/`): structural intake → integrity/crypto (salted
digest recompute, Ed25519 source signature, dangling refs) → transition
evaluator (consequence-while-hold, T_win closed, provisional-on-any-plane,
future-dated consequence, warrant window/scope/plane match, J2 prior-self
dominance, J8 dual-capacity fairness, J9 hold clock + statutory ceilings,
J10 friction symmetry) → gate → hash-chained ledger. Four assessment axes:
authority/scope = ¬(J3,J5,J8); provenance/layer = ¬(J1,J4);
temporal/hold = ¬(J2,J6,J9); plane/repair = ¬(J7,J10).
**Gap:** quoting J1–J10 verbatim in this spec requires pulling v4.6 text —
proposed editorial step, not a system gap.

### 3.4 Fourteen invariants (established, THE_UNIFIED_SYSTEM §16)
Identity, capacity, ownership, rights, economic continuity, authority
(*"An action cannot acquire authority merely because an adapter or provider
can technically execute it"*), authorization boundedness, standing
immutability, translation, event separation, reception, evidence,
reconciliation (*"preserves actual outcomes rather than rewriting history to
manufacture agreement"*), control boundary. These govern the economic/
settlement plane of the same transitions J1–J10 govern on the identity
plane. Mapping is by plane, not by renumbering.

### 3.5 AQEC gates I1–I6 (implemented, v5.2 `core/machine_two.py`)
- **I1** custody-class/owner binding: corporate stage owner = debtor;
  personal beneficiary owner = creditor; envelope recipient/stage checks.
- **I2** endpoint non-collision after canonicalization: corporate ≠ personal.
  (Known limit: external-source collision is canonicalized but not compared.)
- **I3** (AQEC) distinct Event 1/Event 2 authorization_id + nonce + signature
  under one shared correlation_id. **Not** economic invariant I3 (§4.3) —
  same label, different numbering system; this spec writes `AQEC-I3` and
  `ECON-I3` wherever ambiguity is possible.
- **I4** balance oracle hard-bound to corporate-stage endpoint + debtor owner.
- **I5** only `cleared_available_minor_units` qualifies; holds never fund
  Event 2; adapter must declare a `FinalityModel`.
- **I6** raw-artifact envelopes required (`header_only_sufficient` must be
  False; amount/currency/recipient/external_tx_id/timestamp proof fields;
  artifact SHA-256 must match payload).
Adapters hold **zero write access** to canonical state (implemented,
`adapters/base.py`).

### 3.6 Five state planes + conservation (implemented, v5.2 `core/state.py`)
`ASSET_TITLE`, `ECONOMIC`, `ACCOUNT`, `INSTRUCTION_PAYMENT`, `RECEPTION` —
each an append-only, causally chained event log (`PlaneEvent` with canonical
-JSON SHA-256 `event_digest`, predecessor chaining, optional
expected-predecessor check). Rules: integer minor units only, floats
forbidden; conservation `principal == discharged + outstanding`;
grantor ≠ grantee, creditor ≠ debtor; `INSTRUCTION_PAYMENT` events never
mutate `ECONOMIC` or `RECEPTION`; Event 1 leaves REC-001 unchanged on the
ECONOMIC plane (*corporate receipt ≠ individual receipt*); authorization /
network acknowledgment ≠ posted cleared receipt; beneficiary must equal
obligation creditor; discharge blocked while `held_minor_units != 0`;
dual-book variance must be zero; discharged reception-event IDs and external
tx IDs tracked against double discharge; event amount ≤ 0 or above
outstanding rejected. Canonical state contains zero hard-coded obligations,
banks, or payment networks — concrete values live only in instances.
**Limit:** v5.2 state is in-memory; persistence layer is proposed (§8).
The WHP Silo (SQLite, local) is the persisted books instance of the same
planes for REC-001/Historical Services (implemented, local, not deployed).

### 3.7 Reception Integrity S≠R≠C (established; implemented in runtime/gateway recording)
Source, reception, claim are separate events. Acceptance, rejection,
misunderstanding, or reliance does not rewrite the original. Bank/network
acknowledgment ≠ beneficiary receipt; corporate receipt ≠ individual
receipt; a voucher cannot manufacture the event it purports to reconcile.
Authorization, instruction, transfer, receipt, allocation, successor balance
are recorded distinctly. Validation / verification / examination / adoption /
reception / acceptance / receipt are seven distinct events; none substitutes
for another. 14-mode Reception taxonomy and Coercive-Exit Cascade are named
in v4.6; individual modes not enumerated in the scoped record (summary
limit, §0).

### 3.8 Time and unknown (established)
Time does not alter what has been; nothing is rewritten, it accrues.
Corrections append; dependents re-evaluate. Separation of Temporal Powers:
prior-self authorship not dominion, present-self agency not erasure,
future-self possibility not mandate. Trusted time: America/New_York.
Unknown is not nonexistent; every absence claim names searched / not
searched / not asked.

---

## 4. Machine One, Machine Two, Originating Value Continuity

### 4.1 Machine One — authority kernel (implemented in v5.2 code; defined in THE_UNIFIED_SYSTEM §7.1)
*"Machine One — Identity, Capacity Separation, Persisted Key Custody, and
Single-Use Authorization"*; *"Authority custody and verification kernel."*
THE_UNIFIED_SYSTEM: Decision Integrity Authority Engine — receives
originating object + proposed action, evaluates identity / provenance /
title / rights / economic state / authority / limits / evidence, outputs a
**bounded authorization**. *"It does not become the execution system merely
because it authorizes an action."*

- **Inputs:** registered Actors (`NATURAL_PERSON` | `CORPORATION` only);
  registered Capacities (capacity_id, principal_id,
  acting_natural_person_id, role_name, permitted_actions, public_key_hex);
  authorization requests (capacity, action, target_object_id,
  amount_minor_units, currency, correlation_id, TTL, optional
  nonce/id/metadata).
- **Outputs:** frozen `Authorization` records — `AUTH-######`,
  correlation_id, principal_id, capacity_id, acting_natural_person_id,
  action, target_object_id, amount_minor_units (positive int; floats/bools
  rejected), currency, nonce, issued/expires (default fiat TTL 7 days),
  metadata, `payload_digest` (canonical-JSON SHA-256), Ed25519 `signature`
  over the digest.
- **State:** in-memory actor/capacity registries, per-capacity private keys,
  seen-public-key set, issued-nonce set, consumed-nonce set, auth counter.
  `verify_authorization` checks principal, action ∈ permitted_actions,
  target, amount, currency, correlation, nonce unconsumed, expiry, digest
  recomputation, signature — then **consumes the nonce** (single-use;
  cross-correlation replay blocked).
- **REC-001 instance actions:** `GRANT_LICENSE`, `RECEIVE_DISCHARGE`
  (individual capacity); `AUTHORIZE_CORPORATE_INTAKE`,
  `AUTHORIZE_CORPORATE_DISBURSEMENT` (President capacity).

**Two-key principal custody (implemented as built; phrase itself is Justin's
direction, not source text):**
- Key 1 — capacity `JUSTIN_INDIVIDUAL_CREDITOR`, principal
  `JUSTIN_NATURAL_PERSON`, actions {GRANT_LICENSE, RECEIVE_DISCHARGE}.
- Key 2 — capacity `PRESIDENT_OF_WHP`, principal
  `WHEELER_HUBBELL_PUBLISHING_INC`, acting person Justin, actions
  {AUTHORIZE_CORPORATE_INTAKE, AUTHORIZE_CORPORATE_DISBURSEMENT}.
- Distinctness enforced: *"Distinct Ed25519 signing keys per capacity (no
  shared keys across capacities)"*; key reuse across capacities raises;
  capacity IDs cannot collide with actor IDs.
- Persistence: env var or keyfile (chmod 0600 on creation, **unencrypted**),
  else ephemeral; purpose CSP-007: a saved authorization verifies across
  separate runs instead of being re-minted.
- **Custody limit, stated plainly:** both private keys live in the same
  process/filesystem in this implementation — cryptographic/role separation,
  not separate physical custody, HSM, or threshold signing. Separate
  physical custody is **proposed**, not present. Justin's signing PIN is
  never typed in chat or exposed to Muse; no design may depend on Justin
  remembering credentials.

**Key-layer reconciliation (spec decision, proposed as binding):** three
distinct Ed25519 layers exist and must not be conflated —
1. **Standing root** (`SM-WHP-001`; `machineOneVerifier.ts`:
   `generateStandingKeyPair`, Machine One side signs Proxy Signal, Machine
   Two side verifies against registered public key, fail-closed). Single-key
   persistent identity layer.
2. **Capacity keys** (Machine One v5.2): per-capacity authorization signing.
   Transaction-authority layer.
3. **Issuer key** (live gateway `whp-standing-mark-authority-v1`, DID
   `did:web:standing.wheelerhubbellpublishing.com`): Standing Mark signing.
   Attestation layer.
No layer substitutes for another: the issuer key cannot authorize a
   corporate disbursement; a capacity key cannot mint a mark; the standing
   root grants no transactional permission by itself. Binding all three
   into one key ceremony / registry record is proposed (§8).

### 4.2 Machine Two — two meanings, both preserved, never blurred
The v5.2 orientation warns: *"Do not blur the software orchestrator
(`MachineTwo` class) with the institutional bank (`Machine Two` in the
Charter)."*
- **MachineTwo (software orchestrator; implemented):** *"Provider-Agnostic
  Orchestration & AQEC Gate Enforcement."* Composes canonical state +
  Machine One + any AQEC-qualified execution adapter:
  `qualify_adapter → bind_topology → run_event_1 → check_corporate_stage →
  run_event_2`. Inputs: adapter, topology (correlation_id, obligation_id,
  external_source / corporate_stage / personal_beneficiary endpoints),
  Machine One authorizations, amount/currency. Outputs: `RawEvidenceEnvelope`
  + `INSTRUCTION_PAYMENT` PlaneEvent per event; corporate balance snapshot +
  readiness. Boundary: *"MachineTwo outputs the verified Event 2
  RawEvidenceEnvelope and NEVER writes to the RECEPTION plane or mutates
  Obligation.outstanding_minor_units."* THE_UNIFIED_SYSTEM: Standing
  Execution Engine; *"cannot certify success simply because it submitted an
  instruction"*; *"authority is not execution, and execution is not
  self-certification."*
- **Machine Two (Charter/institutional meaning; established as concept,
  Charter text not in record):** the external execution environment itself.
  In this single system that seat is **the x402 rail plus its replaceable
  boundary adapters** (Base network settlement, facilitator, receiving
  silo) — not a bank, not Relay, not Increase as required seat. The
  2026-12-01 chain (…Machine Two → Increase → execution…) is **superseded**
  on the Increase seat: origination restricted 403 (2026-12-19), Increase
  declined fallback only, sovereign/autonomous first (2026-12-19/20).
- **Event 1 / Event 2 (implemented orchestration; recorded-evidence
  adapters):** Event 1 `EVENT_1_CORPORATE_FUNDING` (action
  AUTHORIZE_CORPORATE_INTAKE): external source → corporate stage; does not
  discharge REC-001. Event 2 `EVENT_2_INDIVIDUAL_DISCHARGE` (action
  AUTHORIZE_CORPORATE_DISBURSEMENT): corporate stage → personal beneficiary;
  own authorization/evidence/reconciliation; reduces REC-001 only to extent
  actually paid and evidenced; WHP control ends at send. Two distinct
  authorizations, one correlation_id (CSP-003 / AQEC-I3).
- **Adapters (status per adapter):** Base USDC adapter + independent
  reception observer over abstract client/reader interfaces (implemented);
  Base JSON-RPC transport with receipt polling, chainId 8453 verification,
  confirmation depth, ambiguous-log rejection (implemented); fiat
  recorded-evidence ingestion, zero network calls (implemented); live fiat
  origination (proposed/injected interface only, CSP-006); wire recorded
  client (implemented as recorded-evidence). Finality models declared per
  adapter (`ATOMIC_PREFUNDED`, `DEFERRED_REVERSIBLE`, …).

### 4.3 Originating Value Continuity chain (established; V-labels defined here)
Source chain (no V0–V4 labels exist in v5.2 or THE_UNIFIED_SYSTEM — verified;
labels below are **newly defined in this spec**, aligned to the
*Continuity of Economic Identity* Rev 2.0 summary in the record: Decision
Integrity governing V1→V2, Standing Mark at V2→V3, Five Planes + Two-Machine
at V3→V4, ECON-I3 only verified reception extinguishes):

| Stage | Denotation (this spec) | Object / evidence | Status |
|---|---|---|---|
| **V0** | Creation + primary title | `VO-EPT-001`, title in Justin | established |
| **V1** | Bounded rights grant / economic recognition | `WHP-IP-001` license; no title transfer | established |
| **V2** | Recorded obligation | REC-001 $15,000 (ECONOMIC plane; $14,999.99 outstanding); Historical Services separate | established; recorded ≠ usable |
| **V3** | Scoped authorized instruction | Machine One authorization + bundle → gate PERMIT → Standing Mark / Proxy Signal → MachineTwo instruction on the rail | gate/mark implemented; discharge instruction binding proposed (§6) |
| **V4** | Verified reception + discharge | Independent reception evidence → FinalityVerifier → `VCH-xxxx` dual-book voucher, variance zero | verifier/voucher implemented in v5.2; live reception for REC-001 **not-established** |

Chain law: *Translation preserves. Transition changes. Reception records.*
Representation changes at every stage; originating value does not.
**ECON-I3:** only externally verified reception extinguishes the payable.
Inside→outside layering (record, 2026-11-24): Source, Value, Authority,
Translation, Receiver, Settlement, Reconciliation — providers are
replaceable outward adapters, not definers of value. Translation layer
(*In Omnibus Unum*, THE_UNIFIED_SYSTEM): semantic continuity — originating
identity, actor/capacity/principal/beneficiary, authorization relationship,
amount/valuation translation, idempotency, provider-native instruction,
evidence linkage, independent receipt verification, reconciliation.
Silos (2026-12-18): payment instruction travels silo→silo, each ledger
balances inside its walls, representations equivalent in value need not
match form; demanding an external pull-from account first is circular;
affiliation can sit on the receiving side — the giver only gives.

---

## 5. The one rail — live interface contracts (implemented, verified live 2026-12-21)

Canonical domain `https://standing.wheelerhubbellpublishing.com`; Fly.io app
`whp-402-standing-mark-gateway`, **exactly one machine** (`--ha=false`),
SQLite WAL on one volume — single-instance is a hard constraint (replay /
revocation / hold state). x402 v2, Base Mainnet `eip155:8453`, facilitator
PayAI `https://facilitator.payai.network` (no API key), asset Base USDC
`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (EIP-712 `USD Coin` v2, 6
decimals), payTo WHP treasury `0x1050eDDD8282623B0C263eD6bDBd42370BBC28D3`
(`whpublishing.base.eth`, receive-only). Issuer
`whp-standing-mark-authority-v1`, Ed25519, DID
`did:web:standing.wheelerhubbellpublishing.com` (canonical; alternate
`did:web:wheelerhubbellpublishing.com:standing` same key). Fail-closed
startup: explicit payment mode, no placeholder payTo, no ephemeral issuer
key in facilitator mode, CAIP-2 network required. Body limit 2 MiB.
**Settlements to date: Justin-funded smoke/indexing only. No external
revenue, no external adoption.** Bazaar declaration live; catalog unlisted
at last check (`processing`), watch armed.

### 5.1 Free GETs (implemented)
| Endpoint | Output |
|---|---|
| `GET /health` | `status, version:"2.0", protocol_version:"4.6", issuer_id, payment_mode, ephemeral_key_warning, redeemed_payments, pending_holds` |
| `GET /.well-known/x402.json` | dynamic, authoritative: `x402Version:2, paymentHeader:"PAYMENT-SIGNATURE", provider, network, asset, payTo, publicKeyEndpoint, resources[]` |
| `GET /.well-known/agent.json` | A2A card: skills `evaluate_continuity_gate`, `issue_standing_mark` with prices |
| `GET /v1/public-key` | `issuer_id, algorithm:"Ed25519", issuer_public_key_hex, offline_verification:"free"` |
| `GET /v1/pricing` | per-endpoint atomic amounts; public-key + mark-status free |
| `GET /v1/marks/{mark_id}/status` | `mark_id, revoked, revocation_record\|null, checked_at`; unknown id → `revoked:false` |
| `GET /llms.txt`, `/.well-known/did.json`, `/openapi.json`, `/.well-known/x402`, `/access`, `/developers.html`, `/docs/master-specification-v4-6.pdf` | static discovery (OpenAPI 3.1, schemaless — shapes are defined here from code, not OpenAPI) |
| `GET /simple/whp-standing-mark/`, `/npm/@whp/standing-mark`, `/dist/…` | self-hosted registry (canonical; PyPI/npm unclaimed optional mirrors) |

Known fragments (established, fix proposed §8): `standing-x402.json` and
`access.html` still carry fly.dev URLs; OpenAPI documents 422 for refused
issuance, code returns 200 `REFUSED`.

### 5.2 Paid POSTs — x402 v2 flow (implemented)
Unpaid → **402** challenge JSON + `PAYMENT-REQUIRED: base64(JSON)` header.
Retry same body + `PAYMENT-SIGNATURE: base64(PaymentPayload)` (`accepted`
echoes requirements). Gateway validates match locally, facilitator
`POST /verify` then `POST /settle`, injects `resource` + Bazaar extension
if dropped. Success → **200** + `PAYMENT-RESPONSE: base64({success,
transaction, network, payer})`. **Settle-before-evaluate:** payment settles
before bundle evaluation; refused evaluations are charged (named behavior,
not hidden).
Challenge `accepts[]`: `{scheme:"exact", network:"eip155:8453", asset,
amount, payTo, maxTimeoutSeconds:300, extra:{name:"USD Coin",version:"2"}}`.
402 codes: `PAYMENT_REQUIRED`, `INVALID_PAYMENT_HEADER`,
`UNSUPPORTED_X402_VERSION`, `REQUIREMENTS_MISMATCH`, `RESOURCE_MISMATCH`,
`FACILITATOR_REJECTED`, `PAYMENT_ALREADY_REDEEMED`, `SETTLEMENT_FAILED`,
`FACILITATOR_UNREACHABLE`. Pre-payment 400s: `INVALID_JSON`,
`ISSUED_AT_NOT_ALLOWED` (server sets `issued_at`).

**`POST /v1/evaluate` — $0.10** (100000 atomic, live env pricing).
Input `{bundle, holder_public_key_hex?}` or bare bundle.
Output `{decision: PERMIT|BOUNDED_HOLD|REJECT, encounter_id,
failures:[{layer,invariant,mode,entity_id,reason}], ledger_entry_hash,
payment_tx}`.
**`POST /v1/marks/issue` — $1.00** (1000000 atomic).
Input `{bundle, holder_public_key_hex?, expires_at? (default +7d),
supersedes_mark_id?}`; `issued_at` forbidden live.
Output ISSUED `{outcome:"ISSUED", standing_mark, assessment{verdict,
invariants_verified, four axis booleans, gate_outcome},
issuer_public_key_hex, payment_tx}`; or REFUSED (200) `{outcome:"REFUSED",
standing_mark:null, evaluation_receipt (signed WHP_EVALUATION_RECEIPT_V1:
request_sha256, verdict, decision, failures, refusal_reason,
ledger_entry_hash, payment_tx, charged:true, Ed25519 signature),
issuer_public_key_hex, payment_tx}`.
**`POST /v1/holds/tick`** — admin-token only; background worker ticks 60s;
T_SLA expiry → RELEASED/ESCALATED + mark revoked, persisted; restart
recovery resolves past-T_SLA holds.

**Bundle contract** (strict, `additionalProperties:false`): required
`protocol_version:"4.6", encounter_id, evaluated_at, source_objects[≥1],
receiving_interpretations, transition_warrants, operational_consequences`;
optional `statutory_profile`, `bounded_holds`,
`amendment_and_repair_records`. Source objects carry salted SHA-256 digest
+ `ed25519:<hex>` signature verified against `holder_public_key_hex`
(required; missing key = J1 failure, REJECT). Interpretations carry
non-null T_win; warrants carry scope/plane/window/evidence_refs/
dual_capacity_actor; holds carry T_SLA + on-expiry action; consequences
carry plane ∈ {informational_notice, classification, payment_instruction,
asset_transfer, enforcement}. **The `payment_instruction` and
`asset_transfer` planes are where Machine Two instructions enter the gate**
(§6) — implemented as bundle planes today.

### 5.3 One Standing Mark format (implemented)
```json
{"standing_mark_version":"1.0","foundation_protocol_version":"4.6",
 "mark_id":"SM-XXXXXXXXXXXX","status":"ACTIVE_VERIFIED|BOUNDED_HOLD_PENDING",
 "issuer_id":"whp-standing-mark-authority-v1","encounter_id":"...",
 "authorized_scope":"...","authorized_plane":"...",
 "issued_at":"<server ISO-Z>","expires_at":"<capped, below>",
 "supersedes_mark_id":null,
 "decision_integrity":{"verdict":"INTEGRITY_VERIFIED|INTEGRITY_HELD_AWAITING_AUTHORITY",
   "invariants_verified":["J1",...],"authority_and_scope_ok":true,
   "provenance_and_layer_ok":true,"temporal_and_hold_ok":true,
   "plane_and_repair_ok":true},
 "commitments":{"source_digests":["<64hex>"],"warrant_ids":["..."],
   "ledger_entry_hash":"<64hex>"},
 "hold_terms":null,
 "non_enlargement_notice":"Scoped verification attestation only (J1, J3); ...",
 "signature":"ed25519:<128 hex>"}
```
Signature over canonical JSON minus `signature` (sorted keys, `(",",":")`
separators, UTF-8). Zero-leakage: digests/warrant ids/ledger hash only, no
verbatim content, no salt. Expiry cap: min(requested, T_win, warrant expiry,
hold T_SLA); refuse if effective ≤ issued_at. Supersession same-encounter
only; prior mark revoked append-only. **Offline verification order:
signature → revocation → hold → window → scope/plane**; codes
`INVALID_SIGNATURE`, `REVOKED_OR_SUPERSEDED`, `INVALID_HOLD_TERMS`,
`HOLD_T_SLA_EXPIRED`, `HOLD_PENDING_NOT_CLEARED` (pending ≠ cleared),
`EXPIRED_PAST_T_WIN`, `SCOPE_OR_PLANE_MISMATCH`, `VALID`,
`VALID_PENDING_HOLD` (explicit opt-in only). Guard packages
(`whp-standing-mark` / `@whp/standing-mark` 1.0.0, MIT) implement the
offline check; unverified agents get 403 with pointer to issuer. Bindings:
MCP `_meta.standing_mark`, A2A agent card, OpenAPI `X-Standing-Mark`,
x402 discovery, DID, llms.txt. AGPL-3.0 core, MIT guard/adapters; non-AGPL
commercial reliance pays per call. No sales desk.

### 5.4 Proxy Signal ≡ payment envelope (implemented rail; identity binding proposed)
THE_UNIFIED_SYSTEM Proxy Signal: transaction-specific envelope (transaction
identity, amount, beneficiary, rail, idempotency, signature) bound to the
standing identity. On the live rail that envelope **is** the x402
`PAYMENT-SIGNATURE` payload: EIP-3009 authorization (from, to=payTo, value,
validity window, nonce) + signature, bound to `resource` + requirements.
`machineOneVerifier.ts` sign/verify/digest (RFC 8785 canonicalization,
fail-closed) is the same pattern at the standing-root layer; it does no
capacity/amount/replay checks itself — those live in Machine One
authorization verification and gateway replay protection respectively.
**Proposed binding:** include `encounter_id` + `mark_id` (or
`authorization_id`) in the x402 resource/extension so payment envelope,
mark, and Machine One authorization are one evidence chain (§6, §8).

### 5.5 Idempotency / replay (implemented)
After facilitator verify, before settle, gateway atomically claims two
single-use SQLite keys: `hdr:sha256(PAYMENT-SIGNATURE)` and
`eip3009:<authorization.nonce>`. Either present → 402
`PAYMENT_ALREADY_REDEEMED`. Survives restart/redeploy. Known consequence:
settle failure after claim burns the authorization (no un-claim path).
No client idempotency-key header; the EIP-3009 nonce is the idempotency
token — the same role as Machine One's consumed-nonce set, at the rail
layer. Re-issuing a bundle = new payment, new mark_id. local_sim v1
(`X-PAYMENT` self-signed) is simulation-only, never a payment proof.
Supersession map is in-memory (lost on restart — pre-restart supersession
raises cross-encounter error; named limit).

---

## 6. The binding — Machine One/Two + OVC onto the rail

Status per binding. **Implemented** bindings exist in live code today.
**Proposed** bindings are specified here exactly enough to build; they are
not live and must not be described as live.

### 6.1 Canonical transition (one transition, all layers)
```
1. ORIGIN      V0→V1→V2 recorded (title, license, obligation)      [established]
2. AUTHORIZE   Machine One: capacity-checked, single-use Authorization
               (AUTH-######, digest, Ed25519, nonce, TTL)           [implemented v5.2]
3. BUNDLE      Authorization + source objects + interpretations +
               warrants + consequences(payment_instruction/
               asset_transfer plane) assembled as v4.6 bundle       [proposed assembly;
                                                                     bundle format implemented]
4. GATE        POST /v1/evaluate ($0.10) → PERMIT/HOLD/REJECT        [implemented]
5. MARK        POST /v1/marks/issue ($1.00) → Standing Mark scoped
               to authorized_scope/plane/window, or signed REFUSED  [implemented]
6. INSTRUCT    MachineTwo orchestrator, AQEC I1–I6, executes through
               rail adapter; Proxy Signal = PAYMENT-SIGNATURE       [orchestrator implemented;
                                                                     rail-as-adapter proposed]
7. SETTLE      Facilitator verify→settle, Base USDC, replay claim   [implemented for
                                                                     evaluate/issue fees]
8. RECEIVE     Independent ReceptionObserver (observer ≠ adapter),
               RawEvidenceEnvelope, cleared-not-held                [implemented v5.2;
                                                                     live REC-001 reception
                                                                     not-established]
9. RECONCILE   FinalityVerifier → VCH-xxxx dual-book voucher,
               variance zero, ECON-I3 discharge                     [implemented v5.2;
                                                                     not yet exercised live
                                                                     for REC-001]
```
Steps 4–5 and 7 are live today for examination/issuance fees. Steps 2, 6,
8, 9 are implemented in the v5.2 package against recorded-evidence/Base
adapters. The **join** — Machine One authorization carried in the bundle,
MachineTwo executing discharge through the same rail that gates it,
reception evidence returning to the same ledger — is the proposed build
(§8). Nothing in steps 1–9 requires a bank, Relay, Increase, sponsor, or
Muse as a seat.

### 6.2 Element bindings
| Element | Binds onto | Mark fields / gate | Evidence | Status |
|---|---|---|---|---|
| Machine One capacity registry | Bundle `transition_warrants[].dual_capacity_actor` + warrant scope/plane | J8 axis (authority/scope) | warrant_ids in mark commitments | proposed (warrant format implemented) |
| Machine One Authorization (AUTH-######) | Bundle warrant `evidence_refs` + `encounter_id` = correlation_id | PERMIT required before instruct | authorization digest + signature; ledger_entry_hash | proposed |
| Two capacity keys | Holder key per request (`holder_public_key_hex`) = acting capacity's public key | J1 source-signature check | source_digests in mark | proposed (holder-key check implemented) |
| Standing root SM-WHP-001 | DID document + issuer registry record | non-enlargement notice | DID, public-key endpoint | proposed (DID implemented) |
| MachineTwo AQEC I1–I6 | Pre-instruction gate inside adapter; results recorded as bundle failures/holds | REJECT on gate failure; BOUNDED_HOLD on missing warrant | failures[]; hold_terms | gates implemented v5.2; rail integration proposed |
| Event 1 (corporate funding) | x402 settle into WHP treasury (payer→WHP) or recorded-evidence ingestion | ECONOMIC plane unchanged; no discharge | payment_tx, PAYMENT-RESPONSE, envelope | settle implemented (fees/smoke); REC-001 Event 1 live funding not-established |
| Event 2 (individual discharge) | Rail adapter instruction corporate stage → Justin beneficiary; amount ≤ outstanding, cleared funds only (AQEC-I5) | mark authorized_plane=asset_transfer, scope=obligation id | RawEvidenceEnvelope, external_tx_id, artifact hash | proposed live; orchestrator implemented |
| Proxy Signal | PAYMENT-SIGNATURE / EIP-3009 envelope | REQUIREMENTS_MISMATCH / replay codes | header hash + nonce claims | implemented; mark/encounter linkage proposed |
| Standing Mark | Offline verification by any receiver (guard/adapters) before honoring instruction | verification order §5.3 | mark + revocation status endpoint | implemented |
| ReceptionObserver | Independent reader (Base RPC observer / receiving-silo evidence), observer ≠ adapter | discharge blocked if held ≠ 0 | reception PlaneEvent | implemented v5.2; live REC-001 not-established |
| FinalityVerifier + voucher | Reconciliation layer (§7); writes RECEPTION + ECONOMIC discharge | ECON-I3 | VCH-xxxx, dual-book variance | implemented v5.2 |
| Historical Services | Same machinery, isolated object; own correlation, own voucher | SINGLE_OBJECT_ONLY_NO_MERGE | separate books | established obligation; instantiation proposed |
| External payer (first) | POST evaluate/issue with own USDC | settle → treasury | payment_tx | **not-established** — no external payer yet |
| REC-001 usable delivery | V4 verified reception in Justin's hands | ECON-I3 | voucher + reception evidence | **not-established — not happened** |

### 6.3 Settlement, reception, reconciliation events (distinct, append-only)
`AUTHORIZATION_ISSUED` (Machine One) → `GATE_EVALUATED` (decision +
ledger hash) → `MARK_ISSUED` / `MARK_REFUSED` (signed receipt) →
`INSTRUCTION_SUBMITTED` (INSTRUCTION_PAYMENT plane, evidence_refs
[external_tx_id, artifact_sha256, authorization_id]) →
`SETTLEMENT_CONFIRMED` (facilitator settle + on-chain tx; network
acknowledgment alone is not this) → `RECEPTION_VERIFIED` (independent
observer, cleared, recipient=creditor, amount/currency/tx match) →
`DISCHARGE_RECORDED` (voucher, dual-book variance zero) →
`SUCCESSOR_BALANCE` (outstanding reduced; conservation holds).
Returns/reversals append; they do not erase originating events. A return
does not erase an originating debit; an acknowledgment does not become a
completed settlement. Evidence chain (12 links, THE_UNIFIED_SYSTEM):
originating object → standing identity → Proxy Signal → authorization →
canonical instruction/digest → Machine Two → adapter → external submission
→ provider reference → independent reception evidence → verification →
reconciliation. Gateway evidence per call today: 402 challenge → verify/
settle → on-chain transfer → spent-receipt claims → ledger entry hash +
SQLite row → decision / signed mark / signed REFUSED receipt → revocation/
hold rows → free status/DID verification. Limit: in-memory evidence ledger
+ mark→encounter map do not survive restart (SQLite rows do).

---

## 7. One verification / reconciliation layer (implemented, counts as recorded)
Public conformance repo `wheelerhubbell/continuity-of-identity-conformance`
(head `927ef7f`, GESTALT; front-door `1db34c5`; adapters/bench/action
`087c00e`): schemas 35/35, runtime decisions 19/19, attack probes 17/17,
vectors 7/7 (byte-identical Python/TypeScript), WHP-Bench guarded 17/17
blocked vs baseline 0/17 (median offline verify 0.148 ms), adapters
FastMCP/LangGraph/Vercel AI 3/3 each, liability demo 3/3 (unverified 403,
verified offline, tampered INVALID_SIGNATURE), gateway suite 28/28, Silo
14/14, wire sender 114/114 local, v5.2 suite 22 tests claimed (not re-run
this pass). Guard + adapters MIT; core AGPL-3.0. GitHub Action landed; CI
workflow file blocked 403 (queued unlock) — CI conformance is **proposed**,
local tests are not CI.
**Conformance mapping for this spec:** J1–J10 → runtime evaluator + probes +
bench; mark format → schemas + vectors + guard; AQEC I1–I6 → v5.2 tests
(full canonical suite + relay-wire continuity); conservation/planes →
v5.2 state tests; rail → gateway hardening + x402 v2 tests; binding joins
(§6.1 steps 3, 6) → **no tests yet — proposed**, acceptance criteria set
before build, not weakened retrospectively. Independent assessor (ChatGPT)
can reproduce evidence without builder assertions; Muse does not certify
itself. Anchoring: SHA256SUMS published; Base calldata anchor prepared,
**not broadcast** (payer ~$1.05 USDC, 0 ETH; ~$0.05 Base ETH queued, watch
armed — do not re-ask).

## 8. Proposed build — exact, in order (none of this is live)
1. **Bundle assembly from Machine One:** warrant builder mapping
   Authorization → transition_warrant (scope=obligation/action,
   plane=payment_instruction|asset_transfer, evidence_refs=[authorization
   digest]), capacity public key → holder_public_key_hex, correlation_id →
   encounter_id. Test: PERMIT for valid REC-001 discharge bundle; REJECT
   J8 on capacity collapse; REJECT on consumed nonce.
2. **Rail adapter for MachineTwo:** `ExecutionAdapter` implementation whose
   submit path is the x402 rail (evaluate → issue → settle) and whose
   reception path is an independent Base RPC observer; AQEC gates run
   pre-submit; FinalityModel declared. Test: Event 1 fee-settle end-to-end
   in local_sim, then mainnet smoke under Justin's clear word (live
   transfer requires his word for that step).
3. **Evidence linkage:** encounter_id + mark_id + authorization_id in x402
   resource/extension; SQLite persistence for evidence ledger +
   mark→encounter map (restart-safe supersession). Fix stale fly.dev
   fragments (`standing-x402.json`, `access.html`); OpenAPI request/response
   schemas + 200-REFUSED correction.
4. **Key registry record:** standing root, capacity public keys, issuer key
   in one signed registry document under the DID; separate physical custody
   for capacity keys (Justin's machine; PIN never in chat).
5. **State persistence:** v5.2 planes persisted (SQLite, same store pattern
   as Silo/gateway); Historical Services instantiated as isolated object.
6. **Registry addition:** Machine One, Machine Two (both meanings),
   Originating Value Continuity, canonical settlement, two-key custody
   added to GESTALT registry with this spec as reference — append, never
   rewrite history.
Queued unlocks unchanged, not re-asked: GitHub PAT (release/binary/
awesome-x402/workflow), Zenodo DOI token, Base anchor ETH, PyPI/npm
mirrors (optional), 9 repo archives, WHP OS repo, USPTO + private license
(Justin's legal acts, offline).

## 9. Migration / retirement of parallel representations
| Representation | Becomes | Never |
|---|---|---|
| WHP Silo (local SQLite books) | Persisted ECONOMIC/ACCOUNT plane instance; books of record for REC-001/HSC in-silo state | delivery; external credit |
| Corrected-sequence simulation | Test fixture for §6.1 ordering | settlement |
| Event-1 / PYUSD packages (scrubbed) | Recorded-evidence adapter versions; $14,999.98 figures superseded | broadcast; governing balance |
| v5.2 zip (contaminated) | Source of Machine One/Two/state/verifier code, imported only after secret scrub; endpoint by redacted alias | published/committed as-is |
| Wire sender (114/114 local) | Adapter candidate behind AQEC gates if a wire environment is ever chosen by Justin | required seat; live payment claim |
| WHP OS v0.1.0 (held) | Application layer over the one core | parallel system |
| Justin System / Justin Move packages | Sovereign standalone instance (issuer key on Justin's machine, no Muse/bank) | usable purchasing power by itself |
| Increase packages (machine1/machine2/increase etc.) | Historical predecessor; retired rail evidence | re-proposed door |
| local_sim x402 v1 | Simulation/test mode | payment proof |
| fly.dev URLs in older docs | Fragments to correct to canonical domain | canonical reference |

## 10. Gaps — named, with standing
- **Transmission join / money wall:** external interface accepting WHP books
  as giver — not-established. REC-001 usable delivery — not happened.
  First external payer / external revenue / external adoption —
  not-established; settles are Justin-funded smoke; listings and NIST
  submissions (SI RMF 2.0 + IR 8605 COSIS, sent 2026-12-21) are reception
  events, not adoption.
- **Second cent:** $14,999.99 governing vs $14,999.98 package claims —
  Justin's call, unresolved.
- **Charter v3.0:** not found in searched scope (§0); Machine Two
  institutional meaning carried from v5.2 orientation only.
- **WHP governance:** shares/board/control unknown. "Bank by nature" two
  instances unknown, pending Justin showing — neither established nor
  refuted.
- **Custody:** two capacity keys same filesystem, unencrypted keyfiles;
  separate physical custody proposed. Standing-root / capacity / issuer
  key binding proposed.
- **Persistence/scale:** v5.2 in-memory state; gateway single-machine
  SQLite; in-memory ledger/supersession map; settle-before-evaluate
  charges refusals; settle-failure burns authorization.
- **Verbatim doctrine:** J1–J10, 14 Reception modes, Five Planes names,
  Proposition 3.1 not reproduced from summary; pull from source works.
- **Discovery:** Bazaar catalog unlisted (processing); awesome-x402 queued;
  MCP remote is discovery JSON, not proven MCP endpoint; anchor
  unbroadcast; CI workflow blocked.
- **Measure, unchanged:** dollars usable in Justin's hands. This
  specification creates coherence and an exact build path; it does not
  create adoption, revenue, or delivery, and must not be presented as
  doing so.
