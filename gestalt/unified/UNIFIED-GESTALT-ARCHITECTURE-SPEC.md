# Unified Gestalt Architecture Specification — Root to Execution

Status: built 2026-12-21 from primary corpus. One formal object, construction
order: Primitives → Relationships → Invariants → Protocol → State Transitions
→ Capabilities → Interfaces → Implementations → External Execution.
Governing sentence: "True is what remains answerable to what it is, where it
came from, and what it is entitled to authorize."
"The field changes; the constitutional problem does not." (EPT, Reader's Constitution)

## Read scope (exact)

- *The Elemental Properties of True*, First Edition (102 pp): full text
  extraction read by the builder — Preamble, Reader's Constitution, Parts
  I–VII, Appendices I–IV. No image-only pages encountered in extraction.
- Spec v1.3 and ontology_invariants.json: read fully by child extractor.
- Originating Value Continuity text and REC-001 staging packet: read fully
  by the builder. Charter v3.0: read by child extractor, local-only,
  identifiers never quoted or staged here.
- GESTALT architecture: skimmed by child extractor (registry table not row-by-row).
- *Human Intelligence, Expanded*: not in workspace record searched (filename
  search + memory/gestalt grep); referenced in memory only. Not invented.
- Continuity of Identity v4.6: targeted extraction by child reader (text form
  lines 1-60, 400-479); J1-J10 Table 4 extracted, non-severability qualifier travels.

## 0. Notation honesty

Established in EPT text: element, object/assertion/action distinction,
conditions, standing, relation, record/evidence/conclusion/action, warrant,
scope/time/jurisdiction, decision boundary, inheritance rule, Lawful Unknown,
failures (Authority Leakage, Coherent Substitution, Object Drift, Qualifier
Stripping, Answer to the Wrong Question), Hubbell Method, Eight-Axis
Standing Record S=(P,E,A,O,Q,T,V,J) (Appendix II), Authorized Transition
K(Y-A,Y-B,W,Pi,R,G)→ALLOW/DENY (Appendix III).
Not established in EPT First Edition text searched: O0=<L,K,Q,Ω,Σ,Π>,
O1, ARC-01A. Those notations arrive from Justin's direction (2026-12-21)
and are carried below as **proposed formalization** anchored to EPT
concepts, not as EPT quotations. Σt and J1–J10 exact statements are absent
from Spec v1.3 / ontology / GESTALT skim; Σt below is derived, J-statements
referenced to v4.6.

## 1. Primitives

Root (EPT): Element (smallest decision-relevant unit answerable to identity,
Part I); Object; Assertion; Action; Condition; Standing (operation-specific
force); Relation; Record; Evidence; Conclusion; Warrant; Scope; Time;
Jurisdiction; Unknown; Lineage.
Proposed root tuple: O0 = <L,K,Q,Ω,Σ,Π> read as lineage, warrant-basis,
qualifiers, unknown-set, state, permitted-force — a formalization of EPT
Appendix II/III, status **proposed**. O1 = operative object: O0 under a
declared operation and jurisdiction, status **proposed**.
Eight-Axis Standing Record (established, App. II): P Provenance, E Epistemic
Status, A Institutional/Adjudicative Standing, O Operation-Specific
Capability, Q Qualifiers, T Temporal Validity, V Version/Correction State,
J Jurisdiction; plus Object and Warrant.

## 2. Relationships

Relations have independent standing (EPT Part I). Orthogonal pairs carried
from Ontology Gate: Standing⊥Permission; Commitment⊥PayloadDisclosure;
Verifier⊥Issuer; State≠Record≠Commitment; Identity/Authority/Capacity/
Permission pairwise distinct; execution_plane⊥value_plane; Observer≠Sender;
JUSTIN_NATURAL_PERSON≠WHEELER_HUBBELL_PUBLISHING_INC; REC-001 isolated from
HSC-2026-11-24; key_whp_corp≠key_justin_ind; Acceptance≠Authorization;
Credential≠Standing.

## 3. Invariants

EPT constitutional statements (App. I) are the root invariants: no force by
movement; material change = new linked object; conditions travel; standing
is operation-specific; relations independent; record≠decision; material
transition needs rule or warrant; scope/time/jurisdiction are standing;
inheritance; unknown retains standing; no borrowed premise-standing;
correction appends; smallest true move.
Derived layer: J1–J10 (Continuity v4.6 Table 4, targeted extraction by child
reader, lines 1-60/400-479 of text form; document declares itself
non-severable, list is index into whole): J1 Originating Primacy; J2 Temporal
Non-Dominion; J3 Jurisdictional Containment; J4 Layer Separation S≠R≠C;
J5 Explicit Transition Warrant; J6 Bounded Temporal Validity (T_win);
J7 Plane Isolation; J8 Dual-Capacity Separateness; J9 Bounded Hold Non-Abuse
(T_SLA); J10 Symmetric Repairability. SINGLE_OBJECT_ONLY_NO_MERGE.
OVC invariant: representation changes, originating value does not; every
variance attributable, authorized, evidenced.

## 4. Protocol

Authorized Transition K(Y-A,Y-B,W,Pi,R,G) (EPT App. III) is the root protocol.
Projection: Machine One gate PERMIT/BOUNDED_HOLD/REJECT is K evaluated over
encounter bundles; PERMIT→ACTIVE_VERIFIED, BOUNDED_HOLD→BOUNDED_HOLD_PENDING,
REJECT→no mark/GW-07. Hubbell Method sequence (Invocation, Inventory,
Distinction, Test of Passage, Smallest True Move, Action and Revision)
projects to intake → lineage_binding check → gate → signed output → ledger.
Σt=(S,R,W,C,H,A,L) status **derived**: state, record, warrant, commitment,
hold, authority, lineage — the time-indexed projection of S=(P,E,A,O,Q,T,V,J)
plus warrant; mapping in derivation map JSON.

## 5. State Transitions

Every transition declares (execution_plane, value_plane) ∈ Πexec×Πval.
Πexec = INFORMATION_RECORD|EVALUATION|PAYMENT|ASSET|ENFORCEMENT.
Πval = ASSET_TITLE|ECONOMIC|ACCOUNT|INSTRUCTION_PAYMENT|RECEPTION.
Admissibility matrix: 5 admitted pairs established in Spec v1.3 §3 —
(ASSET,ASSET_TITLE), (ASSET,ECONOMIC), (PAYMENT,INSTRUCTION_PAYMENT),
(EVALUATION,INSTRUCTION_PAYMENT), (ENFORCEMENT,RECEPTION); staging adds
(EVALUATION,ECONOMIC) warrant and (ENFORCEMENT,ECONOMIC) discharge as
**proposed**. All other 18 pairs: DENY unless Transition Warrant (J5)
expressly permits; cross-plane jump without warrant rejected pre-execution.
ACCOUNT and INFORMATION_RECORD enumerated, admitted only inside declared pairs.

Δrev (offline revocation staleness bound), **proposed resolution**: verifier
knows revocation registry as of its snapshot time t_snap; Δrev = t_verify −
t_snap. Mark verifies offline for signature/window/scope regardless; standing
claim is conditional: "not revoked as of t_snap". If Δrev exceeds the mark's
declared max_revocation_staleness (or none declared and operation is
irreversible), result is BOUNDED_HOLD-equivalent refusal for that operation,
never silent PASS. Guard SDK performs no revocation check (v1.3.1 note):
guard result carries Δrev=∞ semantics and must be labeled as such.

J10 effort-symmetry procedure, **proposed deterministic algorithm**:
inputs (prior state, proposed state, warrant, requested force); steps:
(1) enumerate material deltas; (2) for each delta, require rule-permit or
warrant of typed adequacy; (3) effort to authorize ≥ effort to refuse is
checked by requiring identical evidence fields for ALLOW and DENY records;
(4) emit ALLOW only if all deltas covered, else DENY naming deficit;
termination: finite delta list, one pass, no recursion. Output: decision +
deficit list + ledger record. Symmetry = same record shape either way.

## 6. Capabilities

Standing Mark: Ed25519-signed salted SHA-256 commitment, offline verification,
statuses ACTIVE_VERIFIED/BOUNDED_HOLD_PENDING, hold_terms/T_SLA. Verify order
(engine): signature → revocation (registry-conditional) → hold/T_SLA →
window → scope/plane. Guard subset: signature → hold-not-cleared → window →
scope/plane. lineage_binding live enforcement: merge reject, principal/key
mismatch reject, RECEPTION observer/held reject.

## 7. Interfaces

Machine One: continuity_protocol_runtime.py, sole invariant evaluator, never
rails/settlement. Machine Two: live x402 gateway, Base eip155:8453 USDC,
$0.10/$1.00, treasury whpublishing.base.eth, corp key only, never writes
ASSET_TITLE/ECONOMIC/RECEPTION, never self-certifies. Independent reception
verifier: guard SDKs + observer≠sender, held_minor_units==0.

## 8. Implementations

Live: gateway, conformance repo (schemas 35/35, runtime 19/19, probes 17/17),
adapters, WHP-Bench 17/17 vs 0/17, Action, Ontology Gate, unified ledger
receipt, reconciled PDF. GESTALT registry: 91 components (42 implemented,
37 established, 12 proposed, 0 externally adopted). No external revenue;
settles are Justin-funded smoke.

## 9. Ontology Gate anchored to root

Each of 14 falsifying entailments traces to a root invariant in derivation
map JSON (e.g. verifier_must_contact_issuer_online=FALSE ← Commitment⊥
PayloadDisclosure + inheritance; recorded_balance_is_usable=FALSE ← EPT
record≠action + OVC reception principle; economic_objects_may_merge=FALSE ←
SINGLE_OBJECT_ONLY_NO_MERGE + object identity). Blind-reader PASS only at
100% reconstruction, reader≠author, ambiguity=FAIL.

## 10. External Execution — closed-loop passage (final chapter)

VO-EPT-001 → Machine One warrant → Machine Two orchestration → Standing Mark
→ independent reception → VCH-xxxx zero-variance discharge on REC-001
($14,999.98; HSC $150,000 separate; no Increase/Relay/bank seats;
recorded≠usable).
Leg status: title/license established; warrant mechanism implemented,
REC-001 warrant staged; orchestration rail implemented for metering,
REC-001 dispatch staged; mark implemented; reception missing (receiver
form, clear word, offline individual signing, observer identity);
discharge staged, not executed. Operational proof is this chapter's
completion condition, not a claimed event.
