# Behavior-Only Translation — Zero Surrogate Nouns

Status: generation rule for every explanation, spec, README, and summary of
the Wheeler Hubbell v4.6 system. Companion: `ontology_invariants.json`
(what cannot be collapsed) and `blind_reader_gate.py` (the round-trip test).

## Why

Explaining a novel primitive by equating it to a familiar social or
commercial object smuggles in that object's hidden operational assumptions.
That is category compression: a lossy transformation collapsing orthogonal
invariants. Banning yesterday's analogies does not stop tomorrow's. The
structural fix is to remove the slot the analogy fills.

## The rule

Describe a novel primitive **strictly by its operational deltas**:

1. **Inputs** — what goes in, in native vocabulary.
2. **Computation** — what transformation is performed.
3. **Output** — what comes out, in native vocabulary.
4. **Explicit non-effects** — what it does not do, read from the
   falsifying entailments in `ontology_invariants.json`.

Never equate a primitive to an existing social or commercial object.
No surrogate nouns. Native vocabulary (Standing Mark, Execution Plane,
Value Plane, Identity, Authority, Capacity, Permission, lineage_binding,
Machine One, Machine Two, Reception, Commitment) is used as declared.

## Blocked vs allowed

Blocked (surrogate noun):

> "A Standing Mark is a cryptographic notary."

Allowed (operational delta):

> "A Standing Mark signs a salted SHA-256 hash of a conformance check with
> Ed25519 so any counterparty can verify it offline in under 1 ms without
> seeing the underlying data or receiving permission."

The allowed form states input (conformance check), computation (salted
SHA-256, Ed25519 signature), output (verifiable mark), and non-effects
(no payload disclosure, no permission, no issuer contact).

## Application

- **Docs / README / llms.txt:** first mention of any primitive carries its
  operational delta; later mentions use the native name alone.
- **Explanations to any reader, including standards bodies:** if a sentence
  needs "like a …" to land, the sentence is rewritten as deltas. Similes
  that import an institution, a gate, a shop, or a witness are distortions
  regardless of which noun is chosen.
- **Code comments and identifiers:** native names only.
- **Historical lineage:** frozen texts are not rewritten (append-only, J2).
  This rule governs new and active surfaces; the distortion scanner reports
  lineage hits with disposition rather than falsifying the record.

## Enforcement

1. `verify_no_distortions.py` — keyword regression layer (known analogies,
   stale hosts/status strings). Necessary, not sufficient.
2. `blind_reader_gate.py` — structural layer. A document passes only if an
   independent blind reader reconstructs 100% of the invariant truth table
   from the document alone. A fresh analogy that compresses an invariant
   fails here even though no blacklist has seen it.
