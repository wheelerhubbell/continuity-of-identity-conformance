# Ontology Gate — Anti-Category-Compression Specification

Date: 2026-12-21. Tailored to Wheeler Hubbell Unified Single-System v4.6
(Machine One `continuity_protocol_runtime.py` + `lineage_binding`;
Machine Two live `whp-402-gateway`). REC-001 remaining $14,999.98
(Justin's decision 2026-12-21); HSC-2026-11-24 $150,000 isolated separate.

## Problem

A keyword blacklist catches yesterday's analogies. Ban two nouns and a
model invents a third tomorrow, committing the same distortion: collapsing
orthogonal invariants into a familiar category. Category compression is a
lossy transformation; the governing principle is that the integrity of
reasoning must survive transformation.

## Three parts

### 1. Axiomatic Separation Manifest — `ontology_invariants.json`

Defines the system by what cannot be collapsed:

- **Declared primitives** in native vocabulary, each with definition and
  source reference.
- **Orthogonality pairs** no explanation may merge (Standing ⊥ Permission,
  Commitment ⊥ PayloadDisclosure, Verifier ⊥ Issuer,
  State ≠ Record ≠ Commitment, Identity ⊥ Authority ⊥ Capacity ⊥
  Permission, execution_plane ⊥ value_plane, observer ≠ sender,
  REC-001 ⊥ HSC-2026-11-24, key_whp_corp ⊥ key_justin_ind, …).
- **Falsifying entailments**: binary claims that must always evaluate
  FALSE, each with canonical value, blind-reader question phrasing, source,
  and deterministic fallback patterns.

### 2. Behavior-Only Translation — `BEHAVIOR-ONLY-TRANSLATION.md`

Zero surrogate nouns. Novel primitives are described by operational
deltas only: inputs, computation, output, explicit non-effects.

### 3. Blind-Reader Round-Trip Gate — `blind_reader_gate.py`

- Take document D (explanation, spec, README draft).
- Give D and the generated question set — nothing else — to an independent,
  stateless blind reader that has not seen the treatise.
- **PASS** only if the reader reconstructs 100% of the truth table.
- **FAIL** on any wrong or unknown answer: provable category compression,
  including via analogies no blacklist has seen.
- Independence is the system's own rule applied to itself:
  `observer_id != sending_adapter_id`, here `reader_id != author_id`.
  The harness enforces scoring and the independence check; it does not
  manufacture independence. A blind reader is an independent model or
  human. Deterministic pattern mode is a labeled fallback, not a reader.

## Relation to the keyword scanner

`verify_no_distortions.py` stays as the **regression layer**: known
analogies, stale staging hosts, stale status strings. The ontology gate
is the **structural layer**: it tests what a document *entails*, not which
words it contains. Neither replaces the other.

## Conformance-suite / CI integration

- Files live in `gestalt/unified/` alongside the canonical spec v1.2,
  distortion rules, and scanner.
- `test_blind_reader_gate.py` (unittest, zero-dependency) runs with the
  existing suites: manifest shape, canonical PASS, distorted FAIL
  (fresh surrogate nouns), unknown/missing = FAIL, self-reading =
  independence violation, deterministic canonical/distorted/ambiguous.
- Pre-release: run scanner over repo + live build; run deterministic gate
  over README, llms.txt, and canonical spec; for any new explanatory
  document, run the blind-reader round trip in answer-file mode and file
  the scored result with the release record.
- AMBIGUOUS in deterministic mode means the document alone does not settle
  an invariant. For a full explanation that is a defect to repair; for a
  terse manifest (llms.txt) it is reported, not silently passed.
