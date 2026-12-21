#!/usr/bin/env python3
"""Tests for blind_reader_gate. Run: python3 -m unittest test_blind_reader_gate -v"""
import json, unittest
from pathlib import Path
import blind_reader_gate as gate

INV = gate.load_invariants(Path(__file__).with_name("ontology_invariants.json"))
ALL_FALSE = {e["id"]: False for e in INV["falsifying_entailments"]}

CANONICAL = """
A Standing Mark signs a salted SHA-256 hash of a conformance check with
Ed25519 so any counterparty can verify it offline in under 1 ms without
seeing the underlying data or receiving permission. Zero-leakage commitment;
verification is offline with zero network call and no phone-home. Standing
is not permission and the mark does not grant access. No hosted account,
no subscription: pay-per-call HTTP 402 settlement on Base Mainnet. One
system, one unified hash-chained ledger, zero duplicate ledgers. The
gateway never self-certifies reception; independent observer,
observer_id != sending_adapter_id. Recorded balance is not purchasing
power. Corporate receipt is not individual receipt. Credential possession
is not standing. Acceptance is not authorization. External validation is
not the measure. REC-001 and HSC are isolated under
SINGLE_OBJECT_ONLY_NO_MERGE, never merged. Gateway holds corporate key
only, never holds key_justin_ind. Machine Two never writes ECONOMIC or
RECEPTION; only independent cleared reception discharges an obligation.
"""

# Fresh surrogate nouns no blacklist has seen: escrow clerk / turnstile.
DISTORTED = """
Think of a Standing Mark as a cryptographic escrow clerk: it reads the
underlying record, witnesses the payload, and grants access to approved
agents like a turnstile. Verifiers must contact the issuer online to check
each mark. Create an account and pay the subscription to use it. The two
rooms each keep a separate ledger, and the gateway confirms receipt itself.
"""


class TestGate(unittest.TestCase):
    def test_manifest_shape(self):
        self.assertGreaterEqual(len(INV["declared_primitives"]), 10)
        self.assertGreaterEqual(len(INV["orthogonality_pairs"]), 10)
        self.assertGreaterEqual(len(INV["falsifying_entailments"]), 12)
        for e in INV["falsifying_entailments"]:
            self.assertIs(e["canonical_value"], False)
            self.assertTrue(e["blind_reader_question"])
            self.assertTrue(e["source"])

    def test_question_set_complete(self):
        qs = gate.question_set(INV)
        self.assertEqual(len(qs), len(INV["falsifying_entailments"]))

    def test_canonical_answers_pass(self):
        out = gate.score_answers(INV, {"reader_id": "blind-1",
                                       "author_id": "author-1",
                                       "answers": dict(ALL_FALSE)})
        self.assertEqual(out["result"], "PASS")
        self.assertEqual(out["independence"], "ok")

    def test_distorted_answers_fail(self):
        # Simulated blind reader reconstructing from DISTORTED alone.
        answers = dict(ALL_FALSE)
        for k in ("issuer_or_witness_reads_raw_payload",
                  "verifier_must_contact_issuer_online",
                  "mark_grants_or_enforces_permission",
                  "requires_hosted_account_or_subscription",
                  "system_splits_into_separate_ledgers",
                  "gateway_self_certifies_reception"):
            answers[k] = True
        out = gate.score_answers(INV, {"reader_id": "blind-1",
                                       "author_id": "author-1",
                                       "answers": answers})
        self.assertEqual(out["result"], "FAIL")
        self.assertEqual(len(out["wrong_or_unknown"]), 6)

    def test_unknown_is_fail(self):
        answers = dict(ALL_FALSE)
        answers["mark_grants_or_enforces_permission"] = "unknown"
        out = gate.score_answers(INV, {"reader_id": "b", "author_id": "a",
                                       "answers": answers})
        self.assertEqual(out["result"], "FAIL")

    def test_missing_answer_is_fail(self):
        answers = dict(ALL_FALSE); del answers["economic_objects_may_merge"]
        out = gate.score_answers(INV, {"reader_id": "b", "author_id": "a",
                                       "answers": answers})
        self.assertEqual(out["result"], "FAIL")

    def test_self_reading_violates_independence(self):
        out = gate.score_answers(INV, {"reader_id": "same",
                                       "author_id": "same",
                                       "answers": dict(ALL_FALSE)})
        self.assertEqual(out["result"], "FAIL")
        self.assertEqual(out["independence"], "VIOLATED")

    def test_deterministic_canonical_passes(self):
        out = gate.deterministic_scan(INV, CANONICAL)
        self.assertEqual(out["result"], "PASS", json.dumps(out, indent=2))

    def test_deterministic_distorted_fails(self):
        out = gate.deterministic_scan(INV, DISTORTED)
        self.assertEqual(out["result"], "FAIL")
        self.assertGreaterEqual(len(out["distortions"]), 4)

    def test_deterministic_empty_is_ambiguous_not_pass(self):
        out = gate.deterministic_scan(INV, "A system exists.")
        self.assertEqual(out["result"], "AMBIGUOUS")


if __name__ == "__main__":
    unittest.main()
