#!/usr/bin/env python3
"""Regression tests for the optional lineage_binding (Unified Single-System
Spec 2026-12-21) on encounter bundles.

    python3 tests/test_lineage_binding.py        # or: python3 -m unittest discover -s tests -p 'test_*.py'

Requires `cryptography` (same dependency as runtime/). Deterministic: fixed
Ed25519 key derived from a fixed seed, fixed salt, ids, and timestamps.
No balances or secrets: only the public object ids REC-001 / HSC-2026-11-24.
"""
import copy
import hashlib
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "runtime"), os.path.join(ROOT, "tools")]

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

import continuity_protocol_runtime as cpr  # noqa: E402
from schema_check import validate  # noqa: E402

INTAKE_SCHEMA = json.load(
    open(os.path.join(ROOT, "schemas", "continuity_protocol_schema_v4_6.json"), encoding="utf-8")
)

_holder = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"holder").digest())
HOLDER_PUB = _holder.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
SALT = hashlib.sha256(b"salt-1").hexdigest()
SCOPE, PLANE = "transaction_scoped_verification", "informational_notice"


def bundle(lineage_binding="ABSENT"):
    """A clean, PERMIT-eligible encounter (same shape as the Standing Mark
    suite's bundle), optionally carrying a lineage_binding."""
    b = {
        "protocol_version": "4.6",
        "encounter_id": "E-LINEAGE-1",
        "evaluated_at": "2026-12-10T12:00:00Z",
        "statutory_profile": "FCRA_15USC_1681i",
        "source_objects": [
            cpr.build_signed_source(
                "S-1", "HOLDER-1", "Private first-person attestation.",
                "2026-12-01T10:00:00Z", _holder, commitment_salt=SALT,
            )
        ],
        "receiving_interpretations": [
            {"interpretation_id": "R-1", "source_id": "S-1", "receiving_institution": "Node A",
             "created_at": "2026-12-02T10:00:00Z", "scope": SCOPE,
             "classification_label": "verified_standing", "is_provisional": False,
             "validity_window_expires_at": "2026-12-20T00:00:00Z",
             "historical_archive_preserved": True}
        ],
        "transition_warrants": [
            {"warrant_id": "W-1", "issuing_authority": "Officer 3", "scope": SCOPE,
             "authorized_plane": PLANE, "effective_at": "2026-12-02T11:00:00Z",
             "expires_at": "2026-12-31T00:00:00Z", "governing_rule_ref": "15 U.S.C. 1681i",
             "evidence_refs": ["S-1", "R-1"], "reviewable_by_affected_person": True,
             "dual_capacity_actor": False, "procedural_separation_verified": True,
             "substantive_fairness_verified": True}
        ],
        "bounded_holds": [],
        "operational_consequences": [
            {"consequence_id": "C-1", "interpretation_id": "R-1", "warrant_id": "W-1",
             "plane": PLANE, "action_description": "Emit scoped verification.",
             "executed_at": "2026-12-03T12:00:00Z", "reviewable_and_contestable": True,
             "propagated_to_third_parties": ["Bank-1"],
             "third_party_notice_and_correction_hook": True}
        ],
        "amendment_and_repair_records": [],
    }
    if lineage_binding != "ABSENT":
        b["lineage_binding"] = lineage_binding
    return b


def binding(**over):
    """A valid lineage binding: WHP as principal, signed by the corporate key,
    bound to the single economic object REC-001."""
    lb = {
        "correlation_id": "corr-1",
        "principal_id": "WHEELER_HUBBELL_PUBLISHING_INC",
        "acting_natural_person_id": "JUSTIN_NATURAL_PERSON",
        "capacity_role": "PRESIDENT_OF_WHP",
        "value_plane": "ECONOMIC",
        "economic_object_id": "REC-001",
        "isolation_policy": "SINGLE_OBJECT_ONLY_NO_MERGE",
        "observer_id": None,
        "signing_key_id": "key_whp_corp",
    }
    lb.update(over)
    return lb


def reception_binding(**over):
    lb = binding(
        principal_id="JUSTIN_NATURAL_PERSON",
        capacity_role="INDIVIDUAL_CREDITOR",
        value_plane="RECEPTION",
        signing_key_id="key_justin_ind",
        observer_id="observer-1",
        sending_adapter_id="adapter-1",
        held_minor_units=0,
    )
    lb.update(over)
    return lb


def decide(b):
    rt = cpr.ContinuityProtocolRuntime(holder_public_key_hex=HOLDER_PUB)
    return rt.execute(copy.deepcopy(b))


class LineageBindingGateTests(unittest.TestCase):
    def assertDecision(self, b, expected):
        out = decide(b)
        self.assertEqual(out.decision, expected, msg=json.dumps(out.failures, indent=2))
        return out

    # -- required cases -------------------------------------------------
    def test_valid_binding_passes(self):
        self.assertDecision(bundle(binding()), "PERMIT")

    def test_absent_binding_unchanged(self):
        self.assertDecision(bundle(), "PERMIT")

    def test_merge_multi_object_rejected(self):
        out = self.assertDecision(
            bundle(binding(economic_object_ids=["REC-001", "HSC-2026-11-24"])), "REJECT")
        self.assertTrue(any("NO_MERGE" in f["reason"] for f in out.failures))

    def test_justin_signed_by_corp_key_rejected(self):
        out = self.assertDecision(bundle(binding(
            principal_id="JUSTIN_NATURAL_PERSON", capacity_role="INDIVIDUAL_LICENSOR",
            signing_key_id="key_whp_corp")), "REJECT")
        self.assertTrue(any("principal/signing-key mismatch" in f["reason"] for f in out.failures))

    def test_whp_signed_by_individual_key_rejected(self):
        out = self.assertDecision(bundle(binding(signing_key_id="key_justin_ind")), "REJECT")
        self.assertTrue(any("principal/signing-key mismatch" in f["reason"] for f in out.failures))

    def test_reception_observer_null_rejected(self):
        out = self.assertDecision(bundle(reception_binding(observer_id=None)), "REJECT")
        self.assertTrue(any("observer_id is null" in f["reason"] for f in out.failures))

    def test_reception_observer_equals_sender_rejected(self):
        out = self.assertDecision(
            bundle(reception_binding(observer_id="adapter-1")), "REJECT")
        self.assertTrue(any("equals sending_adapter_id" in f["reason"] for f in out.failures))

    def test_reception_held_positive_rejected(self):
        out = self.assertDecision(bundle(reception_binding(held_minor_units=1)), "REJECT")
        self.assertTrue(any("held_minor_units is 1" in f["reason"] for f in out.failures))

    def test_reception_valid_observer_held_zero_passes(self):
        self.assertDecision(bundle(reception_binding()), "PERMIT")

    # -- additional hardening -------------------------------------------
    def test_justin_valid_individual_key_passes(self):
        self.assertDecision(bundle(binding(
            principal_id="JUSTIN_NATURAL_PERSON", capacity_role="INDIVIDUAL_CREDITOR",
            economic_object_id="HSC-2026-11-24", signing_key_id="key_justin_ind")), "PERMIT")

    def test_compound_object_id_merge_rejected(self):
        self.assertDecision(
            bundle(binding(economic_object_id="REC-001+HSC-2026-11-24")), "REJECT")

    def test_object_list_disagreeing_with_singular_rejected(self):
        self.assertDecision(bundle(binding(
            economic_object_id="REC-001", economic_object_ids=["HSC-2026-11-24"])), "REJECT")
        self.assertDecision(bundle(binding(
            economic_object_id=None, economic_object_ids=["REC-001"])), "REJECT")

    def test_single_object_list_matching_passes(self):
        self.assertDecision(bundle(binding(economic_object_ids=["REC-001"])), "PERMIT")

    def test_null_economic_object_passes(self):
        self.assertDecision(bundle(binding(economic_object_id=None)), "PERMIT")

    def test_reception_absent_held_or_sender_rejected(self):
        lb = reception_binding()
        del lb["held_minor_units"]
        self.assertDecision(bundle(lb), "REJECT")
        lb = reception_binding()
        del lb["sending_adapter_id"]
        self.assertDecision(bundle(lb), "REJECT")

    def test_present_but_null_binding_rejected_not_treated_as_absent(self):
        self.assertDecision(bundle(None), "REJECT")

    def test_structural_breaches_rejected(self):
        self.assertDecision(bundle(binding(isolation_policy="MERGE_ALLOWED")), "REJECT")
        self.assertDecision(bundle(binding(principal_id="SOMEONE_ELSE")), "REJECT")
        self.assertDecision(bundle(binding(value_plane="RECEPTION_PLANE")), "REJECT")
        self.assertDecision(bundle(binding(capacity_role="OWNER")), "REJECT")
        self.assertDecision(bundle(binding(economic_object_id="REC-002")), "REJECT")
        self.assertDecision(bundle(binding(signing_key_id="key_unknown")), "REJECT")
        self.assertDecision(bundle(binding(held_minor_units=-1)), "REJECT")
        self.assertDecision(bundle(binding(held_minor_units=True)), "REJECT")
        lb = binding()
        del lb["correlation_id"]
        self.assertDecision(bundle(lb), "REJECT")
        self.assertDecision(bundle(binding(smuggled="extra")), "REJECT")


class LineageBindingSchemaTests(unittest.TestCase):
    def test_schema_accepts_absent_and_valid_binding(self):
        self.assertEqual(validate(bundle(), INTAKE_SCHEMA), [])
        self.assertEqual(validate(bundle(binding()), INTAKE_SCHEMA), [])
        self.assertEqual(validate(bundle(reception_binding()), INTAKE_SCHEMA), [])
        self.assertEqual(validate(bundle(binding(economic_object_id=None)), INTAKE_SCHEMA), [])

    def test_schema_rejects_breaches(self):
        for lb in (
            binding(principal_id="SOMEONE_ELSE"),
            binding(capacity_role="OWNER"),
            binding(value_plane="RECEPTION_PLANE"),
            binding(economic_object_id="REC-001+HSC-2026-11-24"),
            binding(economic_object_id="REC-002"),
            binding(isolation_policy="MERGE_ALLOWED"),
            binding(signing_key_id="key_unknown"),
            binding(held_minor_units=-1),
            binding(smuggled="extra"),
            None,
        ):
            self.assertNotEqual(validate(bundle(lb), INTAKE_SCHEMA), [], msg=repr(lb))
        lb = binding()
        del lb["observer_id"]
        self.assertNotEqual(validate(bundle(lb), INTAKE_SCHEMA), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
