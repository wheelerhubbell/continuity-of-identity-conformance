#!/usr/bin/env python3
"""Decision Integrity & Standing Mark Engine (v1.0) — Built on Continuity Protocol Runtime V4.6.

Architectural Stack:
  Layer 1: The Continuity of Identity (V4.6) — Foundational invariants J1-J10
  Layer 2: Decision Integrity                — Four-axis answerability evaluator
  Layer 3: Standing Mark                     — Scoped, time-bounded (T_win), revocable,
                                               zero-leakage cryptographic attestation & verifier
  Layer 4: Continuity Protocol Runtime       — Execution gate (PERMIT / REJECT / BOUNDED_HOLD)
  Layer 5: Strict Intake Schema              — Admissible input contract

Zero external dependencies (Python 3 standard library only).

CLI Usage:
  python3 standing_mark_engine.py --demo
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Import Layer 4 Continuity Protocol Runtime from sibling output directory
sys.path.insert(0, str(Path(__file__).resolve().parent))
from continuity_protocol_runtime import (  # noqa: E402
    ContinuityProtocolRuntime,
    GateDecision,
    GateOutcome,
    build_signed_source,
)

NON_ENLARGEMENT_NOTICE = (
    "Scoped verification attestation only (J1, J3); does not confer authorship over "
    "personhood or validity outside authorized_scope and expires_at."
)


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _canonical_mark_bytes(mark: dict[str, Any]) -> bytes:
    payload = {k: v for k, v in mark.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_mark(mark: dict[str, Any], issuer_secret: str) -> str:
    mac = hmac.new(issuer_secret.encode("utf-8"), _canonical_mark_bytes(mark), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{mac}"


def _verify_mark_signature(mark: dict[str, Any], issuer_secret: str) -> bool:
    sig = mark.get("signature", "")
    if not isinstance(sig, str) or not sig.startswith("hmac-sha256:"):
        return False
    expected = _sign_mark(mark, issuer_secret)
    return hmac.compare_digest(sig, expected)


# ---------------------------------------------------------------------------
# Layer 2: Decision Integrity Evaluator
# ---------------------------------------------------------------------------
@dataclass
class DecisionIntegrityAssessment:
    verdict: str  # "INTEGRITY_VERIFIED" | "INTEGRITY_HELD_AWAITING_AUTHORITY" | "INTEGRITY_VIOLATED"
    invariants_verified: list[str]
    authority_and_scope_ok: bool
    provenance_and_layer_ok: bool
    temporal_and_hold_ok: bool
    plane_and_repair_ok: bool
    gate_outcome: dict[str, Any]


def assess_decision_integrity(
    runtime: ContinuityProtocolRuntime,
    bundle: dict[str, Any],
) -> tuple[DecisionIntegrityAssessment, GateOutcome]:
    """Execute Layer 4 runtime and evaluate Layer 2 four-axis Decision Integrity."""
    outcome = runtime.execute(bundle)
    failed_invs = {f["invariant"] for f in outcome.failures}
    all_invs = [f"J{i}" for i in range(1, 11)]
    verified = [inv for inv in all_invs if inv not in failed_invs]

    authority_and_scope_ok = not bool(failed_invs & {"J3", "J5", "J8"})
    provenance_and_layer_ok = not bool(failed_invs & {"J1", "J4"})
    temporal_and_hold_ok = not bool(failed_invs & {"J2", "J6", "J9"})
    plane_and_repair_ok = not bool(failed_invs & {"J7", "J10"})

    if outcome.decision == GateDecision.PERMIT.value:
        verdict = "INTEGRITY_VERIFIED"
    elif outcome.decision == GateDecision.BOUNDED_HOLD.value:
        verdict = "INTEGRITY_HELD_AWAITING_AUTHORITY"
    else:
        verdict = "INTEGRITY_VIOLATED"

    assessment = DecisionIntegrityAssessment(
        verdict=verdict,
        invariants_verified=verified,
        authority_and_scope_ok=authority_and_scope_ok,
        provenance_and_layer_ok=provenance_and_layer_ok,
        temporal_and_hold_ok=temporal_and_hold_ok,
        plane_and_repair_ok=plane_and_repair_ok,
        gate_outcome=asdict(outcome),
    )
    return assessment, outcome


# ---------------------------------------------------------------------------
# Layer 3: Standing Mark Registry, Issuer & Independent Counterparty Verifier
# ---------------------------------------------------------------------------
class RevocationRegistry:
    """Append-only revocation & supersession registry preserving history (J2, J10)."""

    def __init__(self) -> None:
        self._revoked: dict[str, dict[str, Any]] = {}

    def revoke(self, mark_id: str, reason: str, revoked_at: str, superseded_by: str | None = None) -> dict[str, Any]:
        entry = {
            "mark_id": mark_id,
            "reason": reason,
            "revoked_at": revoked_at,
            "superseded_by": superseded_by,
        }
        self._revoked[mark_id] = entry
        return entry

    def get_revocation(self, mark_id: str) -> dict[str, Any] | None:
        return self._revoked.get(mark_id)


@dataclass
class VerificationResult:
    valid: bool
    code: str
    mark_id: str
    status: str | None
    reason: str
    revocation_record: dict[str, Any] | None = None


class StandingMarkAuthority:
    """Issues and revokes Standing Marks strictly when Decision Integrity clears."""

    def __init__(
        self,
        issuer_id: str,
        issuer_secret: str,
        runtime: ContinuityProtocolRuntime,
        revocation_registry: RevocationRegistry | None = None,
    ) -> None:
        self.issuer_id = issuer_id
        self.issuer_secret = issuer_secret
        self.runtime = runtime
        self.revocation_registry = revocation_registry or RevocationRegistry()

    def issue_mark(
        self,
        bundle: dict[str, Any],
        issued_at: str,
        expires_at: str,
        supersedes_mark_id: str | None = None,
        mark_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, DecisionIntegrityAssessment]:
        """Evaluate Decision Integrity and issue a Standing Mark only if cleared or validly held."""
        assessment, outcome = assess_decision_integrity(self.runtime, bundle)

        if assessment.verdict == "INTEGRITY_VIOLATED":
            return None, assessment

        if _parse_iso(expires_at) <= _parse_iso(issued_at):
            raise ValueError("Standing Mark expires_at (T_win) must be strictly after issued_at.")

        # Derive authorized scope and plane strictly from the verified warrant/consequence
        consequences = bundle.get("operational_consequences", [])
        warrants = bundle.get("transition_warrants", [])
        interps = bundle.get("receiving_interpretations", [])
        authorized_scope = warrants[0]["scope"] if warrants else interps[0]["scope"]
        authorized_plane = consequences[0]["plane"] if consequences else warrants[0]["authorized_plane"]

        # Cap Standing Mark expiration to the earliest underlying T_win so a mark never outlives R
        earliest_t_win = min(_parse_iso(r["validity_window_expires_at"]) for r in interps)
        effective_expiry = min(_parse_iso(expires_at), earliest_t_win).isoformat().replace("+00:00", "Z")

        status = "ACTIVE_VERIFIED" if assessment.verdict == "INTEGRITY_VERIFIED" else "BOUNDED_HOLD_PENDING"
        hold_terms = None
        if status == "BOUNDED_HOLD_PENDING" and outcome.active_holds:
            h = outcome.active_holds[0]
            hold_terms = {
                "hold_id": h["hold_id"],
                "missing_warrant_plain_language": h["missing_warrant_plain_language"],
                "t_sla_expires_at": h["t_sla_expires_at"],
                "collateral_propagation_frozen": True,
                "on_expiry_action": h["on_expiry_action"],
            }

        mid = mark_id or f"SM-{uuid.uuid4().hex[:12].upper()}"
        mark: dict[str, Any] = {
            "standing_mark_version": "1.0",
            "foundation_protocol_version": "4.6",
            "mark_id": mid,
            "status": status,
            "issuer_id": self.issuer_id,
            "encounter_id": bundle["encounter_id"],
            "authorized_scope": authorized_scope,
            "authorized_plane": authorized_plane,
            "issued_at": issued_at,
            "expires_at": effective_expiry,
            "supersedes_mark_id": supersedes_mark_id,
            "decision_integrity": {
                "verdict": assessment.verdict,
                "invariants_verified": assessment.invariants_verified,
                "authority_and_scope_ok": assessment.authority_and_scope_ok,
                "provenance_and_layer_ok": assessment.provenance_and_layer_ok,
                "temporal_and_hold_ok": assessment.temporal_and_hold_ok,
                "plane_and_repair_ok": assessment.plane_and_repair_ok,
            },
            "commitments": {
                "source_digests": [s["sha256_digest"] for s in bundle["source_objects"]],
                "warrant_ids": [w["warrant_id"] for w in warrants],
                "ledger_entry_hash": outcome.ledger_entry_hash,
            },
            "hold_terms": hold_terms,
            "non_enlargement_notice": NON_ENLARGEMENT_NOTICE,
        }
        mark["signature"] = _sign_mark(mark, self.issuer_secret)

        if supersedes_mark_id:
            self.revocation_registry.revoke(
                mark_id=supersedes_mark_id,
                reason="Superseded by amended Standing Mark.",
                revoked_at=issued_at,
                superseded_by=mid,
            )

        return mark, assessment


def verify_standing_mark(
    mark: dict[str, Any],
    *,
    expected_scope: str,
    expected_plane: str,
    evaluated_at: str,
    issuer_secret: str,
    revocation_registry: RevocationRegistry | None = None,
) -> VerificationResult:
    """Independent counterparty verification of a Standing Mark."""
    mark_id = str(mark.get("mark_id", "UNKNOWN"))
    status = mark.get("status")

    # 1. Cryptographic signature check (blocks tampering)
    if not _verify_mark_signature(mark, issuer_secret):
        return VerificationResult(
            valid=False,
            code="INVALID_SIGNATURE",
            mark_id=mark_id,
            status=status,
            reason="Standing Mark signature invalid or payload tampered.",
        )

    # 2. Revocation / supersession check (J2, J10)
    if revocation_registry is not None:
        rev = revocation_registry.get_revocation(mark_id)
        if rev is not None:
            return VerificationResult(
                valid=False,
                code="REVOKED_OR_SUPERSEDED",
                mark_id=mark_id,
                status=status,
                reason=f"Standing Mark revoked: {rev['reason']}",
                revocation_record=rev,
            )

    # 3. Finite T_win expiration check (J6)
    now = _parse_iso(evaluated_at)
    issued = _parse_iso(mark["issued_at"])
    expires = _parse_iso(mark["expires_at"])
    if now < issued or now > expires:
        return VerificationResult(
            valid=False,
            code="EXPIRED_PAST_T_WIN",
            mark_id=mark_id,
            status=status,
            reason=f"Standing Mark outside valid T_win window [{mark['issued_at']} .. {mark['expires_at']}].",
        )

    # 4. Strict scope & plane containment check (J3, J7)
    if mark.get("authorized_scope") != expected_scope or mark.get("authorized_plane") != expected_plane:
        return VerificationResult(
            valid=False,
            code="SCOPE_OR_PLANE_MISMATCH",
            mark_id=mark_id,
            status=status,
            reason=(
                f"Authority Leakage blocked: mark authorizes ({mark.get('authorized_scope')}, "
                f"{mark.get('authorized_plane')}), not ({expected_scope}, {expected_plane})."
            ),
        )

    return VerificationResult(
        valid=True,
        code="VALID",
        mark_id=mark_id,
        status=status,
        reason="Standing Mark verified: signature, scope, plane, T_win, and non-revocation confirmed.",
    )


# ---------------------------------------------------------------------------
# End-to-End Live Demonstration
# ---------------------------------------------------------------------------
def run_demo() -> dict[str, Any]:
    source_secret = "holder-source-signing-key"
    issuer_secret = "whp-standing-mark-issuer-key"
    runtime = ContinuityProtocolRuntime(signing_secret=source_secret)
    registry = RevocationRegistry()
    authority = StandingMarkAuthority(
        issuer_id="WHP-StandingMark-Authority-v1",
        issuer_secret=issuer_secret,
        runtime=runtime,
        revocation_registry=registry,
    )

    def make_bundle(encounter_id: str, plane: str = "informational_notice", warrant_plane: str = "informational_notice") -> dict[str, Any]:
        s = build_signed_source(
            source_id="S-500",
            identity_holder_id="HOLDER-JUSTIN-01",
            content_verbatim="Private first-person attestation: never exposed inside the Standing Mark.",
            created_at="2026-12-01T10:00:00Z",
            signing_secret=source_secret,
        )
        return {
            "protocol_version": "4.6",
            "encounter_id": encounter_id,
            "evaluated_at": "2026-12-10T12:00:00Z",
            "statutory_profile": "FCRA_15USC_1681i",
            "source_objects": [s],
            "receiving_interpretations": [
                {
                    "interpretation_id": "R-500",
                    "source_id": "S-500",
                    "receiving_institution": "Verification Node A",
                    "created_at": "2026-12-02T10:00:00Z",
                    "scope": "transaction_scoped_verification",
                    "classification_label": "verified_standing",
                    "is_provisional": False,
                    "validity_window_expires_at": "2026-12-20T00:00:00Z",
                    "historical_archive_preserved": True,
                }
            ],
            "transition_warrants": [
                {
                    "warrant_id": "W-500",
                    "issuing_authority": "Verification Officer #3",
                    "scope": "transaction_scoped_verification",
                    "authorized_plane": warrant_plane,
                    "effective_at": "2026-12-02T11:00:00Z",
                    "expires_at": "2026-12-31T00:00:00Z",
                    "governing_rule_ref": "15 U.S.C. § 1681i",
                    "evidence_refs": ["S-500", "R-500"],
                    "reviewable_by_affected_person": True,
                    "dual_capacity_actor": False,
                    "procedural_separation_verified": True,
                    "substantive_fairness_verified": True,
                }
            ],
            "bounded_holds": [],
            "operational_consequences": [
                {
                    "consequence_id": "C-500",
                    "interpretation_id": "R-500",
                    "warrant_id": "W-500",
                    "plane": plane,
                    "action_description": "Emit scoped standing verification.",
                    "executed_at": "2026-12-03T12:00:00Z",
                    "reviewable_and_contestable": True,
                    "propagated_to_third_parties": ["Counterparty-Bank-1"],
                    "third_party_notice_and_correction_hook": True,
                }
            ],
            "amendment_and_repair_records": [],
        }

    # 1. Valid issuance & counterparty verification (with zero raw S leakage)
    mark1, assess1 = authority.issue_mark(
        make_bundle("SM-DEMO-1"),
        issued_at="2026-12-10T12:00:00Z",
        expires_at="2026-12-25T00:00:00Z",  # Automatically capped to R's T_win (2026-12-20T00:00:00Z)
        mark_id="SM-0001",
    )
    assert mark1 is not None
    assert "Private first-person attestation" not in json.dumps(mark1)
    assert mark1["expires_at"] == "2026-12-20T00:00:00Z"
    v_valid = verify_standing_mark(
        mark1,
        expected_scope="transaction_scoped_verification",
        expected_plane="informational_notice",
        evaluated_at="2026-12-12T12:00:00Z",
        issuer_secret=issuer_secret,
        revocation_registry=registry,
    )
    assert v_valid.valid and v_valid.code == "VALID"

    # 2. Cross-plane / cross-scope replay blocked (J3, J7)
    v_cross = verify_standing_mark(
        mark1,
        expected_scope="transaction_scoped_verification",
        expected_plane="enforcement",
        evaluated_at="2026-12-12T12:00:00Z",
        issuer_secret=issuer_secret,
        revocation_registry=registry,
    )
    assert not v_cross.valid and v_cross.code == "SCOPE_OR_PLANE_MISMATCH"

    # 3. Expired mark blocked past T_win (J6)
    v_expired = verify_standing_mark(
        mark1,
        expected_scope="transaction_scoped_verification",
        expected_plane="informational_notice",
        evaluated_at="2026-12-20T00:01:00Z",
        issuer_secret=issuer_secret,
        revocation_registry=registry,
    )
    assert not v_expired.valid and v_expired.code == "EXPIRED_PAST_T_WIN"

    # 4. Tampered mark blocked
    tampered = dict(mark1)
    tampered["authorized_plane"] = "enforcement"
    v_tampered = verify_standing_mark(
        tampered,
        expected_scope="transaction_scoped_verification",
        expected_plane="enforcement",
        evaluated_at="2026-12-12T12:00:00Z",
        issuer_secret=issuer_secret,
        revocation_registry=registry,
    )
    assert not v_tampered.valid and v_tampered.code == "INVALID_SIGNATURE"

    # 5. Revocation & supersession (J2, J10)
    mark2, _ = authority.issue_mark(
        make_bundle("SM-DEMO-2-AMENDED"),
        issued_at="2026-12-11T12:00:00Z",
        expires_at="2026-12-20T00:00:00Z",
        supersedes_mark_id="SM-0001",
        mark_id="SM-0002",
    )
    assert mark2 is not None
    v_revoked = verify_standing_mark(
        mark1,
        expected_scope="transaction_scoped_verification",
        expected_plane="informational_notice",
        evaluated_at="2026-12-12T12:00:00Z",
        issuer_secret=issuer_secret,
        revocation_registry=registry,
    )
    assert not v_revoked.valid and v_revoked.code == "REVOKED_OR_SUPERSEDED"
    v_new = verify_standing_mark(
        mark2,
        expected_scope="transaction_scoped_verification",
        expected_plane="informational_notice",
        evaluated_at="2026-12-12T12:00:00Z",
        issuer_secret=issuer_secret,
        revocation_registry=registry,
    )
    assert v_new.valid

    # 6. Refusal to issue Standing Mark when Decision Integrity fails (J7 breach)
    mark_refused, assess_refused = authority.issue_mark(
        make_bundle("SM-DEMO-3-FORBIDDEN", plane="enforcement", warrant_plane="informational_notice"),
        issued_at="2026-12-10T12:00:00Z",
        expires_at="2026-12-20T00:00:00Z",
    )
    assert mark_refused is None and assess_refused.verdict == "INTEGRITY_VIOLATED"

    return {
        "status": "ALL_STANDING_MARK_TESTS_PASSED",
        "zero_source_leakage_verified": True,
        "t_win_auto_capped_to_interpretation": mark1["expires_at"],
        "ledger_chain_valid": runtime.ledger.verify_chain(),
        "results": {
            "1_valid_mark_verification": asdict(v_valid),
            "2_cross_plane_replay_blocked": asdict(v_cross),
            "3_expired_past_t_win_blocked": asdict(v_expired),
            "4_tampered_mark_blocked": asdict(v_tampered),
            "5_superseded_mark_revoked": asdict(v_revoked),
            "6_failed_decision_integrity_refused_issuance": {
                "mark_issued": mark_refused is not None,
                "verdict": assess_refused.verdict,
            },
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Decision Integrity & Standing Mark Engine (v1.0)")
    parser.add_argument("--demo", action="store_true", help="Run end-to-end Standing Mark issuance & verification demo")
    args = parser.parse_args()
    if args.demo:
        print(json.dumps(run_demo(), indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())