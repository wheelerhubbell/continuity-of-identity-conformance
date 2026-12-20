#!/usr/bin/env python3
"""Decision Integrity & Standing Mark Engine (v1.1 — Hardened Against Probes P-01, P-02, P-09).

Fixes all three adversarial audit findings:
  - P-01 (Forging via shared HMAC key): Replaced HMAC with asymmetric Ed25519 public-key signing.
         Counterparties hold ONLY the Ed25519 public key and cannot forge marks.
  - P-02 (Hold mark passes VALID past T_SLA):
         (a) BOUNDED_HOLD_PENDING marks cap expires_at to min(expires_at, T_win, t_sla_expires_at).
         (b) verify_standing_mark() explicitly rejects any BOUNDED_HOLD_PENDING mark once
             now >= hold_terms.t_sla_expires_at (returns HOLD_T_SLA_EXPIRED even offline).
         (c) authority.tick_holds(now) executes runtime.tick_holds(now) AND automatically revokes
             the expired pending hold mark in RevocationRegistry.
  - P-09 (Short source recovery 'no' from unsalted hash):
         SourceObject digests are 256-bit salted commitments (commitment_salt never enters the
         Standing Mark). Dictionary/brute-force attacks on low-entropy statements ('no', 'yes')
         fail with 0 matches.

CLI Usage:
  python3 standing_mark_engine.py --demo
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from continuity_protocol_runtime import (  # noqa: E402
    ContinuityProtocolRuntime,
    GateDecision,
    GateOutcome,
    build_signed_source,
    generate_ed25519_keypair,
    sign_ed25519,
    verify_ed25519,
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


@dataclass
class DecisionIntegrityAssessment:
    verdict: str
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
    outcome = runtime.execute(bundle)
    failed_invs = {f["invariant"] for f in outcome.failures}
    all_invs = [f"J{i}" for i in range(1, 11)]
    verified = [inv for inv in all_invs if inv not in failed_invs]

    if outcome.decision == GateDecision.PERMIT.value:
        verdict = "INTEGRITY_VERIFIED"
    elif outcome.decision == GateDecision.BOUNDED_HOLD.value:
        verdict = "INTEGRITY_HELD_AWAITING_AUTHORITY"
    else:
        verdict = "INTEGRITY_VIOLATED"

    assessment = DecisionIntegrityAssessment(
        verdict=verdict,
        invariants_verified=verified,
        authority_and_scope_ok=not bool(failed_invs & {"J3", "J5", "J8"}),
        provenance_and_layer_ok=not bool(failed_invs & {"J1", "J4"}),
        temporal_and_hold_ok=not bool(failed_invs & {"J2", "J6", "J9"}),
        plane_and_repair_ok=not bool(failed_invs & {"J7", "J10"}),
        gate_outcome=asdict(outcome),
    )
    return assessment, outcome


class RevocationRegistry:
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
    """Asymmetric Ed25519 Standing Mark issuer with automatic T_SLA hold revocation."""

    def __init__(
        self,
        issuer_id: str,
        issuer_private_key: Ed25519PrivateKey,
        runtime: ContinuityProtocolRuntime,
        revocation_registry: RevocationRegistry | None = None,
    ) -> None:
        self.issuer_id = issuer_id
        self._issuer_private_key = issuer_private_key
        self.runtime = runtime
        self.revocation_registry = revocation_registry or RevocationRegistry()
        self._hold_to_mark_id: dict[str, str] = {}

    def issue_mark(
        self,
        bundle: dict[str, Any],
        issued_at: str,
        expires_at: str,
        supersedes_mark_id: str | None = None,
        mark_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, DecisionIntegrityAssessment]:
        assessment, outcome = assess_decision_integrity(self.runtime, bundle)
        if assessment.verdict == "INTEGRITY_VIOLATED":
            return None, assessment

        if _parse_iso(expires_at) <= _parse_iso(issued_at):
            raise ValueError("Standing Mark expires_at must be strictly after issued_at.")

        consequences = bundle.get("operational_consequences", [])
        warrants = bundle.get("transition_warrants", [])
        interps = bundle.get("receiving_interpretations", [])
        authorized_scope = warrants[0]["scope"] if warrants else interps[0]["scope"]
        authorized_plane = consequences[0]["plane"] if consequences else warrants[0]["authorized_plane"]

        # Cap expiry to earliest underlying T_win (J6)
        expiry_candidates = [_parse_iso(expires_at), min(_parse_iso(r["validity_window_expires_at"]) for r in interps)]

        status = "ACTIVE_VERIFIED" if assessment.verdict == "INTEGRITY_VERIFIED" else "BOUNDED_HOLD_PENDING"
        hold_terms = None
        mid = mark_id or f"SM-{uuid.uuid4().hex[:12].upper()}"

        if status == "BOUNDED_HOLD_PENDING" and outcome.active_holds:
            h = outcome.active_holds[0]
            hold_terms = {
                "hold_id": h["hold_id"],
                "missing_warrant_plain_language": h["missing_warrant_plain_language"],
                "t_sla_expires_at": h["t_sla_expires_at"],
                "collateral_propagation_frozen": True,
                "on_expiry_action": h["on_expiry_action"],
            }
            # Fix P-02: pending hold mark can NEVER outlive its own T_SLA deadline
            expiry_candidates.append(_parse_iso(h["t_sla_expires_at"]))
            self._hold_to_mark_id[h["hold_id"]] = mid

        effective_expiry = min(expiry_candidates).isoformat().replace("+00:00", "Z")

        # Fix P-09: only salted SHA-256 commitments enter the Standing Mark (salt is never exposed)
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
        # Fix P-01: Sign with asymmetric Ed25519 private key
        mark["signature"] = sign_ed25519(_canonical_mark_bytes(mark), self._issuer_private_key)

        if supersedes_mark_id:
            self.revocation_registry.revoke(
                mark_id=supersedes_mark_id,
                reason="Superseded by amended Standing Mark.",
                revoked_at=issued_at,
                superseded_by=mid,
            )

        return mark, assessment

    def tick_holds(self, now_iso: str) -> list[dict[str, Any]]:
        """Execute runtime T_SLA auto-release/escalation AND revoke expired hold marks (P-02)."""
        transitions = self.runtime.tick_holds(now_iso)
        for t in transitions:
            hid = t["hold_id"]
            mid = self._hold_to_mark_id.pop(hid, None)
            if mid:
                self.revocation_registry.revoke(
                    mark_id=mid,
                    reason=f"T_SLA expired: deterministic {t['action']} executed ({t['new_state']}).",
                    revoked_at=now_iso,
                )
                t["revoked_mark_id"] = mid
        return transitions


def verify_standing_mark(
    mark: dict[str, Any],
    *,
    expected_scope: str,
    expected_plane: str,
    evaluated_at: str,
    issuer_public_key_hex: str,
    revocation_registry: RevocationRegistry | None = None,
) -> VerificationResult:
    """True offline independent counterparty verification using ONLY the Ed25519 public key (P-01)."""
    mark_id = str(mark.get("mark_id", "UNKNOWN"))
    status = mark.get("status")

    # 1. Asymmetric Ed25519 public-key verification (P-01)
    if not verify_ed25519(_canonical_mark_bytes(mark), mark.get("signature"), issuer_public_key_hex):
        return VerificationResult(
            valid=False,
            code="INVALID_SIGNATURE",
            mark_id=mark_id,
            status=status,
            reason="Ed25519 signature invalid or payload tampered/forged.",
        )

    # 2. Revocation check (J2, J10)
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

    now = _parse_iso(evaluated_at)

    # 3. Explicit Bounded Hold T_SLA enforcement even offline (P-02)
    if status == "BOUNDED_HOLD_PENDING":
        hold_terms = mark.get("hold_terms")
        if not isinstance(hold_terms, dict) or not hold_terms.get("t_sla_expires_at"):
            return VerificationResult(
                valid=False,
                code="INVALID_HOLD_TERMS",
                mark_id=mark_id,
                status=status,
                reason="BOUNDED_HOLD_PENDING mark missing valid hold_terms.t_sla_expires_at.",
            )
        t_sla = _parse_iso(hold_terms["t_sla_expires_at"])
        if now >= t_sla:
            return VerificationResult(
                valid=False,
                code="HOLD_T_SLA_EXPIRED",
                mark_id=mark_id,
                status=status,
                reason=(
                    f"Bounded hold T_SLA ({hold_terms['t_sla_expires_at']}) expired; "
                    f"deterministic action '{hold_terms.get('on_expiry_action')}' required (J9)."
                ),
            )

    # 4. Finite T_win expiration check (J6)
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

    # 5. Strict scope & plane containment (J3, J7)
    if mark.get("authorized_scope") != expected_scope or mark.get("authorized_plane") != expected_plane:
        return VerificationResult(
            valid=False,
            code="SCOPE_OR_PLANE_MISMATCH",
            mark_id=mark_id,
            status=status,
            reason="Authority Leakage blocked: scope or plane mismatch.",
        )

    return VerificationResult(
        valid=True,
        code="VALID",
        mark_id=mark_id,
        status=status,
        reason="Standing Mark verified via Ed25519 public key: scope, plane, T_win, T_SLA, and non-revocation confirmed.",
    )


# ---------------------------------------------------------------------------
# Adversarial Regression Suite (P-01, P-02, P-09 + Core Checks)
# ---------------------------------------------------------------------------
def run_demo() -> dict[str, Any]:
    holder_priv, holder_pub_hex = generate_ed25519_keypair()
    issuer_priv, issuer_pub_hex = generate_ed25519_keypair()
    attacker_priv, _ = generate_ed25519_keypair()

    runtime = ContinuityProtocolRuntime(holder_public_key_hex=holder_pub_hex)
    registry = RevocationRegistry()
    authority = StandingMarkAuthority(
        issuer_id="WHP-StandingMark-Authority-v1",
        issuer_private_key=issuer_priv,
        runtime=runtime,
        revocation_registry=registry,
    )

    def make_bundle(encounter_id: str, content: str = "no", holds: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        s = build_signed_source(
            source_id="S-900",
            identity_holder_id="HOLDER-JUSTIN-01",
            content_verbatim=content,
            created_at="2026-12-01T10:00:00Z",
            holder_private_key=holder_priv,
        )
        return {
            "protocol_version": "4.6",
            "encounter_id": encounter_id,
            "evaluated_at": "2026-12-10T12:00:00Z",
            "statutory_profile": "FCRA_15USC_1681i",
            "source_objects": [s],
            "receiving_interpretations": [
                {
                    "interpretation_id": "R-900",
                    "source_id": "S-900",
                    "receiving_institution": "Node A",
                    "created_at": "2026-12-02T10:00:00Z",
                    "scope": "transaction_scoped_verification",
                    "classification_label": "verified_standing",
                    "is_provisional": False,
                    "validity_window_expires_at": "2026-12-25T00:00:00Z",
                    "historical_archive_preserved": True,
                }
            ],
            "transition_warrants": [
                {
                    "warrant_id": "W-900",
                    "issuing_authority": "Verification Desk #1",
                    "scope": "transaction_scoped_verification",
                    "authorized_plane": "informational_notice",
                    "effective_at": "2026-12-02T11:00:00Z",
                    "expires_at": "2026-12-31T00:00:00Z",
                    "governing_rule_ref": "15 U.S.C. § 1681i",
                    "evidence_refs": ["S-900", "R-900"],
                    "reviewable_by_affected_person": True,
                    "dual_capacity_actor": False,
                    "procedural_separation_verified": True,
                    "substantive_fairness_verified": True,
                }
            ],
            "bounded_holds": holds or [],
            "operational_consequences": [
                {
                    "consequence_id": "C-900",
                    "interpretation_id": "R-900",
                    "warrant_id": "W-900",
                    "plane": "informational_notice",
                    "action_description": "Scoped verification notice.",
                    "executed_at": "2026-12-03T12:00:00Z",
                    "reviewable_and_contestable": True,
                    "propagated_to_third_parties": ["Counterparty-1"],
                    "third_party_notice_and_correction_hook": True,
                }
            ],
            "amendment_and_repair_records": [],
        }

    # --- Probe P-09: Dictionary attack on short source statement ("no") ---
    mark_p09, _ = authority.issue_mark(
        make_bundle("PROBE-P09", content="no"),
        issued_at="2026-12-10T12:00:00Z",
        expires_at="2026-12-20T00:00:00Z",
        mark_id="SM-P09",
    )
    assert mark_p09 is not None
    target_digest = mark_p09["commitments"]["source_digests"][0]
    dictionary = ["no", "yes", "approved", "denied", "true", "false"]
    unsalted_hits = 0
    for guess in dictionary:
        unsalted_payload = json.dumps(
            {
                "identity_holder_id": "HOLDER-JUSTIN-01",
                "temporal_position": "present_self",
                "created_at": "2026-12-01T10:00:00Z",
                "content_verbatim": guess,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        if hashlib.sha256(unsalted_payload.encode("utf-8")).hexdigest() == target_digest:
            unsalted_hits += 1
    assert unsalted_hits == 0, "P-09 regression: short statement recovered from digest!"

    # --- Probe P-01: Counterparty holding public key tries to forge a Standing Mark ---
    forged = dict(mark_p09)
    forged["authorized_plane"] = "enforcement"
    forged["signature"] = sign_ed25519(_canonical_mark_bytes(forged), attacker_priv)
    v_p01 = verify_standing_mark(
        forged,
        expected_scope="transaction_scoped_verification",
        expected_plane="enforcement",
        evaluated_at="2026-12-12T12:00:00Z",
        issuer_public_key_hex=issuer_pub_hex,
    )
    assert not v_p01.valid and v_p01.code == "INVALID_SIGNATURE", "P-01 regression: forged mark accepted!"

    # --- Probe P-02: Hold mark past T_SLA rejected BOTH offline AND after tick_holds() ---
    hold_mark, _ = authority.issue_mark(
        make_bundle(
            "PROBE-P02",
            holds=[
                {
                    "hold_id": "H-P02",
                    "state": "AWAITING_AUTHORITY",
                    "missing_warrant_plain_language": "Awaiting secondary employer verification.",
                    "started_at": "2026-12-10T12:00:00Z",
                    "t_sla_expires_at": "2026-12-14T12:00:00Z",
                    "collateral_propagation_frozen": True,
                    "on_expiry_action": "auto_release",
                }
            ],
        ),
        issued_at="2026-12-10T12:00:00Z",
        expires_at="2026-12-20T00:00:00Z",
        mark_id="SM-HOLD-P02",
    )
    assert hold_mark is not None
    assert hold_mark["expires_at"] == "2026-12-14T12:00:00Z"  # Capped to T_SLA!

    # Offline check 1 second past T_SLA (even without revocation registry)
    v_p02_offline = verify_standing_mark(
        hold_mark,
        expected_scope="transaction_scoped_verification",
        expected_plane="informational_notice",
        evaluated_at="2026-12-14T12:00:01Z",
        issuer_public_key_hex=issuer_pub_hex,
        revocation_registry=None,
    )
    assert not v_p02_offline.valid and v_p02_offline.code == "HOLD_T_SLA_EXPIRED"

    # Clock tick auto-releases hold in runtime AND revokes hold mark in registry
    tick_events = authority.tick_holds("2026-12-14T12:00:01Z")
    assert len(tick_events) == 1 and tick_events[0]["new_state"] == "RELEASED"
    v_p02_registry = verify_standing_mark(
        hold_mark,
        expected_scope="transaction_scoped_verification",
        expected_plane="informational_notice",
        evaluated_at="2026-12-14T12:00:01Z",
        issuer_public_key_hex=issuer_pub_hex,
        revocation_registry=registry,
    )
    assert not v_p02_registry.valid and v_p02_registry.code == "REVOKED_OR_SUPERSEDED"

    # Legitimate mark verifies cleanly with Ed25519 public key
    v_valid = verify_standing_mark(
        mark_p09,
        expected_scope="transaction_scoped_verification",
        expected_plane="informational_notice",
        evaluated_at="2026-12-12T12:00:00Z",
        issuer_public_key_hex=issuer_pub_hex,
        revocation_registry=registry,
    )
    assert v_valid.valid and v_valid.code == "VALID"

    return {
        "status": "ALL_ADVERSARIAL_PROBES_CLOSED",
        "P01_asymmetric_ed25519_forgery_blocked": v_p01.code,
        "P02_hold_past_t_sla_offline_blocked": v_p02_offline.code,
        "P02_hold_tick_auto_release_and_revoked": {
            "runtime_state": tick_events[0]["new_state"],
            "mark_verification_code": v_p02_registry.code,
        },
        "P09_salted_commitment_dictionary_hits": unsalted_hits,
        "valid_mark_ed25519_verification": v_valid.code,
        "ledger_chain_valid": runtime.ledger.verify_chain(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Hardened Decision Integrity & Standing Mark Engine (v1.1)")
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()
    if args.demo:
        print(json.dumps(run_demo(), indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
