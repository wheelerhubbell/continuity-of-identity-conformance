#!/usr/bin/env python3
"""Continuity Protocol Runtime (Version 4.6) — Hardened Executable Conformance Gate.

Security & Conformance Hardening:
  - Asymmetric Ed25519 signatures (closes P-01: verifiers hold only the public key and cannot forge).
  - 256-bit per-source random commitment_salt (closes P-09: short statements like 'no' cannot be brute-forced).
  - Strict non-null Transition Warrants & non-indefinite Bounded Holds with T_SLA enforcement (closes P-02).

CLI Usage:
  python3 continuity_protocol_runtime.py --demo
  python3 continuity_protocol_runtime.py --evaluate <bundle.json>
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import secrets
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HEX64_RE = re.compile(r"^[a-fA-F0-9]{64}$")
VALID_PLANES = {
    "informational_notice",
    "classification",
    "payment_instruction",
    "asset_transfer",
    "enforcement",
}
HIGH_CONSEQUENCE_PLANES = {"payment_instruction", "asset_transfer", "enforcement"}
VALID_TEMPORAL_POSITIONS = {"prior_self", "present_self", "future_self"}
VALID_HOLD_STATES = {"AWAITING_AUTHORITY", "RELEASED", "ESCALATED"}
VALID_EXPIRY_ACTIONS = {"auto_release", "deterministic_escalation"}


class GateDecision(str, Enum):
    PERMIT = "PERMIT"
    REJECT = "REJECT"
    BOUNDED_HOLD = "BOUNDED_HOLD"


@dataclass
class GateFailure:
    layer: str
    invariant: str
    mode: int | None
    entity_id: str
    reason: str


@dataclass
class GateOutcome:
    encounter_id: str
    decision: str
    evaluated_at: str
    failures: list[dict[str, Any]] = field(default_factory=list)
    active_holds: list[dict[str, Any]] = field(default_factory=list)
    ledger_entry_hash: str | None = None


def _parse_iso(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Asymmetric Ed25519 & Salted Commitment Helpers (Fixes P-01 & P-09)
# ---------------------------------------------------------------------------
def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate an Ed25519 private key and its raw 32-byte hex public key."""
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, pub_hex


def compute_salted_source_digest(source_obj: dict[str, Any]) -> str:
    """Compute SHA-256 over (commitment_salt || canonical SourceObject) to block P-09 preimage attacks."""
    salt = source_obj["commitment_salt"]
    canonical = json.dumps(
        {
            "commitment_salt": salt,
            "identity_holder_id": source_obj["identity_holder_id"],
            "temporal_position": source_obj["temporal_position"],
            "created_at": source_obj["created_at"],
            "content_verbatim": source_obj["content_verbatim"],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_ed25519(payload_bytes: bytes, private_key: Ed25519PrivateKey) -> str:
    return f"ed25519:{private_key.sign(payload_bytes).hex()}"


def verify_ed25519(payload_bytes: bytes, signature: str | None, public_key_hex: str) -> bool:
    if not isinstance(signature, str) or not signature.startswith("ed25519:"):
        return False
    try:
        sig_bytes = bytes.fromhex(signature.split(":", 1)[1])
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(sig_bytes, payload_bytes)
        return True
    except (ValueError, InvalidSignature):
        return False


def build_signed_source(
    source_id: str,
    identity_holder_id: str,
    content_verbatim: str,
    created_at: str,
    holder_private_key: Ed25519PrivateKey,
    temporal_position: str = "present_self",
    commitment_salt: str | None = None,
) -> dict[str, Any]:
    """Build an immutable, 256-bit salted, Ed25519-signed SourceObject (S)."""
    salt = commitment_salt or secrets.token_hex(32)
    obj: dict[str, Any] = {
        "source_id": source_id,
        "identity_holder_id": identity_holder_id,
        "temporal_position": temporal_position,
        "created_at": created_at,
        "content_verbatim": content_verbatim,
        "commitment_salt": salt,
        "immutable": True,
    }
    digest = compute_salted_source_digest(obj)
    obj["sha256_digest"] = digest
    obj["cryptographic_signature"] = sign_ed25519(digest.encode("utf-8"), holder_private_key)
    return obj


# ---------------------------------------------------------------------------
# Stage 1: Protocol Intake (Strict Structural Gate)
# ---------------------------------------------------------------------------
def validate_intake(bundle: dict[str, Any]) -> list[GateFailure]:
    failures: list[GateFailure] = []
    if not isinstance(bundle, dict):
        return [GateFailure("1_structural_intake", "J4", None, "bundle", "Payload must be a JSON object.")]

    if bundle.get("protocol_version") != "4.6":
        failures.append(GateFailure("1_structural_intake", "J5", None, "bundle", "protocol_version must be '4.6'."))
    if not isinstance(bundle.get("encounter_id"), str) or not bundle["encounter_id"].strip():
        failures.append(GateFailure("1_structural_intake", "J5", None, "bundle", "encounter_id must be a non-empty string."))
    if _parse_iso(bundle.get("evaluated_at")) is None:
        failures.append(GateFailure("1_structural_intake", "J6", None, "bundle", "evaluated_at must be valid ISO-8601 date-time."))

    sources = bundle.get("source_objects")
    if not isinstance(sources, list) or len(sources) == 0:
        failures.append(GateFailure("1_structural_intake", "J1", 4, "source_objects", "At least one immutable SourceObject (S) is required."))
    else:
        for idx, s in enumerate(sources):
            sid = s.get("source_id", f"source[{idx}]") if isinstance(s, dict) else f"source[{idx}]"
            if not isinstance(s, dict):
                failures.append(GateFailure("1_structural_intake", "J4", None, sid, "SourceObject must be an object."))
                continue
            if s.get("immutable") is not True:
                failures.append(GateFailure("1_structural_intake", "J4", 4, sid, "SourceObject.immutable must be strictly true."))
            if s.get("temporal_position") not in VALID_TEMPORAL_POSITIONS:
                failures.append(GateFailure("1_structural_intake", "J2", None, sid, "Invalid temporal_position."))
            if not isinstance(s.get("commitment_salt"), str) or not HEX64_RE.match(s["commitment_salt"]):
                failures.append(GateFailure("1_structural_intake", "J1", 4, sid, "commitment_salt must be a 64-char hex string (256-bit salt required)."))
            if not isinstance(s.get("sha256_digest"), str) or not HEX64_RE.match(s["sha256_digest"]):
                failures.append(GateFailure("1_structural_intake", "J1", 4, sid, "sha256_digest must be a 64-char hex string."))
            if not isinstance(s.get("content_verbatim"), str) or not s["content_verbatim"].strip():
                failures.append(GateFailure("1_structural_intake", "J1", 1, sid, "content_verbatim must be non-empty."))

    for idx, r in enumerate(bundle.get("receiving_interpretations", [])):
        rid = r.get("interpretation_id", f"interp[{idx}]")
        if _parse_iso(r.get("validity_window_expires_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J6", 6, rid, "ReceivingInterpretation requires non-null ISO-8601 validity_window_expires_at (T_win)."))
        if r.get("historical_archive_preserved") is not True:
            failures.append(GateFailure("1_structural_intake", "J2", None, rid, "historical_archive_preserved must be strictly true."))
        if not isinstance(r.get("scope"), str) or not r["scope"].strip():
            failures.append(GateFailure("1_structural_intake", "J3", 11, rid, "ReceivingInterpretation requires an explicit bounded scope."))

    for idx, w in enumerate(bundle.get("transition_warrants", [])):
        wid = w.get("warrant_id", f"warrant[{idx}]")
        if w.get("authorized_plane") not in VALID_PLANES:
            failures.append(GateFailure("1_structural_intake", "J7", 11, wid, "TransitionWarrant.authorized_plane must be a valid isolated plane."))
        if w.get("reviewable_by_affected_person") is not True:
            failures.append(GateFailure("1_structural_intake", "J5", 8, wid, "TransitionWarrant must be reviewable_by_affected_person: true."))
        if not isinstance(w.get("evidence_refs"), list) or len(w["evidence_refs"]) == 0:
            failures.append(GateFailure("1_structural_intake", "J5", 1, wid, "TransitionWarrant requires non-empty evidence_refs."))
        if _parse_iso(w.get("effective_at")) is None or _parse_iso(w.get("expires_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J5", None, wid, "TransitionWarrant requires valid effective_at and expires_at timestamps."))

    for idx, h in enumerate(bundle.get("bounded_holds", [])):
        hid = h.get("hold_id", f"hold[{idx}]")
        if h.get("state") not in VALID_HOLD_STATES:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, f"Forbidden hold state '{h.get('state')}': indefinite holds are structurally prohibited."))
        if not isinstance(h.get("missing_warrant_plain_language"), str) or not h["missing_warrant_plain_language"].strip():
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, "BoundedHold requires plain-language missing_warrant_plain_language."))
        if _parse_iso(h.get("t_sla_expires_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, "BoundedHold requires a non-null finite t_sla_expires_at clock."))
        if h.get("collateral_propagation_frozen") is not True:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, "BoundedHold must set collateral_propagation_frozen: true."))
        if h.get("on_expiry_action") not in VALID_EXPIRY_ACTIONS:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, f"Forbidden on_expiry_action '{h.get('on_expiry_action')}'."))

    for idx, c in enumerate(bundle.get("operational_consequences", [])):
        cid = c.get("consequence_id", f"consequence[{idx}]")
        if not isinstance(c.get("warrant_id"), str) or not c["warrant_id"].strip():
            failures.append(GateFailure("1_structural_intake", "J5", 11, cid, "OperationalConsequence.warrant_id cannot be null or empty."))
        if c.get("plane") not in VALID_PLANES:
            failures.append(GateFailure("1_structural_intake", "J7", 11, cid, f"Invalid plane '{c.get('plane')}'."))
        if c.get("reviewable_and_contestable") is not True:
            failures.append(GateFailure("1_structural_intake", "J5", 8, cid, "OperationalConsequence must be reviewable_and_contestable: true."))
        if c.get("third_party_notice_and_correction_hook") is not True:
            failures.append(GateFailure("1_structural_intake", "J10", 13, cid, "third_party_notice_and_correction_hook must be true."))

    return failures


# ---------------------------------------------------------------------------
# Stage 2: Integrity & Asymmetric Cryptographic Verification
# ---------------------------------------------------------------------------
def verify_integrity(
    bundle: dict[str, Any],
    holder_public_key_hex: str | None = None,
) -> list[GateFailure]:
    failures: list[GateFailure] = []
    sources = {s["source_id"]: s for s in bundle.get("source_objects", [])}
    interps = {r["interpretation_id"]: r for r in bundle.get("receiving_interpretations", [])}
    warrants = {w["warrant_id"]: w for w in bundle.get("transition_warrants", [])}
    consequences = {c["consequence_id"]: c for c in bundle.get("operational_consequences", [])}

    for sid, s in sources.items():
        computed = compute_salted_source_digest(s)
        if not hmac.compare_digest(computed, s["sha256_digest"]):
            failures.append(
                GateFailure(
                    "2_integrity_crypto",
                    "J1",
                    4,
                    sid,
                    "Salted SHA-256 digest mismatch for SourceObject (S): content tampered after creation.",
                )
            )
        if holder_public_key_hex is not None:
            if not verify_ed25519(s["sha256_digest"].encode("utf-8"), s.get("cryptographic_signature"), holder_public_key_hex):
                failures.append(
                    GateFailure(
                        "2_integrity_crypto",
                        "J1",
                        4,
                        sid,
                        "Ed25519 signature verification failed for SourceObject (S).",
                    )
                )

    for rid, r in interps.items():
        if r.get("source_id") not in sources:
            failures.append(GateFailure("2_integrity_crypto", "J4", 4, rid, f"Dangling source_id '{r.get('source_id')}'."))

    all_evidence_ids = set(sources.keys()) | set(interps.keys())
    for wid, w in warrants.items():
        for eref in w.get("evidence_refs", []):
            if eref not in all_evidence_ids:
                failures.append(GateFailure("2_integrity_crypto", "J5", 1, wid, f"Unresolved evidence_ref '{eref}'."))

    for cid, c in consequences.items():
        if c.get("interpretation_id") not in interps:
            failures.append(GateFailure("2_integrity_crypto", "J4", 4, cid, f"Unknown interpretation_id '{c.get('interpretation_id')}'."))
        if c.get("warrant_id") not in warrants:
            failures.append(GateFailure("2_integrity_crypto", "J5", 11, cid, f"Unknown warrant_id '{c.get('warrant_id')}'."))

    for rep in bundle.get("amendment_and_repair_records", []):
        if rep.get("target_consequence_id") not in consequences:
            failures.append(GateFailure("2_integrity_crypto", "J10", 14, rep.get("repair_id", "repair"), "Unknown target_consequence_id."))

    return failures


# ---------------------------------------------------------------------------
# Stage 3: Transition Evaluator (J1-J10 Semantic Rules)
# ---------------------------------------------------------------------------
def evaluate_transitions(bundle: dict[str, Any]) -> list[GateFailure]:
    failures: list[GateFailure] = []
    evaluated_at = _parse_iso(bundle["evaluated_at"])
    assert evaluated_at is not None

    interps = {r["interpretation_id"]: r for r in bundle.get("receiving_interpretations", [])}
    warrants = {w["warrant_id"]: w for w in bundle.get("transition_warrants", [])}
    consequences = {c["consequence_id"]: c for c in bundle.get("operational_consequences", [])}

    for wid, w in warrants.items():
        if w.get("dual_capacity_actor") is True:
            if not (w.get("procedural_separation_verified") and w.get("substantive_fairness_verified")):
                failures.append(GateFailure("3_transition_evaluator", "J8", 11, wid, "Dual-capacity actor lacks verified Entire Fairness."))

    for cid, c in consequences.items():
        r = interps[c["interpretation_id"]]
        w = warrants[c["warrant_id"]]
        exec_at = _parse_iso(c["executed_at"])
        t_win = _parse_iso(r["validity_window_expires_at"])
        w_eff = _parse_iso(w["effective_at"])
        w_exp = _parse_iso(w["expires_at"])
        assert exec_at and t_win and w_eff and w_exp

        if exec_at > t_win:
            failures.append(GateFailure("3_transition_evaluator", "J6", 13, cid, "Stale representation past T_win cannot govern consequence."))
        if not (w_eff <= exec_at <= w_exp):
            failures.append(GateFailure("3_transition_evaluator", "J5", 11, cid, "Consequence executed outside TransitionWarrant window."))
        if r["scope"] != w["scope"]:
            failures.append(GateFailure("3_transition_evaluator", "J3", 11, cid, f"Scope mismatch: '{r['scope']}' != '{w['scope']}'."))
        if c["plane"] != w["authorized_plane"]:
            failures.append(GateFailure("3_transition_evaluator", "J7", 11, cid, f"Cross-plane leakage: warrant '{w['authorized_plane']}' != '{c['plane']}'."))
        if r.get("is_provisional") and c["plane"] in HIGH_CONSEQUENCE_PLANES:
            failures.append(GateFailure("3_transition_evaluator", "J7", 6, cid, f"Provisional interpretation cannot execute in '{c['plane']}'."))

    for h in bundle.get("bounded_holds", []):
        started = _parse_iso(h["started_at"])
        expires = _parse_iso(h["t_sla_expires_at"])
        assert started and expires
        if expires <= started:
            failures.append(GateFailure("3_transition_evaluator", "J9", 12, h["hold_id"], "t_sla_expires_at must be strictly after started_at."))
        if h["state"] == "AWAITING_AUTHORITY" and evaluated_at >= expires:
            failures.append(GateFailure("3_transition_evaluator", "J9", 12, h["hold_id"], "Hold already past T_SLA without deterministic expiry resolution."))

    for rep in bundle.get("amendment_and_repair_records", []):
        repid = rep["repair_id"]
        if rep["contestation_effort_score"] > rep["adverse_generation_effort_score"] * 2.0:
            failures.append(GateFailure("3_transition_evaluator", "J10", 8, repid, "Asymmetric Friction: contestation effort exceeds 2x adverse generation effort."))
        target_c = consequences[rep["target_consequence_id"]]
        missing = sorted(set(target_c.get("propagated_to_third_parties", [])) - set(rep.get("recipients_confirmed", [])))
        if missing:
            failures.append(GateFailure("3_transition_evaluator", "J10", 13, repid, f"Unconfirmed downstream recipients: {missing}."))

    return failures


# ---------------------------------------------------------------------------
# Stage 4 & 5: Execution Gate + Append-Only Hash-Chained Evidence Ledger
# ---------------------------------------------------------------------------
class EvidenceLedger:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []
        self.source_store: dict[str, dict[str, Any]] = {}

    def preserve_sources(self, source_objects: list[dict[str, Any]]) -> None:
        for s in source_objects:
            sid = s["source_id"]
            if sid not in self.source_store:
                self.source_store[sid] = dict(s)

    def append_event(self, event_type: str, payload: dict[str, Any]) -> str:
        prev_hash = self.entries[-1]["entry_hash"] if self.entries else "0" * 64
        record = {
            "seq": len(self.entries) + 1,
            "event_type": event_type,
            "prev_hash": prev_hash,
            "payload": payload,
        }
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        record["entry_hash"] = entry_hash
        self.entries.append(record)
        return entry_hash

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for entry in self.entries:
            if entry["prev_hash"] != expected_prev:
                return False
            check = {k: v for k, v in entry.items() if k != "entry_hash"}
            canonical = json.dumps(check, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            if hashlib.sha256(canonical.encode("utf-8")).hexdigest() != entry["entry_hash"]:
                return False
            expected_prev = entry["entry_hash"]
        return True


class ContinuityProtocolRuntime:
    def __init__(self, holder_public_key_hex: str | None = None) -> None:
        self.holder_public_key_hex = holder_public_key_hex
        self.ledger = EvidenceLedger()
        self.active_holds: dict[str, dict[str, Any]] = {}

    def execute(self, bundle: dict[str, Any]) -> GateOutcome:
        encounter_id = str(bundle.get("encounter_id", "UNKNOWN")) if isinstance(bundle, dict) else "UNKNOWN"
        evaluated_at = str(bundle.get("evaluated_at", "")) if isinstance(bundle, dict) else ""

        intake_failures = validate_intake(bundle)
        if intake_failures:
            return self._record_rejection(encounter_id, evaluated_at, intake_failures)

        self.ledger.preserve_sources(bundle["source_objects"])

        integrity_failures = verify_integrity(bundle, holder_public_key_hex=self.holder_public_key_hex)
        if integrity_failures:
            return self._record_rejection(encounter_id, evaluated_at, integrity_failures)

        eval_failures = evaluate_transitions(bundle)
        if eval_failures:
            return self._record_rejection(encounter_id, evaluated_at, eval_failures)

        pending_holds = [h for h in bundle.get("bounded_holds", []) if h["state"] == "AWAITING_AUTHORITY"]
        if pending_holds:
            for h in pending_holds:
                self.active_holds[h["hold_id"]] = dict(h)
            entry_hash = self.ledger.append_event("BOUNDED_HOLD", {"encounter_id": encounter_id, "holds": pending_holds})
            return GateOutcome(
                encounter_id=encounter_id,
                decision=GateDecision.BOUNDED_HOLD.value,
                evaluated_at=evaluated_at,
                active_holds=pending_holds,
                ledger_entry_hash=entry_hash,
            )

        entry_hash = self.ledger.append_event(
            "PERMIT",
            {"encounter_id": encounter_id, "consequence_ids": [c["consequence_id"] for c in bundle.get("operational_consequences", [])]},
        )
        return GateOutcome(
            encounter_id=encounter_id,
            decision=GateDecision.PERMIT.value,
            evaluated_at=evaluated_at,
            ledger_entry_hash=entry_hash,
        )

    def tick_holds(self, now_iso: str) -> list[dict[str, Any]]:
        now = _parse_iso(now_iso)
        assert now is not None
        transitions: list[dict[str, Any]] = []
        for hid, hold in list(self.active_holds.items()):
            expires = _parse_iso(hold["t_sla_expires_at"])
            assert expires is not None
            if hold["state"] == "AWAITING_AUTHORITY" and now >= expires:
                new_state = "RELEASED" if hold["on_expiry_action"] == "auto_release" else "ESCALATED"
                hold["state"] = new_state
                hold["resolved_at"] = now_iso
                entry_hash = self.ledger.append_event(
                    "HOLD_EXPIRY_TRANSITION",
                    {"hold_id": hid, "action": hold["on_expiry_action"], "new_state": new_state, "at": now_iso},
                )
                transitions.append({"hold_id": hid, "new_state": new_state, "action": hold["on_expiry_action"], "ledger_entry_hash": entry_hash})
                del self.active_holds[hid]
        return transitions

    def _record_rejection(self, encounter_id: str, evaluated_at: str, failures: list[GateFailure]) -> GateOutcome:
        serialized = [asdict(f) for f in failures]
        entry_hash = self.ledger.append_event("REJECT", {"encounter_id": encounter_id, "failures": serialized})
        return GateOutcome(
            encounter_id=encounter_id,
            decision=GateDecision.REJECT.value,
            evaluated_at=evaluated_at,
            failures=serialized,
            ledger_entry_hash=entry_hash,
        )


def run_demo() -> dict[str, Any]:
    holder_priv, holder_pub_hex = generate_ed25519_keypair()
    runtime = ContinuityProtocolRuntime(holder_public_key_hex=holder_pub_hex)

    s = build_signed_source(
        source_id="S-100",
        identity_holder_id="HOLDER-JUSTIN-01",
        content_verbatim="no",
        created_at="2026-12-01T10:00:00Z",
        holder_private_key=holder_priv,
    )
    bundle = {
        "protocol_version": "4.6",
        "encounter_id": "RUNTIME-DEMO-1",
        "evaluated_at": "2026-12-10T12:00:00Z",
        "statutory_profile": "FCRA_15USC_1681i",
        "source_objects": [s],
        "receiving_interpretations": [
            {
                "interpretation_id": "R-100",
                "source_id": "S-100",
                "receiving_institution": "Node A",
                "created_at": "2026-12-02T10:00:00Z",
                "scope": "transaction_scoped_verification",
                "classification_label": "verified_standing",
                "is_provisional": False,
                "validity_window_expires_at": "2027-01-01T00:00:00Z",
                "historical_archive_preserved": True,
            }
        ],
        "transition_warrants": [
            {
                "warrant_id": "W-100",
                "issuing_authority": "Desk #7",
                "scope": "transaction_scoped_verification",
                "authorized_plane": "informational_notice",
                "effective_at": "2026-12-02T11:00:00Z",
                "expires_at": "2027-01-01T00:00:00Z",
                "governing_rule_ref": "15 U.S.C. § 1681i",
                "evidence_refs": ["S-100", "R-100"],
                "reviewable_by_affected_person": True,
                "dual_capacity_actor": False,
                "procedural_separation_verified": True,
                "substantive_fairness_verified": True,
            }
        ],
        "bounded_holds": [],
        "operational_consequences": [
            {
                "consequence_id": "C-100",
                "interpretation_id": "R-100",
                "warrant_id": "W-100",
                "plane": "informational_notice",
                "action_description": "Emit scoped verification.",
                "executed_at": "2026-12-03T12:00:00Z",
                "reviewable_and_contestable": True,
                "propagated_to_third_parties": ["Partner-A"],
                "third_party_notice_and_correction_hook": True,
            }
        ],
        "amendment_and_repair_records": [],
    }
    outcome = runtime.execute(bundle)
    assert outcome.decision == "PERMIT"
    return {"status": "PASS", "decision": outcome.decision, "ledger_chain_valid": runtime.ledger.verify_chain()}


def main() -> int:
    parser = argparse.ArgumentParser(description="Continuity Protocol Runtime (V4.6 Hardened)")
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--evaluate", type=str)
    parser.add_argument("--holder-pub-hex", type=str, default=None)
    args = parser.parse_args()
    if args.demo:
        print(json.dumps(run_demo(), indent=2))
        return 0
    if args.evaluate:
        rt = ContinuityProtocolRuntime(holder_public_key_hex=args.holder_pub_hex)
        out = rt.execute(json.loads(Path(args.evaluate).read_text(encoding="utf-8")))
        print(json.dumps(asdict(out), indent=2))
        return 0 if out.decision == "PERMIT" else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
