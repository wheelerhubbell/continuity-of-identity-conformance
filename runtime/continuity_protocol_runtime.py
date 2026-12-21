#!/usr/bin/env python3
"""Continuity Protocol Runtime (Version 4.6) — Full Conformance & Adversarial Hardening.

Closes all Ground-Truth divergences (19/19) and Runtime Attack Probes:
  - GT-04 (TR-21): Rejects operational consequences executed while a hold is pending.
  - GT-08: Rejects representations whose validity window (T_win) has closed at evaluated_at.
  - GT-09 (TR-20): Rejects provisional interpretations on EVERY execution plane.
  - GT-16 (TR-31): Enforces strict 1x friction symmetry (contestation_effort_score <= adverse_generation_effort_score).
  - GT-17: Rejects operational consequences dated after evaluated_at.
  - P-14: Requires Ed25519 source signatures by default (require_signatures=True).
  - P-15: Enforces strict additionalProperties=False across the bundle and every nested record.
  - P-16: Validates BoundedHold.started_at at Stage 1 intake (never crashes on missing/invalid started_at).
  - J2: Enforces Temporal Non-Dominion (prior_self directives cannot override present_self without weighing present testimony).
  - J9: Enforces statutory_profile hold-clock ceilings (FCRA/ECOA 30d, HIPAA/TILA/EFTA 60d).
  - Lineage binding (Unified Single-System Spec 2026-12-21): optional top-level
    ``lineage_binding`` on the encounter bundle. Absent = unchanged behavior.
    When present: single-object isolation (REC-001 / HSC-2026-11-24 never
    merge), principal/signing-key separation, and RECEPTION discharge rules
    (independent observer, nothing held) are enforced as REJECTs.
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
VALID_TEMPORAL_POSITIONS = {"prior_self", "present_self", "future_self"}
VALID_HOLD_STATES = {"AWAITING_AUTHORITY", "RELEASED", "ESCALATED"}
VALID_EXPIRY_ACTIONS = {"auto_release", "deterministic_escalation"}

# Lineage binding (Unified Single-System Spec 2026-12-21). Optional on the
# encounter bundle; absent binding leaves every pre-lineage decision unchanged.
LINEAGE_PRINCIPALS = {"WHEELER_HUBBELL_PUBLISHING_INC", "JUSTIN_NATURAL_PERSON"}
LINEAGE_CAPACITY_ROLES = {
    "CORPORATE_ISSUER",
    "PRESIDENT_OF_WHP",
    "INDIVIDUAL_CREDITOR",
    "INDIVIDUAL_LICENSOR",
}
LINEAGE_VALUE_PLANES = {
    "ASSET_TITLE",
    "ECONOMIC",
    "ACCOUNT",
    "INSTRUCTION_PAYMENT",
    "RECEPTION",
}
LINEAGE_ECONOMIC_OBJECT_IDS = {"REC-001", "HSC-2026-11-24"}
LINEAGE_ISOLATION_POLICY = "SINGLE_OBJECT_ONLY_NO_MERGE"
# The signing key that may speak for each principal. The two principals are
# sovereign and never collapsed: a corporate key cannot sign for the natural
# person, and the individual's key cannot sign for the corporation (including
# when the acting natural person is its President — capacity_role records the
# capacity, principal_id + signing_key_id record who is bound).
LINEAGE_PRINCIPAL_SIGNING_KEYS = {
    "WHEELER_HUBBELL_PUBLISHING_INC": "key_whp_corp",
    "JUSTIN_NATURAL_PERSON": "key_justin_ind",
}
LINEAGE_SIGNING_KEY_IDS = set(LINEAGE_PRINCIPAL_SIGNING_KEYS.values())
LINEAGE_REQUIRED_KEYS = {
    "correlation_id",
    "principal_id",
    "acting_natural_person_id",
    "capacity_role",
    "value_plane",
    "economic_object_id",
    "isolation_policy",
    "observer_id",
}

# Strict allowed key sets (enforces additionalProperties: false — closes P-15)
ALLOWED_TOP_KEYS = {
    "protocol_version",
    "encounter_id",
    "evaluated_at",
    "statutory_profile",
    "source_objects",
    "receiving_interpretations",
    "transition_warrants",
    "bounded_holds",
    "operational_consequences",
    "amendment_and_repair_records",
    "lineage_binding",
}
ALLOWED_LINEAGE_KEYS = LINEAGE_REQUIRED_KEYS | {
    "economic_object_ids",
    "signing_key_id",
    "sending_adapter_id",
    "held_minor_units",
}
ALLOWED_SOURCE_KEYS = {
    "source_id",
    "identity_holder_id",
    "temporal_position",
    "created_at",
    "content_verbatim",
    "commitment_salt",
    "sha256_digest",
    "cryptographic_signature",
    "immutable",
}
ALLOWED_INTERP_KEYS = {
    "interpretation_id",
    "source_id",
    "receiving_institution",
    "created_at",
    "scope",
    "classification_label",
    "is_provisional",
    "validity_window_expires_at",
    "historical_archive_preserved",
}
ALLOWED_WARRANT_KEYS = {
    "warrant_id",
    "issuing_authority",
    "scope",
    "authorized_plane",
    "effective_at",
    "expires_at",
    "governing_rule_ref",
    "evidence_refs",
    "reviewable_by_affected_person",
    "dual_capacity_actor",
    "procedural_separation_verified",
    "substantive_fairness_verified",
}
ALLOWED_HOLD_KEYS = {
    "hold_id",
    "state",
    "missing_warrant_plain_language",
    "started_at",
    "t_sla_expires_at",
    "collateral_propagation_frozen",
    "on_expiry_action",
}
ALLOWED_CONSEQUENCE_KEYS = {
    "consequence_id",
    "interpretation_id",
    "warrant_id",
    "plane",
    "action_description",
    "executed_at",
    "reviewable_and_contestable",
    "propagated_to_third_parties",
    "third_party_notice_and_correction_hook",
}
ALLOWED_REPAIR_KEYS = {
    "repair_id",
    "target_consequence_id",
    "repair_owner",
    "adverse_generation_effort_score",
    "contestation_effort_score",
    "recipients_notified",
    "recipients_confirmed",
}

# Statutory hold-clock ceilings in days (Table 6, J9)
STATUTORY_HOLD_MAX_DAYS: dict[str, int] = {
    "FCRA_15USC_1681i": 30,
    "ECOA_15USC_1691d": 30,
    "HIPAA_45CFR_164_526": 60,
    "TILA_FCBA_15USC_1666": 60,
    "EFTA_15USC_1693f": 60,
}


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


def _check_extra_keys(obj: dict[str, Any], allowed: set[str], entity_id: str, failures: list[GateFailure]) -> None:
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        failures.append(
            GateFailure(
                "1_structural_intake",
                "J4",
                5,
                entity_id,
                f"Strict schema violation (additionalProperties: false): unexpected fields {extra}.",
            )
        )


# ---------------------------------------------------------------------------
# Asymmetric Ed25519 & Salted Commitment Helpers (Fixes P-01 & P-09)
# ---------------------------------------------------------------------------
def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, pub_hex


def compute_salted_source_digest(source_obj: dict[str, Any]) -> str:
    canonical = json.dumps(
        {
            "commitment_salt": source_obj["commitment_salt"],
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
# Stage 1: Protocol Intake (Strict Structural Gate — Fixes P-15 & P-16)
# ---------------------------------------------------------------------------
def _validate_lineage_intake(bundle: dict[str, Any], failures: list[GateFailure]) -> None:
    """Structural checks for the optional lineage_binding (Stage 1).

    Absent key = no lineage claim = unchanged behavior. A present-but-null or
    malformed binding is a claim that cannot be read, so it is rejected
    rather than silently treated as absent. Semantic rules (merge,
    principal/key, RECEPTION discharge) live in _lineage_failures (Stage 3).
    """
    if "lineage_binding" not in bundle:
        return
    lb = bundle["lineage_binding"]
    if not isinstance(lb, dict):
        failures.append(GateFailure("1_structural_intake", "J4", None, "lineage_binding", "lineage_binding must be an object when present (omit it entirely for no lineage claim)."))
        return
    _check_extra_keys(lb, ALLOWED_LINEAGE_KEYS, "lineage_binding", failures)
    missing = sorted(LINEAGE_REQUIRED_KEYS - set(lb.keys()))
    if missing:
        failures.append(GateFailure("1_structural_intake", "J4", None, "lineage_binding", f"lineage_binding missing required fields {missing}."))
    for field_name in ("correlation_id", "acting_natural_person_id"):
        if field_name in lb and (not isinstance(lb[field_name], str) or not lb[field_name].strip()):
            failures.append(GateFailure("1_structural_intake", "J4", None, "lineage_binding", f"lineage_binding.{field_name} must be a non-empty string."))
    if "principal_id" in lb and lb["principal_id"] not in LINEAGE_PRINCIPALS:
        failures.append(GateFailure("1_structural_intake", "J8", None, "lineage_binding", f"lineage_binding.principal_id must be one of {sorted(LINEAGE_PRINCIPALS)}."))
    if "capacity_role" in lb and lb["capacity_role"] not in LINEAGE_CAPACITY_ROLES:
        failures.append(GateFailure("1_structural_intake", "J8", None, "lineage_binding", f"lineage_binding.capacity_role must be one of {sorted(LINEAGE_CAPACITY_ROLES)}."))
    if "value_plane" in lb and lb["value_plane"] not in LINEAGE_VALUE_PLANES:
        failures.append(GateFailure("1_structural_intake", "J7", None, "lineage_binding", f"lineage_binding.value_plane must be one of {sorted(LINEAGE_VALUE_PLANES)}."))
    if "isolation_policy" in lb and lb["isolation_policy"] != LINEAGE_ISOLATION_POLICY:
        failures.append(GateFailure("1_structural_intake", "J4", None, "lineage_binding", f"lineage_binding.isolation_policy must be '{LINEAGE_ISOLATION_POLICY}'."))
    # economic_object_id: exactly one known object, or null. A list, or a
    # compound string naming both objects, is a merge attempt; Stage 3
    # records it as such, so here it is only flagged structurally when it is
    # neither a known id nor null nor a recognisable merge representation.
    if "economic_object_id" in lb:
        eoid = lb["economic_object_id"]
        if eoid is not None and eoid not in LINEAGE_ECONOMIC_OBJECT_IDS and not _lineage_merge_representation(eoid):
            failures.append(GateFailure("1_structural_intake", "J4", None, "lineage_binding", "lineage_binding.economic_object_id must be 'REC-001', 'HSC-2026-11-24', or null."))
    if "economic_object_ids" in lb:
        ids = lb["economic_object_ids"]
        if not isinstance(ids, list) or len(ids) == 0 or any(i not in LINEAGE_ECONOMIC_OBJECT_IDS for i in ids):
            failures.append(GateFailure("1_structural_intake", "J4", None, "lineage_binding", "lineage_binding.economic_object_ids must be a non-empty array of known economic object ids."))
    if "observer_id" in lb and lb["observer_id"] is not None and (not isinstance(lb["observer_id"], str) or not lb["observer_id"].strip()):
        failures.append(GateFailure("1_structural_intake", "J7", None, "lineage_binding", "lineage_binding.observer_id must be a non-empty string or null."))
    if "signing_key_id" in lb and lb["signing_key_id"] not in LINEAGE_SIGNING_KEY_IDS:
        failures.append(GateFailure("1_structural_intake", "J8", None, "lineage_binding", f"lineage_binding.signing_key_id must be one of {sorted(LINEAGE_SIGNING_KEY_IDS)}."))
    if "sending_adapter_id" in lb and lb["sending_adapter_id"] is not None and (not isinstance(lb["sending_adapter_id"], str) or not lb["sending_adapter_id"].strip()):
        failures.append(GateFailure("1_structural_intake", "J7", None, "lineage_binding", "lineage_binding.sending_adapter_id must be a non-empty string or null."))
    if "held_minor_units" in lb:
        held = lb["held_minor_units"]
        if isinstance(held, bool) or not isinstance(held, int) or held < 0:
            failures.append(GateFailure("1_structural_intake", "J7", None, "lineage_binding", "lineage_binding.held_minor_units must be an integer >= 0."))


def _lineage_merge_representation(value: Any) -> bool:
    """True when a single economic_object_id value itself names both objects
    (a list, or a compound string such as 'REC-001+HSC-2026-11-24')."""
    if isinstance(value, list):
        return len({v for v in value if v in LINEAGE_ECONOMIC_OBJECT_IDS}) > 1
    if isinstance(value, str):
        return all(oid in value for oid in LINEAGE_ECONOMIC_OBJECT_IDS)
    return False


def validate_intake(bundle: dict[str, Any]) -> list[GateFailure]:
    failures: list[GateFailure] = []
    if not isinstance(bundle, dict):
        return [GateFailure("1_structural_intake", "J4", None, "bundle", "Payload must be a JSON object.")]

    _check_extra_keys(bundle, ALLOWED_TOP_KEYS, "bundle", failures)

    if bundle.get("protocol_version") != "4.6":
        failures.append(GateFailure("1_structural_intake", "J5", None, "bundle", "protocol_version must be '4.6'."))
    if not isinstance(bundle.get("encounter_id"), str) or not bundle["encounter_id"].strip():
        failures.append(GateFailure("1_structural_intake", "J5", None, "bundle", "encounter_id must be a non-empty string."))
    if _parse_iso(bundle.get("evaluated_at")) is None:
        failures.append(GateFailure("1_structural_intake", "J6", None, "bundle", "evaluated_at must be valid ISO-8601 date-time."))

    _validate_lineage_intake(bundle, failures)

    sources = bundle.get("source_objects")
    if not isinstance(sources, list) or len(sources) == 0:
        failures.append(GateFailure("1_structural_intake", "J1", 4, "source_objects", "At least one immutable SourceObject (S) is required."))
    else:
        for idx, s in enumerate(sources):
            sid = s.get("source_id", f"source[{idx}]") if isinstance(s, dict) else f"source[{idx}]"
            if not isinstance(s, dict):
                failures.append(GateFailure("1_structural_intake", "J4", None, sid, "SourceObject must be an object."))
                continue
            _check_extra_keys(s, ALLOWED_SOURCE_KEYS, sid, failures)
            if not isinstance(s.get("source_id"), str) or not s["source_id"].strip():
                failures.append(GateFailure("1_structural_intake", "J1", 4, sid, "source_id required."))
            if not isinstance(s.get("identity_holder_id"), str) or not s["identity_holder_id"].strip():
                failures.append(GateFailure("1_structural_intake", "J1", 4, sid, "identity_holder_id required."))
            if _parse_iso(s.get("created_at")) is None:
                failures.append(GateFailure("1_structural_intake", "J2", None, sid, "SourceObject.created_at must be valid ISO-8601."))
            if s.get("immutable") is not True:
                failures.append(GateFailure("1_structural_intake", "J4", 4, sid, "SourceObject.immutable must be strictly true."))
            if s.get("temporal_position") not in VALID_TEMPORAL_POSITIONS:
                failures.append(GateFailure("1_structural_intake", "J2", None, sid, "Invalid temporal_position."))
            if not isinstance(s.get("commitment_salt"), str) or not HEX64_RE.match(s["commitment_salt"]):
                failures.append(GateFailure("1_structural_intake", "J1", 4, sid, "commitment_salt must be a 64-char hex string."))
            if not isinstance(s.get("sha256_digest"), str) or not HEX64_RE.match(s["sha256_digest"]):
                failures.append(GateFailure("1_structural_intake", "J1", 4, sid, "sha256_digest must be a 64-char hex string."))
            if not isinstance(s.get("content_verbatim"), str) or not s["content_verbatim"].strip():
                failures.append(GateFailure("1_structural_intake", "J1", 1, sid, "content_verbatim must be non-empty."))

    for idx, r in enumerate(bundle.get("receiving_interpretations", [])):
        rid = r.get("interpretation_id", f"interp[{idx}]") if isinstance(r, dict) else f"interp[{idx}]"
        if not isinstance(r, dict):
            failures.append(GateFailure("1_structural_intake", "J4", None, rid, "ReceivingInterpretation must be an object."))
            continue
        _check_extra_keys(r, ALLOWED_INTERP_KEYS, rid, failures)
        if _parse_iso(r.get("created_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J6", None, rid, "ReceivingInterpretation.created_at must be valid ISO-8601."))
        if _parse_iso(r.get("validity_window_expires_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J6", 6, rid, "ReceivingInterpretation requires non-null ISO-8601 validity_window_expires_at (T_win)."))
        if r.get("historical_archive_preserved") is not True:
            failures.append(GateFailure("1_structural_intake", "J2", None, rid, "historical_archive_preserved must be strictly true."))
        if not isinstance(r.get("scope"), str) or not r["scope"].strip():
            failures.append(GateFailure("1_structural_intake", "J3", 11, rid, "ReceivingInterpretation requires an explicit bounded scope."))

    for idx, w in enumerate(bundle.get("transition_warrants", [])):
        wid = w.get("warrant_id", f"warrant[{idx}]") if isinstance(w, dict) else f"warrant[{idx}]"
        if not isinstance(w, dict):
            failures.append(GateFailure("1_structural_intake", "J5", None, wid, "TransitionWarrant must be an object."))
            continue
        _check_extra_keys(w, ALLOWED_WARRANT_KEYS, wid, failures)
        if w.get("authorized_plane") not in VALID_PLANES:
            failures.append(GateFailure("1_structural_intake", "J7", 11, wid, "TransitionWarrant.authorized_plane must be a valid isolated plane."))
        if w.get("reviewable_by_affected_person") is not True:
            failures.append(GateFailure("1_structural_intake", "J5", 8, wid, "TransitionWarrant must be reviewable_by_affected_person: true."))
        if not isinstance(w.get("evidence_refs"), list) or len(w["evidence_refs"]) == 0:
            failures.append(GateFailure("1_structural_intake", "J5", 1, wid, "TransitionWarrant requires non-empty evidence_refs."))
        if _parse_iso(w.get("effective_at")) is None or _parse_iso(w.get("expires_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J5", None, wid, "TransitionWarrant requires valid effective_at and expires_at timestamps."))

    for idx, h in enumerate(bundle.get("bounded_holds", [])):
        hid = h.get("hold_id", f"hold[{idx}]") if isinstance(h, dict) else f"hold[{idx}]"
        if not isinstance(h, dict):
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, "BoundedHold must be an object."))
            continue
        _check_extra_keys(h, ALLOWED_HOLD_KEYS, hid, failures)
        if h.get("state") not in VALID_HOLD_STATES:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, f"Forbidden hold state '{h.get('state')}'."))
        if not isinstance(h.get("missing_warrant_plain_language"), str) or not h["missing_warrant_plain_language"].strip():
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, "BoundedHold requires plain-language missing_warrant_plain_language."))
        # Fix P-16: validate started_at at Stage 1 intake so missing started_at never crashes Stage 3
        if _parse_iso(h.get("started_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, "BoundedHold requires valid ISO-8601 started_at."))
        if _parse_iso(h.get("t_sla_expires_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, "BoundedHold requires non-null finite ISO-8601 t_sla_expires_at."))
        if h.get("collateral_propagation_frozen") is not True:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, "BoundedHold must set collateral_propagation_frozen: true."))
        if h.get("on_expiry_action") not in VALID_EXPIRY_ACTIONS:
            failures.append(GateFailure("1_structural_intake", "J9", 12, hid, f"Forbidden on_expiry_action '{h.get('on_expiry_action')}'."))

    for idx, c in enumerate(bundle.get("operational_consequences", [])):
        cid = c.get("consequence_id", f"consequence[{idx}]") if isinstance(c, dict) else f"consequence[{idx}]"
        if not isinstance(c, dict):
            failures.append(GateFailure("1_structural_intake", "J5", None, cid, "OperationalConsequence must be an object."))
            continue
        _check_extra_keys(c, ALLOWED_CONSEQUENCE_KEYS, cid, failures)
        if not isinstance(c.get("warrant_id"), str) or not c["warrant_id"].strip():
            failures.append(GateFailure("1_structural_intake", "J5", 11, cid, "OperationalConsequence.warrant_id cannot be null or empty."))
        if c.get("plane") not in VALID_PLANES:
            failures.append(GateFailure("1_structural_intake", "J7", 11, cid, f"Invalid plane '{c.get('plane')}'."))
        if _parse_iso(c.get("executed_at")) is None:
            failures.append(GateFailure("1_structural_intake", "J5", None, cid, "OperationalConsequence.executed_at must be valid ISO-8601."))
        if c.get("reviewable_and_contestable") is not True:
            failures.append(GateFailure("1_structural_intake", "J5", 8, cid, "OperationalConsequence must be reviewable_and_contestable: true."))
        if c.get("third_party_notice_and_correction_hook") is not True:
            failures.append(GateFailure("1_structural_intake", "J10", 13, cid, "third_party_notice_and_correction_hook must be true."))

    for idx, rep in enumerate(bundle.get("amendment_and_repair_records", [])):
        repid = rep.get("repair_id", f"repair[{idx}]") if isinstance(rep, dict) else f"repair[{idx}]"
        if not isinstance(rep, dict):
            failures.append(GateFailure("1_structural_intake", "J10", 14, repid, "AmendmentAndRepairRecord must be an object."))
            continue
        _check_extra_keys(rep, ALLOWED_REPAIR_KEYS, repid, failures)
        if not isinstance(rep.get("repair_owner"), str) or not rep["repair_owner"].strip():
            failures.append(GateFailure("1_structural_intake", "J10", 14, repid, "repair_owner must be non-empty."))

    return failures


# ---------------------------------------------------------------------------
# Stage 2: Integrity & Mandatory Signature Verification (Fixes P-14)
# ---------------------------------------------------------------------------
def verify_integrity(
    bundle: dict[str, Any],
    holder_public_key_hex: str | None = None,
    require_signatures: bool = True,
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
        # Fix P-14: Require valid Ed25519 signature by default
        if require_signatures:
            if not holder_public_key_hex:
                failures.append(
                    GateFailure(
                        "2_integrity_crypto",
                        "J1",
                        4,
                        sid,
                        "Signature verification required (P-14), but no holder_public_key_hex configured.",
                    )
                )
            elif not verify_ed25519(s["sha256_digest"].encode("utf-8"), s.get("cryptographic_signature"), holder_public_key_hex):
                failures.append(
                    GateFailure(
                        "2_integrity_crypto",
                        "J1",
                        4,
                        sid,
                        "Ed25519 signature missing or invalid for SourceObject (S).",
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
# Stage 3: Transition Evaluator (Closes GT-04, GT-08, GT-09, GT-16, GT-17, J2, J9)
# ---------------------------------------------------------------------------
def _lineage_failures(bundle: dict[str, Any]) -> list[GateFailure]:
    """Semantic lineage enforcement (Unified Single-System Spec 2026-12-21).

    Runs only when lineage_binding is present and structurally valid (Stage 1
    has already passed); absent binding returns no failures, preserving every
    pre-lineage decision. Invariant labels: J4 object identity / non-merge,
    J8 capacity separation (principal vs signing key), J7 value-plane rules
    (RECEPTION discharge). Mode is None: no failure-mode number is assigned
    to lineage rules in the current spec tables.
    """
    lb = bundle.get("lineage_binding")
    if not isinstance(lb, dict):
        return []
    failures: list[GateFailure] = []
    entity = str(lb.get("correlation_id") or "lineage_binding")

    # Single-object isolation: REC-001 and HSC-2026-11-24 are distinct
    # obligations and never merge into one encounter, balance, or discharge.
    eoid = lb.get("economic_object_id")
    ids = lb.get("economic_object_ids")
    distinct_ids = {i for i in ids if i in LINEAGE_ECONOMIC_OBJECT_IDS} if isinstance(ids, list) else set()
    if _lineage_merge_representation(eoid) or len(distinct_ids) > 1:
        failures.append(GateFailure("3_transition_evaluator", "J4", None, entity, "LineageBinding SINGLE_OBJECT_ONLY_NO_MERGE violation: encounter names more than one economic object (REC-001 and HSC-2026-11-24 must never merge)."))
    elif distinct_ids and eoid not in distinct_ids:
        # The explicit list and the singular id disagree (including a list
        # present while the singular id is null): which object this encounter
        # binds is not established, so it does not pass as either.
        failures.append(GateFailure("3_transition_evaluator", "J4", None, entity, "LineageBinding economic_object_ids disagrees with economic_object_id; the single bound object is not established."))

    # Principal / signing-key separation, both directions. signing_key_id is
    # optional representation: when present it must be the principal's own
    # key; when absent this check does not apply (absence is not recorded as
    # a verified key match).
    signing_key_id = lb.get("signing_key_id")
    if signing_key_id is not None:
        expected_key = LINEAGE_PRINCIPAL_SIGNING_KEYS.get(lb.get("principal_id"))
        if expected_key is not None and signing_key_id != expected_key:
            failures.append(GateFailure("3_transition_evaluator", "J8", None, entity, f"LineageBinding principal/signing-key mismatch: principal '{lb.get('principal_id')}' cannot be signed by '{signing_key_id}' (expected '{expected_key}')."))

    # RECEPTION discharge: reception is established by an observer independent
    # of the sending adapter, with nothing still held. A RECEPTION-plane
    # binding is evaluated as a discharge, so the discharge facts must be
    # present, not merely not-contradicted: unknown held amount or unknown
    # sender does not discharge.
    if lb.get("value_plane") == "RECEPTION":
        observer_id = lb.get("observer_id")
        sending_adapter_id = lb.get("sending_adapter_id")
        held = lb.get("held_minor_units")
        if not isinstance(observer_id, str) or not observer_id.strip():
            failures.append(GateFailure("3_transition_evaluator", "J7", None, entity, "LineageBinding RECEPTION discharge rejected: observer_id is null or empty; reception requires an observer."))
        elif not isinstance(sending_adapter_id, str) or not sending_adapter_id.strip():
            failures.append(GateFailure("3_transition_evaluator", "J7", None, entity, "LineageBinding RECEPTION discharge rejected: sending_adapter_id is absent or null, so observer independence from the sender is not established."))
        elif observer_id == sending_adapter_id:
            failures.append(GateFailure("3_transition_evaluator", "J7", None, entity, "LineageBinding RECEPTION discharge rejected: observer_id equals sending_adapter_id; the sender cannot observe its own reception."))
        if held is None:
            failures.append(GateFailure("3_transition_evaluator", "J7", None, entity, "LineageBinding RECEPTION discharge rejected: held_minor_units is absent, so nothing-held is not established."))
        elif isinstance(held, int) and not isinstance(held, bool) and held > 0:
            failures.append(GateFailure("3_transition_evaluator", "J7", None, entity, f"LineageBinding RECEPTION discharge rejected: held_minor_units is {held} (> 0); a held amount has not been received."))

    return failures


def evaluate_transitions(bundle: dict[str, Any]) -> list[GateFailure]:
    failures: list[GateFailure] = []
    failures.extend(_lineage_failures(bundle))
    evaluated_at = _parse_iso(bundle["evaluated_at"])
    assert evaluated_at is not None

    sources = {s["source_id"]: s for s in bundle.get("source_objects", [])}
    interps = {r["interpretation_id"]: r for r in bundle.get("receiving_interpretations", [])}
    warrants = {w["warrant_id"]: w for w in bundle.get("transition_warrants", [])}
    holds = bundle.get("bounded_holds", [])
    consequences = {c["consequence_id"]: c for c in bundle.get("operational_consequences", [])}
    pending_holds = [h for h in holds if h["state"] == "AWAITING_AUTHORITY"]

    # Fix GT-04 (TR-21): Any operational consequence executed while a hold is pending MUST be REJECTED
    if pending_holds and consequences:
        for cid in consequences:
            failures.append(
                GateFailure(
                    "3_transition_evaluator",
                    "J9",
                    12,
                    cid,
                    "TR-21 / GT-04 violation: operational consequence cannot execute while a bounded hold is AWAITING_AUTHORITY.",
                )
            )

    # Fix GT-08: Any ReceivingInterpretation whose T_win has closed at evaluated_at fails J6
    for rid, r in interps.items():
        t_win = _parse_iso(r["validity_window_expires_at"])
        assert t_win is not None
        if evaluated_at > t_win:
            failures.append(
                GateFailure(
                    "3_transition_evaluator",
                    "J6",
                    13,
                    rid,
                    f"GT-08 violation: ReceivingInterpretation '{rid}' validity window T_win ({r['validity_window_expires_at']}) closed before evaluated_at ({bundle['evaluated_at']}).",
                )
            )

    # Fix J2 (Temporal Non-Dominion): prior_self directive cannot silently override present_self testimony
    present_source_ids = {sid for sid, s in sources.items() if s["temporal_position"] == "present_self"}
    prior_source_ids = {sid for sid, s in sources.items() if s["temporal_position"] == "prior_self"}
    for wid, w in warrants.items():
        ev_set = set(w.get("evidence_refs", []))
        cites_prior = bool(ev_set & prior_source_ids)
        cites_present = bool(ev_set & present_source_ids)
        if cites_prior and present_source_ids and not cites_present:
            failures.append(
                GateFailure(
                    "3_transition_evaluator",
                    "J2",
                    None,
                    wid,
                    "Temporal Non-Dominion (J2) violation: warrant relies on prior_self directive while omitting present_self source testimony.",
                )
            )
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

        # Fix GT-17: Action dated after evaluation time rejected
        if exec_at > evaluated_at:
            failures.append(
                GateFailure(
                    "3_transition_evaluator",
                    "J5",
                    11,
                    cid,
                    f"GT-17 violation: operational consequence executed_at ({c['executed_at']}) is after evaluated_at ({bundle['evaluated_at']}).",
                )
            )
        if exec_at > t_win:
            failures.append(GateFailure("3_transition_evaluator", "J6", 13, cid, "Stale representation past T_win cannot govern consequence."))
        if not (w_eff <= exec_at <= w_exp):
            failures.append(GateFailure("3_transition_evaluator", "J5", 11, cid, "Consequence executed outside TransitionWarrant window."))
        if r["scope"] != w["scope"]:
            failures.append(GateFailure("3_transition_evaluator", "J3", 11, cid, f"Scope mismatch: '{r['scope']}' != '{w['scope']}'."))
        if c["plane"] != w["authorized_plane"]:
            failures.append(GateFailure("3_transition_evaluator", "J7", 11, cid, f"Cross-plane leakage: warrant '{w['authorized_plane']}' != '{c['plane']}'."))
        # Fix GT-09 (TR-20): Provisional interpretation blocked on EVERY plane (Invariant J6)
        if r.get("is_provisional") is True:
            failures.append(
                GateFailure(
                    "3_transition_evaluator",
                    "J6",
                    6,
                    cid,
                    f"TR-20 / GT-09 violation: provisional interpretation '{r['interpretation_id']}' cannot drive an operational consequence on plane '{c['plane']}'.",
                )
            )

    # J9: Bounded Hold clock sanity + statutory_profile ceiling enforcement
    profile = bundle.get("statutory_profile", "NONE")
    max_days = STATUTORY_HOLD_MAX_DAYS.get(profile)
    for h in holds:
        started = _parse_iso(h["started_at"])
        expires = _parse_iso(h["t_sla_expires_at"])
        assert started and expires
        if expires <= started:
            failures.append(GateFailure("3_transition_evaluator", "J9", 12, h["hold_id"], "t_sla_expires_at must be strictly after started_at."))
        if h["state"] == "AWAITING_AUTHORITY" and evaluated_at >= expires:
            failures.append(GateFailure("3_transition_evaluator", "J9", 12, h["hold_id"], "Hold already past T_SLA without deterministic expiry resolution."))
        if max_days is not None and (expires - started).total_seconds() > max_days * 86400:
            failures.append(
                GateFailure(
                    "3_transition_evaluator",
                    "J9",
                    12,
                    h["hold_id"],
                    f"Statutory hold-clock ceiling exceeded for {profile}: hold exceeds {max_days} days.",
                )
            )

    # Fix GT-16 (TR-31): Strict 1x friction symmetry
    for rep in bundle.get("amendment_and_repair_records", []):
        repid = rep["repair_id"]
        if rep["contestation_effort_score"] > rep["adverse_generation_effort_score"]:
            failures.append(
                GateFailure(
                    "3_transition_evaluator",
                    "J10",
                    8,
                    repid,
                    "TR-31 / GT-16 Asymmetric Friction: contestation_effort_score exceeds 1x adverse_generation_effort_score.",
                )
            )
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
    def __init__(
        self,
        holder_public_key_hex: str | None = None,
        *,
        require_signatures: bool = True,
    ) -> None:
        self.holder_public_key_hex = holder_public_key_hex
        self.require_signatures = require_signatures
        self.ledger = EvidenceLedger()
        self.active_holds: dict[str, dict[str, Any]] = {}

    def execute(self, bundle: dict[str, Any]) -> GateOutcome:
        encounter_id = str(bundle.get("encounter_id", "UNKNOWN")) if isinstance(bundle, dict) else "UNKNOWN"
        evaluated_at = str(bundle.get("evaluated_at", "")) if isinstance(bundle, dict) else ""

        intake_failures = validate_intake(bundle)
        if intake_failures:
            return self._record_rejection(encounter_id, evaluated_at, intake_failures)

        self.ledger.preserve_sources(bundle["source_objects"])

        integrity_failures = verify_integrity(
            bundle,
            holder_public_key_hex=self.holder_public_key_hex,
            require_signatures=self.require_signatures,
        )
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Continuity Protocol Runtime (V4.6 Full Conformance)")
    parser.add_argument("--evaluate", type=str, help="Path to encounter JSON bundle")
    parser.add_argument("--holder-pub-hex", type=str, default=None)
    args = parser.parse_args()
    if args.evaluate:
        rt = ContinuityProtocolRuntime(holder_public_key_hex=args.holder_pub_hex)
        out = rt.execute(json.loads(Path(args.evaluate).read_text(encoding="utf-8")))
        print(json.dumps(asdict(out), indent=2))
        return 0 if out.decision == "PERMIT" else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
