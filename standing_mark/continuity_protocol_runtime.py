"""Continuity Protocol Runtime (V4.6) - Layer 4 execution gate for Standing_Mark_Engine.py.

STAND-IN. Standing_Mark_Engine.py imports this module, but the original file was not
supplied with it. This version was written for the conformance package so the engine
can run and be tested. It implements only the interface the engine uses
(ContinuityProtocolRuntime, GateDecision, GateOutcome, build_signed_source, ledger.verify_chain)
and takes every check from schemas/continuity_protocol_schema_v4_6.json and
spec/transition_rules.json. Replace it with the original runtime to test that instead;
the test runner does not depend on anything beyond that interface.

Gate, applied to one intake bundle at its evaluated_at:
  1. Strict intake schema (structural). Any schema error -> REJECT, rule TR-00.
  2. Referential integrity and source integrity (digest, HMAC signature).
  3. Each check below is tagged with the TR rule and invariant it enforces.
  4. Any failure -> REJECT. Otherwise an AWAITING_AUTHORITY hold still inside T_SLA
     -> BOUNDED_HOLD. Otherwise -> PERMIT. Every outcome is appended to a hash-chained ledger.

Standard library only.
"""
from __future__ import annotations

import hashlib, hmac, json, os, sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "tools"))
from schema_check import validate  # noqa: E402

INTAKE_SCHEMA = json.load(open(os.path.join(_ROOT, "schemas", "continuity_protocol_schema_v4_6.json"), encoding="utf-8"))


class GateDecision(Enum):
    PERMIT = "PERMIT"
    REJECT = "REJECT"
    BOUNDED_HOLD = "BOUNDED_HOLD"


@dataclass
class GateOutcome:
    encounter_id: str
    decision: str
    failures: list = field(default_factory=list)      # [{"rule", "invariant", "detail"}]
    active_holds: list = field(default_factory=list)
    ledger_entry_hash: str = ""


def _t(ts: str) -> datetime:
    d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _canon(x: Any) -> bytes:
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_signed_source(source_id, identity_holder_id, content_verbatim, created_at, signing_secret,
                        temporal_position="present_self"):
    digest = hashlib.sha256(content_verbatim.encode("utf-8")).hexdigest()
    sig = hmac.new(signing_secret.encode("utf-8"), _canon([source_id, identity_holder_id, digest, created_at]),
                   hashlib.sha256).hexdigest()
    return {"source_id": source_id, "identity_holder_id": identity_holder_id, "temporal_position": temporal_position,
            "created_at": created_at, "content_verbatim": content_verbatim, "sha256_digest": digest,
            "cryptographic_signature": "hmac-sha256:" + sig, "immutable": True}


class EvidenceLedger:
    """Append-only hash chain of gate outcomes."""
    GENESIS = "0" * 64

    def __init__(self):
        self.entries = []

    def append(self, body: dict) -> str:
        prev = self.entries[-1]["entry_hash"] if self.entries else self.GENESIS
        h = hashlib.sha256(_canon({"prev": prev, "body": body})).hexdigest()
        self.entries.append({"prev": prev, "body": body, "entry_hash": h})
        return h

    def verify_chain(self) -> bool:
        prev = self.GENESIS
        for e in self.entries:
            if e["prev"] != prev or hashlib.sha256(_canon({"prev": prev, "body": e["body"]})).hexdigest() != e["entry_hash"]:
                return False
            prev = e["entry_hash"]
        return True


class ContinuityProtocolRuntime:
    def __init__(self, signing_secret: str, require_source_signature: bool = True):
        self.signing_secret = signing_secret
        self.require_source_signature = require_source_signature
        self.ledger = EvidenceLedger()

    def execute(self, b: dict) -> GateOutcome:
        f = []
        def fail(rule, inv, detail): f.append({"rule": rule, "invariant": inv, "detail": detail})

        schema_errors = validate(b, INTAKE_SCHEMA)
        if schema_errors:
            for e in schema_errors: fail("TR-00", None, "schema: " + e)
            return self._finish(b, GateDecision.REJECT, f, [])

        now = _t(b["evaluated_at"])
        S = {s["source_id"]: s for s in b["source_objects"]}
        R = {r["interpretation_id"]: r for r in b["receiving_interpretations"]}
        W = {w["warrant_id"]: w for w in b["transition_warrants"]}
        C = {c["consequence_id"]: c for c in b["operational_consequences"]}
        H = b.get("bounded_holds", [])
        known = set(S) | set(R) | set(W) | set(C)

        for s in S.values():                                   # J1 / J4: S immutable and authentic
            if hashlib.sha256(s["content_verbatim"].encode("utf-8")).hexdigest() != s["sha256_digest"].lower():
                fail("TR-02", "J4", "source %s: content does not match sha256_digest (S mutated)" % s["source_id"])
            sig = s.get("cryptographic_signature")
            if sig is None:
                if self.require_source_signature:
                    fail("TR-01", "J1", "source %s: unsigned; origin with the continuing person not shown" % s["source_id"])
            else:
                good = build_signed_source(s["source_id"], s["identity_holder_id"], s["content_verbatim"],
                                           s["created_at"], self.signing_secret)["cryptographic_signature"]
                if not hmac.compare_digest(sig, good):
                    fail("TR-01", "J1", "source %s: signature does not verify" % s["source_id"])
            if _t(s["created_at"]) > now:
                fail("TR-00", None, "source %s created after evaluated_at" % s["source_id"])

        for r in R.values():                                   # J4 / J6
            if r["source_id"] not in S:
                fail("TR-05", "J4", "interpretation %s cites unknown source %s" % (r["interpretation_id"], r["source_id"]))
            if _t(r["validity_window_expires_at"]) <= _t(r["created_at"]):
                fail("TR-08", "J6", "interpretation %s: T_win ends before it starts" % r["interpretation_id"])

        for w in W.values():                                   # J5 / J8
            if _t(w["expires_at"]) <= _t(w["effective_at"]):
                fail("TR-13", "J5", "warrant %s: expires_at not after effective_at" % w["warrant_id"])
            for e in w["evidence_refs"]:
                if e not in known:
                    fail("TR-13", "J5", "warrant %s: evidence %s not in this encounter" % (w["warrant_id"], e))
            if w["dual_capacity_actor"] and not (w["procedural_separation_verified"] and w["substantive_fairness_verified"]):
                fail("TR-15", "J8", "warrant %s: dual-capacity actor without separation and fairness" % w["warrant_id"])

        active_holds = []
        for h in H:                                            # J9
            if _t(h["t_sla_expires_at"]) <= _t(h["started_at"]):
                fail("TR-24", "J9", "hold %s: T_SLA not after start" % h["hold_id"])
            elif h["state"] == "AWAITING_AUTHORITY":
                if now >= _t(h["t_sla_expires_at"]):
                    fail("TR-25", "J9", "hold %s: still AWAITING_AUTHORITY after T_SLA; must have %s"
                         % (h["hold_id"], h["on_expiry_action"]))
                else:
                    active_holds.append(h)

        for c in C.values():                                   # J5 / J6 / J7 / J3 / J9
            cid, at = c["consequence_id"], _t(c["executed_at"])
            r, w = R.get(c["interpretation_id"]), W.get(c["warrant_id"])
            if at > now:
                fail("TR-00", None, "consequence %s executed after evaluated_at" % cid)
            if r is None:
                fail("TR-00", None, "consequence %s: unknown interpretation" % cid)
            if w is None:
                fail("TR-17", "J5", "consequence %s: no such warrant %s" % (cid, c["warrant_id"]))
            else:
                if not (_t(w["effective_at"]) <= at < _t(w["expires_at"])):
                    fail("TR-17", "J5", "consequence %s: warrant not in force at execution" % cid)
                if w["authorized_plane"] != c["plane"]:
                    fail("TR-18", "J7", "consequence %s: plane %s but warrant authorizes %s"
                         % (cid, c["plane"], w["authorized_plane"]))
                if r is not None and w["scope"] != r["scope"]:
                    fail("TR-07", "J3", "consequence %s: warrant scope %s != interpretation scope %s"
                         % (cid, w["scope"], r["scope"]))
            if r is not None:
                tw = _t(r["validity_window_expires_at"])
                if at >= tw or now >= tw:
                    fail("TR-19", "J6", "consequence %s relies on interpretation past its T_win" % cid)
                if r["is_provisional"]:
                    fail("TR-20", "J6", "consequence %s grounded on a provisional interpretation" % cid)
            for h in H:
                if h["state"] == "AWAITING_AUTHORITY" and _t(h["started_at"]) <= at < _t(h["t_sla_expires_at"]):
                    fail("TR-21", "J9", "consequence %s executed while hold %s pending" % (cid, h["hold_id"]))

        for rep in b.get("amendment_and_repair_records", []):  # J10
            c = C.get(rep["target_consequence_id"])
            if c is None:
                fail("TR-00", None, "repair %s: unknown consequence" % rep["repair_id"]); continue
            missing = set(c["propagated_to_third_parties"]) - set(rep["recipients_notified"])
            if missing:
                fail("TR-30", "J10", "repair %s: recipients not notified: %s" % (rep["repair_id"], sorted(missing)))
            if not set(rep["recipients_confirmed"]) <= set(rep["recipients_notified"]):
                fail("TR-00", None, "repair %s: confirmed recipient never notified" % rep["repair_id"])
            if rep["contestation_effort_score"] > rep["adverse_generation_effort_score"]:
                fail("TR-31", "J10", "repair %s: contest effort exceeds adverse-generation effort" % rep["repair_id"])

        if f:
            return self._finish(b, GateDecision.REJECT, f, [])
        if active_holds:
            return self._finish(b, GateDecision.BOUNDED_HOLD, [], active_holds)
        return self._finish(b, GateDecision.PERMIT, [], [])

    def _finish(self, b, decision, failures, holds):
        h = self.ledger.append({"encounter_id": b.get("encounter_id"), "decision": decision.value,
                                "bundle_sha256": hashlib.sha256(_canon(b)).hexdigest(),
                                "failures": [x["rule"] for x in failures]})
        return GateOutcome(encounter_id=str(b.get("encounter_id")), decision=decision.value,
                           failures=failures, active_holds=list(holds), ledger_entry_hash=h)
