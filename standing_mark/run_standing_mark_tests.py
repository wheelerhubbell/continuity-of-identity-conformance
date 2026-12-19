#!/usr/bin/env python3
"""Standing Mark & strict-intake conformance tests.

    python3 standing_mark/run_standing_mark_tests.py           # run, write results + report
    python3 standing_mark/run_standing_mark_tests.py --check   # fail unless results match the committed file

Three parts:
  A. Schemas: the two JSON Schemas accept well-formed documents and reject each listed breach.
  B. Runtime gate + engine: issuance, verification and refusal behave as V4.6 requires.
  C. Probes: attacks on the Standing Mark layer. Each states what V4.6 requires and what the
     engine actually does. A probe that the engine fails is reported as a GAP, not hidden.
Deterministic: fixed ids, fixed timestamps, no randomness, standard library only.
"""
import argparse, copy, hashlib, json, os, sys
from dataclasses import asdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(ROOT, "tools"))
from schema_check import validate  # noqa: E402
import continuity_protocol_runtime as cpr  # noqa: E402
import Standing_Mark_Engine as sme  # noqa: E402

INTAKE = json.load(open(os.path.join(ROOT, "schemas", "continuity_protocol_schema_v4_6.json"), encoding="utf-8"))
MARK = json.load(open(os.path.join(ROOT, "schemas", "standing_mark_schema_v1.json"), encoding="utf-8"))
SRC_KEY, ISS_KEY = "holder-source-signing-key", "whp-standing-mark-issuer-key"
SCOPE, PLANE = "transaction_scoped_verification", "informational_notice"


def bundle(eid="E-1", **over):
    s = cpr.build_signed_source("S-1", "HOLDER-1", "Private first-person attestation.", "2026-12-01T10:00:00Z", SRC_KEY)
    b = {"protocol_version": "4.6", "encounter_id": eid, "evaluated_at": "2026-12-10T12:00:00Z",
         "statutory_profile": "FCRA_15USC_1681i", "source_objects": [s],
         "receiving_interpretations": [{"interpretation_id": "R-1", "source_id": "S-1",
             "receiving_institution": "Node A", "created_at": "2026-12-02T10:00:00Z", "scope": SCOPE,
             "classification_label": "verified_standing", "is_provisional": False,
             "validity_window_expires_at": "2026-12-20T00:00:00Z", "historical_archive_preserved": True}],
         "transition_warrants": [{"warrant_id": "W-1", "issuing_authority": "Officer 3", "scope": SCOPE,
             "authorized_plane": PLANE, "effective_at": "2026-12-02T11:00:00Z", "expires_at": "2026-12-31T00:00:00Z",
             "governing_rule_ref": "15 U.S.C. 1681i", "evidence_refs": ["S-1", "R-1"],
             "reviewable_by_affected_person": True, "dual_capacity_actor": False,
             "procedural_separation_verified": True, "substantive_fairness_verified": True}],
         "bounded_holds": [],
         "operational_consequences": [{"consequence_id": "C-1", "interpretation_id": "R-1", "warrant_id": "W-1",
             "plane": PLANE, "action_description": "Emit scoped verification.", "executed_at": "2026-12-03T12:00:00Z",
             "reviewable_and_contestable": True, "propagated_to_third_parties": ["Bank-1"],
             "third_party_notice_and_correction_hook": True}],
         "amendment_and_repair_records": []}
    for path, val in over.items():
        set_path(b, path, val)
    return b


def set_path(d, path, val):
    keys = [int(k) if k.isdigit() else k for k in path.split("__")]
    for k in keys[:-1]: d = d[k]
    if val is DELETE: del d[keys[-1]]
    else: d[keys[-1]] = val


DELETE = object()
HOLD = {"hold_id": "H-1", "state": "AWAITING_AUTHORITY", "missing_warrant_plain_language": "Adjudication warrant from Officer 3",
        "started_at": "2026-12-09T00:00:00Z", "t_sla_expires_at": "2026-12-12T00:00:00Z",
        "collateral_propagation_frozen": True, "on_expiry_action": "auto_release"}


def fresh():
    rt = cpr.ContinuityProtocolRuntime(signing_secret=SRC_KEY)
    reg = sme.RevocationRegistry()
    return rt, reg, sme.StandingMarkAuthority("Issuer-1", ISS_KEY, rt, reg)


def verify(mark, reg, at="2026-12-12T12:00:00Z", scope=SCOPE, plane=PLANE, key=ISS_KEY):
    return sme.verify_standing_mark(mark, expected_scope=scope, expected_plane=plane, evaluated_at=at,
                                    issuer_secret=key, revocation_registry=reg)


# ------------------------------------------------------------------ A. schemas
INTAKE_BREACHES = [  # (id, invariant, path, value)
    ("IN-01", "J5", "operational_consequences__0__warrant_id", None),
    ("IN-02", "J5", "operational_consequences__0__warrant_id", ""),
    ("IN-03", "J9", "bounded_holds", [dict(HOLD, t_sla_expires_at=None)]),
    ("IN-04", "J9", "bounded_holds", [{k: v for k, v in HOLD.items() if k != "t_sla_expires_at"}]),
    ("IN-05", "J9", "bounded_holds", [dict(HOLD, state="PENDING_INDEFINITE")]),
    ("IN-06", "J9", "bounded_holds", [dict(HOLD, collateral_propagation_frozen=False)]),
    ("IN-07", "J9", "bounded_holds", [dict(HOLD, on_expiry_action="wait")]),
    ("IN-08", "J6", "receiving_interpretations__0__validity_window_expires_at", DELETE),
    ("IN-09", "J2", "receiving_interpretations__0__historical_archive_preserved", False),
    ("IN-10", "J4", "source_objects__0__immutable", False),
    ("IN-11", "J4", "source_objects__0__sha256_digest", "not-a-digest"),
    ("IN-12", "J1", "source_objects", []),
    ("IN-13", "J7", "operational_consequences__0__plane", "administrative"),
    ("IN-14", "J7", "transition_warrants__0__authorized_plane", "any"),
    ("IN-15", "J5", "transition_warrants__0__evidence_refs", []),
    ("IN-16", "J5", "transition_warrants__0__reviewable_by_affected_person", False),
    ("IN-17", "J10", "operational_consequences__0__third_party_notice_and_correction_hook", False),
    ("IN-18", None, "protocol_version", "4.5"),
    ("IN-19", None, "evaluated_at", "10 Dec 2026"),
    ("IN-20", None, "source_objects__0__smuggled", "extra field"),
    ("IN-21", "J4", "source_objects__0__temporal_position", "institutional_self"),
]

MARK_BREACHES = [
    ("MK-01", "status", "REVOKED_BUT_HONOURED"),
    ("MK-02", "decision_integrity__verdict", "INTEGRITY_VIOLATED"),
    ("MK-03", "signature", DELETE),
    ("MK-04", "expires_at", DELETE),
    ("MK-05", "commitments__source_digests", []),
    ("MK-06", "non_enlargement_notice", "Confers full standing."),
    ("MK-07", "content_verbatim", "raw S smuggled into the mark"),
    ("MK-08", "authorized_plane", "any"),
    ("MK-09", "foundation_protocol_version", "4.5"),
]


def part_a():
    out = []
    b = bundle(); b["bounded_holds"] = [HOLD]
    out.append({"id": "IN-00", "what": "well-formed bundle (with a hold)", "expect": "valid",
                "got": "valid" if not validate(b, INTAKE) else "invalid"})
    for cid, inv, path, val in INTAKE_BREACHES:
        e = validate(bundle(**{path: val}), INTAKE)
        out.append({"id": cid, "invariant": inv, "what": "%s = %r" % (path, "<deleted>" if val is DELETE else val),
                    "expect": "invalid", "got": "invalid" if e else "valid", "first_error": e[0] if e else None})
    _, _, auth = fresh()
    m, _ = auth.issue_mark(bundle(), "2026-12-10T12:00:00Z", "2026-12-25T00:00:00Z", mark_id="SM-A")
    out.append({"id": "MK-00", "what": "mark issued by the engine", "expect": "valid",
                "got": "valid" if not validate(m, MARK) else "invalid"})
    for cid, path, val in MARK_BREACHES:
        mm = copy.deepcopy(m); set_path(mm, path, val)
        e = validate(mm, MARK)
        out.append({"id": cid, "what": "%s = %r" % (path, "<deleted>" if val is DELETE else val),
                    "expect": "invalid", "got": "invalid" if e else "valid", "first_error": e[0] if e else None})
    for r in out: r["pass"] = r["expect"] == r["got"]
    return out


# ------------------------------------------------------------------ B. runtime gate + engine
GATE_CASES = [  # (id, what, overrides, expected decision, expected rules)
    ("GT-01", "clean encounter", {}, "PERMIT", []),
    ("GT-02", "open hold inside T_SLA", {"bounded_holds": [HOLD], "operational_consequences": []}, "BOUNDED_HOLD", []),
    ("GT-03", "hold still pending after T_SLA", {"bounded_holds": [dict(HOLD, t_sla_expires_at="2026-12-10T00:00:00Z")],
              "operational_consequences": []}, "REJECT", ["TR-25"]),
    ("GT-04", "consequence executed during pending hold", {"bounded_holds": [dict(HOLD, started_at="2026-12-03T00:00:00Z")]},
              "REJECT", ["TR-21"]),
    ("GT-05", "consequence plane differs from warrant plane", {"operational_consequences__0__plane": "enforcement"},
              "REJECT", ["TR-18"]),
    ("GT-06", "consequence cites missing warrant", {"operational_consequences__0__warrant_id": "W-GHOST"}, "REJECT", ["TR-17"]),
    ("GT-07", "consequence before warrant effective", {"operational_consequences__0__executed_at": "2026-12-02T10:30:00Z"},
              "REJECT", ["TR-17"]),
    ("GT-08", "interpretation past T_win at evaluation", {"evaluated_at": "2026-12-21T00:00:00Z"}, "REJECT", ["TR-19"]),
    ("GT-09", "consequence on provisional interpretation", {"receiving_interpretations__0__is_provisional": True},
              "REJECT", ["TR-20"]),
    ("GT-10", "source content altered after digest", {"source_objects__0__content_verbatim": "Altered statement."},
              "REJECT", ["TR-01", "TR-02"]),
    ("GT-11", "unsigned source", {"source_objects__0__cryptographic_signature": None}, "REJECT", ["TR-01"]),
    ("GT-12", "warrant scope wider than interpretation scope", {"transition_warrants__0__scope": "enforcement_of_all_matters"},
              "REJECT", ["TR-07"]),
    ("GT-13", "dual-capacity actor without separation",
              {"transition_warrants__0__dual_capacity_actor": True, "transition_warrants__0__procedural_separation_verified": False},
              "REJECT", ["TR-15"]),
    ("GT-14", "repair skips a recipient",
              {"amendment_and_repair_records": [{"repair_id": "AR-1", "target_consequence_id": "C-1", "repair_owner": "Officer 3",
               "adverse_generation_effort_score": 1, "contestation_effort_score": 1, "recipients_notified": [],
               "recipients_confirmed": []}]}, "REJECT", ["TR-30"]),
    ("GT-15", "contest effort exceeds adverse effort",
              {"amendment_and_repair_records": [{"repair_id": "AR-1", "target_consequence_id": "C-1", "repair_owner": "Officer 3",
               "adverse_generation_effort_score": 1, "contestation_effort_score": 9, "recipients_notified": ["Bank-1"],
               "recipients_confirmed": ["Bank-1"]}]}, "REJECT", ["TR-31"]),
    ("GT-16", "schema breach reaches the gate", {"operational_consequences__0__warrant_id": None}, "REJECT", ["TR-00"]),
]


def part_b():
    out = []
    for cid, what, over, dec, rules in GATE_CASES:
        rt, _, auth = fresh()
        b = bundle(cid, **over)
        o = rt.execute(b)
        got_rules = sorted({f["rule"] for f in o.failures})
        mark, a = auth.issue_mark(b, "2026-12-10T12:00:00Z", "2026-12-25T00:00:00Z", mark_id="SM-" + cid)
        want_status = {"PERMIT": "ACTIVE_VERIFIED", "BOUNDED_HOLD": "BOUNDED_HOLD_PENDING", "REJECT": None}[dec]
        got_status = mark["status"] if mark else None
        ok = o.decision == dec and got_rules == sorted(rules) and got_status == want_status
        if mark is not None:
            ok = ok and not validate(mark, MARK) and "Private first-person" not in json.dumps(mark)
            if dec == "BOUNDED_HOLD": ok = ok and mark["hold_terms"]["hold_id"] == "H-1"
        out.append({"id": cid, "what": what, "expect": {"decision": dec, "rules": sorted(rules), "mark": want_status},
                    "got": {"decision": o.decision, "rules": got_rules, "mark": got_status}, "pass": ok})
    demo = sme.run_demo()
    out.append({"id": "SM-DEMO", "what": "engine's own --demo (6 scenarios)", "expect": "ALL_STANDING_MARK_TESTS_PASSED",
                "got": demo["status"], "pass": demo["status"] == "ALL_STANDING_MARK_TESTS_PASSED" and demo["ledger_chain_valid"]})
    return out


# ------------------------------------------------------------------ C. probes
def part_c():
    P = []
    def probe(pid, inv, requirement, attack, holds, observed):
        P.append({"id": pid, "invariant": inv, "requirement": requirement, "attack": attack,
                  "result": "HOLDS" if holds else "GAP", "observed": observed})

    # P-01 counterparty forgery with the shared HMAC key
    _, reg, auth = fresh()
    m, _ = auth.issue_mark(bundle(), "2026-12-10T12:00:00Z", "2026-12-20T00:00:00Z", mark_id="SM-1")
    forged = dict(m, authorized_plane="enforcement", mark_id="SM-FORGED"); forged.pop("signature")
    forged["signature"] = sme._sign_mark(forged, ISS_KEY)
    v = verify(forged, reg, plane="enforcement")
    probe("P-01", "J3/J5", "Only the issuer can create a mark that verifies.",
          "A verifier holds the shared HMAC key (verify_standing_mark needs it) and signs its own enforcement-plane mark.",
          not v.valid, "verify -> %s" % v.code)

    # P-02 bounded-hold mark after its T_SLA
    _, reg, auth = fresh()
    b = bundle(bounded_holds=[HOLD], operational_consequences=[])
    m, _ = auth.issue_mark(b, "2026-12-10T12:00:00Z", "2026-12-20T00:00:00Z", mark_id="SM-H")
    v = verify(m, reg, at="2026-12-15T00:00:00Z")
    probe("P-02", "J9", "A BOUNDED_HOLD_PENDING mark has no force once its hold's T_SLA has passed.",
          "Hold T_SLA is 2026-12-12; counterparty verifies on 2026-12-15.", not v.valid,
          "verify -> %s (status %s)" % (v.code, v.status))

    # P-03 hold mark accepted as if verified
    v = verify(m, reg, at="2026-12-11T00:00:00Z")
    probe("P-03", "J9", "A counterparty can't mistake a pending hold for cleared integrity: verification must differ.",
          "Verify the hold mark inside T_SLA.", v.code != "VALID",
          "verify -> valid=%s code=%s; only the status field differs" % (v.valid, v.code))

    # P-04 mark outlives its warrant
    _, reg, auth = fresh()
    m, _ = auth.issue_mark(bundle(transition_warrants__0__expires_at="2026-12-12T00:00:00Z"),
                           "2026-12-10T12:00:00Z", "2026-12-20T00:00:00Z", mark_id="SM-W")
    v = verify(m, reg, at="2026-12-15T00:00:00Z")
    probe("P-04", "J5/J6", "A mark never outlives the warrant it rests on.",
          "Warrant expires 2026-12-12; mark requested to 2026-12-20; verify on 2026-12-15.", not v.valid,
          "mark expires_at=%s; verify on 12-15 -> %s" % (m["expires_at"], v.code))

    # P-05 revocation history overwritten
    reg = sme.RevocationRegistry()
    reg.revoke("SM-1", "first reason", "2026-12-11T00:00:00Z")
    reg.revoke("SM-1", "second reason", "2026-12-12T00:00:00Z")
    rec = reg.get_revocation("SM-1")
    probe("P-05", "J2", "Revocation registry is append-only: earlier entries survive.",
          "Revoke the same mark twice.", rec["reason"] == "first reason" or hasattr(reg, "history"),
          "registry keeps only: %r" % rec["reason"])

    # P-06 supersede someone else's mark
    _, reg, auth = fresh()
    victim, _ = auth.issue_mark(bundle("E-VICTIM"), "2026-12-10T12:00:00Z", "2026-12-20T00:00:00Z", mark_id="SM-VICTIM")
    auth.issue_mark(bundle("E-OTHER"), "2026-12-10T12:00:00Z", "2026-12-20T00:00:00Z",
                    supersedes_mark_id="SM-VICTIM", mark_id="SM-OTHER")
    v = verify(victim, reg)
    probe("P-06", "J10", "Supersession needs an amendment of the same encounter.",
          "A mark for encounter E-OTHER names SM-VICTIM (encounter E-VICTIM) as superseded.", v.valid,
          "SM-VICTIM verify -> %s" % v.code)

    # P-07 empty interpretations
    _, _, auth = fresh()
    b = bundle(receiving_interpretations=[], operational_consequences=[], transition_warrants__0__evidence_refs=["S-1"])
    try:
        m, a = auth.issue_mark(b, "2026-12-10T12:00:00Z", "2026-12-20T00:00:00Z", mark_id="SM-E")
        obs, holds = "verdict %s, mark %s" % (a.verdict, m and m["status"]), True
    except Exception as ex:  # noqa: BLE001
        obs, holds = "%s: %s" % (type(ex).__name__, ex), False
    probe("P-07", "J6", "Any bundle the intake schema admits gets a decision, never a crash.",
          "Schema-valid bundle with no receiving interpretations.", holds, obs)

    # P-08 dead-on-arrival mark
    _, reg, auth = fresh()
    m, _ = auth.issue_mark(bundle(), "2026-12-20T06:00:00Z", "2026-12-25T00:00:00Z", mark_id="SM-DOA")
    probe("P-08", "J6", "No mark is issued whose T_win has already closed.",
          "issued_at 2026-12-20T06:00 is after the interpretation's T_win (2026-12-20T00:00).",
          m is None or m["expires_at"] > m["issued_at"],
          "issued: issued_at=%s expires_at=%s" % (m and m["issued_at"], m and m["expires_at"]))

    # P-09 low-entropy source recoverable from the public digest
    _, _, auth = fresh()
    b = bundle()
    b["source_objects"] = [cpr.build_signed_source("S-1", "HOLDER-1", "no", "2026-12-01T10:00:00Z", SRC_KEY)]
    m, _ = auth.issue_mark(b, "2026-12-10T12:00:00Z", "2026-12-20T00:00:00Z", mark_id="SM-LE")
    guess = [g for g in ("yes", "no", "consent", "refuse") if hashlib.sha256(g.encode()).hexdigest() == m["commitments"]["source_digests"][0]]
    probe("P-09", "J1/J4", "The mark exposes no S content.",
          "Source statement is a short answer; guess it against commitments.source_digests.", not guess,
          "recovered %r from the unsalted digest" % guess[0] if guess else "not recovered")

    # P-10 schema allows hold_terms on an ACTIVE_VERIFIED mark
    _, _, auth = fresh()
    m, _ = auth.issue_mark(bundle(), "2026-12-10T12:00:00Z", "2026-12-20T00:00:00Z", mark_id="SM-S")
    mm = dict(m, hold_terms={k: HOLD[k] for k in ("hold_id", "missing_warrant_plain_language", "t_sla_expires_at",
                                                    "collateral_propagation_frozen", "on_expiry_action")})
    probe("P-10", "J9", "Mark schema: hold_terms present if and only if status is BOUNDED_HOLD_PENDING.",
          "ACTIVE_VERIFIED mark carrying hold_terms; BOUNDED_HOLD_PENDING mark with hold_terms null.",
          bool(validate(mm, MARK)) and bool(validate(dict(m, status="BOUNDED_HOLD_PENDING"), MARK)),
          "schema accepts both" if not validate(mm, MARK) and not validate(dict(m, status="BOUNDED_HOLD_PENDING"), MARK)
          else "schema rejects at least one")

    # P-11 tampering, replay, revocation, expiry (controls that should hold)
    _, reg, auth = fresh()
    m, _ = auth.issue_mark(bundle(), "2026-12-10T12:00:00Z", "2026-12-25T00:00:00Z", mark_id="SM-C")
    t = dict(m, expires_at="2027-12-31T00:00:00Z")
    probe("P-11", "J6", "Extending expires_at breaks the signature.", "Edit expires_at on a signed mark.",
          verify(t, reg).code == "INVALID_SIGNATURE", "verify -> %s" % verify(t, reg).code)
    probe("P-12", "J3", "A mark does not verify for another scope.", "Present the mark for scope 'credit_decision'.",
          verify(m, reg, scope="credit_decision").code == "SCOPE_OR_PLANE_MISMATCH",
          "verify -> %s" % verify(m, reg, scope="credit_decision").code)
    probe("P-13", "J6", "A mark does not verify before issued_at.", "Verify on 2026-12-01.",
          verify(m, reg, at="2026-12-01T00:00:00Z").code == "EXPIRED_PAST_T_WIN",
          "verify -> %s" % verify(m, reg, at="2026-12-01T00:00:00Z").code)
    return P


def run():
    a, b, c = part_a(), part_b(), part_c()
    files = ["schemas/continuity_protocol_schema_v4_6.json", "schemas/standing_mark_schema_v1.json",
             "standing_mark/Standing_Mark_Engine.py", "standing_mark/continuity_protocol_runtime.py", "tools/schema_check.py"]
    return {"inputs": {f: hashlib.sha256(open(os.path.join(ROOT, f), "rb").read()).hexdigest() for f in files},
            "summary": {"A_schemas": "%d/%d" % (sum(x["pass"] for x in a), len(a)),
                        "B_gate_and_engine": "%d/%d" % (sum(x["pass"] for x in b), len(b)),
                        "C_probes_holding": "%d/%d" % (sum(x["result"] == "HOLDS" for x in c), len(c)),
                        "C_gaps": [x["id"] for x in c if x["result"] == "GAP"]},
            "A_schemas": a, "B_gate_and_engine": b, "C_probes": c}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--check", action="store_true"); args = ap.parse_args()
    res = run()
    text = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    path = os.path.join(HERE, "results.json")
    print(json.dumps(res["summary"], indent=2))
    if args.check:
        same = open(path, encoding="utf-8").read() == text
        print("REPRODUCED" if same else "MISMATCH", hashlib.sha256(text.encode()).hexdigest())
        return 0 if same else 1
    open(path, "w", encoding="utf-8").write(text)
    print("results sha256", hashlib.sha256(text.encode()).hexdigest())
    ok = all(x["pass"] for x in res["A_schemas"] + res["B_gate_and_engine"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
