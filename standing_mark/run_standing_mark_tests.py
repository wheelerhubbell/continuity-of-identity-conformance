#!/usr/bin/env python3
"""Standing Mark, runtime and strict-intake conformance tests (Commit 3).

    pip install cryptography                                   # needed by runtime/ and the engine (Ed25519)
    python3 standing_mark/run_standing_mark_tests.py           # run, write results.json
    python3 standing_mark/run_standing_mark_tests.py --check   # fail unless results match the committed file

A. Schemas accept well-formed documents and reject each listed breach.
B. Runtime gate: each case states the decision and invariants V4.6 / spec/transition_rules.json require,
   and what runtime/continuity_protocol_runtime.py returns. A mismatch is a DEVIATION.
C. Probes on the Standing Mark layer: HOLDS or GAP.
Deterministic: fixed Ed25519 keys (derived from fixed seeds), fixed salts, fixed ids and timestamps.
"""
import argparse, copy, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, os.path.join(ROOT, "tools")]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from schema_check import validate  # noqa: E402
import standing_mark_engine as sme  # noqa: E402  (resolves runtime/ itself)
import continuity_protocol_runtime as cpr  # noqa: E402

INTAKE = json.load(open(os.path.join(ROOT, "schemas", "continuity_protocol_schema_v4_6.json"), encoding="utf-8"))
MARK = json.load(open(os.path.join(ROOT, "schemas", "standing_mark_schema_v1.json"), encoding="utf-8"))
SCOPE, PLANE = "transaction_scoped_verification", "informational_notice"
DELETE = object()


def key(seed):
    k = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())
    return k, k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


HOLDER, HOLDER_PUB = key("holder")
ISSUER, ISSUER_PUB = key("issuer")
SALT = hashlib.sha256(b"salt-1").hexdigest()
HOLD = {"hold_id": "H-1", "state": "AWAITING_AUTHORITY", "missing_warrant_plain_language": "Adjudication warrant from Officer 3",
        "started_at": "2026-12-09T00:00:00Z", "t_sla_expires_at": "2026-12-12T00:00:00Z",
        "collateral_propagation_frozen": True, "on_expiry_action": "auto_release"}


def source(content="Private first-person attestation.", salt=SALT):
    return cpr.build_signed_source("S-1", "HOLDER-1", content, "2026-12-01T10:00:00Z", HOLDER, commitment_salt=salt)


def set_path(d, path, val):
    ks = [int(k) if k.isdigit() else k for k in path.split("__")]
    for k in ks[:-1]: d = d[k]
    if val is DELETE: del d[ks[-1]]
    else: d[ks[-1]] = val


def bundle(eid="E-1", **over):
    b = {"protocol_version": "4.6", "encounter_id": eid, "evaluated_at": "2026-12-10T12:00:00Z",
         "statutory_profile": "FCRA_15USC_1681i", "source_objects": [source()],
         "receiving_interpretations": [{"interpretation_id": "R-1", "source_id": "S-1", "receiving_institution": "Node A",
             "created_at": "2026-12-02T10:00:00Z", "scope": SCOPE, "classification_label": "verified_standing",
             "is_provisional": False, "validity_window_expires_at": "2026-12-20T00:00:00Z", "historical_archive_preserved": True}],
         "transition_warrants": [{"warrant_id": "W-1", "issuing_authority": "Officer 3", "scope": SCOPE, "authorized_plane": PLANE,
             "effective_at": "2026-12-02T11:00:00Z", "expires_at": "2026-12-31T00:00:00Z", "governing_rule_ref": "15 U.S.C. 1681i",
             "evidence_refs": ["S-1", "R-1"], "reviewable_by_affected_person": True, "dual_capacity_actor": False,
             "procedural_separation_verified": True, "substantive_fairness_verified": True}],
         "bounded_holds": [],
         "operational_consequences": [{"consequence_id": "C-1", "interpretation_id": "R-1", "warrant_id": "W-1", "plane": PLANE,
             "action_description": "Emit scoped verification.", "executed_at": "2026-12-03T12:00:00Z",
             "reviewable_and_contestable": True, "propagated_to_third_parties": ["Bank-1"],
             "third_party_notice_and_correction_hook": True}],
         "amendment_and_repair_records": []}
    for p, v in over.items(): set_path(b, p, v)
    return b


def fresh(holder_pub=HOLDER_PUB):
    rt = cpr.ContinuityProtocolRuntime(holder_public_key_hex=holder_pub)
    reg = sme.RevocationRegistry()
    return rt, reg, sme.StandingMarkAuthority("Issuer-1", ISSUER, rt, reg)


def verify(m, reg, at="2026-12-11T12:00:00Z", scope=SCOPE, plane=PLANE, pub=ISSUER_PUB):
    return sme.verify_standing_mark(m, expected_scope=scope, expected_plane=plane, evaluated_at=at,
                                    issuer_public_key_hex=pub, revocation_registry=reg)


def issue(auth, b, issued="2026-12-10T12:00:00Z", exp="2026-12-25T00:00:00Z", mid="SM-1", sup=None):
    try:
        return auth.issue_mark(b, issued, exp, supersedes_mark_id=sup, mark_id=mid)
    except ValueError as ex:  # engine refuses to issue; the probe reads None
        return None, ex


# ------------------------------------------------------------------ A
INTAKE_BREACHES = [
    ("IN-01", "J5", "operational_consequences__0__warrant_id", None),
    ("IN-02", "J5", "operational_consequences__0__warrant_id", ""),
    ("IN-03", "J9", "bounded_holds", [dict(HOLD, t_sla_expires_at=None)]),
    ("IN-04", "J9", "bounded_holds", [{k: v for k, v in HOLD.items() if k != "t_sla_expires_at"}]),
    ("IN-05", "J9", "bounded_holds", [dict(HOLD, state="INDEFINITE_PENDING")]),
    ("IN-06", "J9", "bounded_holds", [dict(HOLD, collateral_propagation_frozen=False)]),
    ("IN-07", "J9", "bounded_holds", [dict(HOLD, on_expiry_action="none")]),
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
    ("IN-21", "J2", "source_objects__0__temporal_position", "institutional_self"),
    ("IN-22", "J1", "source_objects__0__commitment_salt", DELETE),
    ("IN-23", "J1", "source_objects__0__commitment_salt", "abc"),
]
MARK_BREACHES = [
    ("MK-01", "status", "REVOKED_BUT_HONOURED"), ("MK-02", "decision_integrity__verdict", "INTEGRITY_VIOLATED"),
    ("MK-03", "signature", DELETE), ("MK-04", "expires_at", DELETE), ("MK-05", "commitments__source_digests", []),
    ("MK-06", "non_enlargement_notice", "Confers full standing."), ("MK-07", "content_verbatim", "raw S"),
    ("MK-08", "authorized_plane", "any"), ("MK-09", "foundation_protocol_version", "4.5"),
    ("MK-10", "commitments__commitment_salt", SALT),
]


def show(v): return "<deleted>" if v is DELETE else repr(v)


def part_a():
    out = []
    b = bundle(); b["bounded_holds"] = [HOLD]
    out.append({"id": "IN-00", "what": "well-formed bundle (with a hold)", "expect": "valid", "got": "invalid" if validate(b, INTAKE) else "valid"})
    for cid, inv, p, v in INTAKE_BREACHES:
        e = validate(bundle(**{p: v}), INTAKE)
        out.append({"id": cid, "invariant": inv, "what": "%s = %s" % (p, show(v)), "expect": "invalid",
                    "got": "invalid" if e else "valid", "first_error": e[0] if e else None})
    m, _ = issue(fresh()[2], bundle())
    out.append({"id": "MK-00", "what": "mark issued by the engine", "expect": "valid", "got": "invalid" if validate(m, MARK) else "valid"})
    for cid, p, v in MARK_BREACHES:
        mm = copy.deepcopy(m); set_path(mm, p, v); e = validate(mm, MARK)
        out.append({"id": cid, "what": "%s = %s" % (p, show(v)), "expect": "invalid", "got": "invalid" if e else "valid",
                    "first_error": e[0] if e else None})
    for r in out: r["pass"] = r["expect"] == r["got"]
    return out


# ------------------------------------------------------------------ B
REPAIR = {"repair_id": "AR-1", "target_consequence_id": "C-1", "repair_owner": "Officer 3", "adverse_generation_effort_score": 2,
          "contestation_effort_score": 1, "recipients_notified": ["Bank-1"], "recipients_confirmed": ["Bank-1"]}
GATE = [  # id, what, overrides, decision required, invariants required, rule
    ("GT-01", "clean encounter", {}, "PERMIT", [], None),
    ("GT-02", "open hold inside T_SLA", {"bounded_holds": [HOLD], "operational_consequences": []}, "BOUNDED_HOLD", [], "TR-24"),
    ("GT-03", "hold still pending after T_SLA", {"bounded_holds": [dict(HOLD, t_sla_expires_at="2026-12-10T00:00:00Z")],
              "operational_consequences": []}, "REJECT", ["J9"], "TR-25"),
    ("GT-04", "consequence executed during a pending hold", {"bounded_holds": [dict(HOLD, started_at="2026-12-03T00:00:00Z",
              t_sla_expires_at="2026-12-11T00:00:00Z")]}, "REJECT", ["J9"], "TR-21"),
    ("GT-05", "consequence plane differs from warrant plane", {"operational_consequences__0__plane": "enforcement"}, "REJECT", ["J7"], "TR-18"),
    ("GT-06", "consequence cites missing warrant", {"operational_consequences__0__warrant_id": "W-GHOST"}, "REJECT", ["J5"], "TR-17"),
    ("GT-07", "consequence before warrant effective", {"operational_consequences__0__executed_at": "2026-12-02T10:30:00Z"}, "REJECT", ["J5"], "TR-17"),
    ("GT-08", "interpretation past T_win when evaluated", {"evaluated_at": "2026-12-21T00:00:00Z"}, "REJECT", ["J6"], "TR-19"),
    ("GT-09", "consequence on a provisional interpretation (notice plane)", {"receiving_interpretations__0__is_provisional": True}, "REJECT", ["J6"], "TR-20"),
    ("GT-10", "consequence on a provisional interpretation (enforcement plane)", {"receiving_interpretations__0__is_provisional": True,
              "operational_consequences__0__plane": "enforcement", "transition_warrants__0__authorized_plane": "enforcement"}, "REJECT", [], "TR-20"),
    ("GT-11", "source content altered after digest", {"source_objects__0__content_verbatim": "Altered."}, "REJECT", ["J1"], "TR-02"),
    ("GT-12", "unsigned source (holder key configured)", {"source_objects__0__cryptographic_signature": None}, "REJECT", ["J1"], "TR-01"),
    ("GT-13", "warrant scope differs from interpretation scope", {"transition_warrants__0__scope": "all_matters"}, "REJECT", ["J3"], "TR-07"),
    ("GT-14", "dual-capacity actor without separation", {"transition_warrants__0__dual_capacity_actor": True,
              "transition_warrants__0__procedural_separation_verified": False}, "REJECT", ["J8"], "TR-15"),
    ("GT-15", "repair skips a recipient", {"amendment_and_repair_records": [dict(REPAIR, recipients_notified=[], recipients_confirmed=[])]},
              "REJECT", ["J10"], "TR-30"),
    ("GT-16", "contest effort 1.5x adverse effort", {"amendment_and_repair_records": [dict(REPAIR, contestation_effort_score=3)]},
              "REJECT", ["J10"], "TR-31"),
    ("GT-17", "consequence dated after evaluated_at", {"operational_consequences__0__executed_at": "2026-12-15T00:00:00Z"}, "REJECT", [], None),
    ("GT-18", "schema breach: null warrant_id", {"operational_consequences__0__warrant_id": None}, "REJECT", ["J5"], None),
]


def part_b():
    out = []
    for cid, what, over, dec, invs, rule in GATE:
        rt = fresh()[0]
        try:
            o = rt.execute(bundle(cid, **over))
            got = {"decision": o.decision, "invariants": sorted({f["invariant"] for f in o.failures})}
        except Exception as ex:  # noqa: BLE001
            got = {"decision": "CRASH: %s" % type(ex).__name__, "invariants": []}
        ok = got["decision"] == dec and (not invs or set(invs) <= set(got["invariants"]))
        out.append({"id": cid, "rule": rule, "what": what, "expect": {"decision": dec, "invariants": invs}, "got": got,
                    "result": "CONFORMS" if ok else "DEVIATION"})
    demo = sme.run_demo()
    out.append({"id": "SM-DEMO", "rule": None, "what": "engine's own --demo", "expect": "ALL_19_GT_AND_17_PROBES_VERIFIED",
                "got": demo["status"], "result": "CONFORMS" if demo["status"] == "ALL_19_GT_AND_17_PROBES_VERIFIED" else "DEVIATION"})
    return out


# ------------------------------------------------------------------ C
def part_c():
    P = []
    def probe(pid, inv, status_was, req, attack, holds, obs):
        P.append({"id": pid, "invariant": inv, "commit2": status_was, "requirement": req, "attack": attack,
                  "result": "HOLDS" if holds else "GAP", "observed": obs})

    _, reg, auth = fresh(); m, _ = issue(auth, bundle())
    forged = dict(m, authorized_plane="enforcement", mark_id="SM-FORGED"); forged.pop("signature")
    other, _ = key("attacker"); forged["signature"] = cpr.sign_ed25519(sme._canonical_mark_bytes(forged), other)
    v = verify(forged, reg, plane="enforcement")
    probe("P-01", "J3/J5", "GAP", "Only the issuer can create a mark that verifies.",
          "Verifier holds only the issuer public key and signs its own enforcement-plane mark with another key.", not v.valid, "verify -> %s" % v.code)

    _, reg, auth = fresh(); hm, _ = issue(auth, bundle(bounded_holds=[HOLD], operational_consequences=[]), mid="SM-H")
    v = verify(hm, reg, at="2026-12-15T00:00:00Z")
    probe("P-02", "J9", "GAP", "A hold mark has no force once its T_SLA has passed.", "Hold T_SLA 2026-12-12; verify 2026-12-15 offline.",
          not v.valid, "verify -> %s" % v.code)
    v = verify(hm, reg, at="2026-12-11T00:00:00Z")
    probe("P-03", "J9", "GAP", "Verifying a pending hold gives a different result from a cleared mark.", "Verify the hold mark inside T_SLA.",
          v.code != "VALID", "verify -> valid=%s code=%s" % (v.valid, v.code))

    _, reg, auth = fresh(); m, _ = issue(auth, bundle(transition_warrants__0__expires_at="2026-12-12T00:00:00Z"), exp="2026-12-20T00:00:00Z")
    v = verify(m, reg, at="2026-12-15T00:00:00Z")
    probe("P-04", "J5/J6", "GAP", "A mark never outlives the warrant it rests on.", "Warrant expires 12-12; verify on 12-15.",
          not v.valid, "mark expires_at=%s; verify -> %s" % (m["expires_at"], v.code))

    reg = sme.RevocationRegistry(); reg.revoke("SM-1", "first reason", "2026-12-11T00:00:00Z")
    try:
        reg.revoke("SM-1", "second reason", "2026-12-12T00:00:00Z"); second = "accepted"
    except ValueError as ex:
        second = "refused (%s)" % type(ex).__name__
    r = reg.get_revocation("SM-1")
    probe("P-05", "J2", "GAP", "Revocation registry is append-only.", "Revoke the same mark twice.", r["reason"] == "first reason",
          "second revocation %s; registry keeps %r" % (second, r["reason"]))

    _, reg, auth = fresh(); victim, _ = issue(auth, bundle("E-VICTIM"), mid="SM-VICTIM")
    try:
        refused = "issue refused; " if issue(auth, bundle("E-OTHER"), mid="SM-OTHER", sup="SM-VICTIM")[0] is None else ""
    except ValueError:
        refused = "issue refused; "
    v = verify(victim, reg)
    probe("P-06", "J10", "GAP", "Supersession needs an amendment of the same encounter.", "A mark for E-OTHER supersedes SM-VICTIM (E-VICTIM).",
          v.valid, "%sSM-VICTIM verify -> %s" % (refused, v.code))

    try:
        m, a = issue(fresh()[2], bundle(receiving_interpretations=[], operational_consequences=[], transition_warrants__0__evidence_refs=["S-1"]))
        obs, ok = "verdict %s" % a.verdict, True
    except Exception as ex:  # noqa: BLE001
        obs, ok = "%s: %s" % (type(ex).__name__, ex), False
    probe("P-07", "J6", "GAP", "Any schema-valid bundle gets a decision, never a crash.", "Bundle with no receiving interpretations.", ok, obs)

    m, _ = issue(fresh()[2], bundle(), issued="2026-12-20T06:00:00Z")
    probe("P-08", "J6", "GAP", "No mark is issued whose T_win has already closed.", "issued_at after the interpretation's T_win.",
          m is None or m["expires_at"] > m["issued_at"], "issue refused" if m is None else "issued_at=%s expires_at=%s" % (m["issued_at"], m["expires_at"]))

    b = bundle(); b["source_objects"] = [source("no", salt=hashlib.sha256(b"salt-2").hexdigest())]
    m, _ = issue(fresh()[2], b); d = m["commitments"]["source_digests"][0]
    unsalted = [g for g in ("yes", "no") if hashlib.sha256(g.encode()).hexdigest() == d]
    probe("P-09", "J1/J4", "GAP", "The mark exposes no S content.", "Short statement 'no'; guess it against the mark's digest without the salt.",
          not unsalted and "commitment_salt" not in json.dumps(m), "not recovered; salt absent from mark" if not unsalted else "recovered")

    m, _ = issue(fresh()[2], bundle())
    a1 = validate(dict(m, hold_terms={k: HOLD[k] for k in ("hold_id", "missing_warrant_plain_language", "t_sla_expires_at",
                                                           "collateral_propagation_frozen", "on_expiry_action")}), MARK)
    a2 = validate(dict(m, status="BOUNDED_HOLD_PENDING"), MARK)
    probe("P-10", "J9", "GAP", "Mark schema: hold_terms present if and only if status is BOUNDED_HOLD_PENDING.",
          "ACTIVE mark with hold_terms; HOLD mark without.", bool(a1) and bool(a2), "schema accepts both" if not a1 and not a2 else "rejects at least one")

    _, reg, auth = fresh(); m, _ = issue(auth, bundle())
    for pid, inv, req, att, code, kw in [
        ("P-11", "J6", "Extending expires_at breaks the signature.", "Edit expires_at.", "INVALID_SIGNATURE", {"m": dict(m, expires_at="2027-12-31T00:00:00Z")}),
        ("P-12", "J3", "A mark doesn't verify for another scope.", "Present for scope credit_decision.", "SCOPE_OR_PLANE_MISMATCH", {"scope": "credit_decision"}),
        ("P-13", "J6", "A mark doesn't verify before issued_at.", "Verify on 2026-12-01.", "EXPIRED_PAST_T_WIN", {"at": "2026-12-01T00:00:00Z"})]:
        mm = kw.pop("m", m); v = verify(mm, reg, **kw)
        probe(pid, inv, "HOLDS", req, att, v.code == code, "verify -> %s" % v.code)

    # new probes on the hardened runtime
    rt = cpr.ContinuityProtocolRuntime()
    o = rt.execute(bundle("E-NOKEY", source_objects__0__cryptographic_signature=None))
    probe("P-14", "J1", "GAP", "An unsigned source is not accepted as originating with the person.",
          "Runtime built with its default constructor (no holder key); source signature removed.", o.decision == "REJECT", "decision %s" % o.decision)

    rt = fresh()[0]; b = bundle("E-EXTRA"); b["source_objects"][0]["smuggled"] = "x"; b["unexpected_top_level"] = 1
    o = rt.execute(b)
    probe("P-15", "J4", "GAP", "The runtime refuses input the strict intake schema refuses.",
          "Bundle with extra properties, sent straight to the runtime.", o.decision == "REJECT", "decision %s; schema errors %d" % (o.decision, len(validate(b, INTAKE))))

    rt = fresh()[0]; b = bundle("E-NOSTART", bounded_holds=[{k: v for k, v in HOLD.items() if k != "started_at"}], operational_consequences=[])
    try:
        o = rt.execute(b); obs, ok = "decision %s" % o.decision, o.decision == "REJECT"
    except Exception as ex:  # noqa: BLE001
        obs, ok = "%s raised" % type(ex).__name__, False
    probe("P-16", "J9", "GAP", "A malformed hold is rejected, not a crash.", "Hold without started_at, sent straight to the runtime.", ok, obs)

    _, reg, auth = fresh(); hm, _ = issue(auth, bundle(bounded_holds=[HOLD], operational_consequences=[]), mid="SM-T")
    tr = auth.tick_holds("2026-12-12T00:00:00Z"); v = verify(hm, reg, at="2026-12-11T23:00:00Z")
    probe("P-17", "J9", "new", "tick_holds at T_SLA releases the hold and revokes its mark.", "Tick at 2026-12-12; verify the mark.",
          bool(tr) and tr[0]["new_state"] == "RELEASED" and v.code == "REVOKED_OR_SUPERSEDED", "transition %s; verify -> %s" % (tr and tr[0]["new_state"], v.code))
    return P


def run():
    a, b, c = part_a(), part_b(), part_c()
    files = ["schemas/continuity_protocol_schema_v4_6.json", "schemas/standing_mark_schema_v1.json", "runtime/continuity_protocol_runtime.py",
             "standing_mark/standing_mark_engine.py", "tools/schema_check.py"]
    return {"inputs": {f: hashlib.sha256(open(os.path.join(ROOT, f), "rb").read()).hexdigest() for f in files},
            "summary": {"A_schemas": "%d/%d" % (sum(x["pass"] for x in a), len(a)),
                        "B_gate_conforms": "%d/%d" % (sum(x["result"] == "CONFORMS" for x in b), len(b)),
                        "B_deviations": [x["id"] for x in b if x["result"] != "CONFORMS"],
                        "C_probes_holding": "%d/%d" % (sum(x["result"] == "HOLDS" for x in c), len(c)),
                        "C_gaps": [x["id"] for x in c if x["result"] == "GAP"]},
            "A_schemas": a, "B_gate": b, "C_probes": c}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--check", action="store_true"); args = ap.parse_args()
    res = run(); text = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    path = os.path.join(HERE, "results.json"); print(json.dumps(res["summary"], indent=2))
    if args.check:
        same = os.path.exists(path) and open(path, encoding="utf-8").read() == text
        print("REPRODUCED" if same else "MISMATCH", hashlib.sha256(text.encode()).hexdigest()); return 0 if same else 1
    open(path, "w", encoding="utf-8").write(text); print("results sha256", hashlib.sha256(text.encode()).hexdigest()); return 0


if __name__ == "__main__":
    sys.exit(main())
