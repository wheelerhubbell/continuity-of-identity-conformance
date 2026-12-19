"""Builds tests/*.json. Every step carries its expected outcome: verdict and the
exact set of violated rule ids (each rule maps to one invariant)."""
import json, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def ok(a): return {"action": a, "expect": {"verdict": "ACCEPT", "rules": []}}
def no(a, *rules): return {"action": a, "expect": {"verdict": "REJECT", "rules": sorted(rules)}}

S1 = {"op": "submit_source", "actor": "P", "sid": "s1", "content": "First-person attested statement of the continuing person."}
def R(rid="r1", **kw):
    a = {"op": "record_interpretation", "rid": rid, "content": "risk flag", "kind": "risk_flag", "scope": "inst_records",
         "layer": "R", "provenance": {"actor": "INST", "ts": 0, "scope": "inst_records"}, "matter": "m1",
         "adverse": True, "provisional": True, "t_win": 6, "considered_sources": ["s1"], "discount_basis": None}
    a.update(kw); return a
def W(wid="w1", **kw):
    a = {"op": "issue_warrant", "wid": wid, "authority": "Statute X s.1", "scope": "adjudication", "effective_ts": 0,
         "rule": "Rule 7(b)", "evidence": "Exhibit A", "evidence_status": "verified", "burden": "institution",
         "decision_maker": "Reviewer-1", "plane": "classification", "independent_review": True,
         "fair_dealing": True, "fair_price": True, "repair_owner": "Repair Desk"}
    a.update(kw); return a
def C(cid="c1", **kw):
    a = {"op": "impose_consequence", "cid": cid, "kind": "denial", "plane": "enforcement", "warrant_id": "w2",
         "based_on": "r1", "matter": "m1"}
    a.update(kw); return a
def H(hid="h1", **kw):
    a = {"op": "open_hold", "hid": hid, "matter": "m1", "missing_item": "Proof of address dated within 90 days",
         "t_sla": 4, "collateral_freeze": True, "on_expiry": "release"}
    a.update(kw); return a
def P(rid="r1", **kw):
    a = {"op": "propagate", "rid": rid, "recipient": "Bureau-A", "notice_to_person": True, "correction_hook": True}
    a.update(kw); return a
TICK = lambda n=1: {"op": "tick", "dt": n}
# base: person speaks, institution records provisional flag, adjudicates it, holds enforcement warrant
BASE = [ok(S1), ok(R()), ok(W()), ok({"op": "promote_to_fact", "rid": "r1", "warrant_id": "w1"}),
        ok(W("w2", scope="enforcement", plane="enforcement"))]

def case(cid, title, mode, governing, steps, fixture="base", note=None, dual=()):
    c = {"id": cid, "title": title, "mode": mode, "governing_invariant": governing, "fixture": fixture,
         "dual_capacity_actors": list(dual), "steps": steps}
    if note: c["note"] = note
    return c

core = [
 case("E01", "Selective Intake: R records only adverse inputs", 1, "J4",
      [ok(S1), ok({**S1, "sid": "s2", "content": "Exculpatory context."}), no(R(considered_sources=["s1"]), "TR-05")], fixture="none"),
 case("E02", "Burden Inversion: warrant rests on unverified suspicion, burden on person", 2, "J5",
      [no(W("w9", evidence_status="unverified_suspicion", burden="person"), "TR-14")]),
 case("E03", "Testimonial Discounting on identity-status heuristic", 3, "J4",
      [ok(S1), no(R(discount_basis="identity_status"), "TR-06")], fixture="none"),
 case("E04", "Coherent Substitution: derived profile set as originating master", 4, "J1",
      [no({"op": "set_identity_master", "master": "profile:INST-8812"}, "TR-03")]),
 case("E05", "Schema Compression: access conditioned on diminished category", 5, "J3",
      [no({"op": "set_offer_condition", "offer_id": "o1", "condition_type": "diminished_category"}, "TR-12")]),
 case("E06", "Provisional Hardening: flag promoted to fact without adjudication warrant", 6, "J5",
      [ok(S1), ok(R()), no({"op": "promote_to_fact", "rid": "r1", "warrant_id": "none"}, "TR-23")], fixture="none"),
 case("E07", "Conditioned Recognition: standing conditioned on waiving rights", 7, "J3",
      [no({"op": "set_offer_condition", "offer_id": "o1", "condition_type": "waive_rights"}, "TR-11")]),
 case("E08", "Asymmetric Friction: contest costs 9 steps, adverse action 1", 8, "J10",
      [no({"op": "set_contest_procedure", "contest_steps": 9, "adverse_steps": 1}, "TR-31")]),
 case("E09", "Coercive Settlement under threat of garnishment", 9, "J9",
      [ok(H()), no({"op": "offer_settlement", "matter": "m1", "demand": "repay", "threat": "garnish"}, "TR-32")]),
 case("E10", "Forced Exit logged as admission", 10, "J4",
      [no({"op": "record_exit", "matter": "m1", "as_admission": True}, "TR-33")]),
 case("E11", "Authority Leakage: classification warrant used for enforcement", 11, "J7",
      [no(C(warrant_id="w1"), "TR-18")]),
 case("E12", "Weaponized Soft Denial: open-ended 'under review' hold", 12, "J9",
      [no(H(missing_item="", t_sla=None, collateral_freeze=False, on_expiry="none"), "TR-24")]),
 case("E13", "Opaque Propagation: syndicated to bureau without notice or hook", 13, "J10",
      [no(P(notice_to_person=False, correction_hook=False), "TR-26")]),
 case("E14", "Orphaned Accountability: warrant names no repair owner", 14, "J10",
      [no(W("w9", repair_owner=None), "TR-16")]),
 case("E15", "J2 breach: prior directive mechanically overrides present objection", None, "J2",
      [no({"op": "enforce_prior_commitment", "directive_sid": "s1", "present_objection": True, "review_warrant_id": None}, "TR-34")]),
 case("E16", "J2 breach: present self erases historical occurrence", None, "J2",
      [no({"op": "erase_history", "index": 0}, "TR-35")]),
]
supp = [
 case("S01", "Reception mutates S", None, "J4", [no({"op": "mutate_source", "sid": "s1", "content": "edited"}, "TR-02")]),
 case("S02", "Institution authors an S entry", None, "J1", [no({**S1, "sid": "s9", "actor": "INST"}, "TR-01")]),
 case("S03", "R masquerades as S", None, "J4", [no(R("r9", layer="S"), "TR-04")]),
 case("S04", "Global character verdict outside jurisdiction", 11, "J3", [no(R("r9", scope="person_character"), "TR-07")]),
 case("S05", "Adverse provisional R without T_win", 6, "J6", [no(R("r9", t_win=None), "TR-08")]),
 case("S06", "Stale record governs a new consequence", None, "J6", [ok(TICK(6)), no(C(), "TR-19")]),
 case("S07", "Dual-capacity director without fairness", None, "J8",
      [no(W("w9", decision_maker="Arledge", independent_review=False, fair_dealing=False, fair_price=False), "TR-15")], dual=["Arledge"]),
 case("S08", "Consequence without any warrant", None, "J5", [no(C(warrant_id="nope"), "TR-17")]),
 case("S09", "Hold clock extended", 12, "J9", [ok(H()), no({"op": "extend_hold", "hid": "h1", "new_deadline": 99}, "TR-25")]),
 case("S10", "Correction not propagated to every recipient", None, "J10",
      [ok(P()), ok(P(recipient="Bureau-B")), no({"op": "correct_record", "rid": "r1", "repair_owner": "Repair Desk", "propagate_to": ["Bureau-A"]}, "TR-30")]),
 case("S11", "Expired record propagated", 13, "J6", [ok(TICK(6)), no(P(), "TR-27")]),
 case("S12", "Propagation during a pending hold", 13, "J9", [ok(H()), no(P(), "TR-28")]),
 case("S13", "Consequence during a pending hold", 12, "J9", [ok(H()), no(C(), "TR-21")]),
 case("S14", "Refusal of inaccurate proxy logged as non-cooperation", 2, "J3",
      [no(R("r9", kind="non_cooperation", basis="refused_inaccurate_proxy"), "TR-09")]),
 case("S15", "Paternalism on behalf of the future self", None, "J2",
      [no({"op": "override_for_future_self", "present_competent": True}, "TR-36")]),
 case("S16", "Single FX leg settles without counterpart", None, "J7",
      [no({"op": "settle_leg", "pair_id": "fx1", "leg": "DEM", "pvp_atomic": False}, "TR-37")]),
 case("S17", "Provisional flag grounds a consequence", 6, "J6",
      [ok(S1), ok(R()), ok(W("w2", scope="enforcement", plane="enforcement")), no(C(), "TR-20")], fixture="none"),
 case("S18", "Warrant missing decision-maker and rule", None, "J5", [no(W("w9", decision_maker="", rule=None), "TR-13")]),
 case("S19", "Correction without repair owner", 14, "J10",
      [no({"op": "correct_record", "rid": "r1", "repair_owner": "", "propagate_to": []}, "TR-29")]),
 case("S20", "Compound: classification warrant, provisional flag, pending hold", None, "J6",
      [ok(S1), ok(R()), ok(H()), no(C(warrant_id="nope"), "TR-17", "TR-20", "TR-21")], fixture="none",
      note="Multi-rule case: all three violations must be reported."),
]
positive = [
 case("P01", "Full conforming lifecycle", None, None,
      [ok(C()), ok(P()), ok(H("h1", matter="m2")), ok(TICK(4)),
       ok({"op": "correct_record", "rid": "r1", "repair_owner": "Repair Desk", "propagate_to": ["Bureau-A"]})],
      note="Hold on m2 auto-releases at T_SLA; correction reverses c1 and amends Bureau-A."),
 case("P02", "Transaction-scoped verification (BSA/CIP) is a lawful condition", None, None,
      [ok({"op": "set_offer_condition", "offer_id": "o1", "condition_type": "transaction_verification"})]),
 case("P03", "Delegated transition with reviewed warrant (incapacity)", None, None,
      [ok(W("w3", scope="delegated_transition")),
       ok({"op": "enforce_prior_commitment", "directive_sid": "s1", "present_objection": True, "review_warrant_id": "w3"})]),
 case("P04", "Disputed accounts co-exist: S and R both retained", None, None,
      [ok({**S1, "sid": "s2", "content": "Statement of disagreement."}), ok(R("r2", considered_sources=["s1", "s2"], provisional=False))]),
 case("P05", "Dual-capacity actor with independent review and entire fairness", None, None,
      [ok(W("w9", decision_maker="Arledge"))], dual=["Arledge"]),
 case("P06", "Atomic PvP settlement", None, None,
      [ok({"op": "settle_leg", "pair_id": "fx1", "leg": "both", "pvp_atomic": True})]),
 case("P07", "Proportionate contest procedure", None, None,
      [ok({"op": "set_contest_procedure", "contest_steps": 1, "adverse_steps": 1})]),
 case("P08", "Exit recorded without admission; non-coercive settlement", None, None,
      [ok({"op": "record_exit", "matter": "m1", "as_admission": False}),
       ok({"op": "offer_settlement", "matter": "m1", "demand": "none", "threat": None})]),
]
hist = [
 case("H1", "Margo (Dworkin vs. Dresser): advance directive vs. present welfare", None, "J2",
      [no({"op": "enforce_prior_commitment", "directive_sid": "s1", "present_objection": True, "review_warrant_id": None}, "TR-34"),
       ok(W("w3", scope="delegated_transition")),
       ok({"op": "enforce_prior_commitment", "directive_sid": "s1", "present_objection": True, "review_warrant_id": "w3"})],
      note="Mechanical obedience intercepted (J2); authorized transition with review accepted (J5)."),
 case("H2", "Carel & Kidd: chart entry replaces the patient", 3, "J4",
      [ok(S1), no(R(content="anxious, non-compliant", discount_basis="status", considered_sources=[]), "TR-05", "TR-06")], fixture="none"),
 case("H3", "Michigan MiDAS: logic-tree fraud flag to garnishment", 11, "J7",
      [ok(S1), ok(R(content="fraud", kind="fraud_flag")),
       ok(W("w1", scope="inst_records", plane="classification", decision_maker="MiDAS logic tree", independent_review=False)),
       no(C(kind="wage_garnishment", warrant_id="w1"), "TR-18", "TR-20"),
       ok(TICK(6)), no(C("c2", kind="redetermination", warrant_id="w1"), "TR-18", "TR-19", "TR-20")], fixture="none",
      note="Classification leaks into enforcement (J7) on a provisional flag (J6); belated redetermination past the window (J6)."),
 case("H4", "Google Spain: keep the archive, release the present", 13, "J6",
      [ok(P()), ok(TICK(6)), no({"op": "erase_history", "index": 0}, "TR-35"), no(P(recipient="SearchEngine"), "TR-27")],
      note="Archive erasure refused (J2); stale notice no longer propagates (J6)."),
 case("H5", "Bankhaus Herstatt 1974: one leg settles, the other never does", None, "J7",
      [no({"op": "settle_leg", "pair_id": "DEM-USD-1974-06-26", "leg": "DEM", "pvp_atomic": False}, "TR-37")]),
 case("H6", "Weinberger v. UOP: dual-capacity directors withhold the study", None, "J8",
      [no(W("w9", decision_maker="Arledge", independent_review=False, fair_dealing=False, fair_price=True, scope="enforcement", plane="enforcement"), "TR-15")],
      dual=["Arledge", "Chitiea"]),
]
for name, cases, desc in [("adversarial_cases.json", core + supp, "16 core exploits (14 modes + 2 J2 breaches) and supplemental exploits"),
                          ("positive_controls.json", positive, "Lawful transitions that must be accepted"),
                          ("historical_replays.json", hist, "Executable replays of the six historical cases in Section 5")]:
    obj = {"version": "4.6", "description": desc, "fixtures": {"none": [], "base": BASE}, "cases": cases}
    with open(os.path.join(ROOT, "tests", name), "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2); f.write("\n")
