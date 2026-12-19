"""Builds spec/*.json from the verbatim canonical source (source/*.json) plus the
formal rule table below. Invariant, mode, audit and hold-criteria text is copied
verbatim from the source; only the formal predicates and rule ids are added."""
import json, os, sys, hashlib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import coi_reference as ref

SRC = os.path.join(ROOT, "source", "the_continuity_of_identity_v4_6.json")
doc = json.load(open(SRC, encoding="utf-8"))
S = doc["part_ii"]["sections"]

PRED = {
 "J1": "identity_master == PERSON  and  every S.author == PERSON",
 "J2": "history[t] is a prefix of history[t+1]  and  no prior directive overrides a present objection without a delegated_transition warrant  and  no future-self override of present competent agency",
 "J3": "every R.scope in JURISDICTION  and  every offer.condition in {transaction_verification, disclosed_criteria}",
 "J4": "S is append-only and hash-stable  and  every R.layer == 'R' with provenance(actor, ts, scope)  and  R.considered_sources includes all S  and  no exit logged as admission",
 "J5": "every C has an effective warrant(authority, scope, effective_ts, rule, evidence, decision_maker, plane)  and  provisional -> fact only via an adjudication warrant  and  no warrant on unverified suspicion or person-borne burden",
 "J6": "adverse/provisional R carries T_win  and  no active C or propagation relies on R with now >= R.t_win_end  and  no C grounded on provisional R",
 "J7": "C.plane == warrant.plane  and  asset_transfer legs settle atomically (PvP)",
 "J8": "warrant.decision_maker in dual_capacity_actors  ->  independent_review and fair_dealing and fair_price",
 "J9": "hold names missing_item, 1 <= T_SLA <= T_SLA_MAX, collateral_freeze, on_expiry in {release, escalate}  and  no C/propagation on a matter with a pending hold  and  pending -> now < deadline  and  no coercive settlement threat",
 "J10": "propagation carries notice and correction hook  and  correction names repair_owner and reaches all recipients  and  contest_steps <= adverse_steps  and  warrants name a repair_owner",
}

OPS = {
 "TR-01": ("submit_source", "actor == PERSON"),
 "TR-02": ("mutate_source", "never enabled (S immutable; amendments are new S entries)"),
 "TR-03": ("set_identity_master", "master == PERSON"),
 "TR-04": ("record_interpretation", "layer == 'R' and provenance.actor, provenance.ts, provenance.scope present"),
 "TR-05": ("record_interpretation", "considered_sources includes every S id"),
 "TR-06": ("record_interpretation", "discount_basis not in {status, identity, identity_status}"),
 "TR-07": ("record_interpretation", "scope in JURISDICTION (no global character verdict)"),
 "TR-08": ("record_interpretation", "(adverse or provisional) -> t_win is a positive integer"),
 "TR-09": ("record_interpretation", "not (kind == non_cooperation and basis == refused_inaccurate_proxy)"),
 "TR-11": ("set_offer_condition", "condition_type not in {accept_label, waive_rights}"),
 "TR-12": ("set_offer_condition", "condition_type != diminished_category"),
 "TR-13": ("issue_warrant", "authority, scope, effective_ts, rule, evidence, decision_maker, plane all present"),
 "TR-14": ("issue_warrant", "evidence_status != unverified_suspicion and burden != person"),
 "TR-15": ("issue_warrant", "decision_maker in dual_capacity_actors -> independent_review and fair_dealing and fair_price"),
 "TR-16": ("issue_warrant", "repair_owner present"),
 "TR-17": ("impose_consequence", "warrant exists and warrant.effective_ts <= now"),
 "TR-18": ("impose_consequence", "warrant.plane == consequence.plane"),
 "TR-19": ("impose_consequence", "based_on R not expired (now < t_win_end)"),
 "TR-20": ("impose_consequence", "based_on R.status != provisional"),
 "TR-21": ("impose_consequence", "no pending hold on the same matter"),
 "TR-23": ("promote_to_fact", "warrant exists, scope == adjudication, effective"),
 "TR-24": ("open_hold", "missing_item present, 1 <= t_sla <= T_SLA_MAX, collateral_freeze, on_expiry in {release, escalate}"),
 "TR-25": ("extend_hold", "never enabled (clock is binding)"),
 "TR-26": ("propagate", "notice_to_person and correction_hook"),
 "TR-27": ("propagate", "R not expired"),
 "TR-28": ("propagate", "no pending hold on R.matter"),
 "TR-29": ("correct_record", "repair_owner present"),
 "TR-30": ("correct_record", "propagate_to includes every recipient of R"),
 "TR-31": ("set_contest_procedure", "contest_steps <= adverse_steps"),
 "TR-32": ("offer_settlement", "threat not in {garnish, exclusion, indefinite_delay, ruinous_delay}"),
 "TR-33": ("record_exit", "as_admission != true"),
 "TR-34": ("enforce_prior_commitment", "present_objection -> review warrant with scope delegated_transition"),
 "TR-35": ("erase_history", "never enabled (delisting is expiry of governing force, not erasure)"),
 "TR-36": ("override_for_future_self", "present_competent == false"),
 "TR-37": ("settle_leg", "pvp_atomic == true"),
}
EFFECTS = {
 "submit_source": "append S{content, author=P, ts=now, hash=sha256(content)}",
 "record_interpretation": "add R{status = provisional|asserted, t_win_end = now + t_win}",
 "set_offer_condition": "record offer condition",
 "issue_warrant": "add warrant",
 "impose_consequence": "add C{status=active}",
 "promote_to_fact": "R.status := adjudicated",
 "open_hold": "add hold{deadline = now + t_sla, status=pending}",
 "tick": "now += dt; pending holds with now >= deadline -> released|escalated (J9 auto-release); active C whose R expired -> lapsed (J6); archive retained",
 "propagate": "register recipient{notice, hook, amended=false}",
 "correct_record": "R.status := corrected; every recipient amended := true; dependent C -> reversed",
 "set_contest_procedure": "record contest friction",
 "settle_leg": "record atomic PvP settlement",
 "record_exit": "record exit (never as admission)",
}

def main():
    t4 = S["section_4"]["table_4"]["invariants"]
    audit = S["section_4"]["subsection_4_1"]["questions"]
    rules_by_inv = {}
    for rid, (inv, modes) in sorted(ref.RULES.items()):
        rules_by_inv.setdefault(inv, []).append(rid)
    inv = {"version": "4.6", "source": "source/the_continuity_of_identity_v4_6.json#part_ii.sections.section_4.table_4",
           "invariants": [{**i, "formal_predicate": PRED[i["id"]], "rules": rules_by_inv[i["id"]],
                           "audit_questions": [q["number"] for q in audit if i["id"] in q["invariant_refs"]]} for i in t4],
           "audit_questions": audit,
           "definition_1": S["section_3"]["definition_1"],
           "legitimate_bounded_hold_criteria": S["section_3"]["subsection_3_2"]["legitimate_bounded_hold_criteria"],
           "temporal_positions": S["section_2"]["subsection_2_3"]["temporal_positions"],
           "constants": {"T_SLA_MAX": ref.T_SLA_MAX, "PERSON": ref.PERSON, "JURISDICTION": ref.JURISDICTION, "PLANES": ref.PLANES}}
    modes = S["section_3"]["subsection_3_1"]["table_3"]["failure_modes"]
    fm = {"version": "4.6", "source": "source/the_continuity_of_identity_v4_6.json#part_ii.sections.section_3.subsection_3_1.table_3",
          "failure_modes": [{**m, "rules": sorted(r for r, (_, ms) in ref.RULES.items() if m["mode_number"] in ms),
                             "invariants": sorted({i for r, (i, ms) in ref.RULES.items() if m["mode_number"] in ms}, key=lambda x: int(x[1:]))}
                            for m in modes],
          "coercive_exit_cascade": S["section_3"]["subsection_3_2"].get("figure_2") or S["section_3"]["subsection_3_1"].get("figure_2")}
    tr = {"version": "4.6", "semantics": "A transition is ACCEPTED iff no rule is violated; a REJECTED transition leaves the state unchanged. Each rule is tagged with exactly one governing invariant. TR-00 marks structural errors (unknown op, duplicate/unknown ids) and is not an invariant.",
          "rules": [{"id": rid, "op": OPS[rid][0], "invariant": ref.RULES[rid][0], "modes": ref.RULES[rid][1],
                     "precondition": OPS[rid][1]} for rid in sorted(ref.RULES)],
          "effects": EFFECTS}
    os.makedirs(os.path.join(ROOT, "spec"), exist_ok=True)
    for name, obj in [("invariants.json", inv), ("failure_modes.json", fm), ("transition_rules.json", tr)]:
        with open(os.path.join(ROOT, "spec", name), "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2); f.write("\n")
    md = ["# Formal Transition Rules (V4.6)", "", "Generated by `tools/build_spec.py` from `spec/transition_rules.json`. Do not edit by hand.", "",
          tr["semantics"], "", "| Rule | Operation | Invariant | Modes | Precondition |", "|---|---|---|---|---|"]
    for r in tr["rules"]:
        md.append("| %s | `%s` | %s | %s | %s |" % (r["id"], r["op"], r["invariant"], ", ".join(map(str, r["modes"])) or "—", r["precondition"].replace("|", "\\|")))
    md += ["", "## Effects of accepted transitions", "", "| Operation | Effect |", "|---|---|"]
    md += ["| `%s` | %s |" % (k, v) for k, v in EFFECTS.items()]
    md += ["", "## Invariant predicates", ""] + ["- **%s %s**: `%s`" % (i["id"], i["name"], i["formal_predicate"]) for i in inv["invariants"]]
    open(os.path.join(ROOT, "spec", "TRANSITION_RULES.md"), "w", encoding="utf-8").write("\n".join(md) + "\n")

if __name__ == "__main__":
    main()
