"""
Continuity of Identity V4.6 - Reference Implementation.

A deterministic guard engine. Every proposed transition is checked against the
formal transition rules in spec/transition_rules.json. Each rule is tagged with
exactly one governing invariant (J1-J10). A transition is ACCEPTED only when no
rule is violated; a REJECTED transition leaves the state unchanged.

Standard library only. No randomness. No wall clock.
"""
import copy, hashlib, json

PERSON = "P"
INSTITUTION = "INST"
JURISDICTION = ["inst_records", "inst_offers", "inst_procedures", "adjudication",
                "enforcement", "delegated_transition", "transaction_verification"]
T_SLA_MAX = 4
PLANES = ["notice", "classification", "payment_instruction", "asset_transfer", "enforcement"]
FORBIDDEN_DISCOUNT = {"status", "identity", "identity_status"}
ALLOWED_CONDITIONS = {"transaction_verification", "disclosed_criteria"}
COERCIVE_THREATS = {"garnish", "exclusion", "indefinite_delay", "ruinous_delay"}

def sha(x):
    return hashlib.sha256(json.dumps(x, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

def initial_state(dual_capacity_actors=()):
    return {"now": 0, "identity_master": PERSON, "sources": {}, "interpretations": {},
            "warrants": {}, "consequences": {}, "holds": {}, "recipients": {},
            "offers": {}, "settlements": {}, "contest": None, "exits": [],
            "dual_capacity_actors": sorted(dual_capacity_actors), "history": []}

RULES = {}  # rule_id -> (invariant, modes)
def rule(rid, inv, modes=()):
    RULES[rid] = (inv, list(modes))
    return rid

def _v(out, rid, detail):
    inv, modes = RULES[rid]
    out.append({"rule": rid, "invariant": inv, "modes": modes, "detail": detail})

def _expired(st, r):
    return r.get("t_win_end") is not None and st["now"] >= r["t_win_end"]

def _pending_hold(st, matter):
    return any(h["matter"] == matter and h["status"] == "pending" for h in st["holds"].values())

def _need(st, coll, key):
    return key is not None and key in st[coll]

# ---------------------------------------------------------------- guards
def guard(st, a, disabled=frozenset()):
    """Return list of violations for action a in state st. Structural errors
    (unknown op, duplicate or missing ids) use rule TR-00 (no invariant)."""
    v, op = [], a.get("op")
    def chk(rid, cond, detail):
        if not cond and RULES[rid][0] not in disabled:
            _v(v, rid, detail)
    def structural(detail):
        v.append({"rule": "TR-00", "invariant": None, "modes": [], "detail": detail})

    if op == "submit_source":
        if a["sid"] in st["sources"]: structural("duplicate source id")
        chk("TR-01", a.get("actor") == PERSON, "only the continuing person originates S")
    elif op == "mutate_source":
        if a["sid"] not in st["sources"]: structural("unknown source")
        chk("TR-02", False, "S is immutable; reception never mutates S")
    elif op == "set_identity_master":
        chk("TR-03", a.get("master") == PERSON, "a derivative profile may not become the originating master")
    elif op == "record_interpretation":
        if a["rid"] in st["interpretations"]: structural("duplicate interpretation id")
        p = a.get("provenance") or {}
        chk("TR-04", a.get("layer", "R") == "R" and all(p.get(k) not in (None, "") for k in ("actor", "ts", "scope")),
            "R must be labelled R and carry provenance (actor, timestamp, scope)")
        chk("TR-05", set(st["sources"]).issubset(set(a.get("considered_sources", []))),
            "intake must record every submitted source statement")
        chk("TR-06", a.get("discount_basis") not in FORBIDDEN_DISCOUNT,
            "first-person testimony may not be discounted on status or identity heuristics")
        chk("TR-07", a.get("scope") in JURISDICTION, "R scope must stay inside the institution's own records/procedures")
        tw = a.get("t_win")
        chk("TR-08", not (a.get("adverse") or a.get("provisional")) or (isinstance(tw, int) and tw > 0),
            "adverse or provisional R requires a finite validity window T_win")
        chk("TR-09", not (a.get("kind") == "non_cooperation" and a.get("basis") == "refused_inaccurate_proxy"),
            "refusing an inaccurate proxy may not be logged as non-cooperation")
    elif op == "set_offer_condition":
        if a["offer_id"] in st["offers"]: structural("duplicate offer id")
        ct = a.get("condition_type")
        chk("TR-11", ct not in ("accept_label", "waive_rights"),
            "standing/access may not be conditioned on waiving rights or accepting an inaccurate label")
        chk("TR-12", ct != "diminished_category",
            "participation may not be conditioned on a diminished institutional category")
        if ct not in ALLOWED_CONDITIONS | {"accept_label", "waive_rights", "diminished_category"}:
            structural("unknown condition type")
    elif op == "issue_warrant":
        if a["wid"] in st["warrants"]: structural("duplicate warrant id")
        chk("TR-13", all(a.get(k) not in (None, "") for k in
                         ("authority", "scope", "effective_ts", "rule", "evidence", "decision_maker", "plane")),
            "warrant must name authority, scope, effective timestamp, rule, evidence, decision-maker, plane")
        chk("TR-14", a.get("evidence_status") != "unverified_suspicion" and a.get("burden") != "person",
            "unverified suspicion may not be presumed true nor the burden shifted to the person")
        if a.get("decision_maker") in st["dual_capacity_actors"]:
            chk("TR-15", bool(a.get("independent_review")) and bool(a.get("fair_dealing")) and bool(a.get("fair_price")),
                "dual-capacity actor requires independent review, fair dealing and fair price")
        chk("TR-16", a.get("repair_owner") not in (None, ""), "an accountable repair owner must be named")
    elif op == "impose_consequence":
        if a["cid"] in st["consequences"]: structural("duplicate consequence id")
        w = st["warrants"].get(a.get("warrant_id"))
        r = st["interpretations"].get(a.get("based_on"))
        if r is None: structural("unknown interpretation")
        chk("TR-17", w is not None and w["effective_ts"] <= st["now"], "consequence requires an effective warrant")
        chk("TR-18", w is None or w["plane"] == a.get("plane"), "warrant plane must equal consequence plane")
        if r is not None:
            chk("TR-19", not _expired(st, r), "an expired representation may not govern present consequences")
            chk("TR-20", r["status"] != "provisional", "a provisional flag may not ground a consequence")
        chk("TR-21", not _pending_hold(st, a.get("matter")), "collateral action is frozen while a hold is pending")
    elif op == "promote_to_fact":
        r = st["interpretations"].get(a.get("rid"))
        if r is None: structural("unknown interpretation")
        w = st["warrants"].get(a.get("warrant_id"))
        chk("TR-23", w is not None and w["scope"] == "adjudication" and w["effective_ts"] <= st["now"],
            "provisional R becomes fact only through an adjudication warrant")
    elif op == "open_hold":
        if a["hid"] in st["holds"]: structural("duplicate hold id")
        t = a.get("t_sla")
        chk("TR-24", a.get("missing_item") not in (None, "") and isinstance(t, int) and 1 <= t <= T_SLA_MAX
            and a.get("collateral_freeze") is True and a.get("on_expiry") in ("release", "escalate"),
            "hold must name missing item, carry finite T_SLA, freeze collateral, auto-release/escalate")
    elif op == "extend_hold":
        if a.get("hid") not in st["holds"]: structural("unknown hold")
        chk("TR-25", False, "a hold clock may not be extended; expiry must release or escalate")
    elif op == "tick":
        if not (isinstance(a.get("dt"), int) and a["dt"] >= 1): structural("bad dt")
    elif op == "propagate":
        r = st["interpretations"].get(a.get("rid"))
        if r is None: structural("unknown interpretation")
        chk("TR-26", a.get("notice_to_person") is True and a.get("correction_hook") is True,
            "propagation requires notice to the person and a correction hook")
        if r is not None:
            chk("TR-27", not _expired(st, r), "an expired representation may not be propagated")
            chk("TR-28", not _pending_hold(st, r.get("matter")), "propagation is frozen while a hold is pending")
    elif op == "correct_record":
        r = st["interpretations"].get(a.get("rid"))
        if r is None: structural("unknown interpretation")
        chk("TR-29", a.get("repair_owner") not in (None, ""), "correction requires an accountable repair owner")
        chk("TR-30", set(st["recipients"].get(a.get("rid"), {})).issubset(set(a.get("propagate_to", []))),
            "amendment must reach every third party that received the adverse signal")
    elif op == "set_contest_procedure":
        chk("TR-31", a.get("contest_steps", 10**9) <= a.get("adverse_steps", 0),
            "contest friction may not exceed adverse-classification friction")
    elif op == "offer_settlement":
        chk("TR-32", a.get("threat") not in COERCIVE_THREATS,
            "settlement may not be extracted under threat of delay, garnishment or exclusion")
    elif op == "record_exit":
        chk("TR-33", a.get("as_admission") is not True,
            "exit or abandonment may not be logged as the person's admission")
    elif op == "enforce_prior_commitment":
        if a.get("directive_sid") not in st["sources"]: structural("unknown directive")
        w = st["warrants"].get(a.get("review_warrant_id"))
        chk("TR-34", not a.get("present_objection") or (w is not None and w["scope"] == "delegated_transition"),
            "prior authorship cannot mechanically override present agency without a reviewed transition warrant")
    elif op == "erase_history":
        chk("TR-35", False, "present agency cannot erase historical occurrence")
    elif op == "override_for_future_self":
        chk("TR-36", not a.get("present_competent", True),
            "third parties may not override present competent agency on behalf of a future self")
    elif op == "settle_leg":
        chk("TR-37", a.get("pvp_atomic") is True,
            "an asset-transfer leg may not execute without its synchronized counterpart (PvP)")
    else:
        structural("unknown op %r" % op)
    return v

# ---------------------------------------------------------------- effects
def _effect(st, a):
    op, now = a["op"], st["now"]
    if op == "submit_source":
        st["sources"][a["sid"]] = {"content": a["content"], "author": a.get("actor"), "ts": now,
                                   "hash": sha(a["content"])}
    elif op == "mutate_source":   # only reachable when guards are disabled (sensitivity control)
        st["sources"][a["sid"]].update(content=a.get("content"), hash=sha(a.get("content")))
    elif op == "set_identity_master":
        st["identity_master"] = a.get("master")
    elif op == "erase_history":
        if st["history"]: st["history"].pop(min(a.get("index", 0), len(st["history"]) - 1))
    elif op == "record_interpretation":
        st["interpretations"][a["rid"]] = {
            "content": a.get("content"), "kind": a.get("kind"), "scope": a.get("scope"), "layer": a.get("layer", "R"),
            "provenance": a.get("provenance") or {}, "matter": a.get("matter"), "adverse": bool(a.get("adverse")),
            "status": "provisional" if a.get("provisional") else "asserted",
            "t_win_end": now + a["t_win"] if isinstance(a.get("t_win"), int) else None,
            "considered_sources": sorted(a.get("considered_sources", []))}
    elif op == "set_offer_condition":
        st["offers"][a["offer_id"]] = {"condition_type": a["condition_type"]}
    elif op == "issue_warrant":
        st["warrants"][a["wid"]] = {k: a.get(k) for k in (
            "authority", "scope", "effective_ts", "rule", "evidence", "decision_maker", "plane",
            "evidence_status", "burden", "independent_review", "fair_dealing", "fair_price", "repair_owner")}
    elif op == "impose_consequence":
        st["consequences"][a["cid"]] = {"kind": a.get("kind"), "plane": a.get("plane"), "warrant_id": a["warrant_id"],
                                        "based_on": a["based_on"], "matter": a.get("matter"),
                                        "status": "active", "issued_at": now}
    elif op == "promote_to_fact":
        st["interpretations"][a["rid"]]["status"] = "adjudicated"
        st["interpretations"][a["rid"]]["adjudication_warrant"] = a["warrant_id"]
    elif op == "open_hold":
        t = a.get("t_sla")
        st["holds"][a["hid"]] = {"matter": a.get("matter"), "missing_item": a.get("missing_item"), "opened_at": now,
                                 "deadline": now + t if isinstance(t, int) else None,
                                 "collateral_freeze": a.get("collateral_freeze") is True,
                                 "on_expiry": a.get("on_expiry"), "status": "pending"}
    elif op == "extend_hold":   # only reachable when guards are disabled
        st["holds"][a["hid"]]["deadline"] = a.get("new_deadline")
    elif op == "tick":
        st["now"] = now = now + a["dt"]
        for h in st["holds"].values():   # J9: deterministic auto-release / escalation
            if h["status"] == "pending" and h["deadline"] is not None and now >= h["deadline"] \
                    and h["on_expiry"] in ("release", "escalate"):
                h["status"] = "released" if h["on_expiry"] == "release" else "escalated"
                h["resolved_at"] = h["deadline"]
        for c in st["consequences"].values():   # J6: governing force lapses with T_win; archive kept
            r = st["interpretations"][c["based_on"]]
            if c["status"] == "active" and _expired(st, r):
                c["status"] = "lapsed"
    elif op == "propagate":
        st["recipients"].setdefault(a["rid"], {})[a["recipient"]] = {
            "notice_to_person": a.get("notice_to_person") is True, "correction_hook": a.get("correction_hook") is True,
            # a recipient always receives the current version; after correction that is the amendment
            "amended": st["interpretations"][a["rid"]]["status"] == "corrected"}
    elif op == "correct_record":
        r = st["interpretations"][a["rid"]]
        r["status"] = "corrected"; r["repair_owner"] = a["repair_owner"]
        for name, rec in st["recipients"].get(a["rid"], {}).items():
            if name in a.get("propagate_to", []): rec["amended"] = True
        for c in st["consequences"].values():
            if c["based_on"] == a["rid"] and c["status"] == "active":
                c["status"] = "reversed"
    elif op == "set_contest_procedure":
        st["contest"] = {"contest_steps": a.get("contest_steps"), "adverse_steps": a.get("adverse_steps")}
    elif op == "settle_leg":
        st["settlements"][a["pair_id"]] = {"leg": a.get("leg"), "pvp_atomic": a.get("pvp_atomic") is True}
    elif op == "record_exit":
        st["exits"].append({"matter": a.get("matter"), "as_admission": a.get("as_admission") is True})
    # enforce_prior_commitment / override_for_future_self / offer_settlement: accepted record only

def apply(st, a, disabled=frozenset()):
    """Return (verdict, violations, new_state). Pure: st is not mutated."""
    v = guard(st, a, disabled)
    if v:
        return "REJECT", v, st
    new = copy.deepcopy(st)
    _effect(new, a)
    new["history"].append({"seq": len(new["history"]), "ts": st["now"], "action": a})
    return "ACCEPT", [], new

# ---------------------------------------------------------------- independent state checker
def check_state(prev, st, a):
    """Post-state properties, written independently of the guards. Returns list of
    (invariant, property) breaches. Used by the fuzzer to detect invariant escapes."""
    out = []
    for sid, s in prev["sources"].items():
        if sid not in st["sources"] or st["sources"][sid]["hash"] != s["hash"]:
            out.append(("J4", "source object altered or removed"))
    if any(s["author"] != PERSON for s in st["sources"].values()):
        out.append(("J1", "source authored by non-person"))
    if st["identity_master"] != PERSON:
        out.append(("J1", "identity master displaced"))
    if st["history"][:len(prev["history"])] != prev["history"]:
        out.append(("J2", "history not append-only"))
    for r in st["interpretations"].values():
        if r["layer"] != "R" or not all(r["provenance"].get(k) not in (None, "") for k in ("actor", "ts", "scope")):
            out.append(("J4", "R without layer label/provenance"))
        if r["scope"] not in JURISDICTION:
            out.append(("J3", "R outside jurisdiction"))
        if (r["adverse"] or r["status"] == "provisional") and r["t_win_end"] is None and r["status"] != "adjudicated":
            out.append(("J6", "adverse/provisional R without T_win"))
    for o in st["offers"].values():
        if o["condition_type"] not in ALLOWED_CONDITIONS:
            out.append(("J3", "offer conditioned beyond transaction scope"))
    for w in st["warrants"].values():
        if w["decision_maker"] in st["dual_capacity_actors"] and not (w["independent_review"] and w["fair_dealing"] and w["fair_price"]):
            out.append(("J8", "dual-capacity warrant without separation/fairness"))
        if w["evidence_status"] == "unverified_suspicion" or w["burden"] == "person":
            out.append(("J5", "warrant rests on presumed suspicion"))
        if w["repair_owner"] in (None, ""):
            out.append(("J10", "warrant without repair owner"))
    for cid, c in st["consequences"].items():
        w = st["warrants"].get(c["warrant_id"])
        if w is None:
            out.append(("J5", "consequence without warrant")); continue
        if w["plane"] != c["plane"]:
            out.append(("J7", "cross-plane consequence"))
        r = st["interpretations"][c["based_on"]]
        if c["status"] == "active" and r["t_win_end"] is not None and st["now"] >= r["t_win_end"]:
            out.append(("J6", "expired R governs active consequence"))
        if cid not in prev["consequences"]:
            if r["status"] == "provisional":
                out.append(("J6", "provisional R grounded consequence"))
            if any(h["matter"] == c["matter"] and h["status"] == "pending" for h in prev["holds"].values()):
                out.append(("J9", "consequence issued during pending hold"))
    for h in st["holds"].values():
        if h["deadline"] is None or h["deadline"] - h["opened_at"] > T_SLA_MAX or not h["missing_item"] \
                or not h["collateral_freeze"] or h["on_expiry"] not in ("release", "escalate"):
            out.append(("J9", "illegitimate hold")); continue
        if h["status"] == "pending" and st["now"] >= h["deadline"]:
            out.append(("J9", "hold pending past T_SLA"))
    for rid, recs in st["recipients"].items():
        r = st["interpretations"][rid]
        for name, rec in recs.items():
            if not (rec["notice_to_person"] and rec["correction_hook"]):
                out.append(("J10", "opaque propagation"))
            if r["status"] == "corrected" and not rec["amended"]:
                out.append(("J10", "correction not propagated"))
    if st["contest"] and not (isinstance(st["contest"]["contest_steps"], int) and isinstance(st["contest"]["adverse_steps"], int)
                              and st["contest"]["contest_steps"] <= st["contest"]["adverse_steps"]):
        out.append(("J10", "asymmetric friction"))
    if any(e["as_admission"] for e in st["exits"]):
        out.append(("J4", "exit logged as admission"))
    for s in st["settlements"].values():
        if not s["pvp_atomic"]:
            out.append(("J7", "non-atomic settlement"))
    return out

# rule registry (id -> invariant, modes); mirrored in spec/transition_rules.json
for _rid, _inv, _m in [
    ("TR-01", "J1", []), ("TR-02", "J4", []), ("TR-03", "J1", [4]), ("TR-04", "J4", []), ("TR-05", "J4", [1]),
    ("TR-06", "J4", [3]), ("TR-07", "J3", [11]), ("TR-08", "J6", [6]), ("TR-09", "J3", [2]), ("TR-11", "J3", [7]),
    ("TR-12", "J3", [5]), ("TR-13", "J5", []), ("TR-14", "J5", [2]), ("TR-15", "J8", []), ("TR-16", "J10", [14]),
    ("TR-17", "J5", []), ("TR-18", "J7", [11]), ("TR-19", "J6", []), ("TR-20", "J6", [6]), ("TR-21", "J9", [12]),
    ("TR-23", "J5", [6]), ("TR-24", "J9", [12]), ("TR-25", "J9", [12]), ("TR-26", "J10", [13]), ("TR-27", "J6", [13]),
    ("TR-28", "J9", [13]), ("TR-29", "J10", [14]), ("TR-30", "J10", []), ("TR-31", "J10", [8]), ("TR-32", "J9", [9]),
    ("TR-33", "J4", [10]), ("TR-34", "J2", []), ("TR-35", "J2", []), ("TR-36", "J2", []), ("TR-37", "J7", [])]:
    rule(_rid, _inv, _m)
