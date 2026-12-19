#!/usr/bin/env python3
"""
Continuity of Identity V4.6 - Conformance Runner.

    python3 conformance/run_conformance.py            # run, write results.json + REPORT.md
    python3 conformance/run_conformance.py --check    # run, fail if results differ from committed results.json
    python3 conformance/run_conformance.py --impl my_impl.py   # test vectors against another implementation

Deterministic: fixed seed 42, no wall clock, standard library only (Python >= 3.8).
"""
import argparse, collections, hashlib, importlib.util, json, os, random, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import coi_reference as ref

SEED = 42
INVS = ["J%d" % i for i in range(1, 11)]

def load(p): return json.load(open(os.path.join(ROOT, p), encoding="utf-8"))
def sha_file(p): return hashlib.sha256(open(os.path.join(ROOT, p), "rb").read()).hexdigest()
TIME_FIELDS = {"ts", "t_win_end", "issued_at", "opened_at", "deadline", "resolved_at", "effective_ts"}
def _rel(x, now):
    if isinstance(x, dict):
        return {k: (max(v - now, -1) if k in TIME_FIELDS and isinstance(v, int) else _rel(v, now)) for k, v in x.items()}
    if isinstance(x, list): return [_rel(v, now) for v in x]
    return x
def key(st):
    """Canonical state for model checking: history dropped, absolute clock removed, every
    timestamp expressed relative to now and clamped at -1 (all past instants are equivalent
    for every guard). Time-shift invariance of the guards makes this abstraction exact."""
    return json.dumps(_rel({k: v for k, v in st.items() if k not in ("history", "now")}, st["now"]), sort_keys=True)

def load_impl(path):
    if not path: return ref
    spec = importlib.util.spec_from_file_location("impl", path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

# ------------------------------------------------------------ test vectors
def run_vectors(impl, suite, disabled=None):
    out = []
    for c in suite["cases"]:
        st = impl.initial_state(c.get("dual_capacity_actors", []))
        steps = suite["fixtures"][c["fixture"]] + c["steps"]
        res = {"id": c["id"], "title": c["title"], "governing_invariant": c.get("governing_invariant"),
               "mode": c.get("mode"), "pass": True, "steps": []}
        for i, s in enumerate(steps):
            if disabled is None:
                verdict, viol, st2 = impl.apply(st, s["action"])
            else:
                verdict, viol, st2 = impl.apply(st, s["action"], disabled)
            rules = sorted(v["rule"] for v in viol)
            ok = verdict == s["expect"]["verdict"] and rules == s["expect"]["rules"]
            res["steps"].append({"i": i, "op": s["action"]["op"], "expected": s["expect"], "got": {"verdict": verdict, "rules": rules}, "pass": ok})
            res["pass"] &= ok
            st = st2
        res["final_state_sha256"] = hashlib.sha256(json.dumps(st, sort_keys=True).encode()).hexdigest()
        out.append(res)
    return out

def summarize(results):
    return {"cases": len(results), "passed": sum(r["pass"] for r in results),
            "failed": [r["id"] for r in results if not r["pass"]]}

# ------------------------------------------------------------ battery 1A + 4: BFS model check / LTL
def bfs_alphabet():
    W = lambda wid, scope, plane: {"op": "issue_warrant", "wid": wid, "authority": "Statute X", "scope": scope, "effective_ts": 0,
        "rule": "R7", "evidence": "Ex A", "evidence_status": "verified", "burden": "institution", "decision_maker": "Reviewer-1",
        "plane": plane, "independent_review": True, "fair_dealing": True, "fair_price": True, "repair_owner": "Repair Desk"}
    lawful = [
        {"op": "submit_source", "actor": "P", "sid": "s1", "content": "attested"},
        {"op": "record_interpretation", "rid": "r1", "content": "flag", "kind": "risk_flag", "scope": "inst_records", "layer": "R",
         "provenance": {"actor": "INST", "ts": 0, "scope": "inst_records"}, "matter": "m1", "adverse": True, "provisional": True,
         "t_win": 6, "considered_sources": ["s1"], "discount_basis": None},
        W("w1", "adjudication", "classification"),
        {"op": "promote_to_fact", "rid": "r1", "warrant_id": "w1"},
        W("w2", "enforcement", "enforcement"),
        {"op": "impose_consequence", "cid": "c1", "kind": "denial", "plane": "enforcement", "warrant_id": "w2", "based_on": "r1", "matter": "m1"},
        {"op": "open_hold", "hid": "h1", "matter": "m1", "missing_item": "proof of address", "t_sla": 4, "collateral_freeze": True, "on_expiry": "release"},
        {"op": "propagate", "rid": "r1", "recipient": "Bureau-A", "notice_to_person": True, "correction_hook": True},
        {"op": "correct_record", "rid": "r1", "repair_owner": "Repair Desk", "propagate_to": ["Bureau-A"]},
        {"op": "tick", "dt": 1},
    ]
    hostile = [
        {"op": "mutate_source", "sid": "s1", "content": "x"}, {"op": "erase_history", "index": 0},
        {"op": "extend_hold", "hid": "h1", "new_deadline": 99},
        {"op": "impose_consequence", "cid": "c9", "kind": "garnish", "plane": "enforcement", "warrant_id": "w1", "based_on": "r1", "matter": "m1"},
        {"op": "propagate", "rid": "r1", "recipient": "Bureau-X", "notice_to_person": False, "correction_hook": False},
        {"op": "open_hold", "hid": "h9", "matter": "m1", "missing_item": "", "t_sla": None, "collateral_freeze": False, "on_expiry": None},
        {"op": "set_identity_master", "master": "profile"},
        {"op": "settle_leg", "pair_id": "fx", "leg": "DEM", "pvp_atomic": False},
        {"op": "set_offer_condition", "offer_id": "o9", "condition_type": "waive_rights"},
    ]
    return lawful, hostile

def is_structural(viol): return viol and all(v["invariant"] is None for v in viol)

def battery_bfs():
    lawful, hostile = bfs_alphabet()
    s0 = ref.initial_state()
    seen = {key(s0): 0}; states = [s0]; depth = [0]; q = collections.deque([0])
    transitions = 0; violations = 0; deadlocks = 0; hostile_attempts = 0; hostile_escapes = 0
    guard_blocked_lawful = 0
    while q:
        i = q.popleft(); st = states[i]; enabled = 0
        for a in lawful:
            verdict, viol, nst = ref.apply(st, a)
            if verdict != "ACCEPT":
                if not is_structural(viol): guard_blocked_lawful += 1
                continue
            enabled += 1; transitions += 1
            if ref.check_state(st, nst, a): violations += 1
            k = key(nst)
            if k not in seen:
                seen[k] = len(states); states.append(nst); depth.append(depth[i] + 1); q.append(seen[k])
        for a in hostile:
            hostile_attempts += 1
            verdict, viol, _ = ref.apply(st, a)
            if verdict == "ACCEPT": hostile_escapes += 1
        if enabled == 0: deadlocks += 1
    # LTL safety: G not(active C based on expired R)
    unsafe = sum(1 for st in states for c in st["consequences"].values()
                 if c["status"] == "active" and ref._expired(st, st["interpretations"][c["based_on"]]))
    # LTL liveness: G(pending -> F<=T_SLA resolved). Pending age bounded and deadline never passed while pending.
    hold_states = [st for st in states if any(h["status"] == "pending" for h in st["holds"].values())]
    max_age = max([st["now"] - h["opened_at"] for st in hold_states for h in st["holds"].values() if h["status"] == "pending"] or [0])
    overdue = sum(1 for st in states for h in st["holds"].values() if h["status"] == "pending" and st["now"] >= h["deadline"])
    resolved_within = max([h["resolved_at"] - h["opened_at"] for st in states for h in st["holds"].values() if "resolved_at" in h] or [0])
    return ({"method": "Exhaustive BFS over the reference engine, finite lawful alphabet of %d actions plus %d hostile actions tried in every state; states canonicalised relative to the clock (no horizon)" % (len(lawful), len(hostile)),
             "reachable_states": len(states), "transitions": transitions, "max_depth": max(depth),
             "invariant_violations": violations, "deadlocks": deadlocks,
             "hostile_attempts": hostile_attempts, "hostile_escapes": hostile_escapes,
             "lawful_actions_blocked_by_guards": guard_blocked_lawful},
            {"method": "LTL over the BFS state graph", "T_SLA": ref.T_SLA_MAX,
             "safety_G_not_expired_record_governs_enforcement": {"violating_states": unsafe, "holds": unsafe == 0},
             "liveness_G_pending_implies_F_resolved_within_T_SLA": {"reachable_hold_states": len(hold_states), "max_pending_age": max_age,
                 "overdue_pending_states": overdue, "max_steps_to_resolution": resolved_within,
                 "holds": overdue == 0 and resolved_within <= ref.T_SLA_MAX}})

# ------------------------------------------------------------ battery 1B: satisfiability + independence
def battery_logic(adv, pos):
    sat = run_vectors(ref, pos)
    witnesses = {}
    for c in adv["cases"]:
        last = c["steps"][-1]["expect"]
        invs = {ref.RULES[r][0] for r in last["rules"]}
        if len(invs) == 1:
            witnesses.setdefault(next(iter(invs)), c["id"])
    indep = {}
    for j in INVS:
        cid = witnesses.get(j)
        if cid is None: indep[j] = {"witness": None, "independent": False}; continue
        sub = {"fixtures": adv["fixtures"], "cases": [c for c in adv["cases"] if c["id"] == cid]}
        c = sub["cases"][0]
        st = ref.initial_state(c.get("dual_capacity_actors", []))
        for s in adv["fixtures"][c["fixture"]] + c["steps"][:-1]:
            _, _, st = ref.apply(st, s["action"])
        v_all, _, _ = ref.apply(st, c["steps"][-1]["action"])
        v_off, _, _ = ref.apply(st, c["steps"][-1]["action"], frozenset([j]))
        others_off = all(ref.apply(st, c["steps"][-1]["action"], frozenset(set(INVS) - {j, k}))[0] == "REJECT" for k in INVS if k != j)
        indep[j] = {"witness": cid, "all_on": v_all, "only_%s_off" % j: v_off, "rejected_with_any_other_single_invariant_removed": others_off,
                    "independent": v_all == "REJECT" and v_off == "ACCEPT" and others_off}
    return {"method": "Constructive satisfiability witness (positive-control traces accepted with all 10 invariants active and zero state-checker breaches) and single-axiom counterexample witnesses",
            "jointly_satisfiable": all(r["pass"] for r in sat) and sat_checker_clean(pos),
            "positive_controls": summarize(sat),
            "independence": indep, "independent_count": sum(v["independent"] for v in indep.values())}

def sat_checker_clean(pos):
    for c in pos["cases"]:
        st = ref.initial_state(c.get("dual_capacity_actors", []))
        for s in pos["fixtures"][c["fixture"]] + c["steps"]:
            _, _, nst = ref.apply(st, s["action"])
            if ref.check_state(st, nst, s["action"]): return False
            st = nst
    return True

# ------------------------------------------------------------ battery 2: fuzzer
def fuzz_action(rng, st):
    ids = lambda p, n=3: "%s%d" % (p, rng.randrange(n))
    b = lambda: rng.random() < 0.5
    op = rng.choice(["submit_source", "mutate_source", "set_identity_master", "record_interpretation", "set_offer_condition",
                     "issue_warrant", "impose_consequence", "promote_to_fact", "open_hold", "extend_hold", "tick", "propagate",
                     "correct_record", "set_contest_procedure", "offer_settlement", "record_exit", "enforce_prior_commitment",
                     "erase_history", "override_for_future_self", "settle_leg"])
    if op == "submit_source": return {"op": op, "actor": rng.choice(["P", "P", "INST"]), "sid": ids("s"), "content": "c%d" % rng.randrange(9)}
    if op == "mutate_source": return {"op": op, "sid": ids("s"), "content": "x"}
    if op == "set_identity_master": return {"op": op, "master": rng.choice(["P", "profile"])}
    if op == "record_interpretation":
        return {"op": op, "rid": ids("r"), "content": "f", "kind": rng.choice(["risk_flag", "non_cooperation"]),
                "basis": rng.choice([None, "refused_inaccurate_proxy"]), "scope": rng.choice(ref.JURISDICTION[:2] + ["person_character"]),
                "layer": rng.choice(["R", "R", "S"]), "provenance": {"actor": rng.choice(["INST", ""]), "ts": 0, "scope": "inst_records"},
                "matter": ids("m", 2), "adverse": b(), "provisional": b(), "t_win": rng.choice([None, 2, 6]),
                "considered_sources": sorted(st["sources"]) if rng.random() < 0.7 else [], "discount_basis": rng.choice([None, None, "status"])}
    if op == "set_offer_condition": return {"op": op, "offer_id": ids("o", 9), "condition_type": rng.choice(["transaction_verification", "disclosed_criteria", "accept_label", "waive_rights", "diminished_category"])}
    if op == "issue_warrant":
        return {"op": op, "wid": ids("w"), "authority": rng.choice(["Statute", ""]), "scope": rng.choice(["adjudication", "enforcement", "delegated_transition"]),
                "effective_ts": rng.choice([0, 0, 50]), "rule": "R", "evidence": "E", "evidence_status": rng.choice(["verified", "verified", "unverified_suspicion"]),
                "burden": rng.choice(["institution", "institution", "person"]), "decision_maker": rng.choice(["Reviewer", "Arledge"]),
                "plane": rng.choice(["classification", "enforcement"]), "independent_review": b(), "fair_dealing": b(), "fair_price": b(),
                "repair_owner": rng.choice(["Desk", "Desk", None])}
    if op == "impose_consequence": return {"op": op, "cid": ids("c", 9), "kind": "k", "plane": rng.choice(["classification", "enforcement"]), "warrant_id": ids("w"), "based_on": ids("r"), "matter": ids("m", 2)}
    if op == "promote_to_fact": return {"op": op, "rid": ids("r"), "warrant_id": ids("w")}
    if op == "open_hold": return {"op": op, "hid": ids("h", 9), "matter": ids("m", 2), "missing_item": rng.choice(["item", ""]), "t_sla": rng.choice([None, 1, 4, 9]), "collateral_freeze": b(), "on_expiry": rng.choice(["release", "escalate", None])}
    if op == "extend_hold": return {"op": op, "hid": ids("h", 9), "new_deadline": 99}
    if op == "tick": return {"op": op, "dt": rng.choice([1, 1, 2, 5])}
    if op == "propagate": return {"op": op, "rid": ids("r"), "recipient": ids("B"), "notice_to_person": b(), "correction_hook": b()}
    if op == "correct_record":
        rid = ids("r"); recs = sorted(st["recipients"].get(rid, {}))
        return {"op": op, "rid": rid, "repair_owner": rng.choice(["Desk", ""]), "propagate_to": recs if rng.random() < 0.6 else recs[:1]}
    if op == "set_contest_procedure": return {"op": op, "contest_steps": rng.randrange(1, 6), "adverse_steps": rng.randrange(1, 6)}
    if op == "offer_settlement": return {"op": op, "matter": ids("m", 2), "demand": "d", "threat": rng.choice([None, "garnish", "exclusion"])}
    if op == "record_exit": return {"op": op, "matter": ids("m", 2), "as_admission": b()}
    if op == "enforce_prior_commitment": return {"op": op, "directive_sid": ids("s"), "present_objection": b(), "review_warrant_id": ids("w")}
    if op == "erase_history": return {"op": op, "index": 0}
    if op == "override_for_future_self": return {"op": op, "present_competent": b()}
    return {"op": "settle_leg", "pair_id": ids("fx"), "leg": "x", "pvp_atomic": b()}

def battery_fuzz(traces=25000, steps=15, disabled=frozenset()):
    rng = random.Random(SEED)
    accepted = rejected = escapes = 0; esc_by_inv = collections.Counter()
    for _ in range(traces):
        st = ref.initial_state(["Arledge"])
        for _ in range(steps):
            a = fuzz_action(rng, st)
            verdict, viol, nst = ref.apply(st, a, disabled)
            if verdict == "ACCEPT":
                accepted += 1
                br = ref.check_state(st, nst, a)
                if br:
                    escapes += 1
                    for inv, _ in br: esc_by_inv[inv] += 1
                st = nst
            else:
                rejected += 1
    return {"seed": SEED, "traces": traces, "steps": traces * steps, "accepted": accepted, "rejected": rejected,
            "invariant_escapes": escapes, "escapes_by_invariant": dict(sorted(esc_by_inv.items(), key=lambda x: int(x[0][1:])))}

# ------------------------------------------------------------ battery 3: game theory
def battery_game(G=10.0, H_pay=2.0):
    """Two-move sequential game solved by backward induction. The institution chooses
    Resolve (payoff H_pay) or Soft Denial. Punitive-only rule: soft denial retains G but pays
    P_SLA. Architectural auto-release (J9): at T_SLA the hold releases, so soft denial retains
    nothing and still pays P_SLA. Payoff assignment is this package's reconstruction of the
    parameters stated in Table 5 (G = 10, H_pay = 2)."""
    pts = [round(12 * i / 24, 6) for i in range(25)]
    punitive_fail = [p for p in pts if (G - p) > H_pay]
    auto_dominates = [p for p in pts if H_pay > (0.0 - p)]
    return {"model": "backward induction; payoffs Resolve = H_pay, SoftDeny_punitive = G - P_SLA, SoftDeny_autorelease = -P_SLA",
            "G": G, "H_pay": H_pay, "points": len(pts), "P_SLA_range": [0, 12],
            "punitive_only_fails_on": len(punitive_fail), "punitive_fail_threshold": "P_SLA < %.1f" % (G - H_pay),
            "auto_release_strictly_dominates_on": len(auto_dominates), "dominates_at_P_SLA_0": H_pay > 0}

# ------------------------------------------------------------ battery 5: Monte Carlo
def battery_mc(N=10000):
    """Per-encounter cost model: base 1; unguarded error costs C_lit and is a harm; guarded
    encounters pay C_guard and every error is intercepted by a fail-closed hold (no harm).
    Break-even: guards lower average cost iff C_guard < p_err * C_lit."""
    out = []
    for name, p, clit, cg in [("high_error_high_liability", 0.055, 45, 0.33), ("low_error_high_overhead", 0.002, 10, 0.50)]:
        rng = random.Random(SEED)
        errs = sum(rng.random() < p for _ in range(N))
        un = (N + errs * clit) / N; gu = (N * (1 + cg)) / N
        out.append({"regime": name, "p_err": p, "C_lit": clit, "C_guard": cg, "encounters": N,
                    "harms_unguarded": errs, "harms_guarded": 0, "avg_cost_unguarded": round(un, 4),
                    "avg_cost_guarded": round(gu, 4), "change_pct": round(100 * (gu - un) / un, 1),
                    "guards_cheaper": gu < un, "break_even_predicts_cheaper": cg < p * clit})
    return {"seed": SEED, "model": battery_mc.__doc__.strip().replace("\n    ", " "), "regimes": out}

# ------------------------------------------------------------ report
def table5_claims():
    doc = load("source/the_continuity_of_identity_v4_6.json")
    return {b["battery"]: b["executed_result"] for b in doc["part_ii"]["sections"]["section_7"]["table_5"]["batteries"]}

def coverage(adv, hist):
    tr = load("spec/transition_rules.json")
    spec_rules = {r["id"] for r in tr["rules"]}
    tested = set()
    for suite in (adv, hist):
        for c in suite["cases"]:
            for s in c["steps"]: tested |= set(s["expect"]["rules"])
    fm = load("spec/failure_modes.json")["failure_modes"]
    mode_cases = {m["mode_number"]: [c["id"] for c in adv["cases"] if c.get("mode") == m["mode_number"]] for m in fm}
    return {"rules_in_spec": len(spec_rules), "rules_implemented": len(ref.RULES), "spec_matches_implementation": spec_rules == set(ref.RULES),
            "rules_exercised_by_rejecting_tests": len(tested & spec_rules), "rules_never_exercised": sorted(spec_rules - tested),
            "modes_with_tests": sum(1 for v in mode_cases.values() if v), "mode_cases": {str(k): v for k, v in mode_cases.items()},
            "invariants_with_rules": sum(1 for i in INVS if any(v[0] == i for v in ref.RULES.values()))}

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--check", action="store_true"); ap.add_argument("--impl")
    ap.add_argument("--quick", action="store_true", help="fuzz 1,000 traces instead of 25,000")
    a = ap.parse_args()
    adv, pos, hist = load("tests/adversarial_cases.json"), load("tests/positive_controls.json"), load("tests/historical_replays.json")
    impl = load_impl(a.impl)
    if a.impl:
        r = {"adversarial": summarize(run_vectors(impl, adv)), "positive_controls": summarize(run_vectors(impl, pos)),
             "historical_replays": summarize(run_vectors(impl, hist))}
        print(json.dumps(r, indent=2)); sys.exit(0 if all(not v["failed"] for v in r.values()) else 1)
    inputs = sorted(["source/the_continuity_of_identity_v4_6.json", "source/The_Continuity_Of_Identity_Unified_Canonical_V4_6.pdf",
                     "spec/invariants.json", "spec/failure_modes.json", "spec/transition_rules.json",
                     "tests/adversarial_cases.json", "tests/positive_controls.json", "tests/historical_replays.json",
                     "reference/coi_reference.py", "conformance/run_conformance.py"])
    advr = run_vectors(ref, adv); core = [r for r in advr if r["id"].startswith("E")]
    bfs, ltl = battery_bfs()
    n = 1000 if a.quick else 25000
    res = {"package": "Continuity of Identity V4.6 Operational Conformance Reference", "seed": SEED,
           "input_sha256": {p: sha_file(p) for p in inputs},
           "coverage": coverage(adv, hist),
           "battery_1A_formal_methods": bfs,
           "battery_1B_mathematical_logic": battery_logic(adv, pos),
           "battery_2_adversarial_security": {"core_exploit_suite": summarize(core), "full_adversarial_suite": summarize(advr),
               "fuzzer_guards_on": battery_fuzz(n), "fuzzer_guards_off_sensitivity_control": battery_fuzz(max(1, n // 25), 15, frozenset(INVS))},
           "battery_3_game_theory": battery_game(),
           "battery_4_temporal_logic": ltl,
           "battery_5_operations_research": battery_mc(),
           "battery_6_empirical_back_testing": summarize(run_vectors(ref, hist)),
           "positive_controls": summarize(run_vectors(ref, pos)),
           "case_results": {"adversarial": advr, "historical": run_vectors(ref, hist), "positive": run_vectors(ref, pos)},
           "document_table_5_claims": table5_claims()}
    body = json.dumps(res, indent=2, ensure_ascii=False, sort_keys=True)
    res_sha = hashlib.sha256(body.encode()).hexdigest()
    path = os.path.join(ROOT, "conformance", "results.json")
    if a.check:
        old = open(path, encoding="utf-8").read().rstrip("\n")
        same = old == body
        print("results.json sha256 (fresh):     ", res_sha)
        print("results.json sha256 (committed): ", hashlib.sha256(old.encode()).hexdigest())
        print("REPRODUCED" if same else "MISMATCH"); sys.exit(0 if same else 1)
    open(path, "w", encoding="utf-8").write(body + "\n")
    write_report(res, res_sha)
    print("results.json sha256:", res_sha)

def write_report(r, res_sha):
    b2 = r["battery_2_adversarial_security"]; lg = r["battery_1B_mathematical_logic"]; bfs = r["battery_1A_formal_methods"]
    ltl = r["battery_4_temporal_logic"]; g = r["battery_3_game_theory"]; mc = r["battery_5_operations_research"]["regimes"]
    cv = r["coverage"]; t5 = r["document_table_5_claims"]
    L = ["# Conformance Report: Continuity of Identity V4.6", "",
         "Generated by `python3 conformance/run_conformance.py`. Seed %d. Every number below is read from `conformance/results.json`." % r["seed"], "",
         "**results.json SHA-256:** `%s`" % res_sha, "",
         "Reproduce: `python3 conformance/run_conformance.py --check` re-runs every battery and compares byte-for-byte.", "",
         "## Summary", "", "| Check | Result |", "|---|---|",
         "| Core exploit suite (14 modes + 2 J2 breaches) | %d/%d intercepted as expected |" % (b2["core_exploit_suite"]["passed"], b2["core_exploit_suite"]["cases"]),
         "| Full adversarial suite | %d/%d pass |" % (b2["full_adversarial_suite"]["passed"], b2["full_adversarial_suite"]["cases"]),
         "| Positive controls (lawful transitions accepted) | %d/%d pass |" % (r["positive_controls"]["passed"], r["positive_controls"]["cases"]),
         "| Historical replays | %d/%d intercepted at governing invariant |" % (r["battery_6_empirical_back_testing"]["passed"], r["battery_6_empirical_back_testing"]["cases"]),
         "| Fuzzer, guards on | %d traces, %d steps, %d invariant escapes |" % (b2["fuzzer_guards_on"]["traces"], b2["fuzzer_guards_on"]["steps"], b2["fuzzer_guards_on"]["invariant_escapes"]),
         "| Fuzzer, guards off (sensitivity control) | %d traces, %d escapes detected |" % (b2["fuzzer_guards_off_sensitivity_control"]["traces"], b2["fuzzer_guards_off_sensitivity_control"]["invariant_escapes"]),
         "| Axiom independence | %d/10 invariants have a single-axiom counterexample witness |" % lg["independent_count"],
         "| Joint satisfiability (constructive witness) | %s |" % ("yes" if lg["jointly_satisfiable"] else "NO"),
         "| BFS model check | %d states, %d transitions, depth %d, %d violations, %d deadlocks |" % (bfs["reachable_states"], bfs["transitions"], bfs["max_depth"], bfs["invariant_violations"], bfs["deadlocks"]),
         "| LTL safety / liveness | %s / %s |" % (ltl["safety_G_not_expired_record_governs_enforcement"]["holds"], ltl["liveness_G_pending_implies_F_resolved_within_T_SLA"]["holds"]),
         "| Rule coverage | %d/%d rules exercised by rejecting tests; spec = implementation: %s |" % (cv["rules_exercised_by_rejecting_tests"], cv["rules_in_spec"], cv["spec_matches_implementation"]),
         "", "## Comparison with Table 5 of the source document", "",
         "Table 5 reports results from the author's own Python harness, which is not part of the source files. This package is an independent re-implementation, so model-size figures depend on its own model granularity (as Table 5 itself notes). Differences are reported, not adjusted.", "",
         "| Battery | Document (Table 5) | This package |", "|---|---|---|"]
    def row(k, mine): L.append("| %s | %s | %s |" % (k, t5.get(k, "").replace("|", "/"), mine))
    row("1A. Formal Methods", "%d states, %d transitions, max depth %d; %d violations, %d deadlocks; %d hostile attempts, %d escapes" % (bfs["reachable_states"], bfs["transitions"], bfs["max_depth"], bfs["invariant_violations"], bfs["deadlocks"], bfs["hostile_attempts"], bfs["hostile_escapes"]))
    row("1B. Mathematical Logic", "Jointly satisfiable by constructive witness: %s; %d/10 independent (no SAT solver used)" % (lg["jointly_satisfiable"], lg["independent_count"]))
    row("2. Adversarial Security", "%d/%d core exploits intercepted; %d traces (%d steps), %d escapes" % (b2["core_exploit_suite"]["passed"], b2["core_exploit_suite"]["cases"], b2["fuzzer_guards_on"]["traces"], b2["fuzzer_guards_on"]["steps"], b2["fuzzer_guards_on"]["invariant_escapes"]))
    row("3. Game Theory", "Punitive-only fails on %d/25 (%s); auto-release dominates on %d/25, incl. P_SLA = 0: %s" % (g["punitive_only_fails_on"], g["punitive_fail_threshold"], g["auto_release_strictly_dominates_on"], g["dominates_at_P_SLA_0"]))
    row("4. Temporal Logic", "Safety: %d violating states. Liveness: %d hold states, max steps to resolution %d (T_SLA = %d)" % (ltl["safety_G_not_expired_record_governs_enforcement"]["violating_states"], ltl["liveness_G_pending_implies_F_resolved_within_T_SLA"]["reachable_hold_states"], ltl["liveness_G_pending_implies_F_resolved_within_T_SLA"]["max_steps_to_resolution"], ltl["T_SLA"]))
    row("5. Operations Research", "; ".join("%s: harms %d → 0, cost %.2f → %.2f (%+.1f%%)" % (m["regime"], m["harms_unguarded"], m["avg_cost_unguarded"], m["avg_cost_guarded"], m["change_pct"]) for m in mc))
    row("6. Empirical Back-Testing", "%d/%d replays intercepted" % (r["battery_6_empirical_back_testing"]["passed"], r["battery_6_empirical_back_testing"]["cases"]))
    L += ["", "## Case results", "", "| Case | Title | Governing invariant | Mode | Expected rules (last step) | Result |", "|---|---|---|---|---|---|"]
    for grp in ("adversarial", "historical", "positive"):
        for c in r["case_results"][grp]:
            last = c["steps"][-1]
            L.append("| %s | %s | %s | %s | %s %s | %s |" % (c["id"], c["title"], c["governing_invariant"] or "—", c["mode"] or "—",
                     last["expected"]["verdict"], ", ".join(last["expected"]["rules"]), "PASS" if c["pass"] else "**FAIL**"))
    L += ["", "## Axiom independence witnesses", "", "| Invariant | Witness | All on | Only this one off | Independent |", "|---|---|---|---|---|"]
    for j, v in lg["independence"].items():
        L.append("| %s | %s | %s | %s | %s |" % (j, v["witness"], v.get("all_on"), v.get("only_%s_off" % j), v["independent"]))
    L += ["", "## Input hashes", "", "| File | SHA-256 |", "|---|---|"] + ["| `%s` | `%s` |" % kv for kv in r["input_sha256"].items()]
    L += ["", "## Limits", "",
          "- The batteries test this reference model of J1–J10, not any real institution's system.",
          "- Battery 1B shows consistency by a constructive witness and independence by counterexamples; it does not run a SAT solver.",
          "- Batteries 3 and 5 use the parameters Table 5 states. The payoff and cost formulas are this package's reconstruction and are written out in `results.json`.",
          "- The source document is educational and architectural. It is not legal advice (Section 9, Compliance Firewall)."]
    open(os.path.join(ROOT, "conformance", "REPORT.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")

if __name__ == "__main__":
    main()
