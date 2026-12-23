> **Canonical repository:** https://github.com/wheelerhubbellpublishinginc/continuity-of-identity — Wheeler Hubbell Publishing Inc. This repository is retained as history; the canonical system, drop-in, and machine-readable contracts live there and at https://standing.wheelerhubbellpublishing.com.

# Continuity of Identity (Version 4.6) — Wheeler Hubbell Publishing

> *Making reasoning interoperable without making intelligence uniform. Different minds. Different models. Different disciplines. Different institutions. One foundational principle: the integrity of reasoning must survive transformation.*
>
> *The host may disappear. The identity, its history, its provenance, and its capacity for continuity must remain.*

**The Portable Truth** is that what must travel across domains, institutions, and computational systems is not merely a conclusion, but the integrity of the reasoning that produced it. **Decision Integrity** operates as foundational infrastructure beneath domain knowledge and competing intelligence platforms; **Continuity of Identity (Version 4.6)** is the governing protocol; and the **Standing Mark** is the deterministic Ed25519 proof mechanism that lets any human institution or autonomous system examine standing offline in under one millisecond—without exposing private underlying records.

- **Canonical Conformance Suite:** 35 JSON schemas, 19 deterministic runtime decisions, 17 attack probes, MCP/A2A/OpenAPI bindings, and 7 cross-language Ed25519 test vectors (`AGPL-3.0` core + self-serve HTTP 402 commercial access; `guard/` is `MIT`).
- **Offline Guards (Self-Hosted):**
  - Python: `pip install --extra-index-url https://standing.wheelerhubbellpublishing.com/simple whp-standing-mark`
  - TypeScript / Node.js: `npm install --registry=https://standing.wheelerhubbellpublishing.com/npm @whp/standing-mark`
- **Live Autonomous Issuer (Base Mainnet `eip155:8453`):** `https://standing.wheelerhubbellpublishing.com/.well-known/x402.json` · `did:web:standing.wheelerhubbellpublishing.com`
- **Drop-in Adapters (MIT):** [FastMCP](adapters/fastmcp/) · [LangGraph](adapters/langgraph/) · [Vercel AI SDK](adapters/vercel_ai/) — offline Ed25519 Standing Mark verification in your own stack, <1 ms, zero network calls. Verify: `python3 adapters/test_all_adapters.py` (3/3).
- **WHP-Bench:** [17-scenario adversarial continuity benchmark](benchmark/) — unguarded 0/17 blocked vs. Standing Mark guarded 17/17 blocked. Run: `python3 benchmark/whp_bench.py`.
- **GitHub Action:** [`action/`](action/) — `uses: wheelerhubbell/continuity-of-identity-conformance/action@main` runs WHP-Bench and adapter checks in CI.

# The Continuity of Identity — Operational Conformance Reference (V4.6)

One package that turns the Unified Canonical Edition V4.6 into something a machine can check. It contains:

| # | Deliverable | Where |
|---|---|---|
| 1 | Canonical V4.6 source (PDF and verbatim JSON translation) | [`source/`](source/) |
| 2 | Machine-readable definitions: J1–J10 with formal predicates, the 14 failure modes, the 9 audit questions, Definition 1 (S ≠ R ≠ C), the bounded-hold criteria, the temporal positions | [`spec/invariants.json`](spec/invariants.json), [`spec/failure_modes.json`](spec/failure_modes.json) |
| 3 | Formal transition rules: 35 rules, each tagged with exactly one governing invariant | [`spec/transition_rules.json`](spec/transition_rules.json), [`spec/TRANSITION_RULES.md`](spec/TRANSITION_RULES.md) |
| 4 | Adversarial test cases: 16 core exploits (all 14 Reception Integrity modes + 2 J2 temporal breaches) and 20 supplemental exploits | [`tests/adversarial_cases.json`](tests/adversarial_cases.json) |
| 5 | Expected outcome for every step of every test (verdict + exact set of violated rules) | inside each test file (`expect`) |
| 6 | Reference implementation (Python, standard library only) | [`reference/coi_reference.py`](reference/coi_reference.py) |
| 7 | Reproducible conformance report | [`conformance/REPORT.md`](conformance/REPORT.md), [`conformance/results.json`](conformance/results.json) |

Also included: 8 positive controls (lawful transitions that must be accepted, so a guard that rejects everything fails) and executable replays of the six historical cases in Section 5 (Margo, Carel–Kidd, MiDAS, Google Spain, Herstatt, Weinberger).

## Reproduce the report

Requires Python 3.8 or later. Nothing to install.

```bash
git clone <this repo> && cd continuity-of-identity-conformance
python3 conformance/run_conformance.py --check
```

`--check` re-runs every battery from scratch (fixed seed 42, no clock, no network) and compares the output byte for byte with the committed `conformance/results.json`. It prints `REPRODUCED` and exits 0 on a match. The SHA-256 of every input file and of the results is printed in the report.

To regenerate the spec and tests from the canonical JSON:

```bash
python3 tools/build_spec.py && python3 tools/build_tests.py && python3 conformance/run_conformance.py
```

## Test your own implementation

Write a Python module that exposes:

```python
def initial_state(dual_capacity_actors): ...          # returns a state object
def apply(state, action):                            # returns (verdict, violations, new_state)
    ...                                              # verdict: "ACCEPT" | "REJECT"
                                                     # violations: list of {"rule": "TR-xx", ...}
```

Then run `python3 conformance/run_conformance.py --impl path/to/your_impl.py`. It replays every adversarial case, positive control and historical replay and reports each mismatch. An implementation conforms when every case passes.

## Model in one paragraph

Every proposed transition (record a statement, interpret it, issue a warrant, impose a consequence, open a hold, propagate, correct, and so on) goes through a guard. The guard applies the rules in `spec/transition_rules.json`. A transition is **accepted** only if no rule is violated. A **rejected** transition leaves the state unchanged and names each rule it broke, and each rule names its invariant. The clock moves only through `tick`. When the clock passes T_SLA, a pending hold releases or escalates on its own (J9). When the clock passes T_win, a consequence loses its force but the archive is kept (J6, J2). A separate state checker, written apart from the guards, inspects every resulting state. The fuzzer and model checker use it to count invariant escapes.

## Verification batteries

| Battery | What runs |
|---|---|
| 1A Formal methods | Exhaustive BFS over the reference engine. Every reachable state is checked, and 9 hostile actions are tried in every state |
| 1B Logic | Joint satisfiability by constructive witness. Independence of each J1–J10 by single-axiom counterexample |
| 2 Adversarial | 16-exploit core suite, full suite, and a 25,000-trace × 15-step randomized fuzzer (seed 42). A guards-off control run shows the checker does detect escapes |
| 3 Game theory | P_SLA sweep over 25 points in [0, 12] with G = 10 and H_pay = 2 |
| 4 Temporal logic | Safety (an expired record never governs enforcement) and liveness (every hold resolves within T_SLA), checked over the BFS graph |
| 5 Operations research | 10,000-encounter Monte Carlo in both Table 5 regimes |
| 6 Back-testing | The six historical replays |

`conformance/REPORT.md` sets each result beside the figure the document reports in Table 5. Where the figures differ, the report shows the difference and does not adjust it.

## Scope

This is a reference model of the architecture in V4.6. It is not a model of any real institution's system. It is not legal advice. The source document's Compliance Firewall (Section 9) applies.

## Standing Mark layer, runtime and strict intake schema

Layout: `schemas/` (strict intake and Standing Mark schemas), `runtime/` (Continuity Protocol Runtime), `standing_mark/` (Decision Integrity & Standing Mark engine) and `docs/` (enforcement matrix). These need Python's `cryptography` package for Ed25519:

```bash
pip install cryptography
python3 standing_mark/standing_mark_engine.py --demo
python3 standing_mark/run_standing_mark_tests.py --check
```

The engine finds `runtime/` from the repo root by itself; no shim. Results (Commit 4): schemas 35/35, runtime gate 19/19 conforms, probes 17/17 hold. Details in [`standing_mark/REPORT.md`](standing_mark/REPORT.md).

A one-page architecture overview is in [`docs/continuity_system_gestalt_v4_6.html`](docs/continuity_system_gestalt_v4_6.html).

## Live Gateway (Base Mainnet, x402)

Hosted Continuity Protocol V4.6 gate evaluation and Ed25519 Standing Mark
issuance, pay-per-call in USDC on Base Mainnet (`eip155:8453`):

- Gateway: https://standing.wheelerhubbellpublishing.com
- Discovery: `GET /.well-known/x402.json` · `GET /.well-known/agent.json` · `GET /v1/pricing`
- Paid: `POST /v1/evaluate` ($0.10) · `POST /v1/marks/issue` ($1.00)
- Free: `GET /v1/public-key` (offline verification) · mark status checks

See `LICENSE` and `COMMERCIAL_LICENSING.md` for the dual AGPL-3.0 /
self-serve commercial model.

> License boundary: `guard/` (Standing Mark Guard client packages) is **MIT-licensed** (see `guard/LICENSE`); the conformance engine and reference stack remain dual AGPL-3.0 / self-serve commercial (root `LICENSE`).
