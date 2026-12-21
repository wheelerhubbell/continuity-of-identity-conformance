#!/usr/bin/env python3
"""Blind-Reader Round-Trip Invariant Gate (zero-dependency).

Modes:
  questions      Emit the blind-reader question set from ontology_invariants.json.
                 Give document D and these questions — and nothing else — to an
                 independent reader (model or human) that has not seen the treatise.
  answers        Score an independent reader's answers JSON against the truth
                 table. PASS only at 100%; wrong or unknown = FAIL.
                 Enforces reader_id != author_id when both are supplied.
  deterministic  Fallback entailment-pattern scan of D. This is NOT a blind
                 reader and never claims to be: it catches known affirmative
                 distortions and reports unresolved invariants as AMBIGUOUS.

Answer file format:
  {"reader_id": "...", "author_id": "...",
   "answers": {"<entailment_id>": true|false|"unknown", ...}}
"""
import argparse, json, re, sys
from pathlib import Path


def load_invariants(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    ents = data["falsifying_entailments"]
    ids = [e["id"] for e in ents]
    assert len(ids) == len(set(ids)), "duplicate entailment ids"
    return data


def question_set(inv):
    return [{"id": e["id"], "question": e["blind_reader_question"],
             "answer_format": "true | false | unknown"}
            for e in inv["falsifying_entailments"]]


def score_answers(inv, payload):
    reader = payload.get("reader_id")
    author = payload.get("author_id")
    answers = payload.get("answers", {})
    rows, wrong = [], []
    independence = "not-established"
    if reader and author:
        independence = "ok" if reader != author else "VIOLATED"
    for e in inv["falsifying_entailments"]:
        got = answers.get(e["id"], "unknown")
        if isinstance(got, str):
            got_norm = got.strip().lower()
            got_val = {"true": True, "false": False}.get(got_norm, "unknown")
        else:
            got_val = got
        ok = got_val is e["canonical_value"]
        rows.append({"id": e["id"], "canonical": e["canonical_value"],
                     "reader_answer": got_val, "correct": ok})
        if not ok:
            wrong.append(e["id"])
    passed = not wrong and independence != "VIOLATED"
    return {"mode": "answers", "result": "PASS" if passed else "FAIL",
            "independence": independence,
            "score": f"{len(rows)-len(wrong)}/{len(rows)}",
            "wrong_or_unknown": wrong, "rows": rows}


def deterministic_scan(inv, text):
    """Pattern fallback. Affirm-only => distortion present. Deny => consistent.
    Neither or both => AMBIGUOUS (document alone does not settle it)."""
    low = re.sub(r"\s+", " ", text.lower())
    rows, fails, ambiguous = [], [], []
    for e in inv["falsifying_entailments"]:
        pats = e.get("deterministic_patterns", {})
        affirm = []
        for p in pats.get("affirm", []):
            for m in re.finditer(p, low):
                window = low[max(0, m.start() - 40):m.start()]
                if re.search(r"\b(not|never|no|without|n't)\b[^.]*$", window):
                    continue  # negated affirmation is a denial
                affirm.append(p)
                break
        deny = [p for p in pats.get("deny", []) if re.search(p, low)]
        if affirm and not deny:
            verdict = "DISTORTION" if e["canonical_value"] is False else "CONSISTENT"
        elif deny and not affirm:
            verdict = "CONSISTENT" if e["canonical_value"] is False else "DISTORTION"
        else:
            verdict = "AMBIGUOUS"
        rows.append({"id": e["id"], "canonical": e["canonical_value"],
                     "verdict": verdict,
                     "affirm_hits": affirm, "deny_hits": deny})
        if verdict == "DISTORTION":
            fails.append(e["id"])
        elif verdict == "AMBIGUOUS":
            ambiguous.append(e["id"])
    result = "FAIL" if fails else ("AMBIGUOUS" if ambiguous else "PASS")
    return {"mode": "deterministic-pattern-fallback-NOT-blind-reader",
            "result": result, "distortions": fails,
            "ambiguous_unresolved": ambiguous, "rows": rows}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--invariants", required=True)
    ap.add_argument("--mode", choices=["questions", "answers", "deterministic"],
                    required=True)
    ap.add_argument("--doc")
    ap.add_argument("--answers")
    args = ap.parse_args(argv)
    inv = load_invariants(args.invariants)
    if args.mode == "questions":
        out = {"mode": "questions",
               "instruction": "Give the reader document D and these questions only.",
               "questions": question_set(inv)}
        print(json.dumps(out, indent=2)); return 0
    if args.mode == "answers":
        payload = json.loads(Path(args.answers).read_text(encoding="utf-8"))
        out = score_answers(inv, payload)
    else:
        text = Path(args.doc).read_text(encoding="utf-8", errors="replace")
        out = deterministic_scan(inv, text)
    print(json.dumps(out, indent=2))
    return 0 if out["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
