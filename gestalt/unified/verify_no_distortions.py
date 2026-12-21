#!/usr/bin/env python3
"""Zero-dependency distortion & spec-drift gatekeeper for Wheeler Hubbell Publishing repos."""
import argparse
import json
import os
import re
import sys

DEFAULT_EXTENSIONS = {".md", ".txt", ".html", ".htm", ".tex", ".json", ".py", ".yaml", ".yml", ".ts", ".js"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

def load_rules():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "distortion_rules.json"), "r", encoding="utf-8") as f:
        return json.load(f)["prohibited_patterns"]

def scan_target(target_path, rules, skip_files=None):
    skip_files = skip_files or set()
    compiled = [(re.compile(r["pattern"], re.IGNORECASE), r) for r in rules]
    findings = []

    def scan_file(fpath):
        if os.path.basename(fpath) in skip_files:
            return
        ext = os.path.splitext(fpath)[1].lower()
        if ext and ext not in DEFAULT_EXTENSIONS:
            return
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            return
        for idx, line in enumerate(lines, 1):
            for rx, rule in compiled:
                m = rx.search(line)
                if m:
                    findings.append({
                        "file": fpath,
                        "line": idx,
                        "matched": m.group(0),
                        "class": rule["class"],
                        "canonical_replacement": rule["replacement"],
                    })

    if os.path.isfile(target_path):
        scan_file(target_path)
    else:
        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fn in sorted(files):
                scan_file(os.path.join(root, fn))
    return findings

def main():
    parser = argparse.ArgumentParser(description="Verify zero leaked distortions or pre-patch spec drift.")
    parser.add_argument("targets", nargs="+", help="Files or directories to scan")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    args = parser.parse_args()

    rules = load_rules()
    all_findings = []
    skip = {"distortion_rules.json", "whp_complete_thread_amendment_record.md", "full_thread_transcript.md"}
    for t in args.targets:
        all_findings.extend(scan_target(t, rules, skip_files=skip))

    if args.json:
        print(json.dumps({"total_findings": len(all_findings), "findings": all_findings}, indent=2))
    else:
        if not all_findings:
            print("PASS: 0 distortions or pre-patch spec-drift matches found.")
        else:
            print(f"FAIL: {len(all_findings)} findings detected:")
            for item in all_findings:
                print(f"  {item['file']}:{item['line']} [{item['class']}] '{item['matched']}' -> '{item['canonical_replacement']}'")

    sys.exit(0 if not all_findings else 1)

if __name__ == "__main__":
    main()
