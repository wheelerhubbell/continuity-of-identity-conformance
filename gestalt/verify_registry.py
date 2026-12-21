#!/usr/bin/env python3
"""Verify gestalt-registry.json: valid JSON, every component has place/purpose/
relationship/authority/connection, dependency ids resolve, counts by layer/status."""
import json, pathlib, sys
from collections import Counter
p = pathlib.Path(__file__).parent / "gestalt-registry.json"
reg = json.loads(p.read_text())  # raises if invalid JSON
comps = reg["components"]; ids = {c["id"] for c in comps}
assert len(ids) == len(comps), "duplicate ids"
required = ["id","name","layer","kind","status","authority","provenance","reference","depends_on","interfaces","evidence"]
problems = []
for c in comps:
    for f in required:
        if f not in c or c[f] in ("", None):
            problems.append(f"{c.get('id','?')}: empty {f}")
    if c["layer"] not in reg["layers"]:
        problems.append(f"{c['id']}: unknown layer {c['layer']}")
    if c["status"] not in reg["status_vocabulary"]:
        problems.append(f"{c['id']}: unknown status {c['status']}")
    for d in c["depends_on"]:
        if d not in ids:
            problems.append(f"{c['id']}: dangling dependency {d}")
    # place/purpose/relationship/authority/connection
    if not (c["layer"] and c["evidence"] and c["authority"] and c["reference"]):
        problems.append(f"{c['id']}: missing place/purpose/authority/connection")
print(f"JSON valid: {p.name}")
print(f"Components: {len(comps)}")
print("By layer:", dict(Counter(c['layer'] for c in comps)))
print("By status:", dict(Counter(c['status'] for c in comps)))
print("By kind:", dict(Counter(c['kind'] for c in comps)))
if problems:
    print("FAIL"); [print(" -", x) for x in problems]; sys.exit(1)
print("PASS: every component has place, purpose, relationship, authority, and verifiable connection; all dependencies resolve.")
