import json, pathlib, collections, sys
p = pathlib.Path(__file__).parent / "single-system-binding.json"
doc = json.loads(p.read_text())
bs = doc["bindings"]
assert bs, "no bindings"
ids = [b["id"] for b in bs]
assert len(ids) == len(set(ids)), "duplicate ids"
valid = {"implemented", "established", "proposed", "not-established"}
for b in bs:
    assert b["status"] in valid, b
    assert b["evidence"].strip(), b["id"]
    assert b["rail_endpoint_or_mechanism"].strip(), b["id"]
    assert b["gate"].strip(), b["id"]
    assert isinstance(b["mark_fields"], list), b["id"]
    if b["status"] in ("proposed", "not-established"):
        assert b["gap"], f"{b['id']} {b['status']} without gap"
print("JSON valid:", p.name)
print("Bindings:", len(bs))
print("By status:", dict(collections.Counter(b["status"] for b in bs)))
print("By prefix:", dict(collections.Counter(b["id"].split("-")[0] for b in bs)))
# secret-pattern guard: no long digit runs that look like account/routing numbers
import re
raw = p.read_text() + (p.parent / "SINGLE-SYSTEM-SPEC.md").read_text()
bad = re.findall(r"(?<!\d)\d{9,17}(?!\d)", raw)
# allow known public amounts/ids? flag all for eyeball, fail only on 12-digit account-like
acct = [x for x in bad if len(x) == 12]
print("Long digit runs (eyeball):", sorted(set(bad)))
assert not acct, f"possible account number present: {acct}"
print("PASS: every binding has status+evidence+endpoint-or-gap+gate; ids unique; no 12-digit account-like number.")
