"""Add provenance and "reviewed" cases to the schema fixtures. Keeps the files' own formatting."""
import json, pathlib, copy
T = pathlib.Path("/home/user/vscan/schema/testdata")

def reviewed_after_kev(f, value):
    out = {}
    for k, v in f.items():
        out[k] = v
        if k == "tier" and "kev" not in f:
            out["reviewed"] = value
        if k == "kev":
            out["reviewed"] = value
    return out

p = T / "cases.json"
raw = p.read_text()
cases = json.loads(raw)
assert json.dumps(cases, indent=1, ensure_ascii=False) + "\n" == raw or json.dumps(cases, indent=1) + "\n" == raw, "format"
ascii_ = json.dumps(cases, indent=1) + "\n" == raw
base = None
for c in cases:
    if c["ref"].endswith("$defs/finding"):
        c["doc"] = reviewed_after_kev(c["doc"], True)
        if c["valid"] and base is None:
            base = c
last = max(i for i, c in enumerate(cases) if c["ref"].endswith("$defs/finding"))
new = []
d = copy.deepcopy(base["doc"]); d["reviewed"] = False
new.append({"name": "finding ok: not reviewed", "ref": base["ref"], "valid": True, "doc": d})
d = copy.deepcopy(base["doc"]); del d["reviewed"]
new.append({"name": "finding rejected: reviewed is missing", "ref": base["ref"], "valid": False, "doc": d})
d = copy.deepcopy(base["doc"]); d["reviewed"] = "yes"
new.append({"name": "finding rejected: reviewed is a string", "ref": base["ref"], "valid": False, "doc": d})
prov = "detection.schema.json#/$defs/provenance"
src = [{"url": "https://example.com/advisory"}]
for who in ("human", "pipeline", "ai-assisted"):
    new.append({"name": f"provenance ok: authored_by {who}", "ref": prov, "valid": True, "doc": {"authored_by": who, "reviewed_by": [], "sources": src}})
for who in ("ai", "AI-assisted", "", None):
    new.append({"name": f"provenance rejected: authored_by {who!r}", "ref": prov, "valid": False, "doc": {"authored_by": who, "sources": src}})
cases[last + 1:last + 1] = new
p.write_text(json.dumps(cases, indent=1, ensure_ascii=ascii_) + "\n")

for f in sorted(T.glob("*/report.*.json")):
    raw = f.read_text(); doc = json.loads(raw)
    if json.dumps(doc, indent=2) + "\n" != raw and json.dumps(doc, indent=2, ensure_ascii=False) + "\n" != raw:
        print("format differs", f); continue
    changed = False
    for t in doc.get("targets") or []:
        fs = t.get("findings")
        if isinstance(fs, list):
            for i, x in enumerate(fs):
                fs[i] = reviewed_after_kev(x, i == 0); changed = True
    if changed:
        f.write_text(json.dumps(doc, indent=2, ensure_ascii=True) + "\n"); print("updated", f.name)
