import sys, json, collections
rels = {}
for path in sys.argv[1:]:
    d = json.load(open(path, encoding="utf-8"))
    for h in d["data"]["hits"]["hits"]:
        rels[h["_id"]] = h["_source"]
new = {}
for k in sorted(rels):
    for c in rels[k].get("changes") or []:
        if c.get("change_type") == "new":
            new[c.get("plugin_id")] = (c.get("plugin") or "").lower()
az = [v for v in new.values() if v.startswith("azure")]
print("azure*", len(az), "azure_linux*", sum(1 for v in az if v.startswith("azure_linux")), "other azure", sorted(set(v for v in az if not v.startswith("azure_linux")))[:20])
print("unpatched", sum(1 for v in new.values() if "unpatched" in v), "unpatched_cve_ prefix", sum(1 for v in new.values() if v.startswith("unpatched_cve_")))
print("total", len(new))
