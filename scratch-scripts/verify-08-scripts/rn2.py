import sys, json, collections, datetime, statistics
def ts(s): return datetime.datetime.strptime(s, "%Y%m%d%H%M")
mode = sys.argv[1]
rels = {}
for path in sys.argv[2:]:
    d = json.load(open(path, encoding="utf-8"))
    for h in d["data"]["hits"]["hits"]:
        rels[h["_id"]] = h["_source"]
ids = sorted(rels)
gaps = [(ts(b) - ts(a)).total_seconds() / 3600 for a, b in zip(ids, ids[1:])]
print("n", len(ids), "median gap h", round(statistics.median(gaps), 2), "mean gap h", round(statistics.mean(gaps), 2), "min", round(min(gaps), 2), "max", round(max(gaps), 2))
if mode == "nessus":
    new_ids = []
    mod_ids = []
    for k in ids:
        for c in rels[k].get("changes") or []:
            (new_ids if c.get("change_type") == "new" else mod_ids).append(c.get("plugin_id"))
    print("new entries", len(new_ids), "unique new plugin ids", len(set(new_ids)))
    print("modified entries", len(mod_ids), "unique modified plugin ids", len(set(mod_ids)))
    exts = collections.Counter()
    for k in ids:
        for c in rels[k].get("changes") or []:
            if c.get("change_type") == "new":
                exts[(c.get("plugin") or "").rsplit(".", 1)[-1]] += 1
    print("new by extension", dict(exts))
    per_rel = [sum(1 for c in (rels[k].get("changes") or []) if c.get("change_type") == "new") for k in ids]
    print("new per release: median", statistics.median(per_rel), "max", max(per_rel))
    print("source keys", list(rels[ids[-1]].keys()))
else:
    s = rels[ids[-1]]
    print("source keys", list(s.keys()))
    print(json.dumps(s)[:800])
