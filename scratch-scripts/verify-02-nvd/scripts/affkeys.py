import gzip, json, sys, collections
with gzip.open(sys.argv[1], "rt", encoding="utf-8") as f:
    d = json.load(f)
CISA = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
rec = collections.Counter(); n = 0
for v in d["vulnerabilities"]:
    c = v["cve"]
    if c["vulnStatus"] == "Rejected": continue
    n += 1
    ks = set()
    for a in c.get("affected") or []:
        if a.get("source") == CISA: continue
        for ad in a.get("affectedData", []):
            for k, val in ad.items():
                if val not in (None, [], ""): ks.add(k)
    for k in ks: rec[k] += 1
print("nonrej", n)
for k, v in rec.most_common(): print("  %-18s %7d %5.1f%%" % (k, v, 100*v/n))
