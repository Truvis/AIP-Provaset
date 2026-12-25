import json, gzip, csv, sys, collections, io
kev = json.load(open(sys.argv[1]))
print("catalogVersion", kev.get("catalogVersion"), "dateReleased", kev.get("dateReleased"), "count", kev.get("count"))
v = kev["vulnerabilities"]
print("entries", len(v), "distinct", len({x["cveID"] for x in v}))
print("keys", sorted(v[0].keys()))
by = collections.Counter(x["dateAdded"][:4] for x in v)
print("by year", dict(sorted(by.items())))
vend = collections.Counter(x["vendorProject"] for x in v)
print("vendors", vend.most_common(15), "distinct", len(vend))
r = collections.Counter(x.get("knownRansomwareCampaignUse") for x in v)
print("ransomware", dict(r), round(100*r.get("Known",0)/len(v),2))
print("2026 adds with CVE-2026 id", sum(1 for x in v if x["dateAdded"].startswith("2026") and x["cveID"].startswith("CVE-2026-")))
print("added since 2025", sum(1 for x in v if x["dateAdded"][:4] >= "2025"))
ks = {x["cveID"] for x in v}
print("has pingidm", [c for c in ("CVE-2026-80325","CVE-2026-80326") if c in ks])
print("first", v[0]["cveID"])
# EPSS
with gzip.open(sys.argv[2], "rt") as f:
    head = f.readline().strip()
    print("epss header", head)
    rd = csv.DictReader(f)
    sc = {}
    for row in rd:
        sc[row["cve"]] = float(row["epss"])
n = len(sc)
print("scored", n)
for t in (0.01, 0.05, 0.1, 0.2, 0.5, 0.9):
    k = sum(1 for s in sc.values() if s > t)
    print(" >", t, k, round(100*k/n, 2))
for yr in ("2024", "2025", "2026"):
    ys = [s for c, s in sc.items() if c.startswith("CVE-%s-" % yr)]
    print(yr, len(ys), sum(1 for s in ys if s > 0.1), sum(1 for s in ys if s > 0.5))
kin = [sc[c] for c in ks if c in sc]
print("kev scored", len(kin), "of", len(ks), ">0.1", sum(1 for s in kin if s > 0.1), round(100*sum(1 for s in kin if s > 0.1)/len(ks), 2),
      ">0.5", sum(1 for s in kin if s > 0.5), round(100*sum(1 for s in kin if s > 0.5)/len(ks), 2),
      "<0.01", sum(1 for s in kin if s < 0.01))
hi = [c for c, s in sc.items() if s > 0.5]
print("above0.5 in KEV", sum(1 for c in hi if c in ks), len(hi), round(100*sum(1 for c in hi if c in ks)/len(hi), 2))
