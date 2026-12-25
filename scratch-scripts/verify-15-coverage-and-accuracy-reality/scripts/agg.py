#!/usr/bin/env python3
"""Independent recount over my own extract. Usage: agg.py MY_JSONL"""
import sys, json, collections

recs = [json.loads(l) for l in open(sys.argv[1])]
pubd = [r for r in recs if r["state"] == "PUBLISHED"]
print("total", len(recs), "published", len(pubd), "rejected", sum(r["state"] == "REJECTED" for r in recs),
      "other", collections.Counter(r["state"] for r in recs))
byy = collections.Counter(r["pub"][:4] for r in pubd)
print("published by year", [(y, byy[y]) for y in sorted(byy) if y >= "2019"])
print("latest pub", max(r["pub"] for r in pubd))
y26 = [r for r in pubd if r["pub"][:4] == "2026"]
n = len(y26)
bym = collections.Counter(r["pub"][:7] for r in y26)
print("2026 by month", sorted(bym.items()))
dec = [r for r in y26 if r["pub"][:7] == "2026-12"]
bd = collections.Counter(r["pub"] for r in dec)
print("dec days", len(bd), "dec per day", round(len(dec) / max(1, len(bd)), 1), sorted(bd.items())[-4:])
print("2026 by dir (CVE-ID year)", collections.Counter(r["dir"] for r in y26).most_common(6))
asg = collections.Counter(r["asg"] for r in y26)
print("2026 distinct assigners", len(asg), asg.most_common(16))
asg25 = collections.Counter(r["asg"] for r in pubd if r["pub"][:4] == "2025")
print("2025 distinct assigners", len(asg25), asg25.most_common(7))

def pct(k):
    return round(sum(1 for r in y26 if r[k]) / n * 100, 1)

for k in ("ver", "rng", "cna_cvss", "cna_cpe", "pkg", "progfiles", "modules", "platforms", "work", "conf"):
    print(" 2026", k, sum(1 for r in y26 if r[k]), pct(k))
print(" 2026 ver-or-range", round(sum(1 for r in y26 if r["ver"] or r["rng"]) / n * 100, 1))
print(" 2026 CISA-ADP", round(sum(1 for r in y26 if "CISA-ADP" in r["adp"]) / n * 100, 1))
# vendor/product pairs
vp = collections.Counter(((r["v0"] or "")[:60].lower(), (r["p0"] or "")[:80].lower()) for r in y26)
print("pairs", len(vp))
cum = 0
for i, (k, v) in enumerate(vp.most_common(), 1):
    cum += v
    if i in (10, 100, 1000, 10000):
        print("  top", i, cum, round(cum / n * 100, 1))
single = sum(1 for v in vp.values() if v == 1)
print("  singletons", single, round(single / len(vp) * 100, 1))
print("  n/a n/a", vp.get(("n/a", "n/a")), " empty", vp.get(("", "")))
print("  top 12 pairs", vp.most_common(12))
# tags
tags = collections.Counter(t for r in pubd for t in r["tags"])
tags26 = collections.Counter(t for r in y26 for t in r["tags"])
print("tags all", tags.most_common(), "\ntags 2026", tags26.most_common())
# vectors
def vecstats(rs, label):
    w = [r for r in rs if r["vec"]]
    c = collections.Counter()
    ac = collections.Counter()
    at = collections.Counter()
    for r in w:
        parts = dict(p.split(":", 1) for p in r["vec"].split("/")[1:] if ":" in p)
        key = ("net" if parts.get("AV") == "N" else "nonnet") + "|" + ("PR:N" if parts.get("PR") == "N" else "PR:L/H") + "|" + ("UI:N" if parts.get("UI") == "N" else "UI:req")
        c[key] += 1
        ac[parts.get("AC")] += 1
        if "AT" in parts:
            at[parts["AT"]] += 1
    print(label, "n", len(rs), "with vector", len(w))
    for k, v in c.most_common():
        print("   ", k, v, round(v / len(w) * 100, 1))
    nonnet = sum(v for k, v in c.items() if k.startswith("nonnet"))
    print("    nonnet total", round(nonnet / len(w) * 100, 1), "AC", {k: round(v / len(w) * 100, 1) for k, v in ac.items()},
          "AT", {k: round(v / max(1, sum(at.values())) * 100, 1) for k, v in at.items()}, "v4 n", sum(at.values()))

vecstats(y26, "published-2026 (all ID years)")
vecstats([r for r in y26 if r["dir"] == "2026"], "published-2026 with CVE-2026 IDs only")
