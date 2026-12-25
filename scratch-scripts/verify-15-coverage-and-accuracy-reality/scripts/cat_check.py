#!/usr/bin/env python3
"""Reproduce the researcher's category rule and inspect what lands where.
Usage: cat_check.py RESEARCHER_JSONL RESEARCHER_AGG_PY MY_JSONL"""
import sys, json, collections, random, re

src = open(sys.argv[2]).read()
# The category function is plain text I have read in full; exec only that slice.
ns = {}
exec(src[src.index("ENT=set("):src.index("for y in ('2023'")], ns)
cat = ns["cat"]
rr = {}
for l in open(sys.argv[1]):
    r = json.loads(l)
    rr[r["id"]] = r
mine = {}
for l in open(sys.argv[3]):
    r = json.loads(l)
    mine[r["id"]] = r
for y in ("2025", "2026"):
    ys = [r for r in rr.values() if r["state"] == "PUBLISHED" and r["pub"][:4] == y]
    c = collections.Counter(cat(r) for r in ys)
    print(y, len(ys))
    for k, v in sorted(c.items()):
        byasg = collections.Counter(r["asg"] for r in ys if cat(r) == k)
        print("  ", k, v, round(v / len(ys) * 100, 1), byasg.most_common(8))
ys = [r for r in rr.values() if r["state"] == "PUBLISHED" and r["pub"][:4] == "2026"]
vc = [r for r in ys if r["asg"] == "VulnCheck"]
print("VulnCheck 2026", len(vc), collections.Counter(cat(r) for r in vc).most_common())
print("VulnCheck by CVE-ID year", sorted(collections.Counter(r["id"].split("-")[1] for r in vc).items()))
print("VulnCheck pkg flag", sum(r["pkg"] for r in vc), "cpe", sum(r["cpe"] for r in vc))
vc5 = [r for r in vc if cat(r).startswith("5")]
print("VulnCheck in cat5", len(vc5), "of which pkg flag", sum(r["pkg"] for r in vc5))
vp = collections.Counter((r["v0"].lower(), r["p0"].lower()) for r in vc5)
print("VulnCheck cat5 distinct pairs", len(vp), vp.most_common(25))
random.seed(7)
for r in random.sample(vc5, 25):
    m = mine.get(r["id"], {})
    print("-", r["id"], "|", r["v0"], "/", r["p0"], "|", (m.get("desc") or "")[:230].replace("\n", " "))
# x_open-source tag share among VulnCheck cat5
tg = collections.Counter(t for r in vc5 for t in (mine.get(r["id"], {}).get("tags") or []))
print("VulnCheck cat5 tags", tg.most_common(8))
# what cat5 would be without the blanket VulnCheck rule: keep VulnCheck only if pkg flag or x_open-source tag
keep = sum(1 for r in vc5 if r["pkg"] or "x_open-source" in (mine.get(r["id"], {}).get("tags") or []))
c5 = sum(1 for r in ys if cat(r).startswith("5"))
print("cat5 total", c5, "VulnCheck cat5 with pkg coords or x_open-source tag", keep,
      "cat5 if other VulnCheck moved out", c5 - (len(vc5) - keep), round((c5 - (len(vc5) - keep)) / len(ys) * 100, 1))
# GitHub repo reference heuristic for VulnCheck cat5
