#!/usr/bin/env python3
"""Re-derive the Tenable sample results from the researcher's recorded lookups.
Usage: tenable_check.py SAMPLE_JSONL RESEARCHER_JSONL RESEARCHER_AGG_PY KEV_JSON"""
import sys, json, collections, math

rows = [json.loads(l) for l in open(sys.argv[1])]
src = open(sys.argv[3]).read()
ns = {}
exec(src[src.index("ENT=set("):src.index("for y in ('2023'")], ns)
cat = ns["cat"]
rr = {}
for l in open(sys.argv[2]):
    r = json.loads(l)
    rr[r["id"]] = r
print("rows", len(rows), "errors", sum(1 for r in rows if r.get("err")))
g = collections.defaultdict(list)
for r in rows:
    g[r["grp"]].append(r)

def wilson(k, n, z=1.96):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round((c - h) * 100), round((c + h) * 100)

pub = [r for r in rr.values() if r["state"] == "PUBLISHED" and "2026-01-01" <= r["pub"] <= "2026-11-30"]
size = collections.Counter(cat(r) for r in pub)
N = sum(size.values())
print("Jan-Nov 2026 population", N)
est = 0.0
var = 0.0
for k in sorted(g):
    rs = g[k]
    n = len(rs)
    cov = sum(1 for r in rs if r.get("total", 0) > 0)
    line = [k, n, cov, round(cov / n * 100), wilson(cov, n)]
    if k.startswith("cat:"):
        w = size[k[4:]] / N
        p = cov / n
        est += w * p
        var += w * w * p * (1 - p) / n
        line.append(("weight", round(w, 3), "asg", collections.Counter(rr[r["id"]]["asg"] for r in rs).most_common(6)))
        line.append(("covered asg", collections.Counter(rr[r["id"]]["asg"] for r in rs if r.get("total", 0) > 0).most_common(6)))
        # sample membership sanity: every id is in the category and in Jan-Nov 2026
        badm = [r["id"] for r in rs if cat(rr[r["id"]]) != k[4:] or not ("2026-01-01" <= rr[r["id"]]["pub"] <= "2026-11-30")]
        line.append(("bad membership", badm))
    print(line)
print("stratified estimate", round(est * 100, 1), "se", round(math.sqrt(var) * 100, 1), "95% half-width", round(1.96 * math.sqrt(var) * 100, 1))
# KEV breakdown
kev = g["KEV"]
cov = [r for r in kev if r.get("total", 0) > 0]
def has(r, pred):
    return any(pred(h) for h in r["hits"])
nrem = sum(1 for r in cov if has(r, lambda h: h[0] == "nessus" and h[1] in ("remote", "combined")))
anyrem = sum(1 for r in cov if has(r, lambda h: (h[0] == "nessus" and h[1] in ("remote", "combined")) or h[0] in ("tenable_was", "was", "nnm")))
onlylocal = sum(1 for r in cov if all((h[0] == "nessus" and h[1] == "local") for h in r["hits"]))
nolocalremote = sum(1 for r in cov if not has(r, lambda h: (h[0] == "nessus" and h[1] in ("remote", "combined")) or h[0] in ("tenable_was", "was", "nnm")))
print("KEV n", len(kev), "covered", len(cov), "nessus remote/combined", nrem, "any remote-usable", anyrem,
      "only nessus local", onlylocal, "no remote-usable", nolocalremote)
print("sensors seen", collections.Counter(h[0] for r in rows for h in r.get("hits", [])).most_common(),
      "types", collections.Counter((h[0], h[1]) for r in rows for h in r.get("hits", [])).most_common(12))
print("max total", max(r.get("total", 0) for r in rows), "rows where total > len(hits)", sum(1 for r in rows if r.get("total", 0) > len(r.get("hits", []))))
print("KEV misses", [r["id"] for r in kev if r.get("total", 0) == 0])
kj = {v["cveID"]: v for v in json.load(open(sys.argv[4]))["vulnerabilities"]}
for r in kev:
    if r.get("total", 0) == 0:
        v = kj.get(r["id"], {})
        print("   ", r["id"], v.get("vendorProject"), "|", v.get("product"))
