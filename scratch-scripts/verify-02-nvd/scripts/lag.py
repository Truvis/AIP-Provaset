import json, gzip, sys, datetime, statistics
feeds = sys.argv[3:]
pub = {}
for p in feeds:
    with gzip.open(p, "rt", encoding="utf-8") as f:
        d = json.load(f)
    for v in d["vulnerabilities"]:
        pub[v["cve"]["id"]] = v["cve"]["published"]
    del d
def parse(s):
    return datetime.datetime.fromisoformat(s[:19])
for hp in sys.argv[1:3]:
    h = json.load(open(hp))
    ch = [c["change"] for c in h["cveChanges"]]
    print(hp, "total", h["totalResults"], "page", len(ch), "min", min(c["created"] for c in ch), "max", max(c["created"] for c in ch))
    lags = []; missing = 0; neg = 0
    ids = set()
    for c in ch:
        ids.add(c["cveId"])
        p = pub.get(c["cveId"])
        if p is None:
            missing += 1; continue
        lag = (parse(c["created"]) - parse(p)).total_seconds() / 86400
        if lag < 0: neg += 1
        lags.append(lag)
    lags.sort()
    n = len(lags)
    def q(x): return lags[min(n - 1, int(x * n))]
    print(" events", len(ch), "unique cves", len(ids), "joined", n, "missing pubdate", missing, "negative", neg)
    print(" median %.2f p25 %.2f p75 %.2f p90 %.2f mean %.2f" % (statistics.median(lags), q(.25), q(.75), q(.9), statistics.mean(lags)))
    print(" within 1d %.1f%%  within 7d %.1f%%  within 30d %.1f%% >90d %.1f%%" % (100*sum(l <= 1 for l in lags)/n, 100*sum(l <= 7 for l in lags)/n, 100*sum(l <= 30 for l in lags)/n, 100*sum(l > 90 for l in lags)/n))
    yrs = {}
    for c in ch:
        y = c["cveId"].split("-")[1]; yrs[y] = yrs.get(y, 0) + 1
    print(" by id year", dict(sorted(yrs.items())))
