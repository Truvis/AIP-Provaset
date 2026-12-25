import sys, json, collections, datetime
def load(path):
    d = json.load(open(path, encoding="utf-8"))
    return d
def ts(s):
    return datetime.datetime.strptime(s, "%Y%m%d%H%M")
allrel = []
for path in sys.argv[1:]:
    d = load(path)
    data = d.get("data", d)
    keys = list(data.keys()) if isinstance(data, dict) else type(data)
    hits = data.get("hits") if isinstance(data, dict) else data
    if isinstance(hits, dict):
        print("   hits.total", hits.get("total")); hits = hits.get("hits")
    print(path.split("/")[-1], "top keys", list(d.keys()), "data keys", keys, "n hits", len(hits) if hits else None, "total", data.get("total") if isinstance(data, dict) else None)
    for h in hits or []:
        s = h.get("_source", h)
        ch = s.get("changes") or []
        c = collections.Counter(x.get("change_type") for x in ch)
        allrel.append((s.get("plugin_feed") or h.get("_id"), s.get("sensor"), c, len(ch)))
    if hits:
        print("   first", hits[0].get("_id"), "last", hits[-1].get("_id"))
seen = {}
for r in allrel: seen[r[0]] = r
rel = sorted(seen.values(), key=lambda r: r[0])
print("unique releases", len(rel), "from", rel[0][0], "to", rel[-1][0])
span = (ts(rel[-1][0]) - ts(rel[0][0])).total_seconds() / 86400
print("span days", round(span, 2), "per day", round(len(rel) / span, 2))
tot = collections.Counter()
for r in rel: tot.update(r[2])
print("change types", dict(tot))
print("new/day", round(tot.get("new", 0) / span, 1))
days = collections.Counter(r[0][:8] for r in rel)
wk = collections.Counter(datetime.datetime.strptime(k, "%Y%m%d").weekday() for k in days)
print("distinct days with a release", len(days), "weekday histogram (0=Mon)", dict(sorted(wk.items())))
# gaps
alld = set(days)
d0 = datetime.datetime.strptime(rel[0][0][:8], "%Y%m%d"); d1 = datetime.datetime.strptime(rel[-1][0][:8], "%Y%m%d")
miss = []
x = d0
while x <= d1:
    if x.strftime("%Y%m%d") not in alld: miss.append(x.strftime("%Y%m%d"))
    x += datetime.timedelta(days=1)
print("days without release", miss)
