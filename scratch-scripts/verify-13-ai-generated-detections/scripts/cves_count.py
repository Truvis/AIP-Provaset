import json, sys, collections, re
p = sys.argv[1]
n = 0; bad = 0
years = collections.Counter()
ids = set(); dup = 0
paths = collections.Counter()
for line in open(p, encoding="utf-8", errors="replace"):
    line = line.strip()
    if not line: continue
    try:
        o = json.loads(line)
    except Exception:
        bad += 1; continue
    n += 1
    i = o.get("ID", "")
    if i in ids: dup += 1
    ids.add(i)
    m = re.match(r"CVE-(\d{4})-", i)
    years[m.group(1) if m else "other"] += 1
    fp = o.get("file_path", "")
    paths[fp.split("/")[0]] += 1
print("records", n, "bad", bad, "unique ids", len(ids), "dup", dup)
print("by year (recent):", {y: years[y] for y in sorted(years) if y >= "2022" or y == "other"})
print("top-level dirs:", dict(paths))
