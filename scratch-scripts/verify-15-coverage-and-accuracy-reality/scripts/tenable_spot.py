#!/usr/bin/env python3
"""Spot re-check of recorded Tenable lookups against the live public search endpoint.
Usage: tenable_spot.py SAMPLE_JSONL OUT_JSONL"""
import sys, json, random, subprocess, time, collections

rows = [json.loads(l) for l in open(sys.argv[1])]
random.seed(1515)
g = collections.defaultdict(list)
for r in rows:
    g[r["grp"]].append(r)
pick = []
for k in sorted(g):
    if k == "KEV":
        miss = [r for r in g[k] if r["total"] == 0]
        hit = [r for r in g[k] if r["total"] > 0]
        pick += random.sample(miss, 5) + random.sample(hit, 5)
    else:
        pick += random.sample(g[k], 3)
UA = "Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
out = open(sys.argv[2], "w")
agree = 0
for r in pick:
    url = "https://www.tenable.com/plugins/api/v1/search?q=cves:" + r["id"]
    tot = None
    code = None
    for attempt in range(3):
        p = subprocess.run(["curl", "-sS", "-m", "45", "-A", UA, "-w", "\n%{http_code}", url], capture_output=True, text=True)
        body, _, code = p.stdout.rpartition("\n")
        try:
            j = json.loads(body)
        except Exception:
            time.sleep(4)
            continue
        if j.get("success") is False and j.get("statusCode") == 404:
            tot = 0
        else:
            tot = j["data"]["total"]
        break
    same = (tot is not None) and ((tot > 0) == (r["total"] > 0))
    agree += bool(same)
    rec = dict(grp=r["grp"], id=r["id"], recorded=r["total"], live=tot, http=code, same_covered_status=same)
    print(rec, flush=True)
    out.write(json.dumps(rec) + "\n")
    out.flush()
    time.sleep(0.8)
print("checked", len(pick), "agree on covered/not", agree)
