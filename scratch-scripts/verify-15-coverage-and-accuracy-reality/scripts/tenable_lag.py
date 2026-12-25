#!/usr/bin/env python3
"""Small independent check of Tenable plugin lag: earliest plugin_publication_date versus CVE datePublished.
Read-only lookups on the public plugin search endpoint.
Usage: tenable_lag.py SAMPLE_JSONL KEV_JSON MY_CVELIST_JSONL OUT_JSONL"""
import sys, json, random, subprocess, time, datetime

rows = [json.loads(l) for l in open(sys.argv[1])]
kev = json.load(open(sys.argv[2]))["vulnerabilities"]
pub = {}
for l in open(sys.argv[3]):
    r = json.loads(l)
    pub[r["id"]] = r["pub"]
random.seed(151515)
kev26 = [v for v in kev if v["dateAdded"][:4] == "2026" and pub.get(v["cveID"], "")[:4] == "2026"]
targets = [("KEV2026", v["cveID"], v["dateAdded"]) for v in random.sample(kev26, 60)]
targets += [(r["grp"], r["id"], None) for r in rows if r["grp"].startswith("cat:") and r["total"] > 0]
UA = "Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"

def get(cid, page):
    url = "https://www.tenable.com/plugins/api/v1/search?q=cves:%s&page=%d" % (cid, page)
    for attempt in range(3):
        p = subprocess.run(["curl", "-sS", "-m", "45", "-A", UA, url], capture_output=True, text=True)
        try:
            j = json.loads(p.stdout)
        except Exception:
            time.sleep(4)
            continue
        if j.get("success") is False:
            return {"total": 0, "hits": []}
        return j["data"]
    return None

out = open(sys.argv[4], "w")
for grp, cid, added in targets:
    d = get(cid, 1)
    if d is None:
        out.write(json.dumps(dict(grp=grp, id=cid, err=True)) + "\n")
        continue
    hits = list(d["hits"])
    page = 1
    while len(hits) < d["total"] and page < 6:
        page += 1
        time.sleep(0.6)
        more = get(cid, page)
        if not more or not more["hits"]:
            break
        hits += more["hits"]
    dates = [(h["_source"].get("plugin_publication_date") or "")[:10] for h in hits]
    nd = [(h["_source"].get("plugin_publication_date") or "")[:10] for h in hits if h["_source"].get("sensor") == "nessus"]
    dates = [x for x in dates if x]
    nd = [x for x in nd if x]
    rec = dict(grp=grp, id=cid, cve_pub=pub.get(cid), kev_added=added, total=d["total"], fetched=len(hits),
               first_any=min(dates) if dates else None, first_nessus=min(nd) if nd else None)
    out.write(json.dumps(rec) + "\n")
    out.flush()
    time.sleep(0.6)
print("done", len(targets))
