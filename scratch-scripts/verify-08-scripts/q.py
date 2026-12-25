import sys, json, subprocess, urllib.parse, time
UA = "Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
def run(q, sort="", page=1):
    url = "https://www.tenable.com/plugins/api/v1/search?q=" + urllib.parse.quote(q, safe="") + f"&page={page}&sort=" + sort
    p = subprocess.run(["curl", "-sSL", "--compressed", "-m", "60", "-A", UA, url], capture_output=True)
    try:
        d = json.loads(p.stdout.decode("utf-8", "replace"))
    except Exception as e:
        return None, [], p.stdout[:200]
    if not d.get("success"):
        return None, [], json.dumps(d)[:300]
    return d["data"].get("total"), d["data"].get("hits") or [], ""
if __name__ == "__main__":
    for q in sys.argv[1:]:
        show = 0
        if q.startswith("@"):
            show = int(q[1]); q = q[2:]
        total, hits, err = run(q)
        print(f"{total}\t{q}\t{err}")
        for pl in hits[:show]:
            s = pl["_source"]
            print("   ", s.get("script_id"), "|", s.get("plugin_type"), "|", s.get("script_family"), "|", s.get("script_name"), "|", s.get("plugin_publication_date"), "|", s.get("sensor"))
        time.sleep(0.7)
