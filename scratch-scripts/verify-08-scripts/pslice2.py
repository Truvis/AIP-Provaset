# Independent counter: partition by script_id string prefix (wildcard); expand a prefix into 10 children whenever the API cap (10000) is hit.
import sys, json, subprocess, urllib.parse, time
from concurrent.futures import ThreadPoolExecutor
UA = "Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
def total(q, tries=4):
    for i in range(tries):
        url = "https://www.tenable.com/plugins/api/v1/search?q=" + urllib.parse.quote(q, safe="") + "&page=1&sort="
        p = subprocess.run(["curl", "-sSL", "--compressed", "-m", "60", "-A", UA, url], capture_output=True)
        time.sleep(0.25)
        try:
            d = json.loads(p.stdout.decode("utf-8", "replace"))
            if d.get("success"):
                return d["data"].get("total")
            if d.get("statusCode") == 404:
                return 0
        except Exception:
            pass
        time.sleep(2 + i)
    return None
def run(base):
    frontier = [(p, "w") for p in "123456789"]
    tot = 0; nq = 0; fails = []; leaves = 0; maxleaf = 0
    with ThreadPoolExecutor(max_workers=4) as ex:
        while frontier:
            qs = [f"{base} AND script_id:{p}*" if kind == "w" else f"{base} AND script_id:{p}" for p, kind in frontier]
            res = list(ex.map(total, qs)); nq += len(qs)
            nxt = []
            for (p, kind), t in zip(frontier, res):
                if t is None:
                    fails.append((p, kind)); continue
                if kind == "e" or t < 10000:
                    tot += t; leaves += 1; maxleaf = max(maxleaf, t)
                else:
                    if len(p) >= 5: nxt.append((p, "e"))
                    nxt.extend((p + d, "w") for d in "0123456789")
            frontier = nxt
    return {"base": base, "total": tot, "queries": nq, "leaves": leaves, "max_leaf": maxleaf, "failed": fails}
for base in sys.argv[1:]:
    print(json.dumps(run(base)), flush=True)
