# Independent counter: partition by script_id string prefix (wildcard), recursing while the API cap (10000) is hit.
import sys, json, subprocess, urllib.parse, time
UA = "Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
nq = 0
def total(q, tries=3):
    global nq
    for i in range(tries):
        nq += 1
        url = "https://www.tenable.com/plugins/api/v1/search?q=" + urllib.parse.quote(q, safe="") + "&page=1&sort="
        p = subprocess.run(["curl", "-sSL", "--compressed", "-m", "60", "-A", UA, url], capture_output=True)
        time.sleep(0.45)
        try:
            d = json.loads(p.stdout.decode("utf-8", "replace"))
            if d.get("success"):
                return d["data"].get("total")
            if d.get("statusCode") == 404:
                return 0
        except Exception:
            pass
        time.sleep(2)
    return None
fails = []
def count(base, prefix):
    t = total(f"{base} AND script_id:{prefix}*")
    if t is None:
        fails.append(prefix); return 0
    if t < 10000:
        return t
    s = 0
    # exact id equal to the prefix itself
    e = total(f"{base} AND script_id:{prefix}")
    s += e or 0
    for dgt in "0123456789":
        s += count(base, prefix + dgt)
    return s
for base in sys.argv[1:]:
    nq = 0; fails.clear()
    tot = 0; per = {}
    for d1 in "123456789":
        c = count(base, d1); per[d1] = c; tot += c
    print(json.dumps({"base": base, "total": tot, "by_first_digit": per, "queries": nq, "failed_prefixes": list(fails)}), flush=True)
