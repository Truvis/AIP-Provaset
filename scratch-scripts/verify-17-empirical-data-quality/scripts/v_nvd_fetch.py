import json, os, subprocess, sys, time
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
W = [("2026-11", "2026-11-01T00:00:00.000Z", "2026-11-30T23:59:59.999Z"),
     ("2026-09", "2026-09-01T00:00:00.000Z", "2026-09-30T23:59:59.999Z"),
     ("2026-10", "2026-10-01T00:00:00.000Z", "2026-10-31T23:59:59.999Z"),
     ("2024-06", "2024-06-01T00:00:00.000Z", "2024-06-30T23:59:59.999Z"),
     ("2025-06", "2025-06-01T00:00:00.000Z", "2025-06-30T23:59:59.999Z")]
cache = sys.argv[1]
def get(url, dest):
    for a in range(6):
        p = subprocess.run(["curl", "-sS", "--compressed", "-m", "240", "-A", "Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0",
                            "-o", dest, "-w", "%{http_code}", url], capture_output=True, text=True)
        if p.stdout.strip() == "200":
            try:
                return json.load(open(dest))
            except Exception:
                pass
        print("http", p.stdout.strip(), "retry", flush=True)
        time.sleep(15 * (a + 1))
    raise SystemExit("failed " + url)
for label, s, e in W:
    idx = 0; total = None
    while total is None or idx < total:
        dest = os.path.join(cache, "nvd_%s_%06d.json" % (label, idx))
        if os.path.exists(dest):
            d = json.load(open(dest))
        else:
            d = get("%s?pubStartDate=%s&pubEndDate=%s&resultsPerPage=2000&startIndex=%d" % (API, s, e, idx), dest)
            time.sleep(7)
        total = d["totalResults"]
        print(label, idx, len(d["vulnerabilities"]), total, d.get("timestamp"), flush=True)
        idx += 2000
# hasKev
dest = os.path.join(cache, "nvd_haskev.json")
d = get(API + "?hasKev&resultsPerPage=2000&startIndex=0", dest)
print("hasKev", d["totalResults"], len(d["vulnerabilities"]))
