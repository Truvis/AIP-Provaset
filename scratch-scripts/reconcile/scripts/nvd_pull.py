"""Pull NVD API 2.0 CVE records by publication-date window and keep a few fields per record.
Usage: python3 -I nvd_pull.py OUTDIR
Spacing 6.5 s between requests (keyless limit is 5 requests per rolling 30 s)."""
import subprocess, sys, json, os, time
out = sys.argv[1]
WINDOWS = [("2026-01-01T00:00:00.000Z", "2026-04-30T23:59:59.999Z"),
           ("2026-05-01T00:00:00.000Z", "2026-08-28T23:59:59.999Z"),
           ("2026-08-29T00:00:00.000Z", "2026-12-24T23:59:59.999Z")]
UA = "Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
PAGE = 2000
def get(url, dest):
    for attempt in range(6):
        p = subprocess.run(["curl", "-sS", "--compressed", "-m", "180", "-A", UA, "-o", dest, "-w", "%{http_code}", url],
                           capture_output=True, text=True)
        code = p.stdout.strip()
        if p.returncode == 0 and code == "200":
            try:
                return json.load(open(dest, encoding="utf-8"))
            except Exception as e:
                err = "json " + str(e)[:80]
        else:
            err = "http %s rc %s %s" % (code, p.returncode, p.stderr.strip()[:120])
        print("retry", attempt, err, flush=True)
        time.sleep(15 + 15 * attempt)
    raise SystemExit("failed " + url)
log = open(os.path.join(out, "pull_log.txt"), "a")
rows = open(os.path.join(out, "rows.jsonl"), "w")
tmp = os.path.join(out, "page.json")
for (a, b) in WINDOWS:
    start = 0; total = None
    while total is None or start < total:
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=%s&pubEndDate=%s&resultsPerPage=%d&startIndex=%d" % (a, b, PAGE, start)
        d = get(url, tmp)
        total = d["totalResults"]
        vs = d.get("vulnerabilities", [])
        for v in vs:
            c = v["cve"]
            cfg = c.get("configurations") or []
            andnv = False
            for conf in cfg:
                if (conf.get("operator") == "AND") or len(conf.get("nodes", [])) > 1:
                    pass
                for n in conf.get("nodes", []):
                    for m in n.get("cpeMatch", []):
                        if m.get("vulnerable") is False:
                            andnv = True
            rows.write(json.dumps({"id": c["id"], "pub": c.get("published"), "st": c.get("vulnStatus"),
                                   "src": c.get("sourceIdentifier"), "cfg": 1 if cfg else 0, "nv": 1 if andnv else 0}) + "\n")
        msg = "%s window %s..%s start %d got %d total %d ts %s" % (time.strftime("%H:%M:%SZ", time.gmtime()), a[:10], b[:10], start, len(vs), total, d.get("timestamp"))
        print(msg, flush=True); log.write(msg + "\n"); log.flush()
        if not vs:
            break
        start += len(vs)
        time.sleep(6.5)
rows.close()
print("done", flush=True)
