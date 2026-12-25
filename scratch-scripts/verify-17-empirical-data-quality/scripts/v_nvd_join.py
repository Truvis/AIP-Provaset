import json, os, sys, gzip, collections
cache, flagp, srcp, kevp = sys.argv[1:5]
fl = json.load(gzip.open(flagp, "rt"))
srcs = json.load(open(srcp))
print("sources api: totalResults", srcs.get("totalResults"), "returned", len(srcs.get("sources", [])))
name = {}
for s in srcs.get("sources", []):
    for i in s.get("sourceIdentifiers") or []:
        name[i] = s.get("name")
by = collections.defaultdict(collections.Counter); c = collections.Counter(); seen = set()
for fn in sorted(os.listdir(cache)):
    if not fn.startswith(("nvd_2026-09_", "nvd_2026-10_", "nvd_2026-11_")): continue
    for it in json.load(open(os.path.join(cache, fn)))["vulnerabilities"]:
        cve = it["cve"]; cid = cve["id"]
        if cid in seen: continue
        seen.add(cid)
        if cve.get("vulnStatus") == "Rejected": c["rejected"] += 1; continue
        c["nonrej"] += 1
        hc = any(True for conf in cve.get("configurations") or [] for nd in conf.get("nodes") or [] for m in nd.get("cpeMatch") or [])
        src = cve.get("sourceIdentifier"); lab = name.get(src, src)
        by[lab]["n"] += 1
        if hc: by[lab]["conf"] += 1; c["conf"] += 1
        f = fl.get(cid)
        if f is None: c["notjoined"] += 1; continue
        c["joined"] += 1
        rng_any = bool(f & 1); rng_real = bool(f & 2); cpea = bool(f & 4)
        if rng_any: c["range_any"] += 1
        if rng_real: c["range_real"] += 1
        if hc: c["conf_joined"] += 1
        if hc and rng_real: c["both"] += 1
        elif hc: c["nvd_only"] += 1
        elif rng_real: c["cna_only"] += 1
        else: c["neither"] += 1
        if not hc and not rng_any: c["neither_anyrange"] += 1
        if cpea:
            c["cpea"] += 1
            if hc: c["cpea_conf"] += 1
        else:
            c["nocpea"] += 1
            if hc: c["nocpea_conf"] += 1
j = c["joined"]
print(dict(c))
print({k: round(100*c[k]/j, 1) for k in ("range_any", "range_real", "conf_joined", "both", "nvd_only", "cna_only", "neither", "neither_anyrange")})
print("P(conf|cpea)", round(100*c["cpea_conf"]/c["cpea"], 1), "P(conf|no cpea)", round(100*c["nocpea_conf"]/c["nocpea"], 1))
for lab, k in sorted(by.items(), key=lambda kv: -kv[1]["n"])[:32]:
    print("  %-40s %6d conf %5.1f%%" % (str(lab)[:40], k["n"], 100*k["conf"]/k["n"]))
# KEV via hasKev
d = json.load(open(os.path.join(cache, "nvd_haskev.json")))
kev = {v["cveID"] for v in json.load(open(kevp))["vulnerabilities"]}
n = 0; hc_n = 0; andnv = 0; bounds = 0; st = collections.Counter(); ids = set()
for it in d["vulnerabilities"]:
    cve = it["cve"]; ids.add(cve["id"])
    if cve["id"] not in kev: continue
    n += 1; st[cve.get("vulnStatus")] += 1
    has = False; a = False; b = False
    for conf in cve.get("configurations") or []:
        isand = str(conf.get("operator", "")).upper() == "AND"; nv = False
        for nd in conf.get("nodes") or []:
            for m in nd.get("cpeMatch") or []:
                has = True
                if m.get("vulnerable") is False: nv = True
                elif any(k in m for k in ("versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding")): b = True
        if isand and nv: a = True
    hc_n += has; andnv += a; bounds += b
print("hasKev total", d["totalResults"], "in KEV json", n, "status", dict(st), "conf", hc_n, round(100*hc_n/n, 1), "andnv", andnv, round(100*andnv/n, 1), "bounds", bounds, round(100*bounds/n, 1))
print("hasKev not in KEV json", sorted(ids - kev), "KEV json not in hasKev", sorted(kev - ids))
for it in d["vulnerabilities"]:
    if it["cve"]["id"] in (ids - kev):
        cv = it["cve"]; print(cv["id"], cv.get("cisaExploitAdd"), cv.get("cisaVulnerabilityName"), cv.get("vulnStatus"))
