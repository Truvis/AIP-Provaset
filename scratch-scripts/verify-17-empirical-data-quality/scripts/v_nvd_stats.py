import json, os, sys, collections
cache = sys.argv[1]; labels = sys.argv[2:]
def conf_info(cve):
    n = 0; andnv = False; bounds = False
    for conf in cve.get("configurations") or []:
        isand = str(conf.get("operator", "")).upper() == "AND"
        nv = False
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                n += 1
                if m.get("vulnerable") is False: nv = True
                elif any(k in m for k in ("versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding")): bounds = True
        if isand and nv: andnv = True
    return n > 0, andnv, bounds
tot = collections.Counter(); totst = collections.Counter(); 
for label in labels:
    files = sorted(f for f in os.listdir(cache) if f.startswith("nvd_%s_" % label))
    st = collections.Counter(); c = collections.Counter(); seen = set(); total = None; cbs = collections.Counter()
    for fn in files:
        d = json.load(open(os.path.join(cache, fn))); total = d["totalResults"]
        for v in d["vulnerabilities"]:
            cve = v["cve"]
            if cve["id"] in seen: continue
            seen.add(cve["id"])
            s = cve.get("vulnStatus"); st[s] += 1
            hc, andnv, b = conf_info(cve)
            if hc: c["conf"] += 1; cbs[s] += 1
            if andnv: c["andnv"] += 1
            if hc and b: c["bounds"] += 1
            mets = cve.get("metrics") or {}
            if any(m.get("source") == "nvd@nist.gov" for k, arr in mets.items() if k.startswith("cvssMetric") for m in arr): c["nvd_cvss"] += 1
    n = len(seen)
    print(label, "files", len(files), "total", total, "fetched", n)
    print("  status", {k: (v, round(100*v/n, 1)) for k, v in st.most_common()})
    print("  conf", c["conf"], round(100*c["conf"]/n, 1), "andnv", c["andnv"], round(100*c["andnv"]/n, 2), "of conf", round(100*c["andnv"]/max(1,c["conf"]), 1), "bounds of conf", round(100*c["bounds"]/max(1,c["conf"]),1), "nvd cvss", round(100*c["nvd_cvss"]/n,1))
    print("  conf by status", dict(cbs))
    if label.startswith("2026"):
        tot.update(c); totst.update(st); tot["n"] += n
if tot["n"]:
    n = tot["n"]
    print("COMBINED 2026 windows", n, {k: round(100*v/n, 1) for k, v in totst.most_common()}, "conf", round(100*tot["conf"]/n, 1), "andnv of conf", round(100*tot["andnv"]/max(1,tot["conf"]),1))
