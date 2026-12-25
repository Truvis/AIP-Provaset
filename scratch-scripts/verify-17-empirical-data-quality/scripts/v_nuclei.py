import os, re, sys, json, csv, collections
root, kevp, msfp, edbp = sys.argv[1:5]
kev = json.load(open(kevp))["vulnerabilities"]
kev_ids = {v["cveID"].upper() for v in kev}
added = {v["cveID"].upper(): v["dateAdded"][:4] for v in kev}
CVE = re.compile(r"CVE-(\d{4})-(\d{4,})", re.I)
n_yaml = n_tpl = 0
tpl_cve = 0
cls_cnt = idonly = 0
distinct = set()
bydir = collections.Counter()
wp = 0
allyaml = 0
for dp, dn, fn in os.walk(root):
    dn[:] = [d for d in dn if d != ".git"]
    for f in fn:
        if not f.endswith((".yaml", ".yml")):
            continue
        rel = os.path.relpath(os.path.join(dp, f), root)
        allyaml += 1
        top = rel.split(os.sep)[0]
        if top in ("workflows", "profiles", "helpers", ".github") or os.sep not in rel:
            continue
        n_yaml += 1
        txt = open(os.path.join(dp, f), encoding="utf-8", errors="replace").read()
        if not re.search(r"^id:\s*\S+", txt, re.M):
            continue
        n_tpl += 1
        ids = set()
        # classification cve-id (scalar or list form)
        m = re.search(r"^\s+cve-id:\s*(.*(?:\n\s+-\s*CVE-.*)*)", txt, re.M | re.I)
        if m:
            for c in CVE.finditer(m.group(1)):
                ids.add("CVE-%s-%s" % (c.group(1), c.group(2)))
        idm = re.search(r"^id:\s*(CVE-\d{4}-\d{4,})\s*$", txt, re.M | re.I)
        if ids:
            cls_cnt += 1
        elif idm:
            idonly += 1
            ids.add(idm.group(1).upper())
        if not ids:
            continue
        tpl_cve += 1
        bydir[top] += 1
        distinct |= ids
        tg = re.search(r"^\s+tags:\s*(.+)$", txt, re.M)
        if tg and re.search(r"\b(wordpress|wp-plugin|wp|wp-theme)\b", tg.group(1)):
            wp += 1
print("all yaml", allyaml, "yaml scanned", n_yaml, "templates with id", n_tpl)
print("cve templates", tpl_cve, "classification", cls_cnt, "id-only", idonly, "distinct", len(distinct))
print("by dir", dict(bydir.most_common()), "http share", round(100*bydir["http"]/tpl_cve, 1))
by = collections.Counter(i.split("-")[1] for i in distinct)
print("by cve year", {y: by[y] for y in ("2020","2021","2022","2023","2024","2025","2026")})
print("wordpress-tagged", wp, round(100*wp/tpl_cve, 1))
ov = distinct & kev_ids
print("kev overlap", len(ov), round(100*len(ov)/len(kev_ids), 2))
oa = collections.Counter(added[i] for i in ov); ka = collections.Counter(added.values())
print("kev overlap by added", {y: (oa[y], ka[y], round(100*oa[y]/ka[y],1)) for y in sorted(ka)})
json.dump(sorted(distinct), open(sys.argv[5], "w"))
# metasploit
msf = json.load(open(msfp))
mc = set(); wc = 0; chk = 0
types = collections.Counter()
for name, m in msf.items():
    types[m.get("type")] += 1
    ids = {"CVE-%s-%s" % (c.group(1), c.group(2)) for r in m.get("references") or [] for c in CVE.finditer(str(r))}
    if ids: wc += 1; mc |= ids
    if m.get("check"): chk += 1
print("msf modules", len(msf), dict(types.most_common(4)), "with cve", wc, "check", chk, "distinct cves", len(mc),
      "cve-2026", sum(1 for i in mc if i.startswith("CVE-2026-")), "kev", len(mc & kev_ids), round(100*len(mc & kev_ids)/len(kev_ids),1))
ec = set(); rows = 0; r2026 = 0
with open(edbp, newline="", encoding="utf-8", errors="replace") as f:
    rd = csv.DictReader(f)
    for row in rd:
        rows += 1
        if str(row.get("date_published",""))[:4] == "2026": r2026 += 1
        for c in CVE.finditer(row.get("codes") or ""):
            ec.add("CVE-%s-%s" % (c.group(1), c.group(2)))
print("edb rows", rows, "2026 rows", r2026, "distinct cves", len(ec), "kev", len(ec & kev_ids), round(100*len(ec & kev_ids)/len(kev_ids),1))
u = distinct | mc | ec
print("union", len(u), "kev in union", len(u & kev_ids), round(100*len(u & kev_ids)/len(kev_ids),2), "kev in none", len(kev_ids - u))
