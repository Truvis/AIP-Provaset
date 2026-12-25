#!/usr/bin/env python3
"""Independent count of CVE IDs in a nuclei-templates checkout and overlap with CISA KEV.
Reads files as text only. Usage: nuclei_check.py TEMPLATES_ROOT KEV_JSON MY_CVELIST_JSONL"""
import os, re, sys, json, collections

root = sys.argv[1]
kev = {v["cveID"].upper() for v in json.load(open(sys.argv[2]))["vulnerabilities"]}
id_line = re.compile(r"^id:\s*(\S+)\s*$", re.M)
cve_field = re.compile(r"^\s*cve-id:\s*(.+)$", re.M | re.I)
cve_any = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
n = 0
with_cve = 0
cves_field = set()
cves_id = set()
for dp, dn, fn in os.walk(root):
    dn[:] = [d for d in dn if not d.startswith(".")]
    rel = os.path.relpath(dp, root)
    top = rel.split(os.sep)[0]
    if top in ("helpers", "profiles", "config"):
        continue
    for f in fn:
        if not f.endswith((".yaml", ".yml")):
            continue
        try:
            t = open(os.path.join(dp, f), encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        m = id_line.search(t)
        if not m:
            continue
        n += 1
        ids = set()
        for fm in cve_field.finditer(t):
            ids |= {x.upper() for x in cve_any.findall(fm.group(1))}
        cves_field |= ids
        mid = re.match(r"(CVE-\d{4}-\d{4,})", m.group(1), re.I)
        if mid:
            cves_id.add(mid.group(1).upper())
            ids.add(mid.group(1).upper())
        if ids:
            with_cve += 1
allc = cves_field | cves_id
print("templates", n, "with CVE", with_cve, "unique CVEs", len(allc), "(cve-id field", len(cves_field), ", id line", len(cves_id), ")")
print("KEV", len(kev), "covered", len(kev & allc), round(len(kev & allc) / len(kev) * 100, 1))
pub = {}
for l in open(sys.argv[3]):
    r = json.loads(l)
    if r["state"] == "PUBLISHED":
        pub[r["id"]] = r["pub"][:4]
inpub = allc & set(pub)
print("in published list", len(inpub), round(len(inpub) / len(pub) * 100, 2), "published 2026 covered",
      sum(1 for c in inpub if pub[c] == "2026"), round(sum(1 for c in inpub if pub[c] == "2026") / sum(1 for y in pub.values() if y == "2026") * 100, 2))
