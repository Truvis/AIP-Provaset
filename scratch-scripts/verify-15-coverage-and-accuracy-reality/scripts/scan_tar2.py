#!/usr/bin/env python3
"""Second streaming pass: package registries, version-string quality, ADP CPE, for records published in 2026.
Usage: scan_tar2.py TARBALL OUT_JSONL"""
import sys, json, tarfile, re
from urllib.parse import urlparse

name_re = re.compile(r"/cves/(\d{4})/[^/]+/(CVE-\d{4}-\d+)\.json$")
verlike = re.compile(r"^\s*[vV]?\d+(\.\d+)*")
out = open(sys.argv[2], "w")
n = 0
with tarfile.open(sys.argv[1], mode="r|gz") as tf:
    for ti in tf:
        if not ti.isfile() or not name_re.search(ti.name):
            continue
        raw = tf.extractfile(ti).read()
        if b'"datePublished": "2026' not in raw and b'"datePublished":"2026' not in raw:
            continue
        try:
            d = json.loads(raw.decode("utf-8"))
        except Exception:
            continue
        md = d.get("cveMetadata") or {}
        if md.get("state") != "PUBLISHED" or (md.get("datePublished") or "")[:4] != "2026":
            continue
        cont = d.get("containers") or {}
        cna = cont.get("cna") or {}
        aff = [a for a in (cna.get("affected") or []) if isinstance(a, dict)]
        hosts = set()
        has_pkgname = False
        has_repo = False
        ver_numeric = False   # some version/lessThan/lessThanOrEqual value starts like a version number (not just "0")
        bound_numeric = False  # some lessThan/lessThanOrEqual upper bound is version-like
        status_unaffected_only = True
        for a in aff:
            cu = a.get("collectionURL")
            if cu:
                try:
                    hosts.add(urlparse(cu).netloc.lower() or cu.lower()[:40])
                except Exception:
                    hosts.add("unparsed")
            if a.get("packageName"):
                has_pkgname = True
            if a.get("repo"):
                has_repo = True
            for v in a.get("versions") or []:
                if not isinstance(v, dict):
                    continue
                if v.get("status") == "affected":
                    status_unaffected_only = False
                for k in ("version", "lessThan", "lessThanOrEqual"):
                    val = v.get(k)
                    if isinstance(val, str) and verlike.match(val) and val.strip() not in ("0", "0.0", "0.0.0"):
                        ver_numeric = True
                        if k != "version":
                            bound_numeric = True
        adp_cpe = {}
        for a in cont.get("adp") or []:
            if not isinstance(a, dict):
                continue
            sn = (a.get("providerMetadata") or {}).get("shortName")
            has = any(isinstance(x, dict) and x.get("cpes") for x in (a.get("affected") or [])) or bool(a.get("cpeApplicability"))
            adp_cpe[sn] = adp_cpe.get(sn, False) or has
        out.write(json.dumps(dict(id=md.get("cveId"), asg=md.get("assignerShortName"), hosts=sorted(hosts),
                                  pkgname=has_pkgname, repo=has_repo, ver_numeric=ver_numeric, bound_numeric=bound_numeric,
                                  adp_cpe=adp_cpe, cna_cpe=any(a.get("cpes") for a in aff) or bool(cna.get("cpeApplicability")))) + "\n")
        n += 1
print("2026 published records", n)
