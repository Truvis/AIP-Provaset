#!/usr/bin/env python3
"""Independent streaming scan of the cvelistV5 tarball. Usage: scan_tar.py TARBALL OUT_JSONL"""
import sys, json, tarfile, re

tar_path, out_path = sys.argv[1], sys.argv[2]
out = open(out_path, "w")
n = 0
bad = 0
name_re = re.compile(r"/cves/(\d{4})/[^/]+/(CVE-\d{4}-\d+)\.json$")
top = None
with tarfile.open(tar_path, mode="r|gz") as tf:
    for ti in tf:
        if top is None:
            top = ti.name.split("/")[0]
        if not ti.isfile():
            continue
        m = name_re.search(ti.name)
        if not m:
            continue
        f = tf.extractfile(ti)
        try:
            d = json.loads(f.read().decode("utf-8"))
        except Exception:
            bad += 1
            continue
        md = d.get("cveMetadata") or {}
        cont = d.get("containers") or {}
        cna = cont.get("cna") or {}
        adp = cont.get("adp") or []
        aff = [a for a in (cna.get("affected") or []) if isinstance(a, dict)]
        desc = " ".join((x.get("value") or "") for x in (cna.get("descriptions") or []) if isinstance(x, dict))
        vend = [(a.get("vendor") or "") for a in aff]
        prod = [(a.get("product") or "") for a in aff]
        has_ver = False
        has_rng = False
        for a in aff:
            for v in a.get("versions") or []:
                if not isinstance(v, dict):
                    continue
                if v.get("version") not in (None, "", "n/a", "unspecified", "*", "0"):
                    has_ver = True
                if v.get("lessThan") or v.get("lessThanOrEqual") or v.get("changes"):
                    has_rng = True
        vec = None
        vec_src = None
        mets = [("cna", x) for x in (cna.get("metrics") or [])]
        for a in adp:
            if isinstance(a, dict):
                sn = (a.get("providerMetadata") or {}).get("shortName")
                mets += [(sn, x) for x in (a.get("metrics") or [])]
        for src, me in mets:
            if not isinstance(me, dict):
                continue
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if isinstance(me.get(k), dict) and me[k].get("vectorString"):
                    vec = me[k]["vectorString"]
                    vec_src = src
                    break
            if vec:
                break
        rec = {
            "id": md.get("cveId"),
            "dir": m.group(1),
            "state": md.get("state"),
            "pub": (md.get("datePublished") or "")[:10],
            "asg": md.get("assignerShortName"),
            "v0": vend[0] if vend else "",
            "p0": prod[0] if prod else "",
            "vend": vend[:6],
            "prod": prod[:6],
            "naff": len(aff),
            "ver": has_ver,
            "rng": has_rng,
            "cna_cvss": bool(cna.get("metrics")),
            "cna_cpe": any(a.get("cpes") for a in aff) or bool(cna.get("cpeApplicability")),
            "pkg": any((a.get("packageName") or a.get("collectionURL") or a.get("repo")) for a in aff),
            "progfiles": any(a.get("programFiles") for a in aff),
            "modules": any((a.get("modules") or a.get("programRoutines")) for a in aff),
            "platforms": any(a.get("platforms") for a in aff),
            "conf": bool(cna.get("configurations")),
            "work": bool(cna.get("workarounds")),
            "tags": cna.get("tags") or [],
            "adp": [(a.get("providerMetadata") or {}).get("shortName") for a in adp if isinstance(a, dict)],
            "vec": vec,
            "vec_src": vec_src,
            "desc": desc[:3000],
        }
        out.write(json.dumps(rec) + "\n")
        n += 1
print("top", top, "records", n, "bad", bad)
