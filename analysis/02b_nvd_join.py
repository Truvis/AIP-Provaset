#!/usr/bin/env python3
"""Join the cached NVD API pages (written by 02_nvd_sample.py) with the CVE List flags
(written by 01_cvelist_stats.py) for the three 2026 windows combined (2026-09..2026-11).

Questions:
  * which CNAs (NVD sourceIdentifier) get analysed and which get Deferred
  * does a CNA-supplied cpeApplicability block predict NVD configurations
  * union coverage: NVD configurations OR CNA structured range OR neither

Usage: python3 -I 02b_nvd_join.py <nvd_cache_dir> <cve_flags.json.gz> <nvd_sources.json or ''> <results.json>
"""
import collections
import gzip
import json
import os
import sys
import time


def main():
    cache, flags_path, sources_path, results = sys.argv[1:5]
    fl = json.load(gzip.open(flags_path, "rt"))
    names = fl["flag_names"]
    bit = {n: 1 << i for i, n in enumerate(names)}
    flags = fl["flags"]
    src_name = {}
    if sources_path and os.path.exists(sources_path):
        for s in json.load(open(sources_path)).get("sources", []):
            for ident in s.get("sourceIdentifiers") or []:
                src_name[ident] = s.get("name")
    by_src = collections.defaultdict(collections.Counter)
    c = collections.Counter()
    seen = set()
    for fn in sorted(os.listdir(cache)):
        if not fn.startswith(("nvd_2026-09_", "nvd_2026-10_", "nvd_2026-11_")):
            continue
        d = json.load(open(os.path.join(cache, fn)))
        for item in d["vulnerabilities"]:
            cve = item["cve"]
            cid = cve["id"]
            if cid in seen:
                continue
            seen.add(cid)
            st = cve.get("vulnStatus")
            if st == "Rejected":
                c["rejected"] += 1
                continue
            c["non_rejected"] += 1
            has_conf = any(m for conf in cve.get("configurations") or [] for node in conf.get("nodes") or []
                           for m in node.get("cpeMatch") or [])
            src = cve.get("sourceIdentifier")
            label = src_name.get(src, src)
            by_src[label]["n"] += 1
            by_src[label][st] += 1
            if has_conf:
                by_src[label]["nvd_conf"] += 1
                c["nvd_conf"] += 1
            f = flags.get(cid)
            if f is None:
                c["not_in_cve_list_flags"] += 1
                continue
            b = f[0]
            cna_applic = bool(b & bit["cna_cpeApplicability"])
            cna_cpe_any = bool(b & (bit["cna_cpeApplicability"] | bit["cna_cpes"]))
            cna_range = bool(b & bit["structured_range_real_bound"])
            c["joined"] += 1
            if cna_applic:
                c["cna_cpeApplicability"] += 1
                if has_conf:
                    c["cna_cpeApplicability_and_nvd_conf"] += 1
            else:
                c["no_cna_cpeApplicability"] += 1
                if has_conf:
                    c["no_cna_cpeApplicability_and_nvd_conf"] += 1
            if cna_cpe_any:
                c["cna_any_cpe"] += 1
            if has_conf or cna_cpe_any:
                c["cpe_from_nvd_or_cna"] += 1
            if has_conf and cna_range:
                c["nvd_conf_and_cna_range"] += 1
            elif has_conf:
                c["nvd_conf_only"] += 1
            elif cna_range:
                c["cna_range_only"] += 1
            else:
                c["neither_nvd_conf_nor_cna_range"] += 1
    top = sorted(by_src.items(), key=lambda kv: -kv[1]["n"])[:25]
    rows = []
    for label, k in top:
        n = k["n"]
        rows.append({
            "source": label, "records": n,
            "analyzed_or_modified_pct": round(100.0 * (k["Analyzed"] + k["Modified"]) / n, 1),
            "deferred_pct": round(100.0 * k["Deferred"] / n, 1),
            "awaiting_or_received_or_undergoing_pct": round(
                100.0 * (k["Awaiting Analysis"] + k["Received"] + k["Undergoing Analysis"]) / n, 1),
            "nvd_configurations_pct": round(100.0 * k["nvd_conf"] / n, 1),
        })
    j = c["joined"] or 1
    out = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "windows": "2026-09-01 .. 2026-11-30 by NVD published date",
        "counts": dict(c),
        "pct_of_joined": {k: round(100.0 * v / j, 2) for k, v in c.items()},
        "p_nvd_conf_given_cna_cpeApplicability": round(
            100.0 * c["cna_cpeApplicability_and_nvd_conf"] / max(1, c["cna_cpeApplicability"]), 2),
        "p_nvd_conf_given_no_cna_cpeApplicability": round(
            100.0 * c["no_cna_cpeApplicability_and_nvd_conf"] / max(1, c["no_cna_cpeApplicability"]), 2),
        "top25_sources": rows,
    }
    with open(results, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
