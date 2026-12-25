#!/usr/bin/env python3
"""CISA KEV and EPSS statistics, joined with the CVE List flags and NVD data.

Inputs
  kev.json            https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  epss csv.gz         https://epss.empiricalsecurity.com/epss_scores-current.csv.gz  (URL from https://www.first.org/epss/data)
  cve_flags.json.gz   written by 01_cvelist_stats.py
  nvd_haskev_*.json   pages of https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000 (optional)

Usage: python3 -I 03_kev_epss.py <kev.json> <epss.csv.gz> <cve_flags.json.gz> <nvd_cache_dir> <results.json>
"""
import collections
import csv
import datetime
import gzip
import json
import os
import statistics
import sys
import time


def pct(a, b):
    return round(100.0 * a / b, 2) if b else None


def main():
    kev_path, epss_path, flags_path, nvd_dir, results = sys.argv[1:6]
    kev = json.load(open(kev_path))
    vul = kev["vulnerabilities"]
    ids = [v["cveID"].upper() for v in vul]
    n = len(vul)

    # ---------- EPSS ----------
    epss = {}
    with gzip.open(epss_path, "rt") as f:
        header = f.readline().strip()
        for row in csv.DictReader(f):
            epss[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
    scores = [s for s, _ in epss.values()]
    thr = {}
    for t in (0.01, 0.05, 0.1, 0.2, 0.5, 0.9):
        thr[f"gt_{t}"] = sum(1 for s in scores if s > t)
    by_year = collections.defaultdict(lambda: collections.Counter())
    for c, (s, _) in epss.items():
        y = c.split("-")[1]
        by_year[y]["scored"] += 1
        if s > 0.1:
            by_year[y]["gt_0.1"] += 1
        if s > 0.5:
            by_year[y]["gt_0.5"] += 1
    epss_out = {
        "file_header": header,
        "cves_scored": len(epss),
        "thresholds": thr,
        "thresholds_pct": {k: pct(v, len(epss)) for k, v in thr.items()},
        "median_score": statistics.median(scores),
        "mean_score": round(statistics.mean(scores), 5),
        "by_cve_id_year": {y: dict(by_year[y]) for y in sorted(by_year) if y >= "2020"},
    }

    # ---------- KEV ----------
    added = collections.Counter(v["dateAdded"][:4] for v in vul)
    idyear = collections.Counter(i.split("-")[1] for i in ids)
    vendors = collections.Counter(v["vendorProject"] for v in vul)
    products = collections.Counter(f'{v["vendorProject"]} {v["product"]}' for v in vul)
    ransom = collections.Counter(v.get("knownRansomwareCampaignUse") for v in vul)
    triage = collections.Counter(str(v.get("forensicTriage")) for v in vul)
    cwes = collections.Counter(c for v in vul for c in v.get("cwes") or [])
    fields = collections.Counter(k for v in vul for k in v)
    lag = collections.defaultdict(list)
    for v in vul:
        try:
            a = datetime.date.fromisoformat(v["dateAdded"])
            d = datetime.date.fromisoformat(v["dueDate"])
            lag[v["dateAdded"][:4]].append((d - a).days)
        except Exception:
            pass
    same_year = collections.Counter()
    for v in vul:
        ay = v["dateAdded"][:4]
        same_year[ay + ("_cve_id_same_year" if v["cveID"].split("-")[1] == ay else "_older_cve")] += 1

    # ---------- join with CVE List flags ----------
    fl = json.load(gzip.open(flags_path, "rt"))
    names = fl["flag_names"]
    flags = fl["flags"]
    join = collections.Counter()
    join_recent = collections.Counter()
    recent = {v["cveID"].upper() for v in vul if v["dateAdded"] >= "2025-01-01"}
    missing = []
    for i in ids:
        if i not in flags:
            missing.append(i)
            continue
        join["found_published_in_cve_list"] += 1
        if i in recent:
            join_recent["found_published_in_cve_list"] += 1
        bits = flags[i][0]
        for b, nm in enumerate(names):
            if bits & (1 << b):
                join[nm] += 1
                if i in recent:
                    join_recent[nm] += 1
    found = join["found_published_in_cve_list"]
    found_recent = join_recent["found_published_in_cve_list"]

    # all-CVE baseline for the same flags (all published, all years)
    base = collections.Counter()
    for bits, _ in flags.values():
        for b, nm in enumerate(names):
            if bits & (1 << b):
                base[nm] += 1

    # ---------- EPSS for KEV ----------
    kev_scores = [epss[i][0] for i in ids if i in epss]
    kev_epss = {
        "kev_cves_with_epss": len(kev_scores),
        "kev_epss_gt_0.1": sum(1 for s in kev_scores if s > 0.1),
        "kev_epss_gt_0.5": sum(1 for s in kev_scores if s > 0.5),
        "kev_epss_gt_0.9": sum(1 for s in kev_scores if s > 0.9),
        "kev_epss_lt_0.01": sum(1 for s in kev_scores if s < 0.01),
        "kev_epss_median": statistics.median(kev_scores) if kev_scores else None,
    }
    kevset = set(ids)
    hi = [c for c, (s, _) in epss.items() if s > 0.5]
    kev_epss["epss_gt_0.5_total"] = len(hi)
    kev_epss["epss_gt_0.5_also_in_kev"] = sum(1 for c in hi if c in kevset)

    # ---------- NVD hasKev ----------
    nvd_out = None
    pages = sorted(f for f in os.listdir(nvd_dir) if f.startswith("nvd_haskev_")) if os.path.isdir(nvd_dir) else []
    if pages:
        st = collections.Counter()
        c = collections.Counter()
        seen = set()
        for fn in pages:
            d = json.load(open(os.path.join(nvd_dir, fn)))
            for item in d["vulnerabilities"]:
                cve = item["cve"]
                if cve["id"] in seen:
                    continue
                seen.add(cve["id"])
                st[cve.get("vulnStatus")] += 1
                confs = cve.get("configurations") or []
                has = False
                andnv = False
                bounds = False
                for conf in confs:
                    conf_and = str(conf.get("operator", "")).upper() == "AND"
                    nonv = False
                    for node in conf.get("nodes") or []:
                        for m in node.get("cpeMatch") or []:
                            has = True
                            if m.get("vulnerable") is False:
                                nonv = True
                            elif any(k in m for k in ("versionStartIncluding", "versionStartExcluding",
                                                      "versionEndIncluding", "versionEndExcluding")):
                                bounds = True
                    if conf_and and nonv:
                        andnv = True
                if has:
                    c["has_configurations"] += 1
                if andnv:
                    c["and_with_nonvulnerable_cpeMatch"] += 1
                if bounds:
                    c["conf_with_version_range_bounds"] += 1
                if cve.get("cisaExploitAdd"):
                    c["has_cisaExploitAdd"] += 1
        nvd_out = {
            "query": "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev",
            "records": len(seen),
            "kev_ids_missing_from_nvd_haskev": sorted(kevset - seen)[:50],
            "kev_ids_missing_count": len(kevset - seen),
            "vulnStatus": dict(st.most_common()),
            "counts": dict(c),
            "pct": {k: pct(v, len(seen)) for k, v in c.items()},
        }

    out = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "kev": {
            "catalogVersion": kev.get("catalogVersion"),
            "dateReleased": kev.get("dateReleased"),
            "declared_count": kev.get("count"),
            "entries": n,
            "distinct_cves": len(set(ids)),
            "record_fields": dict(fields),
            "additions_per_dateAdded_year": dict(sorted(added.items())),
            "entries_by_cve_id_year": dict(sorted(idyear.items())),
            "added_year_vs_cve_year": dict(sorted(same_year.items())),
            "distinct_vendorProject": len(vendors),
            "top25_vendors": vendors.most_common(25),
            "top15_vendor_products": products.most_common(15),
            "knownRansomwareCampaignUse": dict(ransom),
            "knownRansomwareCampaignUse_known_pct": pct(ransom.get("Known", 0), n),
            "forensicTriage": dict(triage),
            "top15_cwes": cwes.most_common(15),
            "entries_without_cwe": sum(1 for v in vul if not v.get("cwes")),
            "due_minus_added_days_median_by_year": {y: statistics.median(v) for y, v in sorted(lag.items())},
        },
        "kev_join_cve_list": {
            "kev_ids_not_published_in_cve_list": missing,
            "counts": dict(join),
            "pct_of_found": {k: pct(v, found) for k, v in join.items()},
            "added_2025_or_later_counts": dict(join_recent),
            "added_2025_or_later_pct": {k: pct(v, found_recent) for k, v in join_recent.items()},
            "baseline_all_published_cves": len(flags),
            "baseline_pct_all_published_cves": {k: pct(v, len(flags)) for k, v in base.items()},
        },
        "kev_join_epss": kev_epss,
        "kev_join_nvd": nvd_out,
        "epss": epss_out,
    }
    with open(results, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
