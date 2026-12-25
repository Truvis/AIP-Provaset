#!/usr/bin/env python3
"""Sample the NVD CVE API 2.0 (no API key) over publication-date windows.

Rate limit respected: public limit is 5 requests per rolling 30 seconds without a key,
this script sleeps 7 s between calls and backs off on 403/429/503.
Each window must be <= 120 days (API constraint), resultsPerPage = 2000 (API maximum).

Usage: python3 -I 02_nvd_sample.py <cache_dir> <results.json> [fetch|stats|both]

Definitions:
  * has_configurations      : cve.configurations is a non-empty list with >= 1 cpeMatch.
  * running_on_with pattern : a configuration object whose operator is "AND" and that contains
                              at least one cpeMatch with vulnerable == false (NVD's encoding of
                              "vulnerable software X when running on / with platform Y").
"""
import collections
import json
import os
import statistics
import subprocess
import sys
import time

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
WINDOWS = [
    ("2024-06", "2024-06-01T00:00:00.000Z", "2024-06-30T23:59:59.999Z"),
    ("2025-06", "2025-06-01T00:00:00.000Z", "2025-06-30T23:59:59.999Z"),
    ("2026-09", "2026-09-01T00:00:00.000Z", "2026-09-30T23:59:59.999Z"),
    ("2026-10", "2026-10-01T00:00:00.000Z", "2026-10-31T23:59:59.999Z"),
    ("2026-11", "2026-11-01T00:00:00.000Z", "2026-11-30T23:59:59.999Z"),
]
PAGE = 2000
SLEEP = 7.0


def get(url, dest):
    for attempt in range(6):
        p = subprocess.run(
            ["curl", "-sS", "--compressed", "-m", "180", "-A", "Mozilla/5.0 (research-client)",
             "-o", dest, "-w", "%{http_code}", url],
            capture_output=True, text=True)
        code = p.stdout.strip()
        if code == "200":
            try:
                with open(dest) as f:
                    return json.load(f)
            except Exception:
                pass
        wait = 15 * (attempt + 1)
        print(f"  http={code} retry in {wait}s", file=sys.stderr, flush=True)
        time.sleep(wait)
    raise SystemExit(f"failed: {url}")


def fetch(cache):
    for label, start, end in WINDOWS:
        idx = 0
        total = None
        while total is None or idx < total:
            dest = os.path.join(cache, f"nvd_{label}_{idx:06d}.json")
            if os.path.exists(dest):
                with open(dest) as f:
                    d = json.load(f)
            else:
                url = f"{API}?pubStartDate={start}&pubEndDate={end}&resultsPerPage={PAGE}&startIndex={idx}"
                d = get(url, dest)
                time.sleep(SLEEP)
            total = d["totalResults"]
            print(f"{label} startIndex={idx} got={len(d['vulnerabilities'])} total={total}", file=sys.stderr, flush=True)
            idx += PAGE


def stats(cache):
    out = {"api": API, "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "windows": {}}
    for label, start, end in WINDOWS:
        files = sorted(f for f in os.listdir(cache) if f.startswith(f"nvd_{label}_"))
        c = collections.Counter()
        status = collections.Counter()
        conf_by_status = collections.Counter()
        tags = collections.Counter()
        parts = collections.Counter()
        keys = collections.Counter()
        match_counts = []
        seen = set()
        total = None
        ts = None
        for fn in files:
            with open(os.path.join(cache, fn)) as f:
                d = json.load(f)
            total = d["totalResults"]
            ts = d.get("timestamp")
            for v in d["vulnerabilities"]:
                cve = v["cve"]
                if cve["id"] in seen:
                    continue
                seen.add(cve["id"])
                st = cve.get("vulnStatus")
                status[st] += 1
                for k in cve:
                    keys[k] += 1
                for t in cve.get("cveTags") or []:
                    for tg in t.get("tags") or []:
                        tags[tg] += 1
                confs = cve.get("configurations") or []
                n_match = 0
                has_and_nonvuln = False
                has_nonvuln = False
                has_bounds = False
                has_exact = False
                has_wild = False
                for conf in confs:
                    conf_and = str(conf.get("operator", "")).upper() == "AND"
                    conf_nonvuln = False
                    for node in conf.get("nodes") or []:
                        for m in node.get("cpeMatch") or []:
                            n_match += 1
                            crit = str(m.get("criteria", ""))
                            fields = crit.split(":")
                            if m.get("vulnerable") is False:
                                conf_nonvuln = True
                                has_nonvuln = True
                            else:
                                if len(fields) > 5:
                                    parts[fields[2]] += 1
                                    if any(k in m for k in ("versionStartIncluding", "versionStartExcluding",
                                                            "versionEndIncluding", "versionEndExcluding")):
                                        has_bounds = True
                                    elif fields[5] in ("*", "-"):
                                        has_wild = True
                                    else:
                                        has_exact = True
                    if conf_and and conf_nonvuln:
                        has_and_nonvuln = True
                if n_match:
                    c["has_configurations"] += 1
                    conf_by_status[st] += 1
                    match_counts.append(n_match)
                    if has_and_nonvuln:
                        c["and_with_nonvulnerable_cpeMatch"] += 1
                    if has_nonvuln:
                        c["any_nonvulnerable_cpeMatch"] += 1
                    if has_bounds:
                        c["conf_with_version_range_bounds"] += 1
                    if has_exact:
                        c["conf_with_exact_version_cpe"] += 1
                    if has_wild and not has_bounds and not has_exact:
                        c["conf_only_wildcard_version_no_bounds"] += 1
                if cve.get("affected"):
                    c["has_affected_passthrough_field"] += 1
                met = cve.get("metrics") or {}
                nvd_primary = False
                any_cvss = False
                for k, arr in met.items():
                    if k.startswith("cvssMetric"):
                        any_cvss = True
                        for m in arr:
                            if m.get("source") == "nvd@nist.gov":
                                nvd_primary = True
                    if k.lower().startswith("ssvc"):
                        c["has_ssvc_metric"] += 1
                if any_cvss:
                    c["any_cvss"] += 1
                if nvd_primary:
                    c["nvd_authored_cvss"] += 1
                if cve.get("weaknesses"):
                    c["has_weaknesses"] += 1
                if any(w.get("source") == "nvd@nist.gov" for w in cve.get("weaknesses") or []):
                    c["nvd_authored_cwe"] += 1
        n = len(seen) or 1
        out["windows"][label] = {
            "pubStartDate": start, "pubEndDate": end, "api_totalResults": total, "api_timestamp": ts,
            "records_fetched": len(seen),
            "vulnStatus": dict(status.most_common()),
            "vulnStatus_pct": {k: round(100.0 * v / n, 2) for k, v in status.most_common()},
            "counts": dict(sorted(c.items())),
            "pct_of_all": {k: round(100.0 * v / n, 2) for k, v in sorted(c.items())},
            "pct_of_records_with_configurations": {
                k: round(100.0 * c[k] / (c["has_configurations"] or 1), 2)
                for k in ("and_with_nonvulnerable_cpeMatch", "any_nonvulnerable_cpeMatch",
                          "conf_with_version_range_bounds", "conf_with_exact_version_cpe",
                          "conf_only_wildcard_version_no_bounds")},
            "configurations_by_vulnStatus": {
                k: [conf_by_status.get(k, 0), v, round(100.0 * conf_by_status.get(k, 0) / v, 1)]
                for k, v in status.most_common()},
            "cpeMatch_per_cve_with_conf": {
                "median": statistics.median(match_counts) if match_counts else None,
                "mean": round(statistics.mean(match_counts), 1) if match_counts else None,
                "max": max(match_counts) if match_counts else None},
            "vulnerable_cpe_part": dict(parts),
            "cveTags": dict(tags),
            "top_level_keys": dict(keys),
        }
    return out


def main():
    cache, results = sys.argv[1], sys.argv[2]
    mode = sys.argv[3] if len(sys.argv) > 3 else "both"
    if mode in ("fetch", "both"):
        fetch(cache)
    if mode in ("stats", "both"):
        out = stats(cache)
        with open(results, "w") as f:
            json.dump(out, f, indent=1)
        print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
