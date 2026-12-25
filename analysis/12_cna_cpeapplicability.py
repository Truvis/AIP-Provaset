#!/usr/bin/env python3
"""Fourth streaming pass: shape of CNA-supplied cpeApplicability blocks (CVE JSON 5.1+),
per publication year. Does the CNA-side structured applicability ever express a
"running on / with" condition (AND node plus a cpeMatch with vulnerable == false)?

Usage: python3 -I 12_cna_cpeapplicability.py <tar.gz path> <results.json>
"""
import collections
import json
import sys
import tarfile
import time

YEARS = ("2024", "2025", "2026")


def main():
    src, results = sys.argv[1], sys.argv[2]
    res = {y: collections.Counter() for y in YEARS}
    who = {y: collections.Counter() for y in YEARS}
    example = {}
    with open(src, "rb") as fh:
        tf = tarfile.open(fileobj=fh, mode="r|gz")
        for member in tf:
            base = member.name.rsplit("/", 1)[-1]
            if not (member.isfile() and base.startswith("CVE-") and base.endswith(".json")):
                continue
            rec = json.load(tf.extractfile(member))
            meta = rec.get("cveMetadata") or {}
            if meta.get("state") != "PUBLISHED":
                continue
            y = str(meta.get("datePublished") or "")[:4]
            if y not in YEARS:
                continue
            cna = (rec.get("containers") or {}).get("cna") or {}
            ca = cna.get("cpeApplicability") or []
            res[y]["published"] += 1
            if not ca:
                continue
            r = res[y]
            r["with_cpeApplicability"] += 1
            and_nonvuln = False
            any_nonvuln = False
            bounds = False
            wildcard_only = True
            n_match = 0
            for conf in ca:
                conf_and = str(conf.get("operator", "")).upper() == "AND"
                nonv = False
                r["blocks_operator_" + str(conf.get("operator"))] += 1
                r["blocks_with_%s_nodes" % ("1" if len(conf.get("nodes") or []) == 1 else "2plus")] += 1
                for node in conf.get("nodes") or []:
                    for m in node.get("cpeMatch") or []:
                        n_match += 1
                        if m.get("vulnerable") is False:
                            nonv = True
                            any_nonvuln = True
                        else:
                            if any(k in m for k in ("versionStartIncluding", "versionStartExcluding",
                                                    "versionEndIncluding", "versionEndExcluding")):
                                bounds = True
                                wildcard_only = False
                            else:
                                f = str(m.get("criteria", "")).split(":")
                                if len(f) > 5 and f[5] not in ("*", "-"):
                                    wildcard_only = False
                if conf_and and nonv and len(conf.get("nodes") or []) > 1:
                    and_nonvuln = True
                if nonv:
                    r["nonvulnerable_blocks_operator_%s_nodes_%d" % (conf.get("operator"), min(2, len(conf.get("nodes") or [])))] += 1
                    if y == "2026" and len(example) < 2 and len(json.dumps(conf)) < 900:
                        example[meta.get("cveId") + " (" + str(meta.get("assignerShortName")) + ")"] = conf
            if n_match == 0:
                r["cpeApplicability_without_any_cpeMatch"] += 1
            if and_nonvuln:
                r["and_node_with_nonvulnerable_cpeMatch"] += 1
                who[y][meta.get("assignerShortName")] += 1
                if y == "2026" and len(example) < 2:
                    example[meta.get("cveId")] = ca[0]
            if any_nonvuln:
                r["any_nonvulnerable_cpeMatch"] += 1
            if bounds:
                r["with_version_range_bounds"] += 1
            if n_match and wildcard_only:
                r["only_wildcard_version_no_bounds"] += 1
    out = {"generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "years": {}}
    for y in YEARS:
        r = res[y]
        n = r["with_cpeApplicability"] or 1
        out["years"][y] = {
            "counts": dict(r),
            "pct_of_records_with_cpeApplicability": {k: round(100.0 * v / n, 2) for k, v in r.items()
                                                     if k not in ("published", "with_cpeApplicability")},
            "and_nonvulnerable_top10_cnas": who[y].most_common(10),
        }
    out["examples_2026_and_nonvulnerable"] = example
    with open(results, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1)[:5000])


if __name__ == "__main__":
    main()
