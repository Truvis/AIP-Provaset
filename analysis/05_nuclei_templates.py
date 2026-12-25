#!/usr/bin/env python3
"""Count nuclei-templates that carry a CVE identifier and join with CISA KEV.

Templates are only read as text / parsed with yaml.safe_load. Nothing is executed.

Usage: python3 -I 05_nuclei_templates.py <nuclei-templates checkout> <kev.json> <results.json> [cve_flags.json.gz]

A template "carries a CVE identifier" when info.classification.cve-id holds one or more
CVE-YYYY-N ids (primary definition). The template id and file path are used as a
secondary signal and reported separately.
"""
import collections
import gzip
import json
import os
import re
import subprocess
import sys
import time

import yaml

try:
    Loader = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    Loader = yaml.SafeLoader

CVE_RE = re.compile(r"CVE-(\d{4})-(\d{4,})", re.I)


def main():
    root, kev_path, results = sys.argv[1], sys.argv[2], sys.argv[3]
    flags_path = sys.argv[4] if len(sys.argv) > 4 else None
    kev = json.load(open(kev_path))
    kev_ids = {v["cveID"].upper() for v in kev["vulnerabilities"]}
    kev_year_added = {v["cveID"].upper(): v["dateAdded"][:4] for v in kev["vulnerabilities"]}

    n_yaml = 0
    n_templates = 0
    parse_fail = 0
    with_cve_class = 0
    with_cve_id_only = 0
    by_dir = collections.Counter()
    by_dir_all = collections.Counter()
    cve_templates_by_cveyear = collections.Counter()
    distinct = set()
    cve_by_dir = collections.defaultdict(set)
    sev = collections.Counter()
    tagc = collections.Counter()
    feat = collections.Counter()
    multi = 0
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d != ".git"]
        for f in fn:
            if not f.endswith((".yaml", ".yml")):
                continue
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, root)
            top = rel.split(os.sep)[0]
            if top in ("workflows", "profiles", "helpers", ".github") or os.sep not in rel:
                continue
            n_yaml += 1
            try:
                txt = open(path, encoding="utf-8", errors="replace").read()
                doc = yaml.load(txt, Loader=Loader)
            except Exception:
                parse_fail += 1
                doc = None
            if not isinstance(doc, dict) or "id" not in doc:
                continue
            n_templates += 1
            by_dir_all[top] += 1
            info = doc.get("info") or {}
            cls = info.get("classification") or {}
            raw = cls.get("cve-id") if isinstance(cls, dict) else None
            ids = set()
            if raw:
                for m in CVE_RE.finditer(json.dumps(raw)):
                    ids.add(f"CVE-{m.group(1)}-{m.group(2)}")
            id_m = CVE_RE.fullmatch(str(doc.get("id", "")).strip())
            if not ids and id_m:
                with_cve_id_only += 1
                ids.add(f"CVE-{id_m.group(1)}-{id_m.group(2)}")
            elif ids:
                with_cve_class += 1
            if not ids:
                continue
            if len(ids) > 1:
                multi += 1
            by_dir[top] += 1
            sev[str(info.get("severity"))] += 1
            tags = info.get("tags") or ""
            tags = [t.strip() for t in (tags.split(",") if isinstance(tags, str) else tags)]
            for t in tags:
                if t in ("kev", "vkev", "intrusive", "oast", "passive", "authenticated", "rce", "local",
                         "wordpress", "wp-plugin", "vuln"):
                    tagc[t] += 1
            meta = info.get("metadata") or {}
            if isinstance(meta, dict) and meta.get("verified") is True:
                feat["metadata.verified_true"] += 1
            if "compare_versions(" in txt:
                feat["uses_compare_versions_dsl"] += 1
            if "interactsh" in txt:
                feat["uses_interactsh_oast"] += 1
            if re.search(r"^\s*-?\s*type:\s*dsl", txt, re.M):
                feat["uses_dsl_matcher"] += 1
            if "flow:" in txt:
                feat["uses_flow"] += 1
            for i in ids:
                distinct.add(i)
                cve_by_dir[top].add(i)
            for y in {i.split("-")[1] for i in ids}:
                cve_templates_by_cveyear[y] += 1

    distinct_by_year = collections.Counter(i.split("-")[1] for i in distinct)
    overlap = distinct & kev_ids
    kev_by_added = collections.Counter(kev_year_added.values())
    overlap_by_added = collections.Counter(kev_year_added[i] for i in overlap)
    # KEV coverage restricted to network-reachable template families
    remote_dirs = ("http", "network", "javascript", "ssl", "dns", "headless", "dast", "websocket")
    remote = set().union(*[cve_by_dir[d] for d in remote_dirs if d in cve_by_dir]) if cve_by_dir else set()
    out = {
        "repo": "https://github.com/projectdiscovery/nuclei-templates",
        "commit": subprocess.run(["git", "-C", root, "log", "-1", "--format=%H %cI"],
                                 capture_output=True, text=True).stdout.strip(),
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "yaml_files_scanned_excluding_workflows_profiles_helpers": n_yaml,
        "yaml_parse_failures": parse_fail,
        "templates_with_id": n_templates,
        "templates_by_top_dir": dict(by_dir_all.most_common()),
        "templates_with_classification_cve_id": with_cve_class,
        "templates_with_cve_only_in_template_id": with_cve_id_only,
        "templates_carrying_cve_total": with_cve_class + with_cve_id_only,
        "templates_with_multiple_cve_ids": multi,
        "cve_templates_by_top_dir": dict(by_dir.most_common()),
        "cve_templates_by_cve_year": dict(sorted(cve_templates_by_cveyear.items())),
        "distinct_cves": len(distinct),
        "distinct_cves_by_cve_year": dict(sorted(distinct_by_year.items())),
        "distinct_cves_by_top_dir": {k: len(v) for k, v in sorted(cve_by_dir.items(), key=lambda kv: -len(kv[1]))},
        "cve_template_severity": dict(sev.most_common()),
        "cve_template_selected_tags": dict(tagc.most_common()),
        "cve_template_features": dict(feat.most_common()),
        "kev_total": len(kev_ids),
        "kev_catalogVersion": kev.get("catalogVersion"),
        "kev_overlap_distinct_cves": len(overlap),
        "kev_overlap_pct_of_kev": round(100.0 * len(overlap) / len(kev_ids), 2),
        "kev_overlap_pct_of_nuclei_cves": round(100.0 * len(overlap) / max(1, len(distinct)), 2),
        "kev_overlap_remote_protocol_templates_only": len(remote & kev_ids),
        "kev_overlap_by_kev_dateAdded_year": {
            y: [overlap_by_added.get(y, 0), kev_by_added[y], round(100.0 * overlap_by_added.get(y, 0) / kev_by_added[y], 1)]
            for y in sorted(kev_by_added)},
    }
    if flags_path and os.path.exists(flags_path):
        fl = json.load(gzip.open(flags_path, "rt"))["flags"]
        pub = collections.Counter(v[1] for v in fl.values())
        out["nuclei_distinct_cves_found_in_cve_list_as_published"] = sum(1 for i in distinct if i in fl)
        out["nuclei_cve_coverage_of_published_by_datePublished_year"] = {}
        cov = collections.Counter(fl[i][1] for i in distinct if i in fl)
        for y in ("2021", "2022", "2023", "2024", "2025", "2026"):
            out["nuclei_cve_coverage_of_published_by_datePublished_year"][y] = [
                cov.get(y, 0), pub.get(y, 0), round(100.0 * cov.get(y, 0) / max(1, pub.get(y, 0)), 2)]
    with open(results, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
