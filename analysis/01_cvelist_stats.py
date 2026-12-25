#!/usr/bin/env python3
"""First-party statistics over the full CVE List (CVE JSON 5.x records).

Input : a local copy of
        https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main
        (read in tarfile streaming mode "r|gz", nothing is unpacked to disk),
        or the URL itself (then the HTTP body is streamed straight into tarfile).
Output: results JSON (per publication-year statistics), a per-CVE flag file
        used by the KEV / Nuclei joins, and dumps of every CNA "configurations",
        "workarounds" and "solutions" text for 2025 and 2026 (for sampling).

Usage : python3 -I 01_cvelist_stats.py <tar.gz path or URL> <out_dir_for_big_files> <results.json>

Definitions (kept deliberately explicit, they drive every percentage):
  * population         : records with cveMetadata.state == "PUBLISHED", bucketed by
                         the calendar year of cveMetadata.datePublished (UTC string prefix).
  * real vendor+product: at least one containers.cna.affected[] entry whose vendor AND
                         product are both non-placeholder strings (see PLACEHOLDER).
  * structured range   : at least one versions[] object carrying lessThan or lessThanOrEqual.
  * bare version only  : versions[] present, but no object carries lessThan/lessThanOrEqual.
                         Sub-classified by what the bare "version" strings look like:
                         exact (an enumerated version), textual range ("< 1.2", "before 1.2",
                         "1.0 through 1.4" ...), or placeholder ("n/a", "unspecified", "*").
"""
import collections
import gzip
import io
import json
import random
import re
import sys
import tarfile
import time
import urllib.request

YEARS = ("2024", "2025", "2026")
PLACEHOLDER = {
    "", "n/a", "na", "n\\a", "unknown", "unspecified", "-", "--", "none", "null", "not applicable",
    "[unknown]", "[n/a]", "undefined", "tbd", "various", "multiple", "?", "*", "not specified",
    "unkown", "not available", "not defined", "n.a.", "n/a.", "[undefined]",
}
VERSION_PLACEHOLDER = PLACEHOLDER | {
    "all", "all versions", "any", "all version", "0", "*", "unspecified version", "see references",
    "see advisory", "see vendor advisory", "not down converted", "unknown version", "latest",
}
TEXT_RANGE_RE = re.compile(
    r"(<|>|≤|≥|\bbefore\b|\bprior\b|\bthrough\b|\bthru\b|\bearlier\b|\bup to\b|\bbelow\b|\blater\b|\buntil\b"
    r"|\bto\b|\bolder\b|\bnewer\b|\band above\b|\bsince\b|\bfrom\b|\bbetween\b|\.x\b|\.\*|\ball\b|\bversions\b)",
    re.I,
)
COMMIT_URL_RE = re.compile(
    r"(github\.com/[^/]+/[^/]+/(commit|pull|compare)/|gitlab\.[^/]+/.+/-/(commit|merge_requests)/"
    r"|git\.kernel\.org/.+/c/|git\.kernel\.org/.*commit|/commit/[0-9a-f]{7,40}|cgit|gitweb|/\+/[0-9a-f]{7,40})",
    re.I,
)

# bit flags stored per CVE for the later joins
F_REAL_VP, F_RANGE, F_RANGE_REALBOUND, F_BARE_ONLY, F_NO_VERSIONS, F_VERSIONTYPE, F_CNA_CPES, \
    F_CPEAPPLIC, F_CONFIG, F_WORKAROUND, F_SOLUTION, F_PATCH_TAG_CNA, F_PATCH_TAG_ANY, F_CISA_ADP, \
    F_SSVC, F_ADP_CPE, F_COMMIT_URL, F_ADP_KEV, F_BARE_EXACT, F_BARE_TEXTRANGE = (1 << i for i in range(20))
FLAG_NAMES = [
    "real_vendor_product", "structured_range", "structured_range_real_bound", "bare_version_only",
    "no_versions", "versionType", "cna_cpes", "cna_cpeApplicability", "configurations", "workarounds",
    "solutions", "patch_tag_cna", "patch_tag_any_container", "cisa_adp", "ssvc", "adp_cpe",
    "commit_or_patch_url", "adp_kev", "bare_exact_version", "bare_textual_range",
]


def is_real(s):
    return isinstance(s, str) and s.strip().lower() not in PLACEHOLDER


def text_values(items):
    """Return the non-empty 'value' strings of a description-like array."""
    out = []
    if isinstance(items, list):
        for it in items:
            if isinstance(it, dict):
                v = it.get("value")
                if isinstance(v, str) and v.strip():
                    out.append(v.strip())
    return out


def open_stream(src):
    if src.startswith("http://") or src.startswith("https://"):
        req = urllib.request.Request(src, headers={"User-Agent": "Mozilla/5.0 (research-client)"})
        return urllib.request.urlopen(req, timeout=120)
    return open(src, "rb")


def new_year_bucket():
    return {
        "published": 0,
        "counts": collections.Counter(),
        "cna": collections.Counter(),
        "versionType_values": collections.Counter(),
        "ref_tags_cna": collections.Counter(),
        "adp_shortnames": collections.Counter(),
        "config_by_cna": collections.Counter(),
        "workaround_by_cna": collections.Counter(),
        "solution_by_cna": collections.Counter(),
        "cpeapplic_by_cna": collections.Counter(),
        "cna_cpes_by_cna": collections.Counter(),
        "range_by_cna": collections.Counter(),
        "version_shape": collections.Counter(),
        "data_versions": collections.Counter(),
    }


def analyse(rec, bucket):
    """Update the year bucket with one PUBLISHED record and return its flag bitmask."""
    c = bucket["counts"]
    meta = rec.get("cveMetadata", {})
    cna = (rec.get("containers") or {}).get("cna") or {}
    adps = (rec.get("containers") or {}).get("adp") or []
    assigner = meta.get("assignerShortName") or "?"
    bucket["cna"][assigner] += 1
    bucket["data_versions"][str(rec.get("dataVersion"))] += 1
    flags = 0

    affected = cna.get("affected") or []
    real_vp = False
    has_pkg = False
    has_versions = False
    has_range = False
    has_range_real = False
    has_vtype = False
    has_cpes = False
    has_unaffected = False
    has_changes = False
    has_default_status = False
    bare_exact = bare_text = bare_placeholder = 0
    vtypes = set()
    fields = collections.Counter()
    for a in affected:
        if not isinstance(a, dict):
            continue
        if is_real(a.get("vendor")) and is_real(a.get("product")):
            real_vp = True
        if is_real(a.get("packageName")):
            has_pkg = True
        for k in ("programFiles", "programRoutines", "modules", "platforms", "cpes"):
            if a.get(k):
                fields[k] += 1
        for k in ("repo", "packageName", "collectionURL", "packageURL"):
            if isinstance(a.get(k), str) and a.get(k).strip():
                fields[k] += 1
        if a.get("cpes"):
            has_cpes = True
        if a.get("defaultStatus"):
            has_default_status = True
        for v in a.get("versions") or []:
            if not isinstance(v, dict):
                continue
            has_versions = True
            if v.get("versionType"):
                has_vtype = True
                vtypes.add(str(v.get("versionType")).lower())
            if v.get("status") == "unaffected":
                has_unaffected = True
            if v.get("changes"):
                has_changes = True
            lt = v.get("lessThan")
            lte = v.get("lessThanOrEqual")
            if lt is not None or lte is not None:
                has_range = True
                bound = str(lt if lt is not None else lte).strip().lower()
                if bound not in VERSION_PLACEHOLDER:
                    has_range_real = True
            else:
                vs = str(v.get("version", "")).strip()
                lo = vs.lower()
                if lo in VERSION_PLACEHOLDER:
                    bare_placeholder += 1
                elif TEXT_RANGE_RE.search(vs):
                    bare_text += 1
                else:
                    bare_exact += 1

    if affected:
        c["has_affected"] += 1
    if real_vp:
        c["real_vendor_product"] += 1
        flags |= F_REAL_VP
    if real_vp or has_pkg:
        c["real_vendor_product_or_packageName"] += 1
    for k in fields:
        c["field_" + k] += 1
    if has_default_status:
        c["defaultStatus"] += 1
    if has_unaffected:
        c["has_unaffected_version_entry"] += 1
    if has_changes:
        c["has_changes_array"] += 1
    if has_vtype:
        c["versionType"] += 1
        flags |= F_VERSIONTYPE
        for t in vtypes:
            bucket["versionType_values"][t] += 1
    if has_cpes:
        c["cna_cpes"] += 1
        flags |= F_CNA_CPES
        bucket["cna_cpes_by_cna"][assigner] += 1

    # mutually exclusive version-shape classes
    if has_range:
        c["structured_range"] += 1
        flags |= F_RANGE
        bucket["range_by_cna"][assigner] += 1
        if has_range_real:
            c["structured_range_real_bound"] += 1
            flags |= F_RANGE_REALBOUND
            shape = "A_structured_range_real_bound"
        else:
            shape = "A2_structured_range_wildcard_bound_only"
    elif has_versions:
        c["bare_version_only"] += 1
        flags |= F_BARE_ONLY
        if bare_exact:
            shape = "B_bare_exact_versions"
            flags |= F_BARE_EXACT
        elif bare_text:
            shape = "C_bare_textual_range"
            flags |= F_BARE_TEXTRANGE
        else:
            shape = "D_bare_placeholder_only"
    else:
        c["no_versions"] += 1
        flags |= F_NO_VERSIONS
        shape = "E_no_versions_array"
    bucket["version_shape"][shape] += 1
    if has_versions and not has_range and bare_text and bare_exact:
        c["bare_mixed_exact_and_textual"] += 1

    if cna.get("cpeApplicability"):
        c["cna_cpeApplicability"] += 1
        flags |= F_CPEAPPLIC
        bucket["cpeapplic_by_cna"][assigner] += 1
    conf = text_values(cna.get("configurations"))
    work = text_values(cna.get("workarounds"))
    sol = text_values(cna.get("solutions"))
    if conf:
        c["configurations"] += 1
        flags |= F_CONFIG
        bucket["config_by_cna"][assigner] += 1
    if work:
        c["workarounds"] += 1
        flags |= F_WORKAROUND
        bucket["workaround_by_cna"][assigner] += 1
    if sol:
        c["solutions"] += 1
        flags |= F_SOLUTION
        bucket["solution_by_cna"][assigner] += 1
    for k in ("exploits", "timeline", "credits", "impacts", "metrics", "problemTypes", "title", "source"):
        if cna.get(k):
            c["cna_" + k] += 1
    # CVSS and CWE supplied by the CNA
    cvss = False
    for m in cna.get("metrics") or []:
        if isinstance(m, dict) and any(k.startswith("cvss") for k in m):
            cvss = True
    if cvss:
        c["cna_cvss"] += 1
    cwe = False
    for p in cna.get("problemTypes") or []:
        for d in (p or {}).get("descriptions") or []:
            if isinstance(d, dict) and str(d.get("cweId", "")).upper().startswith("CWE-"):
                cwe = True
    if cwe:
        c["cna_cwe"] += 1

    # references
    patch_cna = False
    commit_url = False
    tagset = set()
    for r in cna.get("references") or []:
        if not isinstance(r, dict):
            continue
        for t in r.get("tags") or []:
            tagset.add(str(t))
        if COMMIT_URL_RE.search(str(r.get("url", ""))):
            commit_url = True
    for t in tagset:
        bucket["ref_tags_cna"][t] += 1
    if "patch" in tagset:
        patch_cna = True
    if tagset:
        c["cna_any_reference_tag"] += 1
    patch_any = patch_cna

    # ADP containers
    cisa = ssvc = adp_cpe = adp_kev = adp_cpeapplic = False
    for a in adps:
        if not isinstance(a, dict):
            continue
        sn = ((a.get("providerMetadata") or {}).get("shortName")) or "?"
        bucket["adp_shortnames"][sn] += 1
        if sn == "CISA-ADP":
            cisa = True
            for m in a.get("metrics") or []:
                o = (m or {}).get("other") or {}
                if str(o.get("type", "")).lower() == "ssvc":
                    ssvc = True
                if str(o.get("type", "")).lower() == "kev":
                    adp_kev = True
        for af in a.get("affected") or []:
            if isinstance(af, dict) and af.get("cpes"):
                adp_cpe = True
        if a.get("cpeApplicability"):
            adp_cpeapplic = True
        for r in a.get("references") or []:
            if not isinstance(r, dict):
                continue
            if "patch" in [str(t) for t in (r.get("tags") or [])]:
                patch_any = True
            if COMMIT_URL_RE.search(str(r.get("url", ""))):
                commit_url = True
    if patch_cna:
        c["patch_tag_cna"] += 1
        flags |= F_PATCH_TAG_CNA
    if patch_any:
        c["patch_tag_any_container"] += 1
        flags |= F_PATCH_TAG_ANY
    if commit_url:
        c["commit_or_patch_url_reference"] += 1
        flags |= F_COMMIT_URL
    if cisa:
        c["cisa_adp"] += 1
        flags |= F_CISA_ADP
    if ssvc:
        c["ssvc"] += 1
        flags |= F_SSVC
    if adp_kev:
        c["adp_kev_metric"] += 1
        flags |= F_ADP_KEV
    if adp_cpe:
        c["adp_affected_cpes"] += 1
        flags |= F_ADP_CPE
    if adp_cpeapplic:
        c["adp_cpeApplicability"] += 1
    if has_cpes or cna.get("cpeApplicability") or adp_cpe or adp_cpeapplic:
        c["any_cpe_anywhere_in_record"] += 1
    if adps:
        c["any_adp_container"] += 1
    return flags, conf, work, sol, assigner


def main():
    src, big_dir, results_path = sys.argv[1], sys.argv[2], sys.argv[3]
    t0 = time.time()
    years = {y: new_year_bucket() for y in YEARS}
    all_years = collections.Counter()          # published per datePublished year
    states = collections.Counter()
    rejected_by_idyear = collections.Counter()
    published_by_idyear = collections.Counter()
    flags_out = {}
    texts = {"configurations": [], "workarounds": [], "solutions": []}
    n = 0
    parse_errors = 0
    newest_update = ""
    throwaway = new_year_bucket()
    with open_stream(src) as fh:
        tf = tarfile.open(fileobj=fh, mode="r|gz")
        tar_commit = None
        for member in tf:
            if tar_commit is None:
                tar_commit = (tf.pax_headers or {}).get("comment")   # git archive stores the commit id here
            name = member.name
            base = name.rsplit("/", 1)[-1]
            if not (member.isfile() and base.startswith("CVE-") and base.endswith(".json")):
                continue
            try:
                rec = json.load(tf.extractfile(member))
            except Exception:
                parse_errors += 1
                continue
            n += 1
            meta = rec.get("cveMetadata") or {}
            cve = meta.get("cveId") or base[:-5]
            state = meta.get("state")
            states[state] += 1
            idyear = cve.split("-")[1] if cve.count("-") >= 2 else "?"
            du = str(meta.get("dateUpdated") or "")
            if du > newest_update:
                newest_update = du
            if state != "PUBLISHED":
                rejected_by_idyear[idyear] += 1
                continue
            published_by_idyear[idyear] += 1
            py = str(meta.get("datePublished") or "")[:4] or "none"
            all_years[py] += 1
            if py in years:
                bucket = years[py]
                bucket["published"] += 1
            else:
                bucket = throwaway
            flags, conf, work, sol, assigner = analyse(rec, bucket)
            flags_out[cve] = [flags, py]
            if py in ("2025", "2026"):
                for key, vals in (("configurations", conf), ("workarounds", work), ("solutions", sol)):
                    if vals:
                        texts[key].append({"cve": cve, "cna": assigner, "pub": py, "text": "\n".join(vals)})
            if n % 50000 == 0:
                print(f"[{time.time()-t0:6.0f}s] {n} records", file=sys.stderr, flush=True)

    out = {
        "source": src if src.startswith("http") else "https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tarball_git_commit": tar_commit,
        "records_parsed": n,
        "parse_errors": parse_errors,
        "newest_dateUpdated_seen": newest_update,
        "states": dict(states),
        "published_by_datePublished_year": dict(sorted(all_years.items())),
        "published_by_cve_id_year": dict(sorted(published_by_idyear.items())),
        "rejected_by_cve_id_year": dict(sorted(rejected_by_idyear.items())),
        "flag_names": FLAG_NAMES,
        "years": {},
    }
    for y, b in years.items():
        tot = b["published"] or 1
        out["years"][y] = {
            "published": b["published"],
            "counts": dict(sorted(b["counts"].items())),
            "pct": {k: round(100.0 * v / tot, 2) for k, v in sorted(b["counts"].items())},
            "version_shape": dict(sorted(b["version_shape"].items())),
            "version_shape_pct": {k: round(100.0 * v / tot, 2) for k, v in sorted(b["version_shape"].items())},
            "versionType_values_top": b["versionType_values"].most_common(15),
            "ref_tags_cna_top": b["ref_tags_cna"].most_common(20),
            "adp_shortnames": dict(b["adp_shortnames"]),
            "distinct_cnas": len(b["cna"]),
            "top25_cnas": b["cna"].most_common(25),
            "top15_cnas_with_configurations": b["config_by_cna"].most_common(15),
            "distinct_cnas_with_configurations": len(b["config_by_cna"]),
            "top15_cnas_with_workarounds": b["workaround_by_cna"].most_common(15),
            "top15_cnas_with_solutions": b["solution_by_cna"].most_common(15),
            "top15_cnas_with_cpeApplicability": b["cpeapplic_by_cna"].most_common(15),
            "top15_cnas_with_affected_cpes": b["cna_cpes_by_cna"].most_common(15),
            "top25_cna_structured_range_rate": [
                [name, cnt, b["range_by_cna"].get(name, 0), round(100.0 * b["range_by_cna"].get(name, 0) / cnt, 1)]
                for name, cnt in b["cna"].most_common(25)
            ],
            "dataVersion": dict(b["data_versions"]),
        }
    with open(results_path, "w") as f:
        json.dump(out, f, indent=1)
    with gzip.open(big_dir.rstrip("/") + "/cve_flags.json.gz", "wt") as f:
        json.dump({"flag_names": FLAG_NAMES, "flags": flags_out}, f)
    for key, rows in texts.items():
        rows.sort(key=lambda r: r["cve"])
        with open(f"{big_dir.rstrip('/')}/texts_{key}_2025_2026.jsonl", "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
    print(json.dumps({k: out[k] for k in ("records_parsed", "parse_errors", "states", "newest_dateUpdated_seen")}))
    print(f"done in {time.time()-t0:.0f}s", file=sys.stderr)


if __name__ == "__main__":
    main()
