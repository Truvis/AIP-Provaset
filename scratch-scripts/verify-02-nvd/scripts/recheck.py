"""Independent re-computation of the NVD feed statistics (verification pass).
Usage: python3 -I recheck.py FEED.json.gz OUT.json
"""
import gzip, json, sys, collections

NVD = "nvd@nist.gov"
CISA = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
RANGE_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
JUNK = {"n/a", "unspecified", "unknown", "*", "-", "", "all", "all versions", "0", "not applicable", "none"}

path, outp = sys.argv[1], sys.argv[2]
with gzip.open(path, "rt", encoding="utf-8") as f:
    doc = json.load(f)
vulns = doc["vulnerabilities"]
print("totalResults", doc["totalResults"], "len", len(vulns), "timestamp", doc["timestamp"])

C = collections.Counter()
status = collections.Counter()
month = collections.defaultdict(collections.Counter)
status_conf = collections.Counter()
kev_status = collections.Counter()
tags = collections.Counter()
analyzed_src = collections.Counter()
deferred_src = collections.Counter()
deferred_src_dec = collections.Counter()
negate_true = 0
negate_field_seen = collections.Counter()
node_keys = collections.Counter()
conf_keys = collections.Counter()
match_keys = collections.Counter()
operators = collections.Counter()
fb = collections.Counter()
junk_range = 0

for v in vulns:
    c = v["cve"]
    vs = c["vulnStatus"]
    status[vs] += 1
    mon = c["published"][:7]
    confs = c.get("configurations") or []
    has_conf = bool(confs)
    month[mon]["all"] += 1
    if vs != "Rejected":
        month[mon]["nonrej"] += 1
        if has_conf:
            month[mon]["nonrej_conf"] += 1
    if has_conf:
        month[mon]["all_conf"] += 1
    status_conf[(vs, has_conf)] += 1
    if vs == "Rejected":
        if has_conf:
            C["rejected_with_conf"] += 1
        continue
    C["nonrej"] += 1
    if vs == "Analyzed":
        analyzed_src[c.get("sourceIdentifier")] += 1
    if vs == "Deferred":
        deferred_src[c.get("sourceIdentifier")] += 1
        if mon >= "2026-11":
            deferred_src_dec[c.get("sourceIdentifier")] += 1
    if "cisaExploitAdd" in c:
        C["kev"] += 1
        kev_status[vs] += 1
        if has_conf:
            C["kev_conf"] += 1
    if has_conf:
        C["conf"] += 1
        any_and = False
        any_range = False
        fw_hw = False
        any_nonvuln = False
        nmatch = 0
        this_neg = False
        for conf in confs:
            for k in conf:
                conf_keys[k] += 1
            op = conf.get("operator")
            operators[("conf", op)] += 1
            if op == "AND":
                any_and = True
            if "negate" in conf:
                negate_field_seen[("conf", conf["negate"])] += 1
                if conf["negate"]:
                    this_neg = True
            vul_o = nv_h = False
            for node in conf.get("nodes", []):
                for k in node:
                    node_keys[k] += 1
                operators[("node", node.get("operator"))] += 1
                if node.get("operator") == "AND":
                    C["_node_and_records_marker"] += 0
                negate_field_seen[("node", node.get("negate"))] += 1
                if node.get("negate"):
                    this_neg = True
                for m in node.get("cpeMatch", []):
                    for k in m:
                        match_keys[k] += 1
                    nmatch += 1
                    part = m["criteria"].split(":")[2]
                    if m.get("vulnerable") is False:
                        any_nonvuln = True
                        if part == "h":
                            nv_h = True
                    elif part == "o":
                        vul_o = True
                    if any(k in m for k in RANGE_KEYS):
                        any_range = True
            if op == "AND" and vul_o and nv_h:
                fw_hw = True
        if any(n.get("operator") == "AND" for conf in confs for n in conf.get("nodes", [])):
            C["conf_node_level_AND"] += 1
        if any_and:
            C["conf_AND"] += 1
        if any_range:
            C["conf_range"] += 1
        if fw_hw:
            C["conf_fw_hw"] += 1
        if any_nonvuln:
            C["conf_nonvuln"] += 1
        if any_nonvuln and not fw_hw:
            C["conf_nonvuln_not_fwhw"] += 1
        if this_neg:
            negate_true += 1
        C["cpematch_total"] += nmatch
    # metrics
    mets = c.get("metrics") or {}
    cv = [(k, m.get("source")) for k, ms in mets.items() if k.startswith("cvss") for m in ms]
    if any(s == NVD for _, s in cv):
        C["cvss_nvd"] += 1
    if cv:
        C["cvss_any"] += 1
    if any(k == "cvssMetricV40" for k, _ in cv):
        C["v40_any"] += 1
    if any(k == "cvssMetricV40" and s == NVD for k, s in cv):
        C["v40_nvd"] += 1
    ws = c.get("weaknesses") or []
    if any(w.get("source") == NVD for w in ws):
        C["cwe_nvd"] += 1
    refs = c.get("references") or []
    if any(r.get("tags") for r in refs):
        C["ref_tagged"] += 1
    for r in refs:
        for t in r.get("tags") or []:
            tags[t] += 1
    # fallback usability for records without NVD configurations
    if not has_conf:
        fb["noconf"] += 1
        aff = [ad for a in (c.get("affected") or []) if a.get("source") != CISA for ad in a.get("affectedData", [])]
        if not aff:
            fb["no_cna_affected"] += 1
            continue
        named = any(str(ad.get("vendor", "")).strip().lower() not in JUNK and str(ad.get("product", "")).strip().lower() not in JUNK for ad in aff)
        pkg_named = any(ad.get("packageName") for ad in aff)
        rng = strict_rng = exact = False
        for ad in aff:
            for ver in ad.get("versions") or []:
                if any(k in ver for k in ("lessThan", "lessThanOrEqual", "changes")):
                    rng = True
                    bound = ver.get("lessThan", ver.get("lessThanOrEqual"))
                    if "changes" in ver or (bound is not None and str(bound).strip().lower() not in JUNK):
                        strict_rng = True
                elif str(ver.get("version", "")).strip().lower() not in JUNK:
                    exact = True
        has_cpe = any(ad.get("cpes") for ad in aff)
        has_purl = any(ad.get("packageURL") for ad in aff)
        has_pkg = any(ad.get("packageName") and ad.get("collectionURL") for ad in aff)
        if named or pkg_named:
            fb["named"] += 1
        if rng:
            fb["range"] += 1
        if strict_rng:
            fb["range_strict_bound_not_wildcard"] += 1
        if (named or pkg_named) and rng:
            fb["named_and_range"] += 1
        if (named or pkg_named) and strict_rng:
            fb["named_and_strict_range"] += 1
        if has_cpe:
            fb["cna_cpes"] += 1
        if has_purl:
            fb["purl"] += 1
        if has_pkg:
            fb["pkg_collection"] += 1
        if has_cpe or has_purl or has_pkg:
            fb["machine_id"] += 1
        if not rng and not exact:
            fb["no_usable_version"] += 1
        if not rng and exact:
            fb["exact_only"] += 1

def pct(a, b):
    return round(100.0 * a / b, 2) if b else None

print("status", dict(status))
print("nonrej", C["nonrej"], "conf", C["conf"], pct(C["conf"], C["nonrej"]))
print("status x conf", sorted((k, v) for k, v in status_conf.items()))
print("kev", C["kev"], "kev_conf", C["kev_conf"], dict(kev_status))
n = C["conf"]
for k in ("conf_AND", "conf_node_level_AND", "conf_fw_hw", "conf_nonvuln", "conf_nonvuln_not_fwhw", "conf_range"):
    print(k, C[k], pct(C[k], n))
print("avg cpeMatch", round(C["cpematch_total"] / n, 2) if n else None)
print("negate_true records", negate_true, "negate values", dict(negate_field_seen))
print("conf keys", dict(conf_keys)); print("node keys", dict(node_keys)); print("match keys", dict(match_keys))
print("operators", dict(operators))
nr = C["nonrej"]
for k in ("cvss_nvd", "cvss_any", "v40_any", "v40_nvd", "cwe_nvd", "ref_tagged"):
    print(k, C[k], pct(C[k], nr), "of nonrej;", pct(C[k], len(vulns)), "of all")
print("tags", tags.most_common(12))
print("analyzed top sources", analyzed_src.most_common(15))
print("deferred top sources", deferred_src.most_common(10))
print("deferred top sources pub>=2026-11", deferred_src_dec.most_common(10))
print("by month (published):")
for mon in sorted(month):
    d = month[mon]
    print(" ", mon, "all", d["all"], "nonrej", d["nonrej"], "conf", d["nonrej_conf"], "cov_nonrej", pct(d["nonrej_conf"], d["nonrej"]), "cov_all", pct(d["all_conf"], d["all"]))
u = fb["noconf"]
print("fallback base (non-rejected without conf):", u)
for k, v in sorted(fb.items(), key=lambda x: -x[1]):
    print("  %-34s %7d %6.2f%%" % (k, v, 100.0 * v / u))
json.dump({"status": dict(status), "C": dict(C), "fb": dict(fb), "month": {k: dict(v) for k, v in month.items()},
           "kev_status": dict(kev_status), "tags": dict(tags), "analyzed_src": analyzed_src.most_common(25),
           "deferred_src": deferred_src.most_common(25)}, open(outp, "w"), indent=1)
