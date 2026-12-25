#!/usr/bin/env python3
"""Independent re-computation of the load-bearing CVE List statistics in note 17.
Usage: python3 -I v_cvelist.py <tarball> <out.json> <flags.json.gz>
Reads the tarball in streaming mode, nothing is unpacked or executed.
"""
import collections, gzip, json, re, sys, tarfile, time

src, outp, flagp = sys.argv[1], sys.argv[2], sys.argv[3]
YEARS = ("2023", "2024", "2025", "2026")
PH = {"", "n/a", "na", "unknown", "unspecified", "-", "--", "none", "null", "not applicable", "tbd", "various",
      "multiple", "?", "*", "not specified", "undefined", "[unknown]", "[n/a]", "n.a."}
VPH = PH | {"all", "all versions", "any", "0", "latest", "see references", "see advisory", "unspecified version",
            "unknown version", "all version", "see vendor advisory"}
# narrow range-word list (tighter than the researcher's, to test sensitivity)
RANGE_NARROW = re.compile(r"(<|>|≤|≥|\bbefore\b|\bprior\b|\bthrough\b|\bearlier\b|\bup to\b|\bbelow\b|\band later\b"
                          r"|\buntil\b|\bolder\b|\band above\b|\bsince\b|\bbetween\b)", re.I)
RANGE_WIDE = re.compile(
    r"(<|>|≤|≥|\bbefore\b|\bprior\b|\bthrough\b|\bthru\b|\bearlier\b|\bup to\b|\bbelow\b|\blater\b|\buntil\b"
    r"|\bto\b|\bolder\b|\bnewer\b|\band above\b|\bsince\b|\bfrom\b|\bbetween\b|\.x\b|\.\*|\ball\b|\bversions\b)", re.I)
COMPARATOR = re.compile(
    r"^\s*(?:(?:>=|<=|>|<|=|==)\s*v?[\w.\-+~:]+)(?:\s*(?:,|&&|and)?\s*(?:>=|<=|>|<|=)\s*v?[\w.\-+~:]+)*\s*$", re.I)
COMMIT = re.compile(
    r"(github\.com/[^/]+/[^/]+/(commit|pull|compare)/|gitlab\.[^/]+/.+/-/(commit|merge_requests)/"
    r"|git\.kernel\.org/.+/c/|git\.kernel\.org/.*commit|/commit/[0-9a-f]{7,40}|cgit|gitweb|/\+/[0-9a-f]{7,40})", re.I)
STRICT = re.compile(
    r"("
    r"\b(when|if|only when|only if|where|provided that|in case|as long as|unless)\b[^.;]{0,120}?"
    r"\b(is|are|was|were|has been|have been|being)\s+(not\s+)?(explicitly\s+|manually\s+)?"
    r"(enabled|configured|disabled|turned on|activated|exposed|set to|deployed with|installed with)"
    r"|\bnot enabled by default\b|\bdisabled by default\b|\bnon-default (configuration|setting|option|feature)"
    r"|\b(is|are) not (affected|vulnerable) (in|by|with) (the )?default\b"
    r"|\bdefault (configuration|installation|settings?) (is|are) not (affected|vulnerable)"
    r"|\bonly (affects?|impacts?|exploitable|vulnerable|applies)\b[^.;]{0,80}\b(configur|enabled|setting|option|feature|mode)"
    r"|\b(must|needs to|has to|have to) be (enabled|configured|set)\b"
    r"|\brequires?\b[^.;]{0,80}\bto be (enabled|configured|set|exposed)\b"
    r"|\bwith\b[^.;]{0,60}\b(option|feature|setting|directive|module|plugin|flag|parameter)\b[^.;]{0,40}\benabled\b"
    r")", re.I)


def real(s):
    return isinstance(s, str) and s.strip().lower() not in PH


def txt(items):
    return [it["value"].strip() for it in (items or []) if isinstance(it, dict)
            and isinstance(it.get("value"), str) and it["value"].strip()]


def cpe_part(crit):
    f = str(crit).split(":")
    return f[2] if len(f) > 2 else "?"


def cpe_vp(crit):
    f = str(crit).split(":")
    return ":".join(f[3:5]) if len(f) > 5 else "?"


C = {y: collections.Counter() for y in YEARS}
CNA = {y: collections.Counter() for y in YEARS}
CONF_CNA = {y: collections.Counter() for y in YEARS}
CPEA_CNA = {y: collections.Counter() for y in YEARS}
RANGE_CNA = {y: collections.Counter() for y in YEARS}
ADPCPE = {y: collections.Counter() for y in YEARS}
SSVC_EXP = {y: collections.Counter() for y in YEARS}
VT = {y: collections.Counter() for y in YEARS}
monthly = collections.Counter()
allyears = collections.Counter()
states = collections.Counter()
flags = {}
and_examples = []
and_multi_product_examples = []
conf_texts = []
commit = None
newest = ""
n = 0
t0 = time.time()
with open(src, "rb") as fh:
    tf = tarfile.open(fileobj=fh, mode="r|gz")
    for m in tf:
        if commit is None:
            commit = (tf.pax_headers or {}).get("comment")
        base = m.name.rsplit("/", 1)[-1]
        if not (m.isfile() and base.startswith("CVE-") and base.endswith(".json")):
            continue
        rec = json.load(tf.extractfile(m))
        n += 1
        meta = rec.get("cveMetadata") or {}
        st = meta.get("state")
        states[st] += 1
        du = str(meta.get("dateUpdated") or "")
        if du > newest:
            newest = du
        if st != "PUBLISHED":
            continue
        dp = str(meta.get("datePublished") or "")
        y = dp[:4]
        allyears[y or "none"] += 1
        cve = meta.get("cveId")
        cont = rec.get("containers") or {}
        cna = cont.get("cna") or {}
        adps = cont.get("adp") or []
        # per-CVE flags for joins (all years)
        f_range = f_conf = f_realvp = f_cpea = False
        aff = cna.get("affected") or []
        has_versions = False
        n_exact = n_text_narrow = n_text_wide = n_ph = 0
        has_vt = False
        vts = set()
        cna_cpes = False
        bare_strings = []
        pf = pr = False
        for a in aff:
            if not isinstance(a, dict):
                continue
            if real(a.get("vendor")) and real(a.get("product")):
                f_realvp = True
            if a.get("cpes"):
                cna_cpes = True
            if a.get("programFiles"):
                pf = True
            if a.get("programRoutines"):
                pr = True
            for v in a.get("versions") or []:
                if not isinstance(v, dict):
                    continue
                has_versions = True
                if v.get("versionType"):
                    has_vt = True
                    vts.add(str(v["versionType"]).lower())
                if v.get("lessThan") is not None or v.get("lessThanOrEqual") is not None:
                    f_range = True
                else:
                    s = str(v.get("version", "")).strip()
                    if s.lower() in VPH:
                        n_ph += 1
                    else:
                        bare_strings.append(s)
                        if RANGE_WIDE.search(s):
                            n_text_wide += 1
                        else:
                            n_exact += 1
                        if RANGE_NARROW.search(s):
                            n_text_narrow += 1
        conf = txt(cna.get("configurations"))
        f_conf = bool(conf)
        cpea = cna.get("cpeApplicability") or []
        f_cpea = bool(cpea)
        flags[cve] = (1 if f_realvp else 0) | (2 if f_range else 0) | (4 if f_conf else 0) | (8 if f_cpea else 0)
        if y not in YEARS:
            continue
        c = C[y]
        c["published"] += 1
        assigner = meta.get("assignerShortName") or "?"
        CNA[y][assigner] += 1
        if y == "2026":
            monthly[dp[:7]] += 1
            if dp[:7] == "2026-12":
                monthly["dec_day_" + dp[8:10]] += 1
        if f_realvp:
            c["real_vp"] += 1
        if has_vt:
            c["versionType"] += 1
            for t in vts:
                VT[y][t] += 1
        if cna_cpes:
            c["cna_cpes"] += 1
        if pf:
            c["programFiles"] += 1
        if pr:
            c["programRoutines"] += 1
        # mutually exclusive shapes, same precedence as the researcher: range > exact > textual > placeholder > none
        if f_range:
            c["shape_range"] += 1
            RANGE_CNA[y][assigner] += 1
        elif has_versions:
            if n_exact:
                c["shape_exact"] += 1
            elif n_text_wide:
                c["shape_text"] += 1
                if all(COMPARATOR.match(s) for s in bare_strings):
                    c["shape_text_all_comparator"] += 1
            else:
                c["shape_placeholder"] += 1
            # alternative precedence: textual before exact, with narrow word list
            if n_text_narrow:
                c["alt_text_narrow_any"] += 1
                tn = [s for s in bare_strings if RANGE_NARROW.search(s)]
                if all(COMPARATOR.match(s) for s in tn):
                    c["alt_text_narrow_all_comparator"] += 1
            elif n_exact or n_text_wide:
                c["alt_exact"] += 1
            # researcher's 01b definition: any wide textual string and no structured range
            if n_text_wide:
                c["b_text_any"] += 1
                tw = [s for s in bare_strings if RANGE_WIDE.search(s)]
                if all(COMPARATOR.match(s) for s in tw):
                    c["b_text_all_comparator"] += 1
        else:
            c["shape_noversions"] += 1
        if f_conf:
            c["configurations"] += 1
            CONF_CNA[y][assigner] += 1
            if y in ("2025", "2026"):
                conf_texts.append({"cve": cve, "cna": assigner, "pub": y, "text": "\n".join(conf)})
        if txt(cna.get("workarounds")):
            c["workarounds"] += 1
        # cpeApplicability shapes
        if cpea:
            c["cpeApplicability"] += 1
            CPEA_CNA[y][assigner] += 1
            rec_and_nonv = rec_any_nonv = rec_and_block = rec_and_multi = rec_node_and_nonv = False
            for blk in cpea:
                if not isinstance(blk, dict):
                    continue
                nodes = blk.get("nodes") or []
                top_and = str(blk.get("operator", "")).upper() == "AND"
                blk_nonv = False
                node_products = []
                for nd in nodes:
                    if not isinstance(nd, dict):
                        continue
                    nd_and = str(nd.get("operator", "")).upper() == "AND"
                    prods = set()
                    nd_nonv = False
                    for cm in nd.get("cpeMatch") or []:
                        if cm.get("vulnerable") is False:
                            nd_nonv = True
                        prods.add((cpe_part(cm.get("criteria")), cpe_vp(cm.get("criteria"))))
                    if nd_nonv:
                        blk_nonv = True
                        rec_any_nonv = True
                    if nd_and and nd_nonv:
                        rec_node_and_nonv = True
                    if nd_and and len(prods) > 1:
                        rec_and_multi = True
                    node_products.append(prods)
                if top_and:
                    rec_and_block = True
                    if blk_nonv:
                        rec_and_nonv = True
                    # AND across nodes naming different products (a running-with shape even if all vulnerable:true)
                    allp = set().union(*node_products) if node_products else set()
                    if len(nodes) > 1 and len(allp) > 1:
                        rec_and_multi = True
                        if len(and_multi_product_examples) < 6 and y == "2026":
                            and_multi_product_examples.append({"cve": cve, "cna": assigner, "block": blk})
                    elif len(and_examples) < 4 and y == "2026":
                        and_examples.append({"cve": cve, "cna": assigner, "block": json.dumps(blk)[:700]})
            if rec_and_block:
                c["cpea_any_AND_block"] += 1
            if rec_and_nonv:
                c["cpea_AND_block_with_nonvuln"] += 1
            if rec_node_and_nonv:
                c["cpea_node_AND_with_nonvuln"] += 1
            if rec_any_nonv:
                c["cpea_any_nonvuln"] += 1
            if rec_and_multi:
                c["cpea_AND_multi_product"] += 1
        # ADP
        cisa = ssvc = adp_cpe = adp_cpea = False
        for a in adps:
            if not isinstance(a, dict):
                continue
            sn = (a.get("providerMetadata") or {}).get("shortName") or "?"
            if any(isinstance(af, dict) and af.get("cpes") for af in a.get("affected") or []):
                ADPCPE[y][sn] += 1
                adp_cpe = True
            if a.get("cpeApplicability"):
                adp_cpea = True
            if sn == "CISA-ADP":
                cisa = True
                for mm in a.get("metrics") or []:
                    o = (mm or {}).get("other") or {}
                    if str(o.get("type", "")).lower() == "ssvc":
                        ssvc = True
                        for opt in (o.get("content") or {}).get("options") or []:
                            for k, v in opt.items():
                                if k.lower() == "exploitation":
                                    SSVC_EXP[y][str(v)] += 1
        if cisa:
            c["cisa_adp"] += 1
        if ssvc:
            c["ssvc"] += 1
        if adp_cpe:
            c["adp_cpe"] += 1
        if cna_cpes or cpea or adp_cpe or adp_cpea:
            c["any_cpe"] += 1
        # references
        cu = False
        ptag = False
        for r in (cna.get("references") or []):
            if isinstance(r, dict):
                if COMMIT.search(str(r.get("url", ""))):
                    cu = True
                if "patch" in [str(t) for t in r.get("tags") or []]:
                    ptag = True
        cu_cna = cu
        for a in adps:
            for r in (a.get("references") or []) if isinstance(a, dict) else []:
                if isinstance(r, dict) and COMMIT.search(str(r.get("url", ""))):
                    cu = True
        if cu:
            c["commit_url_any_container"] += 1
        if cu_cna:
            c["commit_url_cna"] += 1
        if ptag:
            c["patch_tag_cna"] += 1
        # CVSS vector (CNA first, then ADP; v4 > v3.1 > v3.0 inside each container)
        vec = None
        for cc in [cna] + [a for a in adps if isinstance(a, dict)]:
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                for mm in cc.get("metrics") or []:
                    if isinstance(mm, dict) and isinstance(mm.get(key), dict) and mm[key].get("vectorString"):
                        vec = mm[key]["vectorString"]
                        break
                if vec:
                    break
            if vec:
                break
        if vec:
            c["cvss_vec"] += 1
            p = dict(x.split(":", 1) for x in vec.split("/")[1:] if ":" in x)
            if p.get("AV") == "N":
                c["AVN"] += 1
                if p.get("PR") == "N":
                    c["AVN_PRN"] += 1
        # description regex
        d = " ".join(x.get("value", "") for x in cna.get("descriptions") or []
                     if isinstance(x, dict) and str(x.get("lang", "")).lower().startswith("en"))
        if STRICT.search(d):
            c["strict_desc"] += 1

out = {"commit": commit, "records": n, "states": dict(states), "newest_dateUpdated": newest,
       "published_by_year": dict(sorted(allyears.items())), "monthly_2026": dict(sorted(monthly.items())), "years": {}}
for y in YEARS:
    tot = C[y]["published"] or 1
    top = CNA[y].most_common()
    out["years"][y] = {
        "counts": dict(sorted(C[y].items())),
        "pct": {k: round(100.0 * v / tot, 2) for k, v in sorted(C[y].items())},
        "distinct_cnas": len(top),
        "top10_share": round(100.0 * sum(v for _, v in top[:10]) / tot, 2),
        "top25_share": round(100.0 * sum(v for _, v in top[:25]) / tot, 2),
        "top25": top[:25],
        "conf_cnas": CONF_CNA[y].most_common(15), "conf_distinct_cnas": len(CONF_CNA[y]),
        "conf_top7_share": round(100.0 * sum(v for _, v in CONF_CNA[y].most_common(7)) / max(1, C[y]["configurations"]), 1),
        "conf_named_cnas": {k: CONF_CNA[y].get(k, 0) for k in
                            ("cisco", "fortinet", "microsoft", "redhat", "ibm", "oracle", "f5", "vmware", "sap",
                             "siemens", "apache", "GitLab", "GitHub_M", "Linux", "icscert", "VulnCheck", "juniper",
                             "palo_alto", "Arista", "EEF", "PostgreSQL", "WatchGuard", "XEN")},
        "cna_totals_named": {k: CNA[y].get(k, 0) for k in
                             ("cisco", "fortinet", "microsoft", "redhat", "ibm", "oracle", "f5", "vmware", "sap",
                              "siemens")},
        "cpea_cnas": CPEA_CNA[y].most_common(8),
        "range_rate_top10": [[k, v, RANGE_CNA[y].get(k, 0), round(100.0 * RANGE_CNA[y].get(k, 0) / v, 1)] for k, v in top[:10]],
        "adp_cpe_by_adp": dict(ADPCPE[y]),
        "ssvc_exploitation": dict(SSVC_EXP[y]),
        "versionType_top": VT[y].most_common(8),
    }
out["and_examples_single_product"] = and_examples
out["and_multi_product_examples"] = and_multi_product_examples
json.dump(out, open(outp, "w"), indent=1)
with gzip.open(flagp, "wt") as f:
    json.dump(flags, f)
with open(outp + ".conf_texts.jsonl", "w") as f:
    for r in sorted(conf_texts, key=lambda r: r["cve"]):
        f.write(json.dumps(r) + "\n")
print("done", n, "records in", round(time.time() - t0), "s; commit", commit, "newest", newest)
