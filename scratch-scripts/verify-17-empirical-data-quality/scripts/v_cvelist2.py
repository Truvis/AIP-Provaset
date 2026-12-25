#!/usr/bin/env python3
"""Second verification pass: sensitivity checks and a few omitted measurements."""
import collections, gzip, json, re, sys, tarfile
src, outp, flagp = sys.argv[1:4]
PH = {"", "n/a", "na", "n\\a", "unknown", "unspecified", "-", "--", "none", "null", "not applicable",
      "[unknown]", "[n/a]", "undefined", "tbd", "various", "multiple", "?", "*", "not specified",
      "unkown", "not available", "not defined", "n.a.", "n/a.", "[undefined]"}
VPH = PH | {"all", "all versions", "any", "all version", "0", "*", "unspecified version", "see references",
            "see advisory", "see vendor advisory", "not down converted", "unknown version", "latest"}
RANGE_WIDE = re.compile(
    r"(<|>|≤|≥|\bbefore\b|\bprior\b|\bthrough\b|\bthru\b|\bearlier\b|\bup to\b|\bbelow\b|\blater\b|\buntil\b"
    r"|\bto\b|\bolder\b|\bnewer\b|\band above\b|\bsince\b|\bfrom\b|\bbetween\b|\.x\b|\.\*|\ball\b|\bversions\b)", re.I)
GHSA = re.compile(r"github\.com/(advisories/GHSA-|[^/]+/[^/]+/security/advisories/GHSA-)", re.I)
c = collections.Counter()
idyear = collections.Counter()
exact_cna = collections.Counter()
nodigit_examples = collections.Counter()
lower0_cna = collections.Counter()
mod_nov = collections.Counter()
flags = {}
with open(src, "rb") as fh:
    tf = tarfile.open(fileobj=fh, mode="r|gz")
    for m in tf:
        base = m.name.rsplit("/", 1)[-1]
        if not (m.isfile() and base.startswith("CVE-") and base.endswith(".json")):
            continue
        rec = json.load(tf.extractfile(m))
        meta = rec.get("cveMetadata") or {}
        if meta.get("state") != "PUBLISHED":
            continue
        cve = meta.get("cveId")
        dp = str(meta.get("datePublished") or "")
        cont = rec.get("containers") or {}
        cna = cont.get("cna") or {}
        assigner = meta.get("assignerShortName") or "?"
        # modification sizing: CNA container updated in Nov 2026 for records published before Nov 2026
        cu = str((cna.get("providerMetadata") or {}).get("dateUpdated") or "")
        if cu[:7] == "2026-11":
            if dp[:7] == "2026-11":
                mod_nov["cna_updated_2026-11_and_published_2026-11"] += 1
                if cu[:10] != dp[:10]:
                    mod_nov["...of which CNA update on a later day than publication"] += 1
            elif dp < "2026-11":
                mod_nov["cna_updated_2026-11_published_earlier"] += 1
        has_range = real_bound = False
        lower0 = False
        n_exact = n_text = n_ph = 0
        exact_strings = []
        has_versions = False
        cna_cpes = False
        for a in cna.get("affected") or []:
            if not isinstance(a, dict):
                continue
            if a.get("cpes"):
                cna_cpes = True
            for v in a.get("versions") or []:
                if not isinstance(v, dict):
                    continue
                has_versions = True
                lt, lte = v.get("lessThan"), v.get("lessThanOrEqual")
                if lt is not None or lte is not None:
                    has_range = True
                    b = str(lt if lt is not None else lte).strip().lower()
                    if b not in VPH:
                        real_bound = True
                        if str(v.get("version", "")).strip().lower() in VPH:
                            lower0 = True
                else:
                    s = str(v.get("version", "")).strip()
                    if s.lower() in VPH:
                        n_ph += 1
                    elif RANGE_WIDE.search(s):
                        n_text += 1
                    else:
                        n_exact += 1
                        exact_strings.append(s)
        flags[cve] = (1 if has_range else 0) | (2 if real_bound else 0) | (4 if cna.get("cpeApplicability") else 0) | (8 if cna_cpes else 0)
        if dp[:4] != "2026":
            continue
        c["published_2026"] += 1
        idyear[cve.split("-")[1]] += 1
        if has_range:
            c["range"] += 1
            if real_bound:
                c["range_real_bound"] += 1
                if lower0:
                    c["range_real_bound_with_lower_bound_0_or_placeholder"] += 1
                    lower0_cna[assigner] += 1
        elif has_versions and n_exact:
            c["exact_class"] += 1
            exact_cna[assigner] += 1
            nd = [s for s in exact_strings if not re.search(r"\d", s)]
            if not nd:
                c["exact_all_strings_have_digit"] += 1
            elif len(nd) == len(exact_strings):
                c["exact_no_string_has_digit"] += 1
                for s in nd[:1]:
                    nodigit_examples[s[:50]] += 1
            else:
                c["exact_some_strings_without_digit"] += 1
            if all(re.fullmatch(r"v?\d+(\.\d+){0,4}([.\-+_~]?[0-9A-Za-z]+)*", s) for s in exact_strings):
                c["exact_all_strings_version_like"] += 1
        refs = cna.get("references") or []
        if any(isinstance(r, dict) and GHSA.search(str(r.get("url", ""))) for r in refs):
            c["ref_ghsa"] += 1
        if any(isinstance(r, dict) and "vendor-advisory" in [str(t) for t in r.get("tags") or []] for r in refs):
            c["ref_tag_vendor_advisory"] += 1
        if any(isinstance(a, dict) and isinstance(a.get("packageURL"), str) and a["packageURL"].strip() for a in cna.get("affected") or []):
            c["packageURL"] += 1
tot = c["published_2026"]
out = {"counts": dict(c), "pct": {k: round(100.0 * v / tot, 2) for k, v in c.items()},
       "published_2026_by_cve_id_year": dict(sorted(idyear.items())),
       "exact_class_top_cnas": exact_cna.most_common(12), "exact_no_digit_examples": nodigit_examples.most_common(25),
       "lower0_top_cnas": lower0_cna.most_common(10), "modification_sizing": dict(mod_nov)}
json.dump(out, open(outp, "w"), indent=1)
with gzip.open(flagp, "wt") as f:
    json.dump(flags, f)
print(json.dumps(out, indent=1))
