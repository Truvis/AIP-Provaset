#!/usr/bin/env python3
"""Second streaming pass over the CVE List tarball for a few follow-up questions
raised by 01_cvelist_stats.py.

  1. monthly publication volume 2024-01 .. 2026-12 (PUBLISHED, by datePublished)
  2. which ADP container supplies affected[].cpes, per publication year
  3. how many of the "bare textual range" version strings (e.g. GitHub's "< 1.2.3")
     follow a trivially parseable comparator grammar
  4. heuristic: how many English descriptions state a configuration precondition
     in prose (strict and broad phrase lists), versus the structured configurations field
  5. affected[].platforms usage and top values, 2026
  6. dumps 2026 descriptions matching the strict heuristic (for hand validation)

Usage: python3 -I 01b_cvelist_extras.py <tar.gz path> <out_dir_for_big_files> <results.json>
"""
import collections
import json
import re
import sys
import tarfile
import time

YEARS = ("2024", "2025", "2026")
COMPARATOR_RE = re.compile(
    r"^\s*(?:(?:>=|<=|>|<|=|==)\s*v?[\w.\-+~:]+)(?:\s*(?:,|&&|and)?\s*(?:>=|<=|>|<|=)\s*v?[\w.\-+~:]+)*\s*$", re.I)
TEXT_RANGE_RE = re.compile(
    r"(<|>|≤|≥|\bbefore\b|\bprior\b|\bthrough\b|\bthru\b|\bearlier\b|\bup to\b|\bbelow\b|\blater\b|\buntil\b"
    r"|\bto\b|\bolder\b|\bnewer\b|\band above\b|\bsince\b|\bfrom\b|\bbetween\b|\.x\b|\.\*|\ball\b|\bversions\b)", re.I)
PLACEHOLDER = {"", "n/a", "na", "unknown", "unspecified", "-", "none", "all", "all versions", "any", "0", "*",
               "not applicable", "tbd", "various", "multiple", "?", "latest", "see references"}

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
BROAD = re.compile(
    r"(\bby default\b|\bdefault configuration\b|\bconfigured (to|with|as|for)\b|\bwhen using\b|\bif using\b"
    r"|\bwhen running\b|\bis set to\b|\benabled\b|\bmisconfigur|\bconfiguration option\b|\bsetting\b)", re.I)


def main():
    src, big_dir, results_path = sys.argv[1], sys.argv[2], sys.argv[3]
    t0 = time.time()
    monthly = collections.Counter()
    adp_cpe = {y: collections.Counter() for y in YEARS}
    textual = {y: collections.Counter() for y in YEARS}
    textual_examples = collections.Counter()
    desc = {y: collections.Counter() for y in YEARS}
    platforms = collections.Counter()
    platform_records = 0
    strict_dump = []
    cna_strict = collections.Counter()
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
            dp = str(meta.get("datePublished") or "")
            y = dp[:4]
            if y not in YEARS:
                continue
            monthly[dp[:7]] += 1
            cna = (rec.get("containers") or {}).get("cna") or {}
            for a in (rec.get("containers") or {}).get("adp") or []:
                sn = ((a.get("providerMetadata") or {}).get("shortName")) or "?"
                if any(isinstance(af, dict) and af.get("cpes") for af in a.get("affected") or []):
                    adp_cpe[y][sn] += 1
            # textual ranges
            has_range = False
            texts = []
            rec_platforms = set()
            for af in cna.get("affected") or []:
                if not isinstance(af, dict):
                    continue
                for p in af.get("platforms") or []:
                    rec_platforms.add(str(p).strip().lower())
                for v in af.get("versions") or []:
                    if not isinstance(v, dict):
                        continue
                    if v.get("lessThan") is not None or v.get("lessThanOrEqual") is not None:
                        has_range = True
                    else:
                        s = str(v.get("version", "")).strip()
                        if s.lower() not in PLACEHOLDER and TEXT_RANGE_RE.search(s):
                            texts.append(s)
            if y == "2026" and rec_platforms:
                platform_records += 1
                for p in rec_platforms:
                    platforms[p] += 1
            if texts and not has_range:
                textual[y]["records_with_textual_range_and_no_structured_range"] += 1
                if all(COMPARATOR_RE.match(s) for s in texts):
                    textual[y]["all_textual_strings_match_comparator_grammar"] += 1
                elif any(COMPARATOR_RE.match(s) for s in texts):
                    textual[y]["some_textual_strings_match_comparator_grammar"] += 1
                else:
                    textual[y]["no_string_matches_comparator_grammar"] += 1
                    if y == "2026":
                        for s in texts[:2]:
                            textual_examples[re.sub(r"\d+", "N", s)[:60]] += 1
            # description heuristics
            d = " ".join(x.get("value", "") for x in cna.get("descriptions") or []
                         if isinstance(x, dict) and str(x.get("lang", "")).lower().startswith("en"))
            desc[y]["records"] += 1
            has_conf_field = any(isinstance(x, dict) and str(x.get("value", "")).strip()
                                 for x in cna.get("configurations") or [])
            s = STRICT.search(d)
            b = BROAD.search(d)
            if s:
                desc[y]["description_strict_config_phrase"] += 1
                if has_conf_field:
                    desc[y]["strict_phrase_and_configurations_field"] += 1
                if y == "2026":
                    cna_strict[meta.get("assignerShortName")] += 1
                    strict_dump.append({"cve": meta.get("cveId"), "cna": meta.get("assignerShortName"),
                                        "match": s.group(0)[:200], "description": d[:1200]})
            if s or b:
                desc[y]["description_broad_or_strict_config_phrase"] += 1
            if has_conf_field:
                desc[y]["configurations_field"] += 1
                if not s:
                    desc[y]["configurations_field_without_strict_phrase_in_description"] += 1

    out = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "monthly_published": dict(sorted(monthly.items())),
        "adp_container_supplying_affected_cpes": {y: dict(c) for y, c in adp_cpe.items()},
        "textual_range_parseability": {y: dict(c) for y, c in textual.items()},
        "textual_range_unparsed_shapes_2026_top30": textual_examples.most_common(30),
        "description_config_phrase_heuristic": {
            y: {**dict(c), **{"pct_" + k: round(100.0 * v / c["records"], 2) for k, v in c.items() if k != "records"}}
            for y, c in desc.items()},
        "strict_phrase_top20_cnas_2026": cna_strict.most_common(20),
        "platforms_2026": {"records_with_platforms": platform_records, "top40_values": platforms.most_common(40)},
    }
    with open(results_path, "w") as f:
        json.dump(out, f, indent=1)
    strict_dump.sort(key=lambda r: r["cve"])
    with open(big_dir.rstrip("/") + "/desc_strict_config_2026.jsonl", "w") as f:
        for r in strict_dump:
            f.write(json.dumps(r) + "\n")
    print(json.dumps(out, indent=1))
    print(f"done in {time.time()-t0:.0f}s", file=sys.stderr)


if __name__ == "__main__":
    main()
