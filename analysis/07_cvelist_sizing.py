#!/usr/bin/env python3
"""Third streaming pass over the CVE List tarball: sizing statistics that matter for
check authoring, plus an unconditional random sample of 2026 descriptions used to
hand-estimate the base rate of prose configuration preconditions.

Per publication year (2024, 2025, 2026; PUBLISHED records):
  * CVSS attack vector / privileges required / user interaction, taken from the first
    CVSS vector found in this order: CNA v4.0, CNA v3.1, CNA v3.0, any ADP v4.0/v3.1/v3.0
  * CISA-ADP SSVC option values (Exploitation, Automatable, Technical Impact)
  * number of affected[] entries per record
  * records with metrics[].scenarios other than the default "GENERAL" one
Sample: reservoir sample (seed 17) of 60 records published in 2026.

Usage: python3 -I 07_cvelist_sizing.py <tar.gz path> <out_dir_for_big_files> <results.json>
"""
import collections
import json
import random
import statistics
import sys
import tarfile
import time

YEARS = ("2024", "2025", "2026")


def first_vector(rec):
    conts = [(rec.get("containers") or {}).get("cna") or {}] + list((rec.get("containers") or {}).get("adp") or [])
    for i, c in enumerate(conts):
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            for m in c.get("metrics") or []:
                if isinstance(m, dict) and isinstance(m.get(key), dict) and m[key].get("vectorString"):
                    return ("cna" if i == 0 else "adp"), key, m[key]["vectorString"]
    return None, None, None


def main():
    src, big_dir, results_path = sys.argv[1], sys.argv[2], sys.argv[3]
    rng = random.Random(17)
    res = {y: {"n": 0, "cvss_source": collections.Counter(), "AV": collections.Counter(),
               "PR": collections.Counter(), "UI": collections.Counter(), "AVN_PRN": 0, "AVN_PRN_UIN": 0,
               "ssvc_exploitation": collections.Counter(), "ssvc_automatable": collections.Counter(),
               "ssvc_technical_impact": collections.Counter(), "affected_entries": [],
               "non_general_scenarios": 0} for y in YEARS}
    sample = []
    seen2026 = 0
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
            r = res[y]
            r["n"] += 1
            cna = (rec.get("containers") or {}).get("cna") or {}
            r["affected_entries"].append(len(cna.get("affected") or []))
            for m in cna.get("metrics") or []:
                for sc in (m or {}).get("scenarios") or []:
                    if str(sc.get("value", "")).strip().upper() != "GENERAL":
                        r["non_general_scenarios"] += 1
                        break
                else:
                    continue
                break
            src_c, key, vec = first_vector(rec)
            if vec:
                r["cvss_source"][f"{src_c}:{key}"] += 1
                parts = dict(p.split(":", 1) for p in vec.split("/")[1:] if ":" in p)
                av, pr, ui = parts.get("AV"), parts.get("PR"), parts.get("UI")
                r["AV"][av] += 1
                r["PR"][pr] += 1
                r["UI"][ui] += 1
                if av == "N" and pr == "N":
                    r["AVN_PRN"] += 1
                    if ui == "N":
                        r["AVN_PRN_UIN"] += 1
            else:
                r["cvss_source"]["none"] += 1
            for a in (rec.get("containers") or {}).get("adp") or []:
                if ((a.get("providerMetadata") or {}).get("shortName")) != "CISA-ADP":
                    continue
                for m in a.get("metrics") or []:
                    o = (m or {}).get("other") or {}
                    if str(o.get("type", "")).lower() != "ssvc":
                        continue
                    for opt in ((o.get("content") or {}).get("options") or []):
                        for k, v in opt.items():
                            kk = k.lower().replace(" ", "_")
                            if kk == "exploitation":
                                r["ssvc_exploitation"][v] += 1
                            elif kk == "automatable":
                                r["ssvc_automatable"][v] += 1
                            elif kk == "technical_impact":
                                r["ssvc_technical_impact"][v] += 1
            if y == "2026":
                seen2026 += 1
                d = " ".join(x.get("value", "") for x in cna.get("descriptions") or []
                             if isinstance(x, dict) and str(x.get("lang", "")).lower().startswith("en"))
                item = {"cve": meta.get("cveId"), "cna": meta.get("assignerShortName"), "description": d[:1500],
                        "has_configurations": bool(cna.get("configurations"))}
                if len(sample) < 60:
                    sample.append(item)
                else:
                    j = rng.randrange(seen2026)
                    if j < 60:
                        sample[j] = item
    out = {"generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "years": {}}
    for y, r in res.items():
        n = r["n"]
        with_cvss = n - r["cvss_source"].get("none", 0)
        ae = r["affected_entries"]
        out["years"][y] = {
            "published": n,
            "records_with_a_cvss_vector": with_cvss,
            "cvss_source": dict(r["cvss_source"].most_common()),
            "AV": dict(r["AV"].most_common()),
            "AV_pct_of_scored": {k: round(100.0 * v / with_cvss, 2) for k, v in r["AV"].most_common()},
            "PR_pct_of_scored": {k: round(100.0 * v / with_cvss, 2) for k, v in r["PR"].most_common()},
            "UI_pct_of_scored": {k: round(100.0 * v / with_cvss, 2) for k, v in r["UI"].most_common()},
            "AVN_PRN": r["AVN_PRN"], "AVN_PRN_pct_of_scored": round(100.0 * r["AVN_PRN"] / with_cvss, 2),
            "AVN_PRN_UIN": r["AVN_PRN_UIN"],
            "AVN_PRN_UIN_pct_of_scored": round(100.0 * r["AVN_PRN_UIN"] / with_cvss, 2),
            "ssvc_exploitation": dict(r["ssvc_exploitation"].most_common()),
            "ssvc_automatable": dict(r["ssvc_automatable"].most_common()),
            "ssvc_technical_impact": dict(r["ssvc_technical_impact"].most_common()),
            "affected_entries_per_record": {
                "median": statistics.median(ae), "mean": round(statistics.mean(ae), 2), "max": max(ae),
                "records_with_more_than_1": sum(1 for x in ae if x > 1),
                "records_with_more_than_10": sum(1 for x in ae if x > 10)},
            "records_with_non_GENERAL_metric_scenario": r["non_general_scenarios"],
        }
    with open(results_path, "w") as f:
        json.dump(out, f, indent=1)
    sample.sort(key=lambda s: s["cve"])
    with open(big_dir.rstrip("/") + "/desc_random60_2026.json", "w") as f:
        json.dump(sample, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
