#!/usr/bin/env python3
"""Merge the per-script result files into one results.json and attach the hand
classifications made on 2026-12-24 for the fixed random samples.

Usage: python3 -I 11_merge_results.py <analysis_dir>
"""
import json
import math
import os
import sys
import time


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [round(100 * (centre - half), 1), round(100 * (centre + half), 1)]


HAND = {
    "labelled_on": "2026-12-24",
    "labeller": "single analyst, one pass, no second rater",
    "configurations_sample_40": {
        "source": "samples_config_workaround_texts.json -> configurations.sample (seed 17, records published 2025-2026)",
        "legend": {
            "M": "names a product feature, setting value, module, deployment mode or exposed interface whose state a "
                 "credentialed config read or a remote probe could test",
            "P": "precondition on attacker privilege, application code usage, data shape, or too vague to test",
            "B": "boilerplate: no special configuration required",
            "V": "restates affected versions or platform only",
        },
        "labels": {1: "P", 2: "M", 3: "P", 4: "M", 5: "P", 6: "P", 7: "M", 8: "M", 9: "P", 10: "M", 11: "M", 12: "P",
                   13: "V", 14: "M", 15: "M", 16: "M", 17: "M", 18: "M", 19: "M", 20: "P", 21: "B", 22: "P", 23: "M",
                   24: "B", 25: "M", 26: "M", 27: "M", 28: "M", 29: "M", 30: "M", 31: "P", 32: "M", 33: "B", 34: "M",
                   35: "M", 36: "M", 37: "P", 38: "P", 39: "M", 40: "M"},
        "M_with_literal_key_or_cli": [4, 7, 8, 15, 18, 23, 25, 27, 28, 30, 32, 35, 36, 40],
    },
    "workarounds_sample_20": {
        "source": "samples_config_workaround_texts.json -> workarounds.sample (seed 17, records published 2025-2026)",
        "legend": {
            "M": "names a specific setting, option, module or command (its inverse implies the vulnerable configuration)",
            "G": "generic hardening or usage advice, not testable as a product state",
            "N": "states that no workaround exists, or is empty",
        },
        "labels": {1: "G", 2: "N", 3: "G", 4: "N", 5: "M", 6: "N", 7: "G", 8: "M", 9: "G", 10: "M", 11: "M", 12: "G",
                   13: "G", 14: "G", 15: "G", 16: "G", 17: "M", 18: "M", 19: "N", 20: "N"},
        "borderline_M": [5, 18],
    },
    "description_strict_heuristic_validation_30": {
        "source": "samples_desc_strict_30.json (seed 17 over the 3,470 records published in 2026 whose English "
                  "description matches the STRICT regex of 01b_cvelist_extras.py)",
        "true_positive_states_config_precondition": [1, 2, 3, 4, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21,
                                                     22, 23, 25, 27, 29, 30],
        "false_positive": [5, 8, 19, 24, 26, 28],
    },
    "description_random_60": {
        "source": "samples_desc_random_60.json (reservoir sample, seed 17, all records published in 2026)",
        "explicit_config_or_feature_precondition": [10, 13, 21, 27, 45],
        "implicit_optional_feature_must_be_in_use": [11, 12, 25, 28, 35, 41],
        "explicit_also_matched_by_strict_regex": [10, 13],
        "records_with_configurations_field": 0,
    },
}


def main():
    d = sys.argv[1].rstrip("/")
    merged = {"generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "parts": {}}
    for fn in sorted(os.listdir(d)):
        if fn.startswith("results_") and fn.endswith(".json"):
            merged["parts"][fn[len("results_"):-5]] = json.load(open(os.path.join(d, fn)))
    h = json.loads(json.dumps(HAND))
    c = h["configurations_sample_40"]["labels"]
    n = len(c)
    counts = {k: sum(1 for v in c.values() if v == k) for k in "MPBV"}
    h["configurations_sample_40"]["counts"] = counts
    h["configurations_sample_40"]["pct"] = {k: round(100.0 * v / n, 1) for k, v in counts.items()}
    h["configurations_sample_40"]["M_wilson95_pct"] = wilson(counts["M"], n)
    h["configurations_sample_40"]["M_with_literal_count"] = len(h["configurations_sample_40"]["M_with_literal_key_or_cli"])
    w = h["workarounds_sample_20"]["labels"]
    wc = {k: sum(1 for v in w.values() if v == k) for k in "MGN"}
    h["workarounds_sample_20"]["counts"] = wc
    h["workarounds_sample_20"]["pct"] = {k: round(100.0 * v / len(w), 1) for k, v in wc.items()}
    h["workarounds_sample_20"]["M_wilson95_pct"] = wilson(wc["M"], len(w))
    s = h["description_strict_heuristic_validation_30"]
    tp = len(s["true_positive_states_config_precondition"])
    s["precision_pct"] = round(100.0 * tp / 30, 1)
    s["precision_wilson95_pct"] = wilson(tp, 30)
    r = h["description_random_60"]
    e = len(r["explicit_config_or_feature_precondition"])
    i = len(r["implicit_optional_feature_must_be_in_use"])
    r["explicit_pct"] = round(100.0 * e / 60, 1)
    r["explicit_wilson95_pct"] = wilson(e, 60)
    r["explicit_or_implicit_pct"] = round(100.0 * (e + i) / 60, 1)
    r["explicit_or_implicit_wilson95_pct"] = wilson(e + i, 60)
    r["strict_regex_recall_on_explicit"] = f"{len(r['explicit_also_matched_by_strict_regex'])}/{e}"
    merged["hand_classification"] = h
    with open(os.path.join(d, "results.json"), "w") as f:
        json.dump(merged, f, indent=1)
    print(json.dumps(h, indent=1)[-2600:])
    print("parts:", list(merged["parts"]))


if __name__ == "__main__":
    main()
