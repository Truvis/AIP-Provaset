#!/usr/bin/env python3
"""Draw the fixed random samples used for hand classification and compute simple
population-level duplication statistics for CNA configurations / workarounds / solutions
texts (records published 2025 and 2026).

Usage: python3 -I 06_sample_texts.py <dir with texts_*_2025_2026.jsonl> <samples.json>

Sampling: random.Random(17).sample over the records sorted by CVE id, 40 configurations
texts and 20 workarounds texts. Texts are truncated to 900 characters in the sample file.
"""
import collections
import json
import random
import re
import statistics
import sys


def load(path):
    with open(path) as f:
        return [json.loads(line) for line in f]


def norm(t):
    t = re.sub(r"<[^>]+>", " ", t)
    t = re.sub(r"\s+", " ", t).strip().lower()
    return t


def main():
    d, out_path = sys.argv[1].rstrip("/"), sys.argv[2]
    out = {}
    rng = random.Random(17)
    for key, k in (("configurations", 40), ("workarounds", 20), ("solutions", 0)):
        rows = load(f"{d}/texts_{key}_2025_2026.jsonl")
        normed = collections.Counter(norm(r["text"]) for r in rows)
        lens = [len(r["text"]) for r in rows]
        dup_rows = sum(c for c in normed.values() if c >= 5)
        by_pub = collections.Counter(r["pub"] for r in rows)
        info = {
            "population": len(rows),
            "population_by_pub_year": dict(by_pub),
            "distinct_normalised_texts": len(normed),
            "records_whose_text_is_shared_by_5_or_more_records": dup_rows,
            "pct_records_text_shared_by_5_or_more": round(100.0 * dup_rows / max(1, len(rows)), 2),
            "length_chars_median": statistics.median(lens) if lens else None,
            "length_chars_p10": sorted(lens)[len(lens) // 10] if lens else None,
            "top12_repeated_texts": [[c, t[:220]] for t, c in normed.most_common(12)],
            "top10_cnas": collections.Counter(r["cna"] for r in rows).most_common(10),
        }
        if k:
            sample = rng.sample(rows, k)
            info["sample"] = [{"n": i + 1, "cve": r["cve"], "cna": r["cna"], "pub": r["pub"],
                               "text": r["text"][:900]} for i, r in enumerate(sample)]
        out[key] = info
    with open(out_path, "w") as f:
        json.dump(out, f, indent=1)
    for key in out:
        info = dict(out[key])
        info.pop("sample", None)
        print(key, json.dumps(info, indent=1))


if __name__ == "__main__":
    main()
