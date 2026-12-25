#!/usr/bin/env python3
"""Population-level regex classification of CNA configurations and workarounds texts
(records published 2025 and 2026), to complement the hand-classified samples.

configurations classes
  boilerplate_no_config_needed : "no special/specific configuration is required", "default configuration", "all configurations"
  cli_or_config_literal        : text contains a config stanza or CLI literal ("[ ... ]", "show ...", KEY=value,
                                 option names with underscores, backticks, "set ...")
  other                        : everything else (prose conditions, privilege statements, version restatements)
workarounds classes
  none_available               : "no (known) workaround", "not available", "none", "n/a", "-"
  cli_or_config_literal        : as above
  other                        : prose advice

Usage: python3 -I 09_text_boilerplate.py <dir with texts_*_2025_2026.jsonl> <results.json>
"""
import collections
import json
import re
import sys

NO_CONFIG = re.compile(
    r"(no (special|specific|particular|additional) configuration (is )?(required|needed)"
    r"|not (dependent|depend) on (any )?(specific )?configuration|all configurations are (affected|vulnerable)"
    r"|default configuration is (affected|vulnerable)|^\s*(none|n/a|default|all)\.?\s*$"
    r"|(present|exploitable|vulnerable) in (the )?default configuration)", re.I)
NO_WORKAROUND = re.compile(
    r"(no (known |available |viable |effective |practical )?(workarounds?|mitigations?)\b"
    r"|(workarounds?|mitigations?) (for this issue )?(is|are) (either )?(not|un)\s?(available|known)"
    r"|no mitigation is (currently )?available|there (is|are) no (known |viable |available )?(workarounds?|mitigations?)"
    r"|^\s*(none|n/a|na|-|no|not available|none available|n\.a\.)\.?\s*$"
    r"|does not meet (the )?red hat product security|do(es)? not meet the red hat product security criteria"
    r"|don't meet the red hat product security criteria)", re.I)
LITERAL = re.compile(
    r"(\[\s*[a-z][^\]]{2,}\]|\bshow [a-z-]+|\b[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+\b|`[^`]+`|\b[A-Z][A-Z0-9_]{3,}=\S+"
    r"|\b\w[\w.-]*\s*=\s*(true|false|on|off|yes|no|\d+)\b|^\s*(set|no|delete|configure)\s+[a-z-]+ |--[a-z][a-z-]+"
    r"|\{[a-z_]+,\s*[a-z_]+\}|<[a-z-]+>[^<]+</[a-z-]+>)", re.I | re.M)


def main():
    d, out_path = sys.argv[1].rstrip("/"), sys.argv[2]
    out = {}
    for key, neg in (("configurations", NO_CONFIG), ("workarounds", NO_WORKAROUND)):
        rows = [json.loads(line) for line in open(f"{d}/texts_{key}_2025_2026.jsonl")]
        c = collections.Counter()
        by_cna = collections.defaultdict(collections.Counter)
        for r in rows:
            t = r["text"]
            if neg.search(t) and len(t) < 400:
                cls = "boilerplate_no_config_needed" if key == "configurations" else "none_available"
            elif LITERAL.search(t):
                cls = "cli_or_config_literal"
            else:
                cls = "other_prose"
            c[cls] += 1
            by_cna[r["cna"]][cls] += 1
        n = len(rows)
        top = sorted(by_cna.items(), key=lambda kv: -sum(kv[1].values()))[:12]
        out[key] = {
            "population": n,
            "classes": dict(c),
            "classes_pct": {k: round(100.0 * v / n, 2) for k, v in c.items()},
            "top12_cnas": [[name, sum(v.values()), dict(v)] for name, v in top],
        }
    with open(out_path, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
