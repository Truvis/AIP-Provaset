#!/usr/bin/env python3
"""Makes the one server of the README's pictures from a real scan.

    provaset scan --target ssh://root@ADDRESS ... --format json --output report.json
    python3 lab/console_ui/answers.py report.json > internal/console/demo/sample/pictures.json

Scan a Debian 13 that you started for it, as root, with version data for Debian and Red Hat (the
severities are those of Red Hat), and with a kernel whose flaws were read
(pipeline/provaforge/data/applies/debian-13.jsonl) and that is not the newest one.
Nothing of the machine but its packages, flaws and answers gets into the file.
"""
from __future__ import annotations

import json
import sys


def main() -> int:
    target = json.load(open(sys.argv[1], encoding="utf-8"))["targets"][0]
    kernel = next(fix for fix in target["to_fix"] if fix.get("kernel") and fix["kind"] == "update")
    answers: list[str] = []
    packages: dict[str, dict] = {}
    used: set[str] = set()
    for finding in target["findings"]:
        row = finding.get("matched_row")
        if row is None:
            continue  # one of the single checks. The pictures of this server do not show them
        answer = json.dumps({key: finding[key] for key in ("applies", "in_use") if key in finding}, ensure_ascii=False, separators=(",", ":"))
        if answer not in answers:
            answers.append(answer)
        used |= {name for names in finding["applies"].get("takes", []) for name in names}
        one = packages.setdefault(row["package"], {"binary": finding["package"], "installed": finding["installed_version"], "flaws": []})
        flaw = {"id": finding["id"], "severity": finding["severity"]["label"], "answer": answers.index(answer)}
        if finding.get("fixed_version"):
            flaw["fixed"] = finding["fixed_version"]
        if finding.get("kev"):
            flaw["kev"] = True
        one["flaws"].append(flaw)
    conditions = [c for c in target["conditions"] if c["id"] in used]

    def lines(values: list[str]) -> str:
        return "[\n" + ",\n".join(values) + "]"

    dump = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":"))  # noqa: E731
    out = [f'"{name}":{{"binary":{dump(p["binary"])},"installed":{dump(p["installed"])},"flaws":{lines([dump(f) for f in p["flaws"]])}}}' for name, p in sorted(packages.items())]
    print(f'{{"running":{dump(kernel["version"])},"newest":{dump(kernel["fixed_version"])},\n"conditions":{lines([dump(c) for c in conditions])},\n"answers":{lines(answers)},\n"packages":{{\n' + ",\n".join(out) + "}}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
