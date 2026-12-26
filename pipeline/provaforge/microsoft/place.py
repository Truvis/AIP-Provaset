"""What the rows say about a machine with one build: the rule for work and measurements in Python.

internal/windows/updates.go holds the same rule for the scanner. The numbers
are those of the updates, 34029 for 10.0.26100.34029.

A machine without hotpatches, or with the number of a cumulative update, has
everything up to that number. A machine with a hotpatch has everything up to its
baseline, and beyond it only what Microsoft names a hotpatch for. The number of
the hotpatch alone would hide the repairs that came only with the full update.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Collection

REPAIRED, AFFECTED, UNKNOWN = "repaired", "affected", "unknown"


@dataclass
class File:
    """A rows file of rows.py."""

    head: dict[str, Any]
    updates: set[int]
    hotpatches: dict[int, int]  # hotpatch -> its baseline
    lines: dict[str, dict[str, Any]] = field(default_factory=dict)


def _by_cve(line: dict[str, Any], key: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for value, cves in line.get(key, {}).items():
        for cve in cves:
            out.setdefault(cve, []).append(value)
    return out


def read(path: Path) -> File:
    head, *lines = map(json.loads, gzip.decompress(Path(path).read_bytes()).splitlines())
    out = File(head, set(head.get("updates", [])), {int(n): base for n, base in head.get("hotpatches", {}).items()})
    for line in lines:
        number = {key: {cve: int(values[0].rpartition(".")[2]) for cve, values in _by_cve(line, key).items()} for key in ("fixed", "hotpatch")}
        out.lines[line["package"]] = {**number, "hotpatch_kb": _by_cve(line, "hotpatch_kb"), "package_kb": _by_cve(line, "package_kb"), "step": set(line.get("step", [])), "undetermined": set(line.get("undetermined", []))}
    return out


def judge(file: File, package: str, host: int, *, hot: bool, kbs: Collection[str] | None = None) -> dict[str, str]:
    """CVE -> answer for one kind of installation. hot: the machine can get hotpatches. kbs: the KB numbers that it lists, None when nobody knows them.

    A flaw that needs more than the update is never "repaired".
    """
    line = file.lines[package]
    base = file.hotpatches.get(host) if hot else None
    if base is None and host not in file.updates:
        return {}  # Microsoft lists no such update: the rule of docs/PLATFORMS.md 2.5 decides
    out = {}
    for cve, fixed in line["fixed"].items():
        if fixed <= (host if base is None else base):
            answer = REPAIRED
        elif base is None:
            # An update that failed late can leave its number on a machine that runs a newer hotpatch.
            answer = UNKNOWN if hot and line["hotpatch"].get(cve, host + 1) <= host else AFFECTED
        elif cve in line["hotpatch_kb"]:
            answer = REPAIRED if kbs is not None and set(line["hotpatch_kb"][cve]) & set(kbs) else UNKNOWN
        else:
            answer = REPAIRED if line["hotpatch"].get(cve, host + 1) <= host else AFFECTED
        out[cve] = UNKNOWN if answer == REPAIRED and cve in line["step"] else answer
    for cve in line["undetermined"]:
        named = line["package_kb"].get(cve, [])
        out[cve] = REPAIRED if named and kbs is not None and set(named) & set(kbs) else UNKNOWN
    return out
