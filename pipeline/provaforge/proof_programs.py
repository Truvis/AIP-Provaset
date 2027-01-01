"""Recorded files of machines with one program each, for --prove (proof.py).

The version is one that lacks the repair: the last one before it that the rows name in the same branch, or one that is
made up right below it. The answers have the form that scripts/windows writes. They show that the engine reads the file
and names the flaw. They show nothing about a real machine with the program.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterator

from .cvelist.schemes import compare, parse
from .util import parse_json

SQL = {"2014": "MSSQL12", "2016": "MSSQL13", "2017": "MSSQL14", "2019": "MSSQL15", "2022": "MSSQL16", "2025": "MSSQL17"}
# The value "Release" of .NET Framework for each version.
FRAMEWORK = {"4.8.1": 533325, "4.8": 528449, "4.7.2": 461814, "4.7.1": 461310, "4.7": 460805, "4.6.2": 394806}


@dataclass(frozen=True)
class Installed:
    name: str
    version: str
    branch: str = ""  # of .NET Framework, and the KB number that the machine has is the version


def _numbers(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"[0-9]+", version)]


def _below(version: str) -> str:
    """14.0.3 for 14.0.4, and 14.0.99999 for 14.1.0."""
    numbers = _numbers(version)
    for place in range(len(numbers) - 1, -1, -1):
        if numbers[place]:
            return ".".join(map(str, [*numbers[:place], numbers[place] - 1, *[99999] * (len(numbers) - place - 1)]))
    return version


def _four(version: str) -> str:
    return ".".join([*map(str, _numbers(version)), "0", "0", "0"][:4])


def machines(raw: bytes, cve: str, only: str | None = None) -> Iterator[Installed]:
    """Every program of a rows file with a flaw, in a version that has it. only: one program of a file about many."""
    first, *rest = raw.splitlines()
    head = parse_json(first)
    scheme = head["scheme"]
    for text in rest:
        if cve.encode() not in text:
            continue
        line = parse_json(text)
        if "name" not in head:
            if only not in (None, line["package"]):
                continue
            own = line.get("scheme", scheme)
            for item in line.get("ranges") or []:
                if cve in item["ids"]:
                    start, end = item["introduced"], item.get("fixed")
                    version = _below(end) if end else start
                    if compare(own, start, version) not in (-1, 0):
                        version = start
                    yield Installed(line["package"], version)
            for version, ids in (line.get("listed") or {}).items():
                if cve in ids:
                    yield Installed(line["package"], version)
            continue
        for bound, ids in (line.get("fixed") or {}).items():
            if cve not in ids:
                continue
            if scheme == "kb":
                at = line["updates"].index(bound)
                if at:
                    yield Installed(head["distro"], line["updates"][at - 1], line["package"])
                continue
            start = line.get("from") or line["line"] + ".0"
            lower = [v for v in [*line["fixed"], start] if parse(scheme, v) and compare(scheme, v, bound) == -1]
            if lower:
                yield Installed(head["distro"], max(lower, key=_numbers))
            elif compare(scheme, start, _below(bound)) == -1:
                yield Installed(head["distro"], _below(bound))
        if cve in (line.get("unfixed") or []):
            yield Installed(head["distro"], line.get("from") or line["line"] + ".0")


def answers(program: Installed) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """(the answers of the recorder about it, what the machine has to be: distro, release, kind and KB number)."""
    name, version = program.name, program.version
    if name.startswith("exchange-"):
        return {"programs.exchange": _four(version)}, None
    if name.startswith("mssql-"):
        return {"programs.sql_server": [{"instance": 1, "line": SQL[name[6:]], "version": _four(version)}]}, None
    if name.startswith("sharepoint-"):
        return {"programs.sharepoint": _four(version), "programs.sharepoint_wizard_due": False}, None
    if name in ("microsoft-365-apps", "office-2019", "office-ltsc-2021", "office-ltsc-2024"):
        kind = "subscription" if name == "microsoft-365-apps" else f"volume-{name[-4:]}"
        return {"programs.office_c2r": _four(version), "programs.office_c2r_kinds": [kind]}, None
    if name == "dotnet-framework":
        where, kind, branch = re.fullmatch(r"(\S+) (\S+) (\S+)", program.branch).groups()  # type: ignore[union-attr]
        distro, release = re.fullmatch(r"(windows-(?:server|client))-(.+)", where).groups()  # type: ignore[union-attr]
        newest = (branch.partition("+")[2] or branch).split("/")[-1]
        return {"programs.net_framework_35": 1, **({"rights.net_framework": FRAMEWORK[newest]} if newest in FRAMEWORK else {})}, {"where": f"{distro} {release}", "package": kind, "kb": version}
    if name == "dotnet-runtime":
        return {"programs.dotnet": {"versions": [version], "unread": 0}}, None
    if name in ("defender-engine", "defender-platform"):
        return {"programs.defender": {name[9:]: _four(version), "on": True}}, None
    if name == "telerik-ui":
        return {"programs.telerik_ui": {"applications": [{"application": 1, "version": _four(version), "patched": False}], "unread": 0}}, None
    if name == "apex-one":
        return {"programs.apex_one": str(_numbers(version)[-1])}, None
    if name == "app-installer":
        return {"programs.app_installer": [_four(version)]}, None
    if name == "visual-studio":
        return {"programs.visual_studio": [version]}, None
    return {"programs.list_64": {"programs": [{"program": name, "version": version}], "unread": 0}}, None
