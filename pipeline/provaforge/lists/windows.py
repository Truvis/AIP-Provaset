"""windows-updates: which KB number belongs to which build and month of Windows Server.

Microsoft's own update data has no terms that allow a product to pass it on.
Three other publications of Microsoft do, and together they say the same:

- the updates put into the Azure Guest OS: KB number, kind, system, day
- the notes to the node images of AKS: the build of an image and its KB numbers
- the security updates for Azure Local: KB number, build and day of Server 2025

Only the second and the third name a build. A build is given to a KB number
when exactly one cumulative update of its system is in the image, and it is
taken back when two images or two sources do not agree.

The day comes from the first page, which has mistakes. Compared on 2026-12-25
with Microsoft's own CVE records, 96 of 107 builds stand there as a fixed build,
and 8 of 92 days were wrong by one day to four weeks. A monthly update comes out
on the second Tuesday, and two of them never on one day, so a day that breaks
one of these rules is left out. That took away all eight.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from .. import config
from ..bundles.model import FeedError
from .model import Made, put
from .stream import tar_members

GUEST, NODES, LOCAL = "azure-guestos-kb", "aks-windows-vhd", "azure-local-updates"
# Family of the Azure Guest OS -> release and first number of its build. Older families are not judged by Provaset.
FAMILIES = {"5": "2016", "6": "2019", "7": "2022"}
BRANCHES = {"14393": "2016", "17763": "2019", "20348": "2022", "25398": "23h2", "26100": "2025"}
# Fewer entries than this mean that a page has another structure.
LEAST = {GUEST: 300, NODES: 100, LOCAL: 5}
CUMULATIVE, STACK, DOTNET = "cumulative", "servicing stack", ".net framework"

_CELL = re.compile(r"\s*\|\s*")
_KB = re.compile(r"\[?\s*(?:KB)?([0-9]{7})\s*\]?(?:\([^)]*\))?", re.ASCII | re.IGNORECASE)
_NOTE_NAME = re.compile(r"vhd-notes/AKSWindows/[^/]+/([0-9]{5})\.([0-9]{1,6})\.[0-9]{6}\.txt", re.ASCII)
_NOTE_KB = re.compile(r"^\s*KB([0-9]{7})\s*:\s*(Security Update|Update|Hotfix)\b", re.ASCII | re.MULTILINE)
_NOTE_BUILD = re.compile(r"^\s*OS Version\s*:\s*([0-9]{5}\.[0-9]{1,6})\s*$", re.ASCII | re.MULTILINE)
_LOCAL = re.compile(r"OS build \*\*([0-9]{5})\.([0-9]{1,6})\*\* released on ([A-Z][a-z]+ [0-9]{1,2}, [0-9]{4}) \(\[KB([0-9]{7})\]", re.ASCII)


def _day(words: str) -> str | None:
    """"10-Dec-26", "Oct 13, 2020" and "December 10, 2026" as a calendar day."""
    words = re.sub(r"\s+", " ", words.strip().replace("Sept ", "Sep "))
    for form in ("%d-%b-%y", "%b %d, %Y", "%B %d, %Y", "%d-%b-%Y"):
        try:
            return datetime.strptime(words, form).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def _kind(words: str) -> str | None:
    lower = " ".join(words.lower().split())
    if ".net" in lower or "dotnet" in lower:
        return DOTNET
    if "servicing stack" in lower or re.search(r"\bssu\b", lower):
        return STACK
    if "latest cumulative update" in lower or re.search(r"\blcu\b", lower):  # some lines about .NET say only "cumulative update"
        return CUMULATIVE
    return None


def read_guest(text: str, made: Made) -> dict[tuple[str, str], dict[str, Any]]:
    """(release, KB) -> kind and day, from the tables of the Azure Guest OS."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    clashes: set[tuple[str, str]] = set()
    for line in text.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = _CELL.split(line.strip().strip("|").strip())
        if len(cells) < 4 or not re.match(r"Rel\b", cells[0]):
            continue
        made.entries += 1
        found = _KB.fullmatch(cells[1].strip())
        families = re.findall(r"\b([0-9]{1,2})\.[0-9]{1,3}\b", cells[3])
        if not found or not families:
            made.notes.add("Azure Guest OS: line without a single KB number or a system", line[:120])
            continue
        kind = _kind(cells[2])
        for family in dict.fromkeys(families):
            if family not in FAMILIES:
                if int(family) > max(map(int, FAMILIES)):
                    made.unusable.add("Azure Guest OS: a family that nobody has named yet", line[:120])
                continue
            if kind is None:
                made.notes.add("Azure Guest OS: another kind of update", cells[2][:80])
                continue
            key = (FAMILIES[family], found.group(1))
            entry = put({"kind": kind}, released=_day(cells[4]) if len(cells) > 4 else None, extra=True if "out-of-band" in line.lower() or "oob" in line.lower() else None)
            known = out.setdefault(key, entry)
            if known["kind"] != kind:
                if {known["kind"], kind} == {CUMULATIVE, STACK}:
                    # The package of the month brings its own servicing stack, and the table lists its number for both.
                    known["kind"] = CUMULATIVE
                else:
                    clashes.add(key)
            elif entry.get("released", "9") < known.get("released", "9"):
                known["released"] = entry["released"]
    for key in sorted(clashes):
        made.notes.add("Azure Guest OS: one KB number with two kinds", f"{key[0]} KB{key[1]}")
        del out[key]
    return out


def read_nodes(path: Path, made: Made) -> list[tuple[str, str, frozenset[str]]]:
    """(release, build, KB numbers) of every image note. The build is believed and not the name of the system: 23H2 calls itself Server 2022."""
    out = []
    for name, raw in tar_members(path, config.MAX_REPOSITORY_UNPACKED_BYTES, wanted=lambda n: n.startswith("vhd-notes/AKSWindows/") and n.endswith(".txt"), max_member=config.MAX_REPOSITORY_FILE_BYTES):
        made.entries += 1
        match = _NOTE_NAME.fullmatch(name)
        text = raw.decode("utf-8-sig", "replace")
        said = _NOTE_BUILD.search(text)
        numbers = frozenset(m.group(1) for m in _NOTE_KB.finditer(text))
        if not match or match.group(1) not in BRANCHES or (said and said.group(1) != f"{match.group(1)}.{match.group(2)}"):
            made.notes.add("image note whose name and build do not fit together", name)
            continue
        out.append((BRANCHES[match.group(1)], f"{match.group(1)}.{match.group(2)}", numbers))
    return out


def _drop_wrong_days(guest: dict[tuple[str, str], dict[str, Any]], made: Made) -> None:
    """Take the day away from a monthly update when it cannot be right."""
    monthly: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for key, entry in guest.items():
        if entry["kind"] == CUMULATIVE and "extra" not in entry and "released" in entry:
            day = datetime.strptime(entry["released"], "%Y-%m-%d")
            if day.weekday() != 1 or not 8 <= day.day <= 14:
                made.notes.add("Azure Guest OS: a monthly update that is not from a second Tuesday, its day is left out", f"{key[0]} KB{key[1]}: {entry.pop('released')}")
            else:
                monthly[(key[0], entry["released"])].append(key)
    for (release, day), keys in monthly.items():
        if len(keys) > 1:
            made.notes.add("Azure Guest OS: two monthly updates on one day, the day is left out", f"{release}, {day}: {', '.join('KB' + kb for _, kb in sorted(keys))}")
            for key in keys:
                del guest[key]["released"]


def join(guest: dict[tuple[str, str], dict[str, Any]], nodes: list[tuple[str, str, frozenset[str]]], local: list[tuple[str, str, str, str]], made: Made) -> None:
    """Put the three together. local holds (release, build, day, KB)."""
    builds: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    days: dict[tuple[str, str], str] = {}
    for release, build, day, kb in local:
        builds[(release, kb)][build].add(LOCAL)
        days[(release, kb)] = day
    cumulative = {key for key, entry in guest.items() if entry["kind"] == CUMULATIVE}
    for release, build, numbers in nodes:
        found = [kb for kb in numbers if (release, kb) in cumulative]
        if len(found) == 1:
            builds[(release, found[0])][build].add(NODES)
    taken: dict[tuple[str, str], set[str]] = defaultdict(set)
    for (release, kb), named in builds.items():
        for build in named:
            taken[(release, build)].add(kb)
    lines: dict[str, dict[str, Any]] = {}
    for release, kb in sorted(set(guest) | set(builds)):
        entry = guest.get((release, kb), {"kind": CUMULATIVE})
        named = builds.get((release, kb), {})
        system = put({"release": release}, released=entry.get("released") or days.get((release, kb)), extra=entry.get("extra"))
        witnesses = {GUEST} if (release, kb) in guest else set()
        if len(named) == 1 and len(taken[(release, next(iter(named)))]) == 1:
            build, said_by = next(iter(named.items()))
            system["build"] = build
            witnesses |= said_by
        elif named:
            made.notes.add("the builds of an update do not agree, none is given", f"{release} KB{kb}: {', '.join(sorted(named))}")
        system["from"] = sorted(witnesses) or sorted(set().union(*named.values()))
        line = lines.setdefault(kb, {"id": kb, "kind": entry["kind"], "url": f"https://support.microsoft.com/help/{kb}", "systems": []})
        if line["kind"] != entry["kind"]:
            made.notes.add("one KB number is of two kinds for two systems", f"KB{kb}")
            continue
        line["systems"].append(system)
    for line in lines.values():
        made.add(line)


def read(guest: Path, nodes: Path, local: Path) -> Made:
    made = Made()
    tables = read_guest(Path(guest).read_text(encoding="utf-8"), made)
    images = read_nodes(nodes, made)
    listed = []
    for branch, revision, words, kb in _LOCAL.findall(Path(local).read_text(encoding="utf-8")):
        made.entries += 1
        day = _day(words)
        if branch not in BRANCHES or day is None:
            made.unusable.add("Azure Local: a build or a day that cannot be read", f"{branch}.{revision} {words}")
            continue
        listed.append((BRANCHES[branch], f"{branch}.{revision}", day, kb))
    for name, found in ((GUEST, tables), (NODES, images), (LOCAL, listed)):
        if len(found) < LEAST[name]:
            raise FeedError(f"windows-updates: {name} gave only {len(found)} entries, at least {LEAST[name]} are expected. The page has another structure")
    _drop_wrong_days(tables, made)
    join(tables, images, listed, made)
    return made


def newest(lines: dict[str, dict[str, Any]], release: str) -> dict[str, Any] | None:
    """The cumulative update with the highest build of a release, as {"id", "build", "released"}."""
    best: dict[str, Any] | None = None
    for line in lines.values():
        if line["kind"] != CUMULATIVE:
            continue
        for system in line["systems"]:
            if system["release"] == release and "build" in system and (best is None or int(system["build"].partition(".")[2]) > int(best["build"].partition(".")[2])):
                best = {"id": line["id"], "build": system["build"], "released": system.get("released")}
    return best
