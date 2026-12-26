"""The lists of makers as rows files that the scanner loads (SPEC section 7.1, format 1.2).

    provaforge lists rows --lists dist/lists --out /tmp/work/makers

One file for each maker, one line for each program. A list says what the maker says, and
a rows file says what that means for a version, in the statements of docs/PLATFORMS.md 2.4.
cvelist/devices.py has the one judge() for both kinds of file, and the scanner the same.

What a maker says, and what it means:

    ranges      affected. The last affected version of a range is not the first good one:
                what lies between it and the next repair is unknown.
    versions    affected, one by one. Atlassian often names only the first affected version of a branch beside the
                repaired one: what lies between the two is affected too. Below the first one nobody says anything.
    fixed       the first repaired version of a branch. It is good up to the end of its
                branch. The highest one is good for every later version too, unless a
                version above it is called affected.
    only fixed  below it, back to the beginning of the branch, a version is affected. A
                branch that is older than all of these is unknown.
    complete    the maker looks at every version, so one outside of the ranges is good.

What a branch is differs from program to program (TRAIN). Atlassian cares for 8.5 and 8.9
side by side, Firefox has one line of versions, and Firefox ESR one for each year.

Flaws without a CVE number have no line: a finding needs one. That leaves out the list
of Jenkins as a whole. Apple's list becomes one file about the system macOS.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Iterable

from .. import register
from ..bundles import files
from ..bundles.model import FeedError, Notes
from ..cvelist.schemes import SCHEMES, compare, parse
from ..cvelist.write import FORMAT, check_directory
from . import build

# List -> scheme of its programs, and those with another one. The last sign of a scheme is the number of places that name a branch.
TRAIN: dict[str, tuple[str, dict[str, str]]] = {
    "maker-atlassian": ("early2", {}),
    "maker-tomcat": ("early2", {}),
    "maker-httpd": ("early2", {}),
    "maker-curl": ("dotted", {}),
    "maker-postgresql": ("dotted1", {}),
    "maker-mozilla": ("dotted", {"firefox-esr": "dotted1", "thunderbird-esr": "dotted1"}),
    "maker-zimbra": ("zimbra", {}),
    "maker-apple": ("dotted1", {}),
}
# Flaws that only one operating system has, by the words of the maker. A line about a program cannot say so, and on
# every other system the finding would be wrong. They are named in the report of the command.
ELSEWHERE: dict[str, dict[str, str]] = {
    "maker-tomcat": {  # https://tomcat.apache.org/security-7.html and security-9.html
        "2017-12615": "a flaw of Tomcat on Windows only",
        "2019-0232": "a flaw of Tomcat on Windows only",
    },
}
MACOS = "macos"
NO_NUMBER = "a flaw without a CVE number"
NOT_READ = "a version that the scheme cannot read"


@dataclass
class Said:
    """What a list says about one flaw in one program."""

    ranges: list[tuple[str, str, bool]] = field(default_factory=list)  # (first, end or "", the end is the last affected version)
    versions: set[str] = field(default_factory=set)
    fixed: set[str] = field(default_factory=set)
    complete: bool = False
    unread: bool = False

    def add(self, flaw: dict[str, Any], scheme: str) -> None:
        for item in flaw.get("ranges", []):
            end = item.get("fixed") or item.get("last_affected") or ""
            if any(parse(scheme, v) is None for v in (item["introduced"], end) if v):
                self.unread = True
            else:
                self.ranges.append((item["introduced"], end, "last_affected" in item))
        for key, into in (("versions", self.versions), ("fixed", self.fixed)):
            for version in flaw.get(key, []):
                if parse(scheme, version) is None:
                    self.unread = True
                else:
                    into.add(version)
        self.complete = self.complete or flaw.get("complete", False)


def _numbers(version: str) -> list[int]:
    return [int(n) for n in re.match(r"[0-9.]*", version).group().strip(".").split(".")]  # type: ignore[union-attr]


def _next(numbers: list[int]) -> str:
    return ".".join(map(str, [*numbers[:-1], numbers[-1] + 1]))


def _behind(scheme: str, last: str) -> str:
    """The version right behind the last affected one: its last number and one more."""
    head, number, tail = re.fullmatch(r"(.*?)([0-9]+)([^0-9]*)", last).groups()  # type: ignore[union-attr]
    after = f"{head}{str(int(number) + 1).zfill(len(number))}{tail}"
    return after if parse(scheme, after) else f"{last}.0.1"


def _own_line(scheme: str, version: str) -> list[int]:
    """The numbers that begin every version of the same line: the branch, or all but the last number where a program has one branch."""
    train, numbers = SCHEMES[scheme].train, _numbers(version)
    return (numbers + [0, 0])[:train] if train else numbers[:-1]


def statements(scheme: str, said: Said) -> tuple[list[tuple[str, str]], set[str], list[tuple[str, str]], bool]:
    """(ranges, single versions, repaired spans, whether an unnamed version is unknown) of one flaw."""
    order = cmp_to_key(lambda a, b: compare(scheme, a, b) or 0)
    fixed = sorted(said.fixed, key=order)
    ranges, repairs = [], {*fixed}
    for start, end, last in said.ranges:
        end = _behind(scheme, end) if last and end else end
        if not end or compare(scheme, start, end) == -1:
            ranges.append((start, end))
            repairs |= {end} if end and not last else set()
    if fixed and not ranges and not said.versions:
        for n, version in enumerate(fixed):  # only the first repaired versions are named
            line = _own_line(scheme, version)
            start = ".".join(map(str, line)) if line else ""
            if not SCHEMES[scheme].train and n == 0:
                start = "0"
            if start and compare(scheme, start, version) == -1:
                ranges.append((start, version))
    if SCHEMES[scheme].train:
        first: dict[str, str] = {}  # the first repaired version behind a listed one of its branch -> the lowest of those
        for version in sorted(said.versions, key=order):
            if end := next((f for f in fixed if compare(scheme, version, f) == -1 and _own_line(scheme, f) == _own_line(scheme, version)), ""):
                first.setdefault(end, version)
        ranges += [(start, end) for end, start in first.items()]
    affected = [*said.versions, *(end or start for start, end in ranges)]
    good = []
    for version in sorted(repairs, key=order):
        newest = version == max(repairs, key=order) and not any(compare(scheme, version, v) == -1 for v in affected) and not any(not end for _, end in ranges)
        line = _own_line(scheme, version) or _numbers(version)[:1]
        good.append((version, "" if newest else _next(line)))
    # A repaired version is no repair where the maker calls a later one of its line affected again.
    good = [(a, b) for a, b in good if (not b or compare(scheme, a, b) == -1) and not any(_in(scheme, v, a, b) for v in said.versions) and not any(_in(scheme, start, a, b) for start, _ in ranges)]
    several = len(fixed) > 1 and not SCHEMES[scheme].train
    return ranges, said.versions, [] if said.complete else good, not said.complete and bool(said.versions or several or said.unread)


def _in(scheme: str, version: str, start: str, below: str) -> bool:
    return compare(scheme, start, version) in (-1, 0) and (not below or compare(scheme, version, below) == -1)


def line(name: str, title: str, flaws: dict[str, Said], scheme: str, own: str) -> dict[str, Any]:
    """The line of one program. own is the scheme of the file, which a line names only when it has another one."""
    ranges: dict[tuple[str, str], list[str]] = defaultdict(list)
    repaired: dict[tuple[str, str], list[str]] = defaultdict(list)
    listed: dict[str, list[str]] = defaultdict(list)
    silent, open_ = [], []
    for cve, said in sorted(flaws.items()):
        spans, versions, good, unknown = statements(scheme, said)
        if not spans and not versions:
            open_.append(cve)
            continue
        for limits in dict.fromkeys(spans):
            ranges[limits].append(cve)
        for version in versions:
            listed[version].append(cve)
        for limits in good:
            repaired[limits].append(cve)
        if unknown:
            silent.append(cve)
    out: dict[str, Any] = {"package": name, "name": title, **({"scheme": scheme} if scheme != own else {})}
    if open_:
        out["undetermined"] = open_
    if ranges:
        out["ranges"] = [{"introduced": a, **({"fixed": b} if b else {}), "ids": ids} for (a, b), ids in sorted(ranges.items())]
    if listed:
        out["listed"] = dict(sorted(listed.items()))
    if repaired:
        out["repaired"] = [{"from": a, **({"below": b} if b else {}), "ids": ids} for (a, b), ids in sorted(repaired.items())]
    if silent:
        out["else_unknown"] = silent
    return out


def programs(name: str, lines: dict[str, dict[str, Any]], notes: Notes) -> dict[str, tuple[str, str, dict[str, Said]]]:
    """Program -> (title, scheme, flaws by CVE) of one list."""
    own, others = TRAIN[name]
    out: dict[str, tuple[str, str, dict[str, Said]]] = {}
    for program, item in lines.items():
        scheme, title = others.get(program, own), item["name"]
        if name == "maker-apple":  # a release of macOS is a branch of the system and no program of its own
            program, title = MACOS, "macOS"
        flaws = out.setdefault(program, (title, scheme, {}))[2]
        for flaw in item["flaws"]:
            if not flaw.get("cve"):
                notes.add(NO_NUMBER, f"{program}: {flaw['id']}")
            for cve in flaw.get("cve", []):
                if why := ELSEWHERE.get(name, {}).get(cve):
                    notes.add(why, f"{program}: CVE-{cve}")
                    continue
                said = flaws.setdefault(cve, Said())
                said.add(flaw, scheme)
                if said.unread:
                    notes.add(NOT_READ, f"{program}: CVE-{cve}")
    return {program: item for program, item in out.items() if item[2]}


def write(lists: Path, directory: Path, only: Iterable[str] = TRAIN) -> dict[str, Any]:
    """Write a rows file for each list of a maker that the directory holds."""
    directory = check_directory(directory)
    entries = build.load_manifest(Path(lists))
    known, notes, summary = register.load(), Notes(), {}
    for name in only:
        if name not in entries:
            continue
        head, lines = build.read(Path(lists), entries[name])
        found = programs(name, lines, notes)
        if not found:
            continue
        source, scheme = head["sources"][0], TRAIN[name][0]
        known.of_feed(name)  # raises when the register does not say whose data this is
        system = MACOS in found
        header = {
            "kind": "rows", "schema_version": FORMAT, "distro": MACOS if system else name, "release": "all", "ecosystem": "device" if system else "program", "package_kind": "binary",
            "scheme": scheme, "feed": name, "feed_time": source["time"], "url": source["url"], "licence": source["licence"],
        }  # fmt: skip
        made = [line(program, title, flaws, own, scheme) for program, (title, own, flaws) in sorted(found.items())]
        files.write(directory, f"rows/{header['distro']}-all.jsonl.gz", b"\n".join([files.dump(header), *map(files.dump, made)]) + b"\n", len(made), header)
        summary[name] = {"programs": len(made), "flaws": sum(len(flaws) for _, _, flaws in found.values())}
    if not summary:
        raise FeedError(f"{lists} holds no list of a maker")
    return {"lists": summary, "left_out": notes.as_list()}
