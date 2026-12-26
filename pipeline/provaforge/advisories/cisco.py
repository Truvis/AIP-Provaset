"""What the CSAF documents of Cisco say about its network systems.

The tree lists every affected release by name, also for the flaws of 2017 and
2018 whose CVE records say only "Cisco IOS". A release that is not in it is
unknown: it can be repaired, too old to be looked at, or newer than the notice.
Two rows of the table below say more. "9.7  Migrate to a fixed release." is a train
that is affected as a whole, and a release between a listed one and the first
fixed one of its train has the flaw: 9.10.1.30 is in no tree, and 9.10.1.42 is the
first release with the repair (cisco-sa-asaftd-ro-path-KJuQhB86).

What is repaired stands in the text, for ASA and FTD nearly always and for IOS XE
sometimes, as a table that has lost its lines:

    Cisco Secure Firewall ASA Software Release  First Fixed Release
        9.16 and earlier  9.16.4.104      9.18  9.18.4.96      9.23  Migrate to a fixed release.

Cells stand two or more spaces apart. The table is read in rows as long as the
heading has cells, and reading stops at the first row that has no train in front.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Iterator

from ..cvelist.devices import BY_ID, NOT_READ, Said, System
from ..cvelist.schemes import compare, parse
from .document import AFFECTED, Advisory

FEED = "cisco-csaf"
# The older format, for notices that the CSAF directory lacks (three of 2016 and 2017 are about attacked flaws).
CVRF_URL = "https://sec.cloudapps.cisco.com/security/center/contentxml/CiscoSecurityAdvisory/{name}/cvrf/{name}_cvrf.xml"
_SYSTEMS = {name: system for system in BY_ID.values() if "cisco" in system.cnas for name in system.names}
_HEADINGS = (
    (("asa",), re.compile(r"Cisco (?:Secure Firewall )?(?:Adaptive Security Appliance )?\(?ASA\)? Software Release", re.IGNORECASE)),
    (("ftd", "fmc"), re.compile(r"Cisco Secure FTD Software Release and (?:Cisco )?Secure FMC Software Release", re.IGNORECASE)),
    (("ftd",), re.compile(r"Cisco (?:Secure )?(?:Firepower Threat Defense )?\(?FTD\)? Software Release", re.IGNORECASE)),
    (("fmc",), re.compile(r"Cisco (?:Secure )?\(?FMC\)? Software Release", re.IGNORECASE)),
    (("iosxe",), re.compile(r"Cisco IOS XE Software Release(?: Train)?", re.IGNORECASE)),
    (("ise",), re.compile(r"Cisco ISE(?: or ISE-PIC)? Release", re.IGNORECASE)),
)
_COLUMN = re.compile(r"First Fixed Release(?: for (?:This Vulnerability|These Vulnerabilities))?", re.IGNORECASE)
_FOR_ONE = re.compile(r"First Fixed Release for (CVE-.*)", re.IGNORECASE)
_HEAD = re.compile(r"First Fixed|Affected (?:Hot ?Fix )?Releases?|Bug ID|^Available$|Hot ?Fix", re.IGNORECASE)
_TRAIN = re.compile(r"([0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?)(?: and earlier)?(?:\(<sup>.{1,3}</sup>\))?")
_OLDER = re.compile(r"(?:Prior to|Earlier than) [0-9.]+(?:\(<sup>.{1,3}</sup>\))?", re.IGNORECASE)
_WORDS = re.compile(r"(?:(?:Cisco_\S*)?Hot ?fix\S*|Migrate\b|Not (?:vulnerable|affected)\b|None planned\b).*", re.IGNORECASE)
_GOOD = re.compile(r"([0-9][0-9.()a-z]*?(?: ?(?:Patch |P)[0-9]{1,2})?)(?: \([A-Z][a-z]{2} 20[0-9]{2}\))?(?:\(<sup>.{1,3}</sup>\))?", re.ASCII)


def _tables(text: str) -> Iterator[tuple[str, str, list[tuple[str, str]]]]:
    """(system, the CVE ids of the heading or "", rows of train and cell) of every table of first fixed releases."""
    cells = [cell.strip(" \xa0") for cell in re.split(r"[ \xa0]{2,}", text)]
    for at, cell in enumerate(cells):
        name = cell.splitlines()[-1].strip() if cell.strip() else ""
        systems = next((s for s, heading in _HEADINGS if heading.fullmatch(name)), ())
        if not systems:
            continue
        width = 1
        while at + width < len(cells) and _HEAD.search(cells[at + width]):
            width += 1
        columns = [(n, "") for n in range(1, width) if _COLUMN.fullmatch(cells[at + n])]
        columns += [(n, found.group(1)) for n in range(1, width) if (found := _FOR_ONE.fullmatch(cells[at + n]))]
        rows = []
        for start in range(at + width, len(cells) - width + 1, width):
            row = cells[start : start + width]
            if not _TRAIN.fullmatch(row[0]) and not _OLDER.fullmatch(row[0]):
                break
            lines = [line.strip() for line in row[-1].splitlines() if line.strip()]
            known = [line for line in lines if _WORDS.fullmatch(line) or all(_GOOD.fullmatch(part.strip()) for part in line.split(","))]
            rows.append([*row[:-1], "\n".join(known)])
            if len(known) != len(lines):
                break  # the text goes on behind the last cell
        for column, about in columns:
            for system in systems:
                yield system, about, [(row[0], row[column]) for row in rows]


def _next(version: str, numbers: int) -> str:
    """The release behind the first numbers of a version: 9.24.2 behind 9.24.1.27."""
    parts = version.split(".")[:numbers]
    return ".".join([*parts[:-1], str(int(parts[-1]) + 1)])


def repairs(system: System, rows: list[tuple[str, str]]) -> set[tuple[str, str]]:
    """The versions that a table calls good, as (from, below) inside of one train."""
    out: set[tuple[str, str]] = set()
    for train, cell in rows:
        match = _TRAIN.fullmatch(train)
        if match is None:
            continue
        train = match.group(1)
        numbers = train.count(".") + 1
        end = _next(train, 3) if numbers == 3 else ""
        if re.fullmatch(r"Not (?:vulnerable|affected)\.?", cell.splitlines()[0].strip() if cell else "", re.IGNORECASE):
            if " and earlier" not in match.group(0):
                out.add((train if numbers == 3 else f"{train}.0", end))
            continue
        good: list[str] = []
        for line in re.split(r"[\n,]", cell):  # "9.24.1.27" over "9.24.10.1", and "17.18.4, 17.18.4a"
            found = _GOOD.fullmatch(line.strip())  # a hot fix has a name of its own, and the release behind it counts
            if found and parse(system.scheme, found.group(1)) is not None and re.match(re.escape(train) + r"(?![0-9])", found.group(1)) and found.group(1) != train:
                good.append(found.group(1))
        good.sort(key=lambda version: parse(system.scheme, version) or ())
        if any(compare(system.scheme, a, b) != -1 for a, b in zip(good, good[1:])):
            continue
        for version in good[:-1]:  # 9.24.1.27 and 9.24.10.1: the first is good for 9.24.1 only
            out.add((version, _next(version, 3)))
        if good:
            out.add((good[-1], end))
    return out


# The trains that Cisco has had, for "Earlier than 9.6". IOS XE has too many, and there only the train of the row counts.
_TRAINS = {
    "asa": ("7.0", "7.1", "7.2", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5", "8.6", "8.7", "9.0", "9.1", "9.2", "9.3", "9.4", "9.5", "9.6", "9.7", "9.8", "9.9", "9.10", "9.12", "9.13", "9.14", "9.15", "9.16", "9.17", "9.18", "9.19", "9.20"),
    "ftd": ("6.0", "6.1", "6.2", "6.3", "6.4", "6.5", "6.6", "6.7", "7.0", "7.1", "7.2", "7.3", "7.4"),
    "fmc": ("6.0", "6.1", "6.2", "6.3", "6.4", "6.5", "6.6", "6.7", "7.0", "7.1", "7.2", "7.3", "7.4"),
    "ise": ("1.0", "1.1", "1.2", "1.3", "1.4", "2.0", "2.1", "2.2", "2.3", "2.4", "2.6", "2.7", "3.0", "3.1", "3.2", "3.3", "3.4"),
}  # fmt: skip


def _own(train: str) -> tuple[str, str]:
    return (train, _next(train, 3)) if train.count(".") == 2 else (f"{train}.0", "")


def _spans(system: System, name: str) -> list[tuple[str, str]]:
    """The versions that the first cell of a row is about: "9.7", "6.2.2 and earlier" or "Earlier than 9.6"."""
    match = _TRAIN.fullmatch(name)
    limit = match.group(1) if match else re.search(r"[0-9.]*[0-9]", name).group(0)  # type: ignore[union-attr]
    out = [_own(limit)] if match else []
    if match is None or " and earlier" in name:
        numbers = [int(n) for n in limit.split(".")]
        out += [(f"{train}.0", "") for train in _TRAINS.get(system.id, ()) if [int(n) for n in train.split(".")] < numbers[:2]]
        if len(numbers) == 3 and numbers[2] > 0:
            out.append((f"{numbers[0]}.{numbers[1]}.0", limit))
    return out


def whole(system: System, rows: list[tuple[str, str]]) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """(affected, good) for the rows that say one thing about a whole train and all before it."""
    affected: set[tuple[str, str]] = set()
    good: set[tuple[str, str]] = set()
    for train, cell in rows:
        words = [line.strip() for line in cell.splitlines()]
        if words and all(re.match(r"Migrate to\b", line, re.IGNORECASE) for line in words):
            affected.update(_spans(system, train))
        elif len(words) == 1 and re.fullmatch(r"Not (?:vulnerable|affected)\.?", words[0], re.IGNORECASE):
            good.update(_spans(system, train))
    return affected, good


def between(system: System, rows: list[tuple[str, str]], listed: set[str]) -> set[tuple[str, str]]:
    """From the first listed release of a train, or its beginning, to its first fixed one, and from the end of one repair to the next."""
    out: set[tuple[str, str]] = set()
    for train, cell in rows:
        match = _TRAIN.fullmatch(train)
        good = sorted(repairs(system, [(train, cell)]), key=lambda span: parse(system.scheme, span[0]) or ())
        if match is None or not good or re.search(r"hot ?fix|migrate", cell, re.IGNORECASE):  # a hot fix leaves the release as it was
            continue
        start, end = _own(match.group(1))
        inside = [v for v in listed if compare(system.scheme, start, v) in (-1, 0) and (not end or compare(system.scheme, v, end) == -1)]
        # "The right column indicates whether a release is affected and the first release that includes the fix": a train with a first
        # fixed release has the flaw, also when the tree names none of its releases (9.10 and 9.13 there, and ISE 3.3 in CVE-2025-20281).
        at = min(inside, key=lambda v: parse(system.scheme, v) or (), default=start)
        for first, below in good:
            if at and compare(system.scheme, at, first) == -1:
                out.add((at, first))
            at = below
    return out


def read(advisory: Advisory) -> Iterator[tuple[System, str, Said]]:
    """(system, CVE without "CVE-", what is said) for each flaw of a document."""
    tables = [(BY_ID[system], about, rows) for _, text in advisory.notes for system, about, rows in _tables(text)]
    # Two tables about one system in a notice about two flaws, and none says which flaw it is about: "3.0: Not vulnerable" stands in one of
    # them and "3.0: 3.0P8" in the other (cisco-sa-ise-injection-sRQnsEU9). Neither is used.
    if sum(1 for flaw in advisory.flaws if flaw.cve) > 1:
        nameless = Counter(system.id for system, about, _ in tables if not about)
        tables = [(system, about, rows) for system, about, rows in tables if about or nameless[system.id] == 1]
    # One table for several flaws counts when they have the same affected releases. A notice about seven flaws of IOS XE
    # calls 17.12.8 the first fixed release, and one of the seven lists 17.12.9.
    alike = {
        system.id: len({frozenset(p.version for p in flaw.products(*AFFECTED) if _SYSTEMS.get(p.name.lower()) is system) for flaw in advisory.flaws if flaw.cve}) <= 1
        for system in {system.id: system for system, _, _ in tables}.values()
    }
    for flaw in advisory.flaws:
        if not flaw.cve:
            continue
        said: dict[str, Said] = {}
        for product in flaw.products(*AFFECTED):
            system = _SYSTEMS.get(product.name.lower())
            if system is None:
                continue
            item = said.setdefault(system.id, Said(open=True))  # a release that is not named is unknown
            if product.version and not product.is_range and parse(system.scheme, product.version) is not None:
                item.listed.add(product.version)
            else:
                item.doubts.add(NOT_READ)
        for system, about, rows in tables:
            if system.id in said and (flaw.cve in about or (not about and alike[system.id])):
                affected, good = whole(system, rows)
                item = said[system.id]
                item.repaired |= repairs(system, rows) | good
                item.ranges |= affected | between(system, rows, item.listed)
        # One document of 2,900 names repaired releases in the tree, for another product. For our systems none does, and
        # leaving them out would only make an answer "unknown".
        for identifier, item in said.items():
            yield BY_ID[identifier], flaw.cve.removeprefix("CVE-"), item
