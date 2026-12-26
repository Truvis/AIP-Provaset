"""What the CSAF documents of Cisco say about its network systems.

The tree lists every affected release by name, also for the flaws of 2017 and
2018 whose CVE records say only "Cisco IOS". A release that is not in it is
unknown: it can be repaired, too old to be looked at, or newer than the notice.

What is repaired stands in the text, for ASA and FTD nearly always and for IOS XE
sometimes, as a table that has lost its lines:

    Cisco Secure Firewall ASA Software Release  First Fixed Release
        9.16 and earlier  9.16.4.104      9.18  9.18.4.96      9.23  Migrate to a fixed release.

Cells stand two or more spaces apart. The table is read in rows as long as the
heading has cells, and reading stops at the first row that has no train in front.
"""

from __future__ import annotations

import re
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
_WORDS = re.compile(r"(?:Hot ?fix|Migrate|Not (?:vulnerable|affected)|None planned)\b.*", re.IGNORECASE)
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


def read(advisory: Advisory) -> Iterator[tuple[System, str, Said]]:
    """(system, CVE without "CVE-", what is said) for each flaw of a document."""
    tables = [(BY_ID[system], about, repairs(BY_ID[system], rows)) for _, text in advisory.notes for system, about, rows in _tables(text)]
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
        for system, about, good in tables:
            if system.id in said and (flaw.cve in about or (not about and alike[system.id])):
                said[system.id].repaired |= good
        # One document of 2,900 names repaired releases in the tree, for another product. For our systems none does, and
        # leaving them out would only make an answer "unknown".
        for identifier, item in said.items():
            yield BY_ID[identifier], flaw.cve.removeprefix("CVE-"), item
