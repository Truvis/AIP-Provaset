"""What F5 repaired in BIG-IP, from the release notes of the newest release of each branch.

The records of F5 name the affected branches, and for a flaw that was repaired in a hurry an engineering hotfix or nothing.
They are not written again when the repair comes out in a release: CVE-2023-46747 has no repaired version there, and 17.1.1.1,
16.1.4.2 and 15.1.10.3 have the repair. The release notes say so in a table, "Vulnerability Fixes":

    ID Number   CVE              Links to More Info   Description                         Fixed Versions
    1240121-5   CVE-2022-36760   K000132643           CVE-2023-46747 and CVE-2022-36760   17.1.1.1, 16.1.4.2, 15.1.10.3

Some pages leave the column CVE out, and the number stands in the description then. The table holds every release of the branch, so one page for each branch is enough. A flaw can have several numbers, one for each
piece of the repair. A branch has the repair when it has all of them that any branch has, from the highest version on.

The pages open for a program. Only the notices themselves (my.f5.com) need a browser.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable

from ..cvelist import devices
from ..cvelist.schemes import branch, compare, parse
from ..htmltext import cells

FEED = "f5-release-notes"
# The newest release of each branch on 2026-12-26. A newer one is one more line here: the page of a number that does not exist says "not found".
RELEASES = ("13.1.5.1", "14.1.5.6", "15.1.10.8", "16.1.6.1", "17.1.3.7", "17.5.1.11", "21.0.0.3", "21.1.1")
URLS = tuple(f"https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/relnote-supplement-bigip-{r.replace('.', '-')}.html" for r in RELEASES)

_CVE = re.compile(r"CVE-([0-9]{4}-[0-9]{4,})")
LEAST = 10  # rows of a page. Fewer mean that it has another form


def read(pages: Iterable[bytes]) -> dict[str, dict[object, str]]:
    """CVE -> branch -> the first version of the branch that has the whole repair."""
    fixed: dict[str, dict[str, dict[object, str]]] = defaultdict(lambda: defaultdict(dict))  # flaw -> number of the piece -> branch -> version
    for raw in pages:
        found = 0
        for row in cells(raw.decode("utf-8", "replace")):
            if len(row) not in (4, 5) or not re.fullmatch(r"[0-9]+(?:-[0-9]+)?", row[0]) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+(?:\s*,\s*[0-9]+(?:\.[0-9]+)+)*", row[-1]):
                continue
            versions = [v.strip() for v in row[-1].split(",")]
            for cve in set(_CVE.findall(f"{row[1]} {row[-2]}")):
                found += 1
                pieces = fixed[cve][row[0].partition("-")[0]]
                for version in versions:
                    where = branch("bigip", version)
                    if where is not None and (where not in pieces or compare("bigip", version, pieces[where]) == -1):
                        pieces[where] = version  # a page can name a later release too, and the first one has it
        if found < LEAST:
            raise ValueError(f"a page has only {found} repaired flaws")
    out: dict[str, dict[object, str]] = {}
    for cve, by_number in fixed.items():
        every = set.intersection(*(set(pieces) for pieces in by_number.values()))
        whole = {where: max((pieces[where] for pieces in by_number.values()), key=lambda v: parse("bigip", v) or ()) for where in every}
        if whole:
            out[cve] = whole
    return out


def put(reader: devices.Reader, repairs: dict[str, dict[object, str]]) -> dict[str, int]:
    """End the ranges of the records that have no end, and name the repairs. Only for flaws that have a record, because the
    table does not say which branches are affected."""
    did = {"ended": 0, "named": 0, "same": 0}
    system = devices.BY_ID["bigip"]
    for cve, said in reader.said["bigip"].items():
        for where, version in repairs.get(cve, {}).items():
            here = [(a, b) for a, b in said.ranges if branch(system.scheme, a) == where]
            if any(b and compare(system.scheme, version, b) == -1 for _, b in here):
                did["same"] += 1  # the record names a later repair, and stays
                continue
            open_ = {(a, b) for a, b in here if not b and compare(system.scheme, a, version) == -1}
            if any(not b for _, b in set(here) - open_):
                continue  # affected from a later version on
            said.ranges = (said.ranges - open_) | {(a, version) for a, _ in open_}
            if (version, "") in said.repaired and not open_:
                did["same"] += 1
                continue
            if not any(b == "" and compare(system.scheme, a, version) in (-1, 0) for a, b in said.repaired):
                said.repaired.add((version, ""))
            said.by.add(FEED)
            did["ended" if open_ else "named"] += 1
    return did
