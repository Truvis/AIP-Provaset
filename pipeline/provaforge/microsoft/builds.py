"""The updates of Windows, and which one repairs a flaw.

Microsoft's pages have every build of a release with its KB number, day and
kind (health.py). Its monthly documents have the updates of every flaw
(months.py). Neither is enough alone:

* Before the end of 2020 the documents name only the KB number. The pages lead
  from it to the build.
* Some builds in the documents are typed wrong. 14393.4401 stands for 4402, the
  KB number beside it is the right one. The CVE List has the same mistake.
* Some numbers that look like a build are none that a machine ever reports. They
  belong to a package of its own: the servicing stack, Secure Boot, the recovery
  image, PowerShell for machines with hotpatches. A higher build of Windows does
  not show that such a package is there.

So a number counts as a repair only when Microsoft's history of the release has
it, and the KB number decides which one it is.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable

from ..bundles.model import Notes
from ..cvelist import windows as names
from .health import CLIENT, HOTPATCH, MONTHLY, SERVER, Build
from .months import Flaw, Update

_LINE = re.compile(r"10\.0\.([0-9]{5})\.([0-9]{1,6})", re.ASCII)
# Parts of Windows that the documents list as products of their own. The cumulative update of Windows repairs them.
_PARTS = re.compile(r"(?:internet explorer (?:10|11)|microsoft edge \(edgehtml-based\)) on (windows .+)")

# "Microsoft combines the latest servicing stack update (SSU) for your operating system with the latest cumulative update":
# https://support.microsoft.com/help/5046617, which names the stack 26100.2303 of three flaws. The line 14393 gets it alone.
SEPARATE_STACK = 14393

Where = tuple[str, int]  # ("server", 26100)


@dataclass(frozen=True)
class Place:
    """A product name of the documents as Provaset names it."""

    release: names.Release
    packages: tuple[str, ...]  # "windows-x64"

    @property
    def where(self) -> Where:
        return SERVER if self.release.distro == "windows-server" else CLIENT, int(self.release.line.rpartition(".")[2])


def place(product: str) -> Place | None:
    """None for a product that is no release of Windows with a file. Server Core is a name of its own here."""
    normal = names._normal(product)
    part = _PARTS.fullmatch(normal)
    name, core, archs = names._split(part.group(1) if part else normal)
    if name not in names._NAMES:
        return None
    release, possible = names._NAMES[name]
    archs = tuple(a for a in archs or possible if a in possible)
    kind = names.CORE if core else names.FULL
    return Place(release, tuple(f"{kind}-{a}" for a in archs)) if archs else None


def split_build(text: str) -> tuple[int, int] | None:
    """(26100, 34029) of "10.0.26100.34029", None for anything else."""
    match = _LINE.fullmatch(text.replace("\u200b", ""))
    return (int(match.group(1)), int(match.group(2))) if match else None


@dataclass
class History:
    """All updates of one release, the lowest number first."""

    where: Where
    builds: list[Build]
    beside: dict[str, str] = field(default_factory=dict)  # KB number of a package beside the hotpatches -> its name

    def __post_init__(self) -> None:
        self.builds.sort(key=lambda b: b.number)
        self.by_number = {b.number: b for b in self.builds}
        self.by_kb = {kb: b.number for b in self.builds for kb in b.kbs}
        self._full = [b for b in self.builds if b.kind != HOTPATCH]

    def next_full(self, number: int, month: str = "") -> Build | None:
        """The first cumulative update that is not below number, of that month when one is given."""
        i = bisect_left(self._full, number, key=lambda b: b.number)
        while i < len(self._full):
            if not month or self._full[i].month == month:
                return self._full[i]
            i += 1
        return None

    def baseline(self, number: int) -> int:
        """The last update before a hotpatch that a machine with hotpatches has in full, -1 when none is known."""
        return max((b.number for b in self.builds if b.baseline and b.number < number), default=-1)

    def months(self) -> dict[int, str]:
        return {b.number: b.month for b in self.builds if b.kind == MONTHLY}


def histories(pages: dict[tuple[str, int, int], Build], beside: dict[Where, dict[str, str]]) -> dict[Where, History]:
    found: dict[Where, list[Build]] = defaultdict(list)
    for (family, line, _), build in pages.items():
        found[(family, line)].append(build)
    return {where: History(where, builds, beside.get(where, {})) for where, builds in found.items()}


@dataclass
class Repair:
    """What the documents say about one flaw on one kind of installation."""

    full: set[int] = field(default_factory=set)  # cumulative updates
    hot: set[int] = field(default_factory=set)  # hotpatches
    beside: set[str] = field(default_factory=set)  # packages beside the hotpatches
    packages: set[str] = field(default_factory=set)  # other packages: no build shows them
    open: bool = False  # named as affected, and no update is
    unread: bool = False  # an update that cannot be placed


TYPED = "the build is typed wrong, the KB number belongs to another one"
CLASH = "the build and the KB number are two updates: the later one counts"
FOREIGN = "the update belongs to another release"
ALONE = "the update is a package of its own: no build of Windows shows it"


def _add(repair: Repair, update: Update, history: History | None, where: Where, foreign: bool, notes: Notes, example: str) -> None:
    written = split_build(update.build)
    own = written[1] if written and written[0] == where[1] else None
    word = update.kind.lower().replace(" ", "")
    if history is None:  # no page about the release: the document is the only source
        if own is None or "servicingstack" in word:
            repair.unread = True
        else:
            (repair.hot if "hotpatch" in word else repair.full).add(own)
        return
    number = history.by_kb.get(update.kb)
    if number is None and update.kb in history.beside:
        repair.beside.add(update.kb)
        return
    if number is None and own is not None and not foreign:
        if own in history.by_number:
            number = own
        elif own < history.builds[0].number and word == "securityupdate":
            repair.full.add(own)  # Windows 11 24H2 came with new machines months before the first build in its history
            return
        elif "servicingstack" in word and where[1] != SEPARATE_STACK and (later := history.next_full(own)):
            repair.full.add(later.number)
            return
    if number is None:
        if foreign or not update.kb:
            notes.add(FOREIGN if foreign else ALONE, example)
            repair.unread = True
        else:
            notes.add(ALONE, example)
            repair.packages.add(update.kb)
        return
    if own is not None and own != number:
        known = own in history.by_number and (history.by_number[own].kind != HOTPATCH or "hotpatch" in word)
        notes.add(CLASH if known else TYPED, f"{example}, {number} in the history")
        number = max(own, number) if known else number
    build = history.by_number[number]
    (repair.hot if build.kind == HOTPATCH or build.hot and "hotpatch" in word else repair.full).add(number)


def repairs(flaws: Iterable[Flaw], known: dict[Where, History], notes: Notes) -> dict[str, dict[tuple[str, str], Repair]]:
    """Release -> (package, CVE) -> what the documents say."""
    out: dict[str, dict[tuple[str, str], Repair]] = {r.key: {} for r in names.RELEASES}
    elsewhere: dict[str, set[Where]] = defaultdict(set)
    for where, history in known.items():
        for kb in history.by_kb:
            elsewhere[kb].add(where)
    for flaw in flaws:
        for update in flaw.updates:
            for product in update.products:
                spot = place(product)
                if spot is None:
                    continue
                history = known.get(spot.where)
                foreign = history is not None and update.kb not in history.by_kb and update.kb not in history.beside and bool(elsewhere.get(update.kb))
                for package in spot.packages:
                    repair = out[spot.release.key].setdefault((package, flaw.id), Repair())
                    _add(repair, update, history, spot.where, foreign, notes, f"CVE-{flaw.id}: KB{update.kb or '?'} {update.build} for {product}")
        for product in flaw.without:
            spot = place(product)
            for package in spot.packages if spot else ():
                out[spot.release.key].setdefault((package, flaw.id), Repair()).open = True  # type: ignore[union-attr]
    return out
