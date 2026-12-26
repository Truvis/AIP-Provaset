"""Rows about Windows from the records that Microsoft writes for the CVE List.

One file per release of Windows, for example windows-server 2025. Its lines are
not packages of a package manager: a line is one kind of installation on one
architecture ("windows-x64", "windows-core-x64", "windows-arm64"), because
Microsoft names them apart and a flaw can be in one of them only.

The rules are those of docs/PLATFORMS.md section 4.2:

* a bound that cannot be read, that belongs to another build line or that is
  no version at all gives "undetermined". It is never dropped.
* a bound that only one to three CVEs name is not believed until a person has
  looked at it. A monthly update ends dozens to hundreds of flaws.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..bundles.model import FIXED, UNDETERMINED, Notes, ReleaseRows
from .record import Record, text
from .schemes import PRINTABLE, parse

CNA = "microsoft"
RARE = 3  # a bound that at most so many CVEs of a release name is not believed

X64, ARM64, X86 = "x64", "arm64", "x86"
_PLATFORMS = {"x64-based systems": X64, "arm64-based systems": ARM64, "32-bit systems": X86}
FULL, CORE = "windows", "windows-core"


@dataclass(frozen=True)
class Release:
    distro: str  # os.id
    release: str  # os.version_id
    line: str  # the first three numbers of its builds
    names: dict[str, tuple[str, ...]]  # name in the records -> architectures it can mean
    # The kinds of installation that a plain name stands for. Server 2022 has one
    # name for both, 23H2 exists as Server Core only.
    plain: tuple[str, ...] = (FULL,)

    @property
    def key(self) -> str:
        return f"{self.distro}-{self.release}"


def _client(version: str, line: str, archs: tuple[str, ...], **more: tuple[str, ...]) -> Release:
    system = version.split("-")[0]
    names = {f"windows {system} version {version.split('-')[1]}": archs}
    names.update({f"windows {system} version {name}": value for name, value in more.items()})
    return Release("windows-client", version, line, names)


_ALL, _NEW = (X64, ARM64, X86), (X64, ARM64)

# The releases that get a file: every one that Microsoft still repairs for
# somebody, and those of Windows 11 before them. Server 2012 has no update number in
# its build and is not here.
RELEASES = (
    Release("windows-server", "2016", "10.0.14393", {"windows server 2016": (X64,)}),
    Release("windows-server", "2019", "10.0.17763", {"windows server 2019": (X64,)}),
    Release("windows-server", "2022", "10.0.20348", {"windows server 2022": (X64,)}, plain=(FULL, CORE)),
    Release("windows-server", "2022-23h2", "10.0.25398", {"windows server 2022, 23h2 edition": (X64,)}, plain=(CORE,)),
    Release("windows-server", "2025", "10.0.26100", {"windows server 2025": (X64,)}),
    _client("10-1607", "10.0.14393", _ALL),
    _client("10-1809", "10.0.17763", _ALL),
    _client("10-21h2", "10.0.19044", _ALL),
    _client("10-22h2", "10.0.19045", _ALL),
    _client("11-21h2", "10.0.22000", _NEW),
    _client("11-22h2", "10.0.22621", _NEW),
    _client("11-23h2", "10.0.22631", _NEW, **{"22h3": (ARM64,)}),
    _client("11-24h2", "10.0.26100", _NEW),
    _client("11-25h2", "10.0.26200", _NEW),
    _client("11-26h1", "10.0.28000", _NEW),
    _client("11-26h2", "10.0.26300", _NEW),
)

_NAMES = {name: (release, archs) for release in RELEASES for name, archs in release.names.items()}

# Names that are known and get no file. Everything else that starts with
# "Windows" is named in the report, because it may be a new release.
_OLD = re.compile(
    r"windows (7|8|8\.1|rt|rt 8\.1|vista|xp|10 (for|n/a|-|10\.0|unspecified)|10 servers|10 version (1507|1511|1703|1709|1803|1903|1909|2004|20h2|21h1)"
    r"|server 2003|server 2008|server 2008 r2|server 2012|server 2012 r2|server,? version (1709|1803|1903|1909|2004|20h2)|10 servers version [0-9]+)\b.*"
)


# Records from 2017 and 2018 name a part of Windows as the product ("Windows
# GDI") and its releases in a sentence. Later on "1809" is the version of
# another program, for example of Windows Admin Center.
_LAST_MENTION = "2019-12"
_MENTIONS = {
    "windows-server-2016": re.compile(r"windows server 2016|server 2016"),
    "windows-server-2019": re.compile(r"windows server 2019|server 2019"),
    "windows-client-10-1607": re.compile(r"\b1607\b"),
    "windows-client-10-1809": re.compile(r"\b1809\b"),
}


def _normal(name: str) -> str:
    return " ".join(name.replace("\u200b", "").lower().split())


def _split(name: str) -> tuple[str, bool, tuple[str, ...]]:
    """(name of the release, is it Server Core, architectures) of a name as an old or a new record writes it."""
    core = False
    for ending in ("(server core installation)", "(core installation)"):
        if name.endswith(ending):
            name, core = name.removesuffix(ending).strip(), True
    archs: tuple[str, ...] = ()
    match = re.fullmatch(r"(.+) for (x64-based systems|arm64-based systems|32-bit systems)", name)
    if match:
        name, archs = match.group(1), (_PLATFORMS[match.group(2)],)
    return name, core, archs


@dataclass
class _Said:
    """What the record says about one CVE on one installation: usable bounds, and reasons why something is not usable."""

    bounds: set[str] = field(default_factory=set)
    doubts: set[str] = field(default_factory=set)


NO_BOUND = "no version ends the range"
PUBLICATION = 'the word "publication" stands in the place of a build'
CHARACTERS = "a character that is not printable stands in the build"
NO_BUILD = "the bound is no build number"
OTHER_LINE = "the bound belongs to another build line"
STATUS = "the entry has a form that this reader does not know"
RARE_BOUND = f"the bound is named by at most {RARE} CVEs"
OUT_OF_ORDER = "the bound is from a later month than higher builds with more CVEs"


class Reader:
    """Takes the records one by one. result() gives the rows, when all have been seen."""

    def __init__(self, reviewed: dict[tuple[str, str], str] | None = None) -> None:
        # (release, bound) -> "ok" for a rare bound that a person has confirmed
        self.reviewed = reviewed or {}
        self.said: dict[str, dict[tuple[str, str], _Said]] = {r.key: {} for r in RELEASES}
        self.month: dict[str, str] = {}
        self.names = Notes()  # product names that are not known
        self.platforms = Notes()
        self.others = Notes()  # records of somebody else about Windows
        self.other_lines: dict[str, Counter[str]] = defaultdict(Counter)

    @staticmethod
    def wants(record: Record) -> bool:
        """Whether the record names a Windows. A record that this refuses says nothing here, so nobody has to keep it."""
        return any(_normal(text(entry.get("product"))).startswith("windows") and (record.cna == CNA or "microsoft" in text(entry.get("vendor")).lower()) for entry in record.affected)

    def take(self, record: Record) -> None:
        if not self.wants(record):
            return
        for entry in record.affected:
            product = _normal(text(entry.get("product")))
            if not product.startswith("windows"):
                continue
            if record.cna != CNA:
                if "microsoft" in text(entry.get("vendor")).lower():
                    self.others.add(f"written by {record.cna}", f"CVE-{record.id}: {product}")
                continue
            self._entry(record, product, entry)

    def _entry(self, record: Record, product: str, entry: dict[str, Any]) -> None:
        versions = entry.get("versions")
        if not isinstance(versions, list) or not versions:
            versions = [{}]
        for version in versions:
            if not isinstance(version, dict):
                version = {}
            written = _normal(text(version.get("version")))
            name, core, archs = _split(product)
            inside = False  # the version field holds a part of the name, as in records before 2022
            if name not in _NAMES or written.startswith("("):
                name, core, archs = _split(f"{product} {written}")
                inside = True
            if name not in _NAMES:
                if name == "windows 10" or _OLD.fullmatch(name):  # without a version it is the first release of 2015
                    continue
                named = [] if "defender" in product or record.published > _LAST_MENTION else [r for r in RELEASES if r.key in _MENTIONS and _MENTIONS[r.key].search(f"{product} {written}")]
                for release in named:
                    for package in (FULL, CORE) if release.distro == "windows-server" else (FULL,):
                        for arch in next(iter(release.names.values())):
                            self.said[release.key].setdefault((f"{package}-{arch}", record.id), _Said()).doubts.add(NO_BOUND)
                if not named:
                    self.names.add("a product whose name is not in the table", f"CVE-{record.id}: {product[:100]}")
                continue
            release, possible = _NAMES[name]
            archs = tuple(a for a in archs or self._archs(record, entry, possible) if a in possible)
            bound, doubt = (None, NO_BOUND) if inside else self._bound(release, version)
            for package in (CORE,) if core else release.plain:
                for arch in archs:
                    said = self.said[release.key].setdefault((f"{package}-{arch}", record.id), _Said())
                    if bound:
                        said.bounds.add(bound)
                    if doubt:
                        said.doubts.add(doubt)
            self.month[record.id] = record.published

    def _archs(self, record: Record, entry: dict[str, Any], possible: tuple[str, ...]) -> tuple[str, ...]:
        """The architectures of an entry. One that names none, or one that is not known, means all of them."""
        listed = entry.get("platforms")
        if not isinstance(listed, list) or not listed:
            return possible
        out = set()
        for platform in listed:
            arch = _PLATFORMS.get(_normal(text(platform)))
            if arch is None:
                self.platforms.add("an architecture that is not known: taken for all", f"CVE-{record.id}: {text(platform)[:60]}")
                return possible
            out.add(arch)
        if not out & set(possible):
            self.platforms.add("none of the architectures exists for the release: taken for all", f"CVE-{record.id}: {', '.join(sorted(out))}")
            return possible
        return tuple(sorted(out))

    def _bound(self, release: Release, version: dict[str, Any]) -> tuple[str | None, str | None]:
        """(usable bound, None) or (None, reason)."""
        if version.get("status") != "affected" or version.get("changes"):
            return None, STATUS
        end = version.get("lessThan")
        if end is None or end == "":
            return None, NO_BOUND  # "up to and including" does not name the build with the repair either
        if not isinstance(end, str):
            return None, NO_BUILD
        if end.strip().lower() == "publication":
            return None, PUBLICATION
        if not PRINTABLE.fullmatch(end):
            return None, CHARACTERS
        key = parse("winbuild", end)
        if key is None:
            return None, NO_BUILD
        if key[0] != parse("winbuild", release.line + ".0")[0]:  # type: ignore[index]
            self.other_lines[release.key][end] += 1
            return None, OTHER_LINE
        return end, None

    def result(self) -> "Result":
        out = Result(names=self.names, platforms=self.platforms, others=self.others)
        for release in RELEASES:
            out.releases.append(self._release(release))
        return out

    def _release(self, release: Release) -> "ReleaseResult":
        said = self.said[release.key]
        users: dict[str, set[str]] = defaultdict(set)
        for (_, cve), what in said.items():
            for bound in what.bounds:
                users[bound].add(cve)
        rare = {b: sorted(c) for b, c in users.items() if len(c) <= RARE and self.reviewed.get((release.key, b)) != "ok"}
        out = ReleaseResult(release, ReleaseRows(release.distro, release.release), rare=rare, other_lines=dict(self.other_lines[release.key]))
        believed = {b: c for b, c in users.items() if len(c) > RARE}
        odd = {b for b in self._out_of_order(believed) if self.reviewed.get((release.key, b)) != "ok"}
        out.out_of_order = {b: sorted(users[b]) for b in odd}
        for (package, cve), what in said.items():
            doubts = set(what.doubts)
            if what.bounds & set(rare):
                doubts.add(RARE_BOUND)
            if what.bounds & odd:
                doubts.add(OUT_OF_ORDER)
            out.bounds_read += len(what.bounds) + len(what.doubts)
            out.unreadable += len(doubts)
            for doubt in doubts:
                out.doubts[doubt] += 1
            # Several bounds: the highest one ends the last range. One that is in
            # doubt leaves the whole statement open.
            if doubts:
                out.rows.add(package, cve, (UNDETERMINED, ""))
            else:
                out.rows.add(package, cve, (FIXED, max(what.bounds, key=lambda b: parse("winbuild", b) or ())))
        out.months, out.disorder = self._months({b: c for b, c in believed.items() if b not in odd})
        return out

    def _main_month(self, cves: set[str]) -> str:
        """The month in which most of the CVEs were published, the later one of two, "" when no record has a date."""
        count = Counter(self.month[cve] for cve in cves if self.month[cve])
        return max(count, key=lambda m: (count[m], m)) if count else ""

    def _out_of_order(self, users: dict[str, set[str]]) -> set[str]:
        """Bounds that cannot be builds of this release: later than a higher one that more CVEs name.

        The June build of Windows 11, 10.0.26100.8655, has the line of Server 2025, whose own builds were at 32860 in
        May. In a record about the server it would call every server since January repaired. One CVE has this mistake
        today, which rule 3 catches. This rule catches it when more of them have it.
        """
        month = {b: self._main_month(c) for b, c in users.items()}
        order = sorted((b for b in users if month[b]), key=lambda b: parse("winbuild", b) or ())
        return {b for i, b in enumerate(order) if any(month[h] < month[b] and len(users[h]) > len(users[b]) for h in order[i + 1 :])}

    def _months(self, users: dict[str, set[str]]) -> tuple[dict[str, str], list[str]]:
        """The month of every monthly build: the one in which most of its CVEs were published.

        A rare bound is never among them, also when a person has confirmed it:
        an update outside of the cycle says nothing about the months.

        A build that is higher than another one cannot be from an earlier month.
        Where the count says so, the higher build gets the month of the lower
        one, and the report names it: a later month makes the rule for hotpatch say
        "unknown" more often and never "fixed" wrongly.
        """
        months: dict[str, str] = {}
        disorder: list[str] = []
        last = ""
        for bound in sorted(users, key=lambda b: parse("winbuild", b) or ()):
            month = self._main_month(users[bound])
            if not month:
                continue
            if month < last:
                disorder.append(f"{bound}: most of its CVEs are from {month}, and a lower build is from {last}")
                month = last
            months[bound] = last = month
        return months, disorder


@dataclass
class ReleaseResult:
    release: Release
    rows: ReleaseRows
    months: dict[str, str] = field(default_factory=dict)
    rare: dict[str, list[str]] = field(default_factory=dict)
    other_lines: dict[str, int] = field(default_factory=dict)
    disorder: list[str] = field(default_factory=list)
    out_of_order: dict[str, list[str]] = field(default_factory=dict)
    doubts: Counter[str] = field(default_factory=Counter)
    bounds_read: int = 0
    unreadable: int = 0


@dataclass
class Result:
    names: Notes
    platforms: Notes
    others: Notes
    releases: list[ReleaseResult] = field(default_factory=list)
