"""Rows about Exchange, SQL Server, SharePoint, Office, .NET, Defender and Visual Studio.

Microsoft repairs several branches of a product side by side: each cumulative
update of Exchange, the two lines of SQL Server, each version of Microsoft 365
Apps. A version says something only inside its branch. The tables of Microsoft
have every build with its day, and they decide what a branch is. The monthly
documents and the page of Office say which build repairs a flaw.

For a branch that a flaw does not name:

* its first build came out much later than the repair: it was made from
  repaired code, and every build of it is repaired. "Much" is needed: cumulative
  update 1 of Exchange Subscription Edition is from 2026-12-10 and lacks what the
  security update of 2026-11-10 repaired
* it has had no build since the repair: it gets no updates any more. The records
  say that every older version is affected, so it is "unfixed"
* it still got updates then: nobody says anything about it, "undetermined"

A branch that a flaw names without a usable version is repaired "since" its
first build of a later month, because the updates of a branch are cumulative.
Below that nobody knows. A branch without such a build is "undetermined", and so
is a product that Microsoft calls affected without naming an update.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Callable, Collection, Iterable, Iterator

from ..bundles import files
from ..bundles.model import FIXED, UNDETERMINED, UNFIXED, FeedError, Notes, short_id
from ..cvelist.record import Record
from ..cvelist.schemes import parse
from ..cvelist.write import FORMAT, URL, check_directory
from . import tables
from .builds import place
from .months import Flaw

LICENCE = "Microsoft, terms of learn.microsoft.com"
Version = tuple[int, ...]
MARGIN_DAYS = 90
SINCE = "since"  # repaired from this version on, unknown below it

BUILDS_FEED, OFFICE_FEED, DOTNET_FEED = "microsoft-server-builds", "office-updates", "dotnet-releases"
_LEARN = "https://learn.microsoft.com/en-us/"
EXCHANGE_URL = _LEARN + "exchange/new-features/build-numbers-and-release-dates?accept=text/markdown"
SQL_URL = "https://support.microsoft.com/en-us/servicing/sql/kb321185-download-and-install-latest-updates"
SHAREPOINT_URL = _LEARN + "officeupdates/sharepoint-updates?accept=text/markdown"
OFFICE_FIXES_URL = _LEARN + "officeupdates/microsoft365-apps-security-updates?accept=text/markdown"
OFFICE_BUILDS_URL = _LEARN + "officeupdates/update-history-microsoft365-apps-by-date?accept=text/markdown"
DOTNET_URL = "https://raw.githubusercontent.com/dotnet/core/main/release-notes/{}/releases.json"
CHANNELS = ("2.1", "3.1", "5.0", "6.0", "7.0", "8.0", "9.0", "10.0", "11.0")


# Fewer lines than this mean that a page has another structure.
LEAST = {"exchange": 180, "sql": 380, "sharepoint": 50, "office fixes": 90, "office builds": 500}


def version(text: str) -> Version | None:
    """The numbers of "15.02.1748.053", None for anything else. Leading zeros mean nothing."""
    text = text.replace("\u200b", "").strip().rstrip(".")
    return tuple(int(part) for part in text.split(".")) if re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,6}){2,3}", text) else None


def written(number: Version) -> str:
    return ".".join(map(str, number))


@dataclass(frozen=True)
class Release:
    version: Version
    day: str  # "" when the table has none
    kbs: tuple[str, ...] = ()


@dataclass
class Branch:
    id: str
    name: str
    builds: list[Release] = field(default_factory=list)

    def since(self, day: str) -> Release | None:
        """The first build that came out on that day or later. An update that holds four repairs only has no others."""
        return min((b for b in self.builds if b.day >= day and b is not _pack(self)), key=lambda b: b.version, default=None)


@dataclass
class Said:
    """What the sources say about one flaw in one product."""

    day: str = ""
    fixed: dict[str, Version] = field(default_factory=dict)  # branch -> first repaired version
    named: set[str] = field(default_factory=set)  # branches that are named without a usable version
    kbs: set[str] = field(default_factory=set)  # updates without a version that can be used


@dataclass
class Product:
    id: str
    name: str
    branches: list[Branch]
    feeds: tuple[str, ...]
    alone: bool = False  # a branch says nothing about another one, as for .NET
    lines: bool = False  # the id of a branch is the beginning of its versions, "16.0.20625". Any other version is of no branch
    scheme: str = "numbers"
    margin: int = MARGIN_DAYS
    said: dict[str, Said] = field(default_factory=dict)
    only: dict[str, tuple[str, ...]] = field(default_factory=dict)  # a flaw that not every operating system has

    def __post_init__(self) -> None:
        for branch in self.branches:
            branch.builds.sort(key=lambda b: b.version)
        self.branches.sort(key=lambda b: b.builds[0].version)
        self._by_kb: dict[str, list[tuple[Branch, Release]]] = defaultdict(list)
        for branch in self.branches:
            for build in branch.builds:
                for kb in build.kbs:
                    self._by_kb[kb].append((branch, build))

    def branch_of(self, number: Version) -> Branch | None:
        """The branch of a version. A line that no table has is no branch: the next lower one would call it repaired."""
        if self.lines:
            return next((b for b in self.branches if number[: b.id.count(".") + 1] == tuple(map(int, b.id.split(".")))), None)
        found = None
        for branch in self.branches:
            if branch.builds[0].version <= number:
                found = branch
        return found

    def by_kb(self, kb: str) -> list[tuple[Branch, Release]]:
        return self._by_kb.get(kb, [])

    def packed(self) -> dict[str, dict[str, tuple[str, str]]]:
        """The machines with an update that holds four repairs only, by its build. What the branch was given before it is not proven there."""
        rows, out = self.rows(), {}
        for branch in self.branches:
            if (pack := _pack(branch)) is not None:
                first, own = written(branch.builds[0].version), written(pack.version)
                out[own] = {cve: (status, text) if status not in (FIXED, SINCE) or text in (first, own) else (UNDETERMINED, "") for cve, (status, text) in rows[branch.id].items()}
        return out

    def rows(self) -> dict[str, dict[str, tuple[str, str]]]:
        """Branch -> CVE -> statement."""
        out: dict[str, dict[str, tuple[str, str]]] = {b.id: {} for b in self.branches}
        for cve, said in self.said.items():
            for branch in self.branches:
                if branch.id in said.fixed and branch.id not in said.named:
                    out[branch.id][cve] = (_status(branch, said.fixed[branch.id], said.day), written(said.fixed[branch.id]))
                elif branch.id in said.named or not said.fixed and not said.named:
                    later = branch.since(_later(said.day, 28)) if branch.id in said.named and said.day else None
                    out[branch.id][cve] = (SINCE, written(later.version)) if later else (UNDETERMINED, "")
                elif not self.alone and said.day:
                    days = [b.day for b in branch.builds if b.day]
                    if days and min(days) > _later(said.day, self.margin):
                        first = next(b.version for b in branch.builds if b.day)
                        out[branch.id][cve] = (_status(branch, first, said.day), written(first))
                    else:
                        last = [b.day for b in branch.builds if b.day and b is not _pack(branch)]
                        out[branch.id][cve] = (UNFIXED if last and max(last) < said.day else UNDETERMINED, "")
        return out


def _status(branch: Branch, repaired: Version, day: str) -> str:
    """FIXED, but SINCE where the first build that a page names came out long after the repair and older ones are known to exist:
    Office 2019 is from September 2018, and the pages of Microsoft begin with February 2020."""
    first = next((b for b in branch.builds if b.day), None)
    early = first is not None and not branch.builds[0].day and repaired == first.version and bool(day) and _later(day, 28) < first.day
    return SINCE if early else FIXED


def _later(day: str, days: int) -> str:
    year, month, number = map(int, day.split("-"))
    return (date(year, month, min(number, 28)) + timedelta(days=days)).isoformat()


# --- tables of builds --------------------------------------------------------------------

# Updates of Exchange that the page of builds lacks: KB number -> (day, versions of Exsetup.exe in the list of files of its own page).
# https://support.microsoft.com/help/4536987, read on 2026-12-26. It repairs CVE-2020-0688, which is attacked.
_OLD_EXCHANGE = {"4536987": ("2020-02-11", ((15, 2, 529, 8), (15, 2, 464, 11), (15, 1, 1913, 7), (15, 1, 1847, 7)))}
# In March 2021 Microsoft made an update for cumulative updates that got no repairs any more: "These update packages contain only fixes for
# March 2021 CVEs (CVE-2021-26855, CVE-2021-26857, CVE-2021-26858, CVE-2021-27065); no other product updates or security fixes are included."
# https://techcommunity.microsoft.com/blog/exchange/march-2021-exchange-server-security-updates-for-older-cumulative-updates-of-exchange/2192020
# Read on 2026-12-26. Its build is higher than those of earlier updates and says nothing about their repairs.
_ONLY_FOUR = "5000871"
# The branches that Microsoft still cared for then: the same KB number is a whole update there, and the document of that month names it for
# CVE-2021-26412 too. Exchange 2013 CU23, 2016 CU18 and CU19, 2019 CU7 and CU8.
_CARED_FOR = ("15.0.1497", "15.1.2106", "15.1.2176", "15.2.721", "15.2.792")


def _pack(branch: Branch) -> Release | None:
    """That update, in a branch that got nothing else any more."""
    return branch.builds[-1] if branch.id not in _CARED_FOR and len(branch.builds) > 1 and _ONLY_FOUR in branch.builds[-1].kbs else None


def exchange(text: str) -> list[Product]:
    """Exchange 2013, 2016, and 2019 with the Subscription Edition, which continues it. Every cumulative update is a branch."""
    found: dict[Version, Branch] = {}
    for _, rows in tables.markdown(text):
        for row in rows:
            number = version(row.get("build number(long format)", ""))
            if number is None or number[0] != 15:
                continue
            name = re.sub(r" [A-Z][a-z]{2}[0-9]{2}(?:SU|HU)(?:v[0-9])?$| \([0-9]{4}H[12]\)$", "", row["product name"])
            branch = found.setdefault(number[:3], Branch(written(number[:3]), name))
            if len(name) < len(branch.name):
                branch.name = name
            kb = re.search(r"/help/([0-9]{6,7})\b", row.get("link:product name", ""))
            branch.builds.append(Release(number, tables.day(row["release date"]), (kb.group(1),) if kb else ()))
    for kb, (day, numbers) in _OLD_EXCHANGE.items():
        for number in numbers:
            if (branch := found.get(number[:3])) and all(b.version != number for b in branch.builds):
                branch.builds.append(Release(number, day, (kb,)))
    tables.expect("Exchange builds", sum(len(b.builds) for b in found.values()), LEAST["exchange"])
    names = {0: "Exchange Server 2013", 1: "Exchange Server 2016", 2: "Exchange Server 2019 and Subscription Edition"}
    return [Product(f"exchange-15.{minor}", names[minor], [b for key, b in found.items() if key[1] == minor], (BUILDS_FEED,), lines=True) for minor in sorted(names)]


_SQL = {13: "2016", 14: "2017", 15: "2019", 16: "2022", 17: "2025", 12: "2014"}


def sql_server(text: str) -> list[Product]:
    """SQL Server 2014 to 2025. A branch is a service pack with one of its two lines: security updates only (GDR) or cumulative updates."""
    lines: dict[int, list[tuple[Release, str]]] = defaultdict(list)
    for _, rows in tables.html(text):
        for row in rows:
            number = version(row.get("build number or version", ""))
            if number is None or number[0] not in _SQL:
                continue
            pack, update = row.get("service pack", ""), row.get("update", "")
            kind = "azure" if "azure" in (pack + update).lower() else "cu" if re.search(r"\bCU ?[0-9]|\bQFE\b", update) else "gdr"
            pack = (re.search(r"SP ?([0-9])", pack) or [None, "0"])[1]
            kb = tables.kb(row.get("knowledge base number", ""))
            lines[number[0]].append((Release(number, tables.day(row.get("release date", "")), (kb,) if kb else ()), f"sp{pack}-{kind}"))
    tables.expect("SQL Server builds", sum(map(len, lines.values())), LEAST["sql"])
    words = {"gdr": "security updates only", "cu": "cumulative updates", "azure": "Azure Connect pack"}
    out = []
    for major, builds in sorted(lines.items()):
        branches: list[Branch] = []
        builds.sort(key=lambda b: b[0].version)
        for i in range(1, len(builds) - 1):
            if builds[i - 1][1] == builds[i + 1][1]:  # one build between two of the other line: 13.0.1728.2 is called "CU3" among security updates
                builds[i] = (builds[i][0], builds[i - 1][1])
        for build, label in builds:
            if not branches or branches[-1].id != label:
                pack, _, kind = label.partition("-")
                branches.append(Branch(label, ("" if pack == "sp0" else f"Service Pack {pack[2:]}, ") + words[kind]))
            branches[-1].builds.append(build)
        if len({b.id for b in branches}) != len(branches):
            raise FeedError(f"SQL Server {_SQL[major]}: a branch stands in two places of the order: {[b.id for b in branches]}")
        out.append(Product(f"mssql-{_SQL[major]}", f"SQL Server {_SQL[major]}", branches, (BUILDS_FEED,)))
    return out


# The versions that Microsoft gives out for a new installation. The list of updates begins behind them, and a server that never got an
# update belonged to no branch: it had no flaw. Read on 2026-12-26 from the field "version" of
# https://www.microsoft.com/en-us/download/details.aspx?id=51493 (2016), id=57462 (2019) and id=103599 (Subscription Edition).
_GIVEN_OUT = {"sharepoint-2016": (16, 0, 4351, 1000), "sharepoint-2019": (16, 0, 10337, 12109), "sharepoint-se": (16, 0, 14326, 20450)}


def sharepoint(text: str) -> list[Product]:
    """SharePoint 2016, 2019 and Subscription Edition. Each has one line of builds."""
    chapters = {"subscription edition": ("sharepoint-se", "SharePoint Server Subscription Edition"), "2019": ("sharepoint-2019", "SharePoint Server 2019"), "2016": ("sharepoint-2016", "SharePoint Server 2016")}
    out = []
    for heading, rows in tables.markdown(text):
        found = next((v for k, v in chapters.items() if k in heading.lower() and "history" in heading.lower()), None)
        if found is None:
            continue
        branch = Branch("all", found[1])
        for row in rows:
            numbers = [n for part in row.get("version", "").split() if (n := version(part))]
            day = tables.day(row.get("release date", "")) or _month(row.get("release date", ""))
            kbs = re.findall(r"KB ?([0-9]{6,7})", row.get("kb number", ""))
            if numbers:
                branch.builds.append(Release(max(numbers), day, tuple(kbs)))
        tables.expect(found[1], len(branch.builds), LEAST["sharepoint"])
        branch.builds.append(Release(_GIVEN_OUT[found[0]], ""))
        out.append(Product(*found, [branch], (OFFICE_FEED,)))
    if len(out) != len(chapters):
        raise FeedError("the list of SharePoint updates has other chapters than before")
    return out


def _month(words: str) -> str:
    """"June 2025" as the second Tuesday of that month."""
    first = tables.day(words.replace(" ", " 1, ", 1))
    if not first:
        return ""
    start = date.fromisoformat(first)
    return (start + timedelta(days=(1 - start.weekday()) % 7 + 7)).isoformat()


# --- which product and which build a document means -----------------------------------------

_NAMES: tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], str]], ...] = (
    (re.compile(r"microsoft exchange server (2013|2016|2019|subscription edition)\b.*"), lambda m: {"2013": "exchange-15.0", "2016": "exchange-15.1"}.get(m.group(1), "exchange-15.2")),
    (re.compile(r"microsoft sql server (2014|2016|2017|2019|2022|2025)\b(?!.*(?:linux|reporting|big data)).*"), lambda m: f"mssql-{m.group(1)}"),
    (re.compile(r"microsoft sharepoint (?:enterprise )?server (2016|2019)"), lambda m: f"sharepoint-{m.group(1)}"),
    (re.compile(r"microsoft sharepoint server subscription edition"), lambda m: "sharepoint-se"),
)
_CU = re.compile(r"(?:cumulative update|cu) ?([0-9]{1,2})\b")


def product_of(name: str) -> str | None:
    lower = " ".join(name.lower().split())
    for form, pick in _NAMES:
        if match := form.fullmatch(lower):
            return pick(match)
    return None


TYPED = "the build is in no table or in another branch, the KB number leads to the right one"
NEW = "the build is in no table and is used as it is written"
NOTHING = "neither the build nor the KB number leads to a build"


def _branch_by_name(product: Product, name: str) -> Branch | None:
    """The cumulative update of Exchange that a product name means."""
    cu = _CU.search(name.lower())
    if not product.id.startswith("exchange"):
        return None
    edition = "SE" if "subscription" in name.lower() else re.sub(r".*\b(20[0-9]{2})\b.*", r"\1", name)
    want = f"Exchange Server {edition} " + (f"CU{int(cu.group(1))}" if cu else "RTM")
    return next((b for b in product.branches if b.name == want), None)


def take(products: dict[str, Product], flaws: Iterable[Flaw], notes: Notes) -> None:
    """Put the updates of the monthly documents into the products."""
    for flaw in flaws:
        for name in flaw.without:
            product = products.get(product_of(name) or "")
            if product is not None:
                said = product.said.setdefault(flaw.id, Said())
                branch = _branch_by_name(product, name)
                said.named.update([branch.id] if branch else [b.id for b in product.branches] if len(product.branches) == 1 else [])
                notes.add("called affected, and no update is named", f"CVE-{flaw.id}: {name}")
        for update in flaw.updates:
            for name in update.products:
                product = products.get(product_of(name) or "")
                if product is None:
                    continue
                said = product.said.setdefault(flaw.id, Said())
                example = f"CVE-{flaw.id}: KB{update.kb or '?'} {update.build} for {name}"
                number = version(update.build)
                if number is not None and len(number) == 2:
                    number = None
                wanted = _branch_by_name(product, name)
                places = [(b, r) for b, r in product.by_kb(update.kb) if wanted is None or b is wanted]
                known = {r.version for b in product.branches for r in b.builds}
                elsewhere = wanted is not None and number is not None and product.branch_of(number) is not wanted  # KB5000871 has the builds of CU4 and CU6 of Exchange 2019 exchanged
                if number is not None and places and (number not in known or elsewhere):
                    notes.add(TYPED, f"{example}, {written(places[-1][1].version)} in the table")
                    number = None
                if number is None and places:
                    branch, number = places[-1][0], places[-1][1].version
                elif number is not None:
                    found = product.branch_of(number)
                    if found is None or wanted is not None and found is not wanted:
                        _unplaced(said, wanted, update.kb, flaw, notes, example)
                        continue
                    branch = found
                    if number not in known:
                        notes.add(NEW, example)
                else:
                    _unplaced(said, wanted, update.kb, flaw, notes, example)
                    continue
                said.fixed[branch.id] = max(said.fixed.get(branch.id, ()), number)
                day = next((r.day for r in branch.builds if r.version == number), "") or f"{flaw.month}-01"
                said.day = max(said.day, day)


_VOLUME_RECORD = {"microsoft office 2019": "office-2019", "microsoft office ltsc 2021": "office-ltsc-2021", "microsoft office ltsc 2024": "office-ltsc-2024"}


def take_records(products: dict[str, Product], records: Iterable[Record], notes: Notes) -> None:
    """The CVE List as the second source: the later one of two builds counts, and what only it names is taken when it is a build of the branch."""
    known = {p.id: {b.id: {r.version for r in b.builds} for b in p.branches} for p in products.values()}
    for record in records:
        for entry in record.affected if record.cna == "microsoft" else ():
            name = " ".join(str(entry.get("product") or "").split())
            product = products.get(product_of(name) or _VOLUME_RECORD.get(name.lower(), ""))
            if product is None or product.alone:
                continue
            for item in entry.get("versions") or []:
                number = version(item.get("lessThan") or "") if isinstance(item, dict) and isinstance(item.get("lessThan") or "", str) else None
                wanted = _branch_by_name(product, name)
                branch = product.branch_of(number) if number else None
                if number is None or branch is None:
                    continue
                example = f"CVE-{record.id}: {written(number)} for {name}"
                if wanted is not None and branch is not wanted or number not in known[product.id][branch.id]:
                    notes.add("the CVE List names a version that is no build of this branch", example)
                    continue
                said = product.said.setdefault(record.id, Said())
                have = said.fixed.get(branch.id)
                if have == number:
                    notes.add("both sources name this version", example)
                elif have is None or number > have:
                    notes.add("only the CVE List has a version" if have is None else "two versions: the later one counts", example + (f", {written(have)} in the documents" if have else ""))
                    said.fixed[branch.id] = number
                    said.named.discard(branch.id)
                    said.day = max(said.day, next(r.day for r in branch.builds if r.version == number))
                else:
                    notes.add("two versions: the later one counts", f"{example}, {written(have)} in the documents")


def _unplaced(said: Said, branch: Branch | None, kb: str, flaw: Flaw, notes: Notes, example: str) -> None:
    """Keep that a flaw concerns a branch although no version ends it. Cumulative updates made after that month have the repair."""
    notes.add(NOTHING, example)
    said.kbs.update(filter(None, (kb,)))
    if branch is not None:
        said.named.add(branch.id)
        said.day = max(said.day, f"{flaw.month}-28")


# --- Office ------------------------------------------------------------------------------

_OFFICE_BUILD = re.compile(r"([A-Z][^:]*?): Version ([0-9]{4}) \(Build ([0-9]{5})\.([0-9]{5})\)")
# The page of the security updates names the builds with a volume licence from August 2020 on only. Older ones stand in
# https://learn.microsoft.com/en-us/officeupdates/update-history-office-2019, read on 2026-12-26.
_OLD_OFFICE = {
    "office-2019": {
        (16, 0, 10356, 20006): "2020-02-11", (16, 0, 10357, 20081): "2020-03-10", (16, 0, 10358, 20061): "2020-04-14", (16, 0, 10359, 20023): "2020-05-12",
        (16, 0, 10361, 20002): "2020-06-09", (16, 0, 10363, 20015): "2020-07-14",
    },
}  # fmt: skip
# No page names the first build of these products. Each has one version for its whole life, 1808, 2108 and 2408, and the lowest number of that
# version stands here: 10325 is the first build of Version 1808 in the page of all builds, the others never change their third number. Without
# it a computer that got no update since the day of its installation belonged to no branch, and had no flaw.
_BEGIN = {"office-2019": (16, 0, 10325, 0), "office-ltsc-2021": (16, 0, 14332, 0), "office-ltsc-2024": (16, 0, 17932, 0)}
_LINES = {"office-ltsc-2024": "Office LTSC 2024", "office-ltsc-2021": "Office LTSC 2021", "office-2019": "Office 2019, volume licence"}
APPS = "microsoft-365-apps"


@dataclass
class OfficeDay:
    day: str
    builds: list[tuple[str, Version]]  # (channel, build)
    cves: set[str]


def office_days(text: str) -> list[OfficeDay]:
    """The days with security updates of Office, each with the build of every channel and its flaws."""
    out = []
    for part in re.split(r"(?m)^## ", text)[1:]:
        head, _, body = part.partition("\n")
        day = tables.day(head.strip())
        if not day:
            continue
        builds = [(re.sub(r"\s*\(receives[^)]*\)|\s*\(.*", "", m.group(1)).strip(), (16, 0, int(m.group(3)), int(m.group(4)))) for m in _OFFICE_BUILD.finditer(" ".join(body.replace("**", "").replace("*", "").split()))]
        cves = {f"{y}-{n}" for y, n in re.findall(r"\bCVE-([0-9]{4})-([0-9]{4,7})\b", body)}
        out.append(OfficeDay(day, builds, cves))
    tables.expect("security updates of Office", len([d for d in out if d.builds and d.cves]), LEAST["office fixes"])
    return out


def _volume(channel: str) -> str | None:
    """The product with a volume licence that a channel name means."""
    match = re.search(r"Office(?: LTSC)? (2019|2021|2024) Volume Licensed", channel)
    return None if match is None else "office-2019" if match.group(1) == "2019" else f"office-ltsc-{match.group(1)}"


def office_builds(text: str) -> dict[int, dict[Version, str]]:
    """Build line -> build -> day, of Microsoft 365 Apps in every channel."""
    out: dict[int, dict[Version, str]] = defaultdict(dict)
    for heading, rows in tables.markdown(text):
        if "version history" not in heading.lower():
            continue
        for row in rows:
            day = tables.day(f"{row.get('release date', '')}, {row.get('year', '').strip()}")
            if not day:
                continue
            for column, cell in row.items():
                for line, number in re.findall(r"\(Build ([0-9]{5})\.([0-9]{5})\)", cell) if "channel" in column and not column.startswith("link:") else ():
                    build = (16, 0, int(line), int(number))
                    out[int(line)][build] = min(day, out[int(line)].get(build, day))
    tables.expect("builds of Microsoft 365 Apps", sum(map(len, out.values())), LEAST["office builds"])
    return out


def office(fixes: str, builds: str, flaws: Iterable[Flaw], notes: Notes) -> list[Product]:
    """Microsoft 365 Apps with a branch for each build line, and the three products with a volume licence.

    The page of the fixes and the page of the builds are two lists of one maker, and both have gaps. The second one lacks
    many builds of the slow channels. The first one repeats the number of July for one channel in August 2026: a build
    that is older than its day is not believed. A line that gets no build of that day is repaired with its next one,
    because a new build holds what came before it:
    https://learn.microsoft.com/en-us/microsoft-365-apps/updates/overview-update-process-microsoft-365-apps
    """
    days, lines = office_days(fixes), office_builds(builds)
    before: dict[str, dict[Version, str]] = {k: dict(_OLD_OFFICE.get(k, {})) for k in _LINES}
    for item in days:
        for channel, build in item.builds:
            volume = _volume(channel)
            if volume:
                before[volume].setdefault(build, item.day)
                before[volume][build] = min(before[volume][build], item.day)
    fixes_of: dict[str, dict[int, Version]] = {}  # day -> build line -> first repaired build
    for item in days:
        found = fixes_of.setdefault(item.day, {})
        for channel, build in item.builds:
            if _volume(channel) is not None or not re.search(r"Channel|Retail", channel):
                continue
            have = lines[build[2]].get(build, item.day)
            if have < item.day:
                notes.add("the page of the fixes names a build of an earlier day", f"{item.day}: {written(build)} is from {have}")
                continue
            lines[build[2]][build] = have
            found[build[2]] = min(build, found.get(build[2], build))
    for day, found in fixes_of.items():
        for line, build in found.items():  # another channel can have a build of that day with a lower number
            found[line] = max(build, min((b for b, d in lines[line].items() if d == day), default=build))
    apps = Product(APPS, "Microsoft 365 Apps", [Branch(f"16.0.{line}", f"Version with build {line}", [Release(b, d) for b, d in found.items()]) for line, found in lines.items()], (OFFICE_FEED,), lines=True)
    volumes = {k: Product(k, name, [Branch("all", name, [Release(_BEGIN[k], ""), *(Release(b, d) for b, d in before[k].items())])], (OFFICE_FEED,)) for k, name in _LINES.items() if before[k]}
    where: dict[str, str] = {}  # the last day that names a flaw
    for item in days:
        for cve in item.cves:
            where[cve] = max(where.get(cve, ""), item.day)
    for cve, day in where.items():
        said = apps.said.setdefault(cve, Said(day))
        for branch in apps.branches:
            first = fixes_of[day].get(branch.builds[0].version[2]) or getattr(branch.since(day), "version", None)
            if first is not None:
                said.fixed[branch.id] = first
    _documents(apps, volumes, flaws, where, before, notes)
    return [apps, *volumes.values()]


_VOLUME_NAME = re.compile(r"microsoft office (?:ltsc )?(2019|2021|2024) for (?:32|64)-bit editions")
_APPS_NAME = re.compile(r"(?:microsoft 365 apps for enterprise|office 365 proplus) for (?:32|64)-bit systems")


def _documents(apps: Product, volumes: dict[str, Product], flaws: Iterable[Flaw], where: dict[str, str], before: dict[str, dict[Version, str]], notes: Notes) -> None:
    """What the monthly documents add: which flaws concern Office at all, and the build of the volume licences."""
    listed: set[str] = set()
    for flaw in flaws:
        for update in flaw.updates:
            for name in update.products:
                lower = " ".join(name.lower().split())
                if _APPS_NAME.fullmatch(lower):
                    listed.add(flaw.id)
                    if flaw.id not in where:
                        apps.said.setdefault(flaw.id, Said())
                match = _VOLUME_NAME.fullmatch(lower)
                if match is None:
                    continue
                key = "office-2019" if match.group(1) == "2019" else f"office-ltsc-{match.group(1)}"
                product = volumes.get(key)
                if product is None:
                    notes.add("the page of Office has no build of this product", f"CVE-{flaw.id}: {name}")
                    continue
                said = product.said.setdefault(flaw.id, Said())
                number = version(update.build)
                day = where.get(flaw.id, "")
                same = [b for b, d in before[key].items() if d >= day] if day else []
                table = min(same, default=None)
                if number is not None and table is not None and number != table:
                    notes.add("the document and the page of Office give two builds: the later one counts", f"CVE-{flaw.id}, {product.name}: {written(number)} and {written(table)}")
                best = max((n for n in (number, table) if n is not None), default=None)
                if best is None:
                    notes.add("a flaw of Office without a build", f"CVE-{flaw.id}, {product.name}")
                    continue
                said.fixed["all"] = max(said.fixed.get("all", ()), best)
                said.day = max(said.day, day or f"{flaw.month}-01")
    for cve in sorted(set(where) - listed):
        notes.add("the page of Office names a flaw that the documents do not give to Microsoft 365 Apps", f"CVE-{cve}")


_APP_2016 = re.compile(r"(?:Microsoft )?(Excel|Word|Outlook|PowerPoint|Access|Project|Publisher|Visio|OneNote) 2016 \((?:32|64)-bit edition\)")


def office_2016(flaws: Iterable[Flaw]) -> list[Product]:
    """The programs of Office 2016 with an installer, by the version of the program.

    One package repairs a program, and the next one replaces it. Until 2021 the documents name only its KB number, so an
    old flaw is repaired since the first version that a later month names. "Microsoft Office 2016" stands for several
    packages beside each other, which no single version shows: it has no rows.
    """
    builds: dict[str, dict[str, Release]] = defaultdict(dict)
    named: dict[str, list[tuple[Flaw, str, str]]] = defaultdict(list)
    for flaw in flaws:
        for update in flaw.updates:
            for app in {m.group(1) for name in update.products if (m := _APP_2016.fullmatch(name))}:
                number = version(update.build)
                named[app].append((flaw, update.kb, update.build))
                # Some documents name a build of the Office that updates itself, 16.0.18526. No program from an installer ever
                # gets there: its third number stays below 10000. Such a flaw is repaired since the next package of the program.
                if number and len(number) == 4 and number[:2] == (16, 0) and number[2] < 10000 and update.kb:
                    known = builds[app].get(update.kb)
                    builds[app][update.kb] = Release(number, min(f"{flaw.month}-01", known.day if known else "9"), (update.kb,))
    out = []
    for app, found in sorted(builds.items()):
        branch = Branch("all", f"{app} 2016", [Release((16, 0, 4266, 1000), "2015-09-22"), *found.values()])
        product = Product(f"office-2016-{app.lower()}", f"Microsoft {app} 2016", [branch], (), alone=True)
        for flaw, kb, _ in named[app]:
            said = product.said.setdefault(flaw.id, Said())
            if kb in found:
                said.fixed["all"] = max(said.fixed.get("all", ()), found[kb].version)
            else:
                said.named.add("all")
                said.day = max(said.day, f"{flaw.month}-28")
        for said in product.said.values():
            if said.fixed:
                said.named.clear()
        out.append(product)
    return out


_DEFENDER = {
    "defender-engine": ("Malware Protection Engine of Defender", re.compile(r"microsoft malware protection engine", re.IGNORECASE), (1, 1, 0, 0)),
    "defender-platform": ("Antimalware Platform of Defender", re.compile(r"(?:(?:microsoft|windows) defender antimalware|microsoft malware protection) platform", re.IGNORECASE), (4, 18, 0, 0)),
}
_FIRST = re.compile(r"First version of the ([A-Za-z ]+?) with this vulnerability addressed\W+(?:Version )?([0-9]+(?:\.[0-9]+){3})")
_STUDIO = re.compile(r"Microsoft Visual Studio 20[0-9]{2} version ([0-9]{2}\.[0-9]{1,2})(?: .*)?")


def by_version(flaws: Iterable[Flaw], notes: Notes) -> list[Product]:
    """The two parts of Defender, and Visual Studio with a branch for each minor version. The documents have the version of every repair."""
    said: dict[str, dict[str, dict[str, Version]]] = defaultdict(lambda: defaultdict(dict))  # product -> CVE -> branch -> version
    for flaw in flaws:
        for update in flaw.updates:
            number = version(re.sub(r"^Version ", "", update.build))
            for name in update.products:
                studio = _STUDIO.fullmatch(name)
                key = "visual-studio" if studio else next((k for k, (_, form, _) in _DEFENDER.items() if form.fullmatch(name)), "")
                if not key:
                    continue
                branch = studio.group(1) if studio else "all"
                if number is None or studio and written(number[:2]) != branch:
                    notes.add("no version of the product", f"CVE-{flaw.id}: {update.build} for {name}")
                    continue
                known = said[key][flaw.id]
                known[branch] = max(known.get(branch, ()), number)
        for text in flaw.answers:
            for name, number_ in _FIRST.findall(text):
                key = next((k for k, (_, form, _) in _DEFENDER.items() if form.fullmatch(name)), "")
                if key:
                    known = said[key][flaw.id]
                    known["all"] = max(known.get("all", ()), version(number_) or ())
    out = []
    for key, found in sorted(said.items()):
        name = _DEFENDER[key][0] if key in _DEFENDER else "Visual Studio"
        starts = {branch: _DEFENDER[key][2] if key in _DEFENDER else (*map(int, branch.split(".")), 0) for known in found.values() for branch in known}
        product = Product(key, name, [Branch(b, name if b == "all" else f"{name} {b}", [Release(start, "")]) for b, start in starts.items()], (), alone=True, lines=key not in _DEFENDER)
        product.said = {cve: Said(fixed=dict(known)) for cve, known in found.items() if known}
        out.append(product)
    return out


# --- .NET --------------------------------------------------------------------------------

_DOTNET = re.compile(r"(?:microsoft )?(\.net|\.net core|asp\.net core) ([0-9]{1,2}\.[0-9])(?: runtime| sdk)?(?: installed on (windows|linux|mac ?os))?", re.IGNORECASE)


def dotnet(channels: dict[str, Any], flaws: Iterable[Flaw], notes: Notes) -> list[Product]:
    """The runtime of .NET and of ASP.NET Core. A channel is a branch, and none speaks for another one.

    The release files of the makers say which release repairs a flaw. The documents say for which system: a flaw that
    they give to Windows only is no flaw of a Linux machine.
    """
    runtime = Product("dotnet-runtime", ".NET runtime", [], (DOTNET_FEED,), alone=True, lines=True)
    fixed: dict[tuple[str, str], tuple[Version, str]] = {}
    branches = []
    for channel, document in channels.items():
        builds = []
        for release in document["releases"]:
            number = version((release.get("runtime") or {}).get("version") or "")
            if number is None:  # a preview, or a release of the SDK alone
                continue
            builds.append(Release(number, release["release-date"]))
            for item in release.get("cve-list") or []:
                cve = short_id(str(item["cve-id"]).strip().upper())  # some have a blank in front
                if cve is None:
                    notes.add("a release file of .NET names something that is no CVE id", f"{channel}: {item['cve-id']!r}")
                    continue
                known = fixed.get((channel, cve))
                if known is None or number < known[0]:
                    fixed[(channel, cve)] = (number, release["release-date"])
        if not builds:
            raise FeedError(f".NET {channel}: no release with a version")
        branches.append(Branch(channel, f".NET {channel}", builds))
    runtime.branches = branches
    runtime.__post_init__()
    for (channel, cve), (number, day) in fixed.items():
        said = runtime.said.setdefault(cve, Said())
        said.fixed[channel] = number
        said.day = max(said.day, day)
    systems: dict[str, set[str]] = defaultdict(set)
    for flaw in flaws:
        for update in flaw.updates:
            for name in update.products:
                match = _DOTNET.fullmatch(" ".join(name.split()))
                if not match or match.group(2) not in channels:
                    continue
                systems[flaw.id].add((match.group(3) or "all").lower().replace(" ", ""))
                channel, number = match.group(2), version(update.build)
                have = fixed.get((channel, flaw.id))
                if have is None:
                    said = runtime.said.setdefault(flaw.id, Said())
                    known = {b.version for b in next(b for b in branches if b.id == channel).builds}
                    if number in known:
                        said.fixed[channel] = max(said.fixed.get(channel, ()), number)
                        notes.add("the documents name a flaw that the release files do not have", f"CVE-{flaw.id}: {update.build} for {name}")
                    else:
                        # This channel has the flaw, and its release with the repair is not known. The others are not named here.
                        said.named.add(channel)
                        said.day = max(said.day, flaw.published)
                        said.kbs.update(filter(None, (update.kb,)))
                        notes.add("no release of the runtime has this number", f"CVE-{flaw.id}: {update.build} for {name}")
                elif number is not None and number != have[0]:
                    later = number > have[0] and any(r.version == number for b in branches if b.id == channel for r in b.builds)
                    notes.add("a later release than the one in the release files: it counts" if later else "a number that is no later release of the runtime, for example one of the SDK", f"CVE-{flaw.id}: {update.build} for {name}, {written(have[0])} in the file")
                    if later:
                        said = runtime.said[flaw.id]
                        said.fixed[channel] = max(said.fixed[channel], number)
    runtime.only = {cve: tuple(sorted(found)) for cve, found in systems.items() if "all" not in found and len(found) < 3}
    return [runtime]


_FRAMEWORK = re.compile(r"Microsoft \.NET Framework (.+?) on (Windows .+)")


def framework(flaws: Iterable[Flaw], notes: Notes) -> Product:
    """.NET Framework by KB number.

    The documents give numbers of files, and which file it is differs from update to update. The KB number is enough:
    the updates of one framework on one Windows are cumulative, and a machine lists the one that it has. So a branch is a
    framework on a Windows, and its "versions" are its updates in the order of their months.
    """
    seen: dict[str, dict[str, str]] = defaultdict(dict)  # branch -> KB number -> first month
    wanted: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))  # CVE -> branch -> KB numbers
    later: dict[str, set[str]] = defaultdict(set)  # KB number -> those that it replaces
    for flaw in flaws:
        for update in flaw.updates:
            for name in update.products:
                match = _FRAMEWORK.fullmatch(name)
                spot = place(match.group(2)) if match else None
                if match is None or spot is None:
                    continue
                if not update.kb:
                    notes.add("an update of .NET Framework without a KB number", f"CVE-{flaw.id}: {name}")
                    continue
                for package in spot.packages:
                    key = f"{spot.release.key} {package} {match.group(1).replace(' AND ', '+')}"
                    seen[key][update.kb] = min(flaw.month, seen[key].get(update.kb, "9"))
                    wanted[flaw.id][key].add(update.kb)
                    later[update.kb].update(update.replaces)
    branches, order = [], {}
    for key, found in seen.items():
        ranked = sorted(found, key=lambda kb: (found[kb], int(kb)))
        order[key] = {kb: (i + 1,) for i, kb in enumerate(ranked)}
        for kb in ranked:
            for old in later[kb] & found.keys():
                if order[key][old] > order[key][kb]:
                    notes.add("an update of .NET Framework replaces one that seems newer", f"{key}: KB{kb} and KB{old}")
        branches.append(Branch(key, key, [Release(order[key][kb], f"{found[kb]}-01", (kb,)) for kb in ranked]))
    out = Product("dotnet-framework", ".NET Framework", branches, (), alone=True, scheme="kb")
    for cve, places in wanted.items():
        out.said[cve] = Said(fixed={key: max(order[key][kb] for kb in kbs) for key, kbs in places.items()})
    return out


# --- files -------------------------------------------------------------------------------


def lines(product: Product, steps: Collection[str] = ()) -> Iterator[dict[str, Any]]:
    """One line for each branch. "line" is the beginning of all its versions. Where that is not enough, "from" is its first
    version, and it ends where the next one begins.

    "step" names the flaws that the update alone does not end (steps.py). With the scheme "kb" the line has the KB numbers of the branch in their order, and a flaw names the first one with the
    repair. "only" names the operating systems of a flaw that not all of them have.
    """
    rows = product.rows()
    packed = product.packed()
    # The line of one build stands behind the one of its branch, and the last line that fits a version counts.
    parts = [(branch, rows[branch.id]) for branch in product.branches]
    parts += [(Branch(own, f"{branch.name} with the update of March 2021", [_pack(branch)]), packed[own]) for branch in product.branches if (pack := _pack(branch)) and (own := written(pack.version)) in packed]  # type: ignore[list-item]
    for branch, said in parts:
        if not said:
            continue
        by_kb = product.scheme == "kb"
        line: dict[str, Any] = {"package": branch.id, "updates": [b.kbs[0] for b in branch.builds]} if by_kb else {"package": branch.id, "name": branch.name, **({"line": branch.id} if product.lines else {"from": written(branch.builds[0].version)})}
        by_version: dict[str, dict[Version, list[str]]] = defaultdict(lambda: defaultdict(list))
        for cve in sorted(said):
            if said[cve][0] in (FIXED, SINCE):
                by_version[said[cve][0]][tuple(map(int, said[cve][1].split(".")))].append(cve)
        for status, found_versions in sorted(by_version.items()):
            line[status] = {line["updates"][v[0] - 1] if by_kb else written(v): found_versions[v] for v in sorted(found_versions)}
        for status in (UNFIXED, UNDETERMINED):
            if found := [cve for cve in sorted(said) if said[cve][0] == status]:
                line[status] = found
        if found := [cve for cve in sorted(said) if cve in steps and said[cve][0] in (FIXED, SINCE)]:
            line["step"] = found
        only: dict[str, list[str]] = defaultdict(list)
        for cve in sorted(said):
            if cve in product.only:
                only[" ".join(product.only[cve])].append(cve)
        if only:
            line["only"] = dict(sorted(only.items()))
        yield line


def judge(
    head: dict[str, Any], branches: list[dict[str, Any]], installed: str = "", *, system: str = "", patches: Collection[str] | None = None, branch: str = "", kbs: Collection[str] = (),
) -> dict[str, str] | None:
    """CVE -> answer for one installation, by the lines of a file. None when it belongs to no branch: then nobody knows anything.

    The reference for internal/makers/judge.go. A flaw that needs a further step is never "not affected". system is
    windows, linux or macos. A branch of .NET Framework is told by its name, and by the KB numbers that the machine lists.
    """
    if head["scheme"] == "kb":
        line = next((x for x in branches if x["package"] == branch), None)
        have = max((n for n, kb in enumerate(line["updates"]) if kb in kbs), default=-1) if line else -1
        if line is None or have < 0:
            return None

        def lacks(bound: str) -> bool:
            return have < line["updates"].index(bound)
    else:
        def order(text: str) -> Version:
            key = parse(head["scheme"], text)
            return key[1] if key else ()  # type: ignore[return-value]

        found = order(installed)
        if not found:
            return None
        line = None
        for x in branches:
            if ("line" in x and found[: x["line"].count(".") + 1] == tuple(map(int, x["line"].split(".")))) or ("from" in x and order(x["from"]) <= found):
                line = x
        if line is None:
            return None

        def lacks(bound: str) -> bool:
            return found < order(bound)
    out = {}
    for status, below in ((FIXED, "affected"), (SINCE, "unknown")):
        for bound, cves in line.get(status, {}).items():
            out.update(dict.fromkeys(cves, below if lacks(bound) else "not affected"))
    out.update(dict.fromkeys(line.get(UNFIXED, []), "affected"))
    out.update(dict.fromkeys(line.get(UNDETERMINED, []), "unknown"))
    out.update({cve: "unknown" for cve in line.get("step", []) if out[cve] == "not affected"})
    if system:
        out.update({cve: "not affected" for systems, cves in line.get("only", {}).items() if system not in systems.split() for cve in cves})
    seen = {patch.lower() for patch in patches or ()}
    for item in line.get("unless", []):
        if item["patch"].lower() in seen and not ("from" in item and lacks(item["from"])) and not ("below" in item and not lacks(item["below"])):
            out.update(dict.fromkeys(item["ids"], "not affected"))
    return out


def write(directory: Path, products: list[Product], feed_time: str, steps: Collection[str]) -> dict[str, Any]:
    directory = check_directory(directory)
    summary: dict[str, Any] = {}
    for product in products:
        found = list(lines(product, steps))
        if not found:
            continue
        head = {
            "kind": "rows", "schema_version": FORMAT, "distro": product.id, "release": "all", "ecosystem": "program", "package_kind": "binary", "scheme": product.scheme, "name": product.name,
            "feed": "msrc-cvrf", "feed_time": feed_time, "url": URL, "licence": LICENCE, "completed_from": sorted({"cve-list", *product.feeds}),
        }  # fmt: skip
        files.write(directory, f"rows/{product.id}-all.jsonl.gz", b"\n".join([files.dump(head), *map(files.dump, found)]) + b"\n", len(found), head)
        count = {status: sum(sum(map(len, line[status].values())) if isinstance(line[status], dict) else len(line[status]) for line in found if status in line) for status in (FIXED, SINCE, UNFIXED, UNDETERMINED)}
        summary[product.id] = {"cves": len(product.said), "branches": len(found), **count, "without a build": sum(1 for s in product.said.values() if not s.fixed), "more than the update is needed": len(product.said.keys() & set(steps))}
    return summary
