"""The second source for SUSE and openSUSE: the records that SUSE writes for OSV, statements per distribution and service pack.

SUSE writes one record per update that is out (SUSE-SU-2026:5762-1). It names
the CVEs, the products and modules that get the update, and per product the
version of every binary package in it. So these records know every flaw that an
update repairs, and **no flaw without an update**. Nothing in them says
"affected, no update yet" or "not affected". That stands in the OVAL files
(suse.py), which are the first source.

add_updates() puts the two together. The OVAL files lack updates: in December
2026 all those of Mozilla NSS 3.125, and of SUSE Linux Micro 6.2 those of podman.
A flaw that only a record names gets its row from there. When both name a fixed
version, the higher one stands: a machine between the two is called affected
once too often, and never repaired when it is not. A record also goes before
"no update yet" and "not affected" about the same package. The file says less
then than SUSE has done.

When the OVAL files cannot be had and there are no older rows, these records
stand alone. Then the rows are those of a feed that is not complete (build.py),
and the scanner says so in every report.

Products are those of suse.py. A record names each module by itself, "SUSE
Linux Enterprise Module for Basesystem 15 SP7", and not next to the server that
it belongs to. The modules are the server then. Package Hub, Real Time, the
extensions and the development kit stand apart: they count when the server and
its modules say nothing about a package. An update that only a variant with a
contract gets ("15 SP5-LTSS") is one for subscribers.

Packages. The list of binary packages stands at every source package of an
update and is the same at each of them, so it does not tell which package was
built from which source. Every binary package gets every CVE of its update, as
in zypper. A source package without any binary package is a gap in the record.
It gets a line of its own, which the scanner asks for the packages that have
none.

Several updates can name one CVE for one package. The highest version stands.

SLES 16 and Leap 16. Both get the same builds of SUSE: of the statements that
the two have in common, 95% (16.0) and 99.9% (16.1) name one version to the
last digit. SUSE Linux Micro 6.2 has 90% in common with Leap 16.0. Most of the
rest differs in the counter of a rebuild, and some of it because one of the two
got a newer update first. The records of the two come out separately, and in
December 2026 those of SLES lacked every kernel update of 16.1. So what only
Leap names is written for SLES and SUSE Linux Micro 6.2 too, as long as SUSE
has built it: packages of the community, "bp160", do not come from SUSE. It is
the last word: whatever SUSE says about SLES itself stands.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from .. import versions
from ..feeds import BINARY, valid_package
from ..feeds.suse_oval import FIXED
from .model import FIXED as FIXED_ROW, NOT_AFFECTED, SUBSCRIPTION, UNFIXED, FeedData, ReleaseRows, Statement
from .rebuilds import cves_of, events, records
from .suse import BASE, IMAGE, MORE, PAID, PART, Host, merge

SOURCE_NAME = "suse-osv"
LICENCE = "CC-BY-4.0, attribution: SUSE LLC"

# About a quarter of the records in December 2026.
LEAST_RECORDS = {"SUSE": 6_700, "openSUSE": 4_100}

# Which release of Leap gets the same builds.
SIBLINGS = {
    ("sles", "16.0"): "16.0", ("sles_sap", "16.0"): "16.0", ("sl-micro", "6.2"): "16.0",
    ("sles", "16.1"): "16.1", ("sles_sap", "16.1"): "16.1",
}
_BUILT_BY_SUSE = re.compile(r"-160[0-9]00\.")

_MODULE = "suse linux enterprise module for "
_APART = ("suse linux enterprise module for package hub ", "suse package hub ", "suse real time module ", "suse linux enterprise workstation extension ",
          "suse linux enterprise high availability extension ", "suse linux enterprise software development kit ")
# This package is a list of flaws in programs of others. Its updates name every flaw that is new in the list.
_LISTS_OF_FLAWS = {"govulncheck-vulndb"}

_SAYS = re.compile(r"(?<![\w-])(CVE-[0-9]{4}-[0-9]{4,12}):[ \t]+(\S.*(?:\n[ \t]+(?![-*+] )\S.*)*)")
_NUMBERS = re.compile(r"\s*\((?:(?:bsc|bnc|boo|jsc|gh|CVE)[#-][^()]*|[^()]*(?:bsc|bnc|boo)#[^()]*)\)\s*\.?\s*$")
_DONE = re.compile(r"^(?:fix(?:e[sd])?|fixing)(?::| an issue where| an?| the)?\s+", re.IGNORECASE)


def title_of_product(ecosystem: str) -> str:
    """The title of a product, in lower case as in Host: "SUSE:Linux Micro 6.1" is SUSE Linux Micro 6.1."""
    maker, _, product = ecosystem.partition(":")
    return f"{maker} {product}".lower() if maker in ("SUSE", "openSUSE") and product else ""


def place(host: Host, title: str) -> str:
    """How an update for one product concerns the host: base, paid, more or "". """
    if title == host.base:
        return BASE
    if title in host.paid or host.suffixes and title.startswith(host.base + "-"):
        return PAID
    if host.suffixes and title.endswith(host.suffixes):
        return MORE if title.startswith(_APART) else BASE if title.startswith(_MODULE) else ""
    return MORE if host.distro == "sl-micro" and title == f"suse linux micro extras {host.release}" else ""


def texts(details: str) -> dict[str, str]:
    """CVE id without "CVE-" -> what the text of an update says about it.

    The texts say what was repaired: "Fixed a buffer overflow in ...". On a
    machine that has the flaw that would read as if it were gone.
    """
    out: dict[str, str] = {}
    for match in _SAYS.finditer(details):
        text = " ".join(match.group(2).split())
        while (short := _NUMBERS.sub("", text)) != text:
            text = short
        text = _DONE.sub("", text).rstrip(".")
        if len(text) >= 10:
            out.setdefault(match.group(1)[4:], (text[0].upper() + text[1:] if re.match(r"[a-z]+(?:-[a-z]+)*(?:[ ,]|$)", text) else text)[:1000])
    return out


def read_suse_osv(path: Path, archive: str, hosts: Iterable[tuple[str, str]], *, least: int | None = None) -> FeedData:
    """The updates of one archive for the given distributions and releases. archive is "SUSE" or "openSUSE"."""
    targets = [(Host.of(distro, release), ReleaseRows(distro, release)) for distro, release in hosts]
    data = FeedData(rows=[rows for _, rows in targets])
    places: dict[str, list[str]] = {}  # ecosystem -> place per target
    # target -> package -> CVE -> place -> versions
    found: list[dict[str, dict[str, dict[str, set[str]]]]] = [defaultdict(lambda: defaultdict(lambda: defaultdict(set))) for _ in targets]
    for record in records(path, data.unusable):
        data.entries += 1
        if not record:
            continue
        identifier, cves = record["id"], cves_of(record)
        if record.get("withdrawn") or not cves:
            data.notes.add("withdrawn" if record.get("withdrawn") else "update without a CVE", identifier)
            continue
        used = False
        for affected in record["affected"]:
            package = affected.get("package") if isinstance(affected, dict) else None
            ecosystem = str(package.get("ecosystem", "")) if isinstance(package, dict) else ""
            if (where := places.get(ecosystem)) is None:
                title = title_of_product(ecosystem)
                where = places[ecosystem] = [place(host, title) for host, _ in targets]
            if not any(where):
                continue
            used = True
            assert isinstance(package, dict)
            if package.get("name") in _LISTS_OF_FLAWS:
                data.notes.add("list of flaws in programs of others", identifier)
                continue
            for name, version in _packages(data, identifier, affected, package.get("name")):
                for index, there in enumerate(where):
                    if there:
                        for cve in cves:
                            found[index][name][cve][there].add(version)
        if used and isinstance(record.get("details"), str):
            for cve, text in texts(record["details"]).items():
                if cve in cves:
                    data.meta.setdefault(cve, {"title": text})
    shared: dict[Statement, Statement] = {}
    for (_, rows), names in zip(targets, found):
        for name, by_cve in names.items():
            for cve, said in by_cve.items():
                if (statement := merge({there: {FIXED: listed} for there, listed in said.items()})) is not None:
                    rows.add(name, cve, shared.setdefault(statement, statement))
    data.check(f"suse {archive}", LEAST_RECORDS[archive] if least is None else least)
    return data


def _both(first: Statement, second: Statement) -> Statement:
    """One statement from two that name a fixed version."""
    order = versions.compare(versions.RPM, first[1], second[1])
    if order == 0:
        return first if first[0] == FIXED_ROW else second  # everybody gets it, says one of them
    return first if order > 0 else second


def add_updates(data: FeedData, updates: FeedData) -> None:
    """Complete the rows of the OVAL files with the records of updates. The text at the top says how."""
    by_host = {(rows.distro, rows.release): rows for rows in updates.rows}
    for rows in data.rows:
        counts: Counter[str] = Counter()
        for (package, module), cves in by_host[(rows.distro, rows.release)].packages.items():
            known = rows.packages.get((package, module), {})
            for cve, statement in cves.items():
                said = known.get(cve)
                new = statement if said is None or said[0] in (UNFIXED, NOT_AFFECTED) else _both(said, statement)
                if new != said:
                    rows.add(package, cve, new, module)
                    counts["silent" if said is None else said[0]] += 1
        for word, why in (("silent", "say nothing"), (UNFIXED, "know no update"), (NOT_AFFECTED, "call the package not affected"), (FIXED_ROW, "have a lower version"), (SUBSCRIPTION, "have another update for subscribers")):
            if counts[word]:
                data.notes.add(f"release that also has updates from the records, where the OVAL files {why}", f"{rows.distro} {rows.release}: {counts[word]} rows")
    for cve, text in updates.meta.items():
        data.meta.setdefault(cve, text)
    data.notes.merge(updates.notes)


def siblings(hosts: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """The releases of Leap whose statements fill() needs for these hosts."""
    return [("opensuse-leap", release) for release in sorted({SIBLINGS[host] for host in hosts if host in SIBLINGS})]


def fill(data: FeedData, leap: FeedData) -> None:
    """Add what only the records of Leap name to the rows of the releases that get the same builds."""
    by_release = {rows.release: rows for rows in leap.rows}
    for rows in data.rows:
        other = by_release.get(SIBLINGS.get((rows.distro, rows.release), ""))
        if other is None:
            continue
        added = 0
        for (package, _), cves in other.packages.items():
            known = rows.packages.get((package, ""), {})
            for cve, statement in cves.items():
                if cve not in known and statement[0] == FIXED_ROW and _BUILT_BY_SUSE.search(statement[1]):
                    rows.add(package, cve, statement)
                    added += 1
        for cve, text in leap.meta.items():
            data.meta.setdefault(cve, text)
        if added:
            data.notes.add("release that also has what only the records of Leap name", f"{rows.distro} {rows.release}: {added} rows")


def _packages(data: FeedData, identifier: str, affected: dict[str, Any], source: object) -> list[tuple[str, str]]:
    """(package as in a statement, first version with the fix) for everything that an update has for one product."""
    limits = events(affected)
    specific = affected.get("ecosystem_specific")
    lists = specific.get("binaries") if isinstance(specific, dict) else None
    if not valid_package(source) or isinstance(limits, str) or limits[0] or not limits[1] or not isinstance(lists, list) or not all(isinstance(x, dict) for x in lists):
        data.unusable.add("product without a package, a fixed version or a list of packages", f"{identifier} {str(source)[:80]}")
        return []
    out = []
    for name, version in [pair for one in lists for pair in one.items()]:
        if not valid_package(name) or not isinstance(version, str) or not versions.usable(versions.RPM, version):
            data.unusable.add("package without a usable name or version", f"{identifier} {str(name)[:80]} {str(version)[:60]}")
        elif IMAGE.fullmatch(name) or not PART.fullmatch(name):
            out.append((BINARY + name, version))
    if not any(lists):
        data.notes.add("update that names no binary package, so the row is about the source package", f"{identifier} {source}")
        if not PART.fullmatch(str(source)):
            out.append((str(source), limits[1]))
    return out
