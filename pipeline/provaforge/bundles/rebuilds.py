"""Readers for AlmaLinux, Rocky Linux and Azure Linux: a downloaded file in, statements per release out.

AlmaLinux and Rocky Linux build the packages of Red Hat again and publish what
they have fixed. Neither says a word about a flaw that is still open. A host
without a finding has no fix waiting for it, which is less than "no flaw": the
rows keep to what the feeds say, and docs/LIMITS.md tells the reader.

An advisory names CVEs and packages and does not say which package a CVE is in.
So every package of an advisory gets every CVE of it, as the package managers
do. Several advisories can name one CVE for one package. The highest version
stands, as it does for the package manager.

    AlmaLinux    errata.full.json per release: every package with its source and its module stream
    Rocky Linux  OSV records. The older ones name source packages, the newer ones binary packages.
                 The module stream is in the purl of a few and in the title of the others
    Azure Linux  OSV records, one per CVE and package. They also name open flaws
"""

from __future__ import annotations

import re
import urllib.parse
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Iterator

from .. import config, versions
from ..feeds import BINARY, valid_package
from ..util import parse_json
from .model import FIXED, RANGE, UNDETERMINED, UNFIXED, FeedData, FeedError, Notes, ReleaseRows, Statement, short_id

ALMALINUX, ROCKY, AZURELINUX = "almalinux", "rocky", "azurelinux"

# About a quarter of what the feeds held in December 2026.
LEAST_ALMALINUX = {"8": 700, "9": 550, "10": 200}
LEAST_ROCKY = 1_300
LEAST_AZURELINUX = 6_000

_MODULE_BUILD = re.compile(r"\.module[+_]el")
_STREAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]{0,63}:[A-Za-z0-9][A-Za-z0-9+._-]{0,63}", re.ASCII)
_TITLE_STREAM = re.compile(r"^(?:[A-Z][a-z]+: )?([A-Za-z0-9][A-Za-z0-9+._-]*:[A-Za-z0-9][A-Za-z0-9+._-]*) ", re.ASCII)
_DEBUG = ("-debuginfo", "-debugsource")
_SEVERITY = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}
_LEVEL = re.compile(r"^(Critical|Important|Moderate|Low): (.+)$", re.DOTALL)


def _higher(known: Statement | None, version: str) -> Statement:
    if known is None or versions.compare(versions.RPM, version, known[1]) > 0:
        return (FIXED, version)
    return known


def _add_fixed(rows: ReleaseRows, package: str, module: str, cve: str, version: str) -> None:
    """The highest fixed version stands. An undetermined statement stays: the version nobody can read may be higher."""
    known = rows.packages.get((package, module), {}).get(cve)
    if known is None or known[0] == FIXED:
        rows.add(package, cve, _higher(known, version), module)


def _title(meta: dict[str, dict[str, Any]], cve: str, text: object, vector: tuple[float, str] | None = None) -> None:
    """Keep a title and the severity of the first advisory that names a CVE. The better feeds go first, see meta.py."""
    match = _LEVEL.match(text) if isinstance(text, str) else None
    if cve in meta or match is None:
        return
    meta[cve] = {"title": match.group(2)[:1000], "severity": _SEVERITY[match.group(1).lower()]}


# --- AlmaLinux -----------------------------------------------------------------------

_SOURCE_RPM = re.compile(r"(.+)-([^-]+-[^-]+)\.src\.rpm", re.ASCII | re.DOTALL)


def _alma_stream(advisory: dict[str, Any]) -> str:
    """The module stream of an advisory, for the packages that do not name theirs. "" when it is not clear."""
    named = {f"{m.get('name')}:{m.get('stream')}" for m in advisory.get("modules") or [] if isinstance(m, dict)}
    title = _TITLE_STREAM.match(str(advisory.get("title", "")))
    if len(named) == 1:
        return named.pop()
    return title.group(1) if title and not named else ""


def _alma_sources(packages: list[Any], stream: str) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], str], list[tuple[str, str]]]:
    """((source, module) -> fixed version, (binary, module) -> fixed version, what cannot be used).

    The name of a source rpm has no epoch. It is that of the binary packages
    with the same version. A source whose binary packages all have versions of
    their own keeps the statements about these.
    """
    builds: dict[tuple[str, str], dict[str, dict[str, set[str]]]] = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))
    unusable: list[tuple[str, str]] = []
    for package in packages:
        try:
            name, epoch = package["name"], str(int(package["epoch"]))
            version = f"{package['version']}-{package['release']}"
            source = _SOURCE_RPM.fullmatch(package["src"])
            label = package.get("module") or ""
        except (KeyError, TypeError, ValueError):
            unusable.append(("package without a name, a version or a source", str(package)[:120]))
            continue
        if name.endswith(_DEBUG):
            continue
        full = version if epoch == "0" else f"{epoch}:{version}"
        module = ":".join(str(label).split(":")[:2]) if label else ""
        if not module and _MODULE_BUILD.search(version):
            module = stream
        if source is None or not valid_package(name) or not valid_package(source.group(1)) or not versions.usable(versions.RPM, full):
            unusable.append(("package without a usable name, version or source", f"{name} {full} {package['src']}"))
        elif module and not _STREAM.fullmatch(module) or bool(_MODULE_BUILD.search(version)) and not module:
            unusable.append(("module build without a stream", f"{name} {full} {label}"))
        else:
            builds[(source.group(1), module)][source.group(2)][name].add(full)
    sources: dict[tuple[str, str], str] = {}
    binaries: dict[tuple[str, str], str] = {}
    for (source_name, module), by_build in builds.items():
        for build, names in by_build.items():
            whole = {v for found in names.values() for v in found if v.partition(":")[2] == build or v == build}
            if whole:
                best = versions.highest(versions.RPM, sorted(whole))
                sources[(source_name, module)] = _higher((FIXED, sources[(source_name, module)]) if (source_name, module) in sources else None, best)[1]
                continue
            for name, found in names.items():
                best = versions.highest(versions.RPM, sorted(found))
                key = (BINARY + name, module)
                binaries[key] = _higher((FIXED, binaries[key]) if key in binaries else None, best)[1]
    return sources, binaries, unusable


def read_almalinux(path: Path, release: str, *, least: int | None = None) -> FeedData:
    """The errata of one major release."""
    try:
        document = parse_json(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise FeedError(f"almalinux: {Path(path).name} is not readable JSON: {exc}") from None
    advisories = document.get("data") if isinstance(document, dict) else None
    if not isinstance(advisories, list):
        raise FeedError("almalinux: the file has no list of advisories")
    rows = ReleaseRows(ALMALINUX, release)
    data = FeedData(rows=[rows])
    for advisory in advisories:
        data.entries += 1
        try:
            identifier, packages, references = advisory["id"], advisory["packages"], advisory["references"]
            cves = [short for r in references if r["type"] == "cve" and (short := short_id(str(r["id"]).upper()))]
            other = [str(r["id"]) for r in references if r["type"] == "cve" and not short_id(str(r["id"]).upper())]
            if not isinstance(identifier, str) or not isinstance(packages, list):
                raise TypeError
        except (KeyError, TypeError):
            data.unusable.add("not an advisory of the known form", str(advisory)[:120])
            continue
        for word in other:
            data.notes.add("no CVE id", f"{identifier} {word}")
        if not cves:
            data.notes.add("advisory without a CVE", identifier)
            continue
        sources, binaries, unusable = _alma_sources(packages, _alma_stream(advisory))
        for reason, item in unusable:
            data.unusable.add(reason, f"{identifier} {item}")
        tags = re.compile(rf"[._+]el{re.escape(release)}(?![0-9])")
        for (package, module), version in [*sources.items(), *binaries.items()]:
            if not tags.search(version) and re.search(r"[._+]el[0-9]", version):
                data.unusable.add("build of another release", f"{identifier} {package} {version}")
                continue
            for cve in cves:
                _add_fixed(rows, package, module, cve, version)
        for cve in cves:
            _title(data.meta, cve, advisory.get("title"))
    data.check(f"almalinux {release}", LEAST_ALMALINUX.get(release, 1) if least is None else least)
    return data


# --- OSV archives ----------------------------------------------------------------------


def _records(path: Path, unusable: Notes) -> Iterator[dict[str, Any]]:
    """The records of an archive with one file per advisory. What it unpacks to is counted before it is read."""
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) > config.MAX_ARCHIVE_MEMBERS or sum(m.file_size for m in members) > config.MAX_OSV_UNPACKED_BYTES:
                raise FeedError(f"{Path(path).name}: unpacks to more than the cap")
            for member in members:
                if member.is_dir():
                    continue
                if member.file_size > config.MAX_VEX_DOCUMENT_BYTES:
                    raise FeedError(f"{Path(path).name}: {member.filename[:80]} has {member.file_size} bytes")
                try:
                    record = parse_json(archive.read(member))
                    if not isinstance(record, dict) or not isinstance(record.get("id"), str) or not isinstance(record.get("affected"), list):
                        raise ValueError
                except ValueError:
                    unusable.add("not an OSV record", member.filename)
                    record = {}
                yield record
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError) as exc:
        raise FeedError(f"{Path(path).name} is no readable zip archive: {exc}") from None


def _cves(record: dict[str, Any]) -> list[str]:
    named = [n for key in ("upstream", "aliases", "related") for n in record.get(key) or []]
    return sorted({short for n in named if (short := short_id(n))})


def _events(affected: dict[str, Any]) -> tuple[str, str, str] | str:
    """(introduced, fixed, last affected), "" for what is not there, or why the entry cannot be used."""
    ranges = affected.get("ranges")
    if not isinstance(ranges, list) or len(ranges) != 1 or not isinstance(ranges[0], dict) or ranges[0].get("type") != "ECOSYSTEM":
        return "not one range of versions"
    found: dict[str, str] = {}
    for event in ranges[0].get("events") or []:
        for key, value in event.items() if isinstance(event, dict) else ():
            if key in found or key not in ("introduced", "fixed", "last_affected") or not isinstance(value, str):
                return "range that is not one introduced and one end"
            found[key] = value
    introduced, fixed, last = (found.get(k, "").removeprefix("0:") for k in ("introduced", "fixed", "last_affected"))
    if not introduced or bool(fixed) == bool(last):
        return "range that is not one introduced and one end"
    introduced = "" if introduced == "0" else introduced
    if any(v and not versions.usable(versions.RPM, v) for v in (introduced, fixed, last)):
        return "version that is no rpm version"
    return introduced, fixed, last


# --- Rocky Linux -----------------------------------------------------------------------


def _rocky_module(package: dict[str, Any], version: str, record: dict[str, Any]) -> str | None:
    """The module stream of a build, "" for an ordinary one and None when nobody tells."""
    if not _MODULE_BUILD.search(version):
        return ""
    query = urllib.parse.parse_qs(str(package.get("purl", "")).partition("?")[2])
    named = (query.get("rpmmod") or [""])[0]
    if named and _STREAM.fullmatch(named):
        return named
    title = _TITLE_STREAM.match(str(record.get("summary", "")))
    return title.group(1) if title else None


def read_rocky(path: Path, releases: Iterable[str], *, least: int | None = None) -> FeedData:
    """All records of Rocky Linux.

    A record with debug packages lists every binary package. Any other names
    source packages, or those binary ones that have the name of their source, or
    a few of both. A name alone does not tell. It then gets a line as a source
    package and one as a binary package, and the scanner asks the binary one first.
    """
    data = FeedData(rows=[ReleaseRows(ROCKY, release) for release in releases])
    by_release = {rows.release: rows for rows in data.rows}
    streams: dict[tuple[str, str], set[str]] = defaultdict(set)  # (release, name) -> streams
    without: list[tuple[str, str, list[str], str]] = []
    for record in _records(path, data.unusable):
        data.entries += 1
        if not record:
            continue
        identifier = record["id"]
        if record.get("withdrawn"):
            data.notes.add("withdrawn", identifier)
            continue
        if not identifier.startswith("RLSA-"):
            data.notes.add("advisory for the packages of a special interest group", identifier)
            continue
        cves = _cves(record)
        if not cves:
            data.notes.add("advisory without a CVE", identifier)
            continue
        entries = []
        for affected in record["affected"]:
            package = affected.get("package") if isinstance(affected, dict) else None
            name = package.get("name") if isinstance(package, dict) else None
            limits = _events(affected) if isinstance(affected, dict) else "no entry"
            if not valid_package(name) or isinstance(limits, str) or not limits[1] or limits[0]:
                data.unusable.add(limits if isinstance(limits, str) else "entry without a name or a fixed version", f"{identifier} {name}")
                continue
            assert isinstance(package, dict) and isinstance(name, str)
            entries.append((name, str(package.get("ecosystem", "")).removeprefix("Rocky Linux:"), limits[1], package))
        binary = any(name.endswith(_DEBUG) for name, *_ in entries)
        for name, release, version, package in entries:
            rows = by_release.get(release)
            if rows is None or name.endswith(_DEBUG):
                continue
            module = _rocky_module(package, version, record)
            if module is None:
                without.append((release, name, cves, identifier))
                continue
            if module:
                streams[(release, name)].add(module)
            for cve in cves:
                _add_fixed(rows, BINARY + name, module, cve, version)
                if not binary:
                    _add_fixed(rows, name, module, cve, version)
        for cve in cves:
            _title(data.meta, cve, record.get("summary"))
    for release, name, cves, identifier in without:
        # A module build whose stream nobody names. A host with any stream of the package is told that nobody knows.
        known = streams.get((release, name), set())
        data.notes.add("module build without a stream, written as undetermined for every stream of the package", f"{identifier} {name}")
        for module in sorted(known):
            for cve in cves:
                if by_release[release].packages.get((BINARY + name, module), {}).get(cve) is None:
                    by_release[release].add(BINARY + name, cve, (UNDETERMINED, ""), module)
    data.check("rocky", LEAST_ROCKY if least is None else least)
    return data


# --- Azure Linux -----------------------------------------------------------------------


def _azure_worst(package: str, cve: str, all_limits: list[tuple[str, str, str]], newest: str) -> tuple[Statement, str]:
    """One statement for what the records say about one CVE in one package, and a remark.

    An open flaw has a last affected version, which is the newest one at the time
    the record was written. The record is written again when an update is out.
    When the package has moved on and the record has not, nobody says whether the
    newer version still has the flaw.
    """
    open_ones = [x for x in all_limits if x[2]]
    if any(versions.compare(versions.RPM, last, newest) < 0 for _, _, last in open_ones):
        return (UNDETERMINED, ""), "open in a version that is not the newest one, so it is written as undetermined"
    if open_ones:
        if len(all_limits) == 1 and open_ones[0][0]:
            return (RANGE, f"{open_ones[0][0]} "), ""
        return (UNFIXED, ""), ""
    fixed = versions.highest(versions.RPM, [x[1] for x in all_limits])
    if len(all_limits) == 1 and all_limits[0][0]:
        if versions.compare(versions.RPM, all_limits[0][0], fixed) >= 0:
            return (UNDETERMINED, ""), "range that ends before it starts, so it is written as undetermined"
        return (RANGE, f"{all_limits[0][0]} {fixed}"), ""
    return (FIXED, fixed), ""


def read_azurelinux(path: Path, hosts: Iterable[tuple[str, str]], *, least: int | None = None) -> FeedData:
    """All records of Azure Linux. The older release calls itself "mariner" on the host, and "Azure Linux:2" in the records."""
    data = FeedData(rows=[ReleaseRows(distro, release) for distro, release in hosts])
    by_release = {rows.release: rows for rows in data.rows}
    found: dict[tuple[str, str], dict[str, list[tuple[str, str, str]]]] = defaultdict(lambda: defaultdict(list))
    unreadable: set[tuple[str, str, str]] = set()
    for record in _records(path, data.unusable):
        data.entries += 1
        if not record:
            continue
        identifier, cves = record["id"], _cves(record)
        if record.get("withdrawn") or not cves:
            data.notes.add("withdrawn" if record.get("withdrawn") else "record without a CVE", identifier)
            continue
        for affected in record["affected"]:
            package = affected.get("package") if isinstance(affected, dict) else None
            name = package.get("name") if isinstance(package, dict) else None
            release = str(package.get("ecosystem", "")).removeprefix("Azure Linux:") if isinstance(package, dict) else ""
            if release not in by_release:
                continue
            limits = _events(affected)
            if not valid_package(name):
                data.unusable.add("entry without a usable name", identifier)
                continue
            assert isinstance(name, str)
            for cve in cves:
                if isinstance(limits, str):
                    data.unusable.add(limits, f"{identifier} {name}")
                    unreadable.add((release, name, cve))
                else:
                    found[(release, name)][cve].append(limits)
        for cve in cves:
            if isinstance(record.get("details"), str):
                data.meta.setdefault(cve, {"title": record["details"][:1000]})
    for (release, name), by_cve in found.items():
        newest = versions.highest(versions.RPM, sorted({v for all_limits in by_cve.values() for x in all_limits for v in x[1:] if v}))
        for cve, all_limits in by_cve.items():
            statement, remark = _azure_worst(name, cve, sorted(set(all_limits)), newest)
            if remark:
                data.notes.add(remark, f"{name} CVE-{cve} {all_limits[0][2]}")
            by_release[release].add(name, cve, statement)
    for release, name, cve in unreadable:
        by_release[release].add(name, cve, (UNDETERMINED, ""))
    data.check("azurelinux", LEAST_AZURELINUX if least is None else least)
    return data
