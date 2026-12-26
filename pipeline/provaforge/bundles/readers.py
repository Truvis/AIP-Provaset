"""One reader per feed: a downloaded file in, statements per release out.

The rules about what an entry means are the ones of the single detections, in
provaforge/feeds. Here are the loops over everything, and what makes a feed
unusable as a whole: too few entries, or too many that do not have the known
form. Such a feed raises FeedError and its old bundles stay.

An entry that names a package and gives no usable answer about it becomes
UNDETERMINED: the publisher has not decided yet, or its fixed version is no
version. Without a statement, a host with the package would not hear of the CVE
at all, and that looks like a clean host.
"""

from __future__ import annotations

import json
import re
import tarfile
import zlib
from pathlib import Path
from typing import Any, Iterable

from .. import config, versions
from ..feeds import alpine, debian, osv, redhat_vex, valid_package
from ..util import parse_json
from . import archive, corrections
from . import published as known_versions
from .model import ALL, FIXED, LATEST, NOT_AFFECTED, SUBSCRIPTION, UNDETERMINED, FeedData, FeedError, Notes, ReleaseRows, Statement, short_id

# Fewer entries than this mean that the file is not the feed. Each number is
# about a quarter of what the feed held in December 2026.
LEAST_DEBIAN = 20_000
LEAST_UBUNTU = 18_000
LEAST_REDHAT = 20_000
LEAST_ALPINE = 60
LEAST_KEV = 500

_TITLE_CHARS = 1000  # what is kept of a description to make a title from


def _statement(status: str, version: str | None) -> Statement:
    return (status, version or "")


def _load(path: Path) -> Any:
    try:
        return parse_json(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise FeedError(f"{Path(path).name} is not readable JSON: {exc}") from None


# --- Debian ------------------------------------------------------------------------


def _add_known(data: FeedData, known: known_versions.Table | None) -> None:
    for rows in data.rows if known is not None else ():
        if rows.release in known:
            if added := known_versions.add(rows, known[rows.release]):
                data.notes.add("versions that the release has published and the feed does not name, added to the lists from the table", f"{rows.distro} {rows.release}: {added}")
        elif rows.release != config.DEVELOPMENT.get(rows.distro):
            data.notes.add("the table of published versions does not have the release (lab/tools/release_versions.py)", f"{rows.distro} {rows.release}")


def _with_epoch(rows: ReleaseRows, notes: Notes) -> None:
    """Write the epoch of the release where the tracker has forgotten it.

    mariadb of Debian 13 is 1:11.8.2-1, and the tracker says "fixed in 11.8.6-0+deb13u1". Without its epoch that sorts
    below every build of the release, and a flawed one would count as fixed. An update that names the release was made for
    it, so it has the epoch that all versions of the release have. An old fix without a mark can be from before the epoch.
    """
    mark = re.compile(rf"[+~]deb{re.escape(rows.release)}u")
    for (package, _module), cves in rows.packages.items():
        epochs = {version.partition(":")[0] if ":" in version else "" for version in rows.published.get(package, ())}
        if len(epochs) != 1 or epochs == {""}:
            continue
        (epoch,) = epochs
        for cve, (status, version) in cves.items():
            if status == FIXED and ":" not in version and mark.search(version):
                cves[cve] = (status, f"{epoch}:{version}")
                notes.add("the fixed version lacked the epoch that every version of the release has", f"{package} CVE-{cve} Debian {rows.release} {version}")


def read_debian(path: Path, releases: Iterable[str], *, known: known_versions.Table | None = None, least: int | None = None) -> FeedData:
    """The security tracker's dump: source package -> CVE id -> entry.

    known holds versions that a release has published and the tracker does not name (published.py).
    """
    releases = list(releases)
    tracker = _load(path)
    if not isinstance(tracker, dict):
        raise FeedError("debian: the tracker file is not a JSON object")
    data = FeedData(rows=[ReleaseRows("debian", release) for release in releases])
    for rows in data.rows:
        rows.how = LATEST
    codenames = {name: rows for name, version in debian.CODENAMES.items() for rows in data.rows if rows.release == version}
    codenames.update((rows.release, rows) for rows in data.rows if rows.release == config.DEVELOPMENT["debian"])
    for package, entries in tracker.items():
        if not valid_package(package) or not isinstance(entries, dict):
            data.entries += 1
            data.unusable.add("package without a usable name or entries", str(package))
            continue
        for cve, entry in entries.items():
            data.entries += 1
            per_release = entry.get("releases") if isinstance(entry, dict) else None
            if not isinstance(per_release, dict):
                data.unusable.add("entry without releases", f"{package} {cve}")
                continue
            short = short_id(cve)
            if short is None:
                data.notes.add("no CVE id yet", f"{package} {cve}")
                continue
            used = False
            for codename, release in per_release.items():
                rows = codenames.get(codename)
                if rows is None:
                    continue
                decision = debian.decide(release)
                if package not in rows.published and (listed := debian.published(release)):
                    rows.published[package] = sorted(set(listed))
                if isinstance(decision, str):
                    # "undetermined" is an answer of the tracker. Every other reason is a form that is not known.
                    if "undetermined" in decision:
                        data.notes.add("the feed has not decided yet, so it is written as undetermined", f"{package} {cve} {codename}")
                    else:
                        data.unusable.add(decision, f"{package} {cve} {codename}")
                    rows.add(package, short, (UNDETERMINED, ""))
                    used = True
                    continue
                if release.get("urgency") == debian.UNIMPORTANT and release.get("fixed_version") != "0":
                    data.notes.add("Debian calls it unimportant, so it is written as not affected", f"{package} {cve} {codename}")
                rows.add(package, short, _statement(*decision))
                used = True
            if used and short not in data.meta and isinstance(entry.get("description"), str):
                data.meta[short] = {"title": entry["description"][:_TITLE_CHARS]}
    _add_known(data, known)
    for rows in data.rows:
        _with_epoch(rows, data.notes)
    data.check("debian", LEAST_DEBIAN if least is None else least)
    return data


# --- Ubuntu ------------------------------------------------------------------------


def _ubuntu_batch(
    batch: list[tuple[str, bytes]], releases: tuple[str, ...], with_meta: bool
) -> tuple[list[tuple], list[tuple[str, str, str, str]], dict[tuple[str, str], set[str]], dict[str, dict], Notes, Notes, int]:
    rows: list[tuple[str, str, str, Statement]] = []
    subscribers: list[tuple[str, str, str, str]] = []
    published: dict[tuple[str, str], set[str]] = {}
    meta: dict[str, dict[str, object]] = {}
    notes, unusable = Notes(), Notes()
    for name, raw in batch:
        try:
            record = parse_json(raw)
            identifier = record["id"]
            affected = record.get("affected") or []
            if not isinstance(identifier, str) or not isinstance(affected, list):
                raise TypeError
        except (ValueError, TypeError, KeyError, AttributeError):
            unusable.add("not an OSV record", name)
            continue
        short = short_id(identifier.removeprefix("UBUNTU-"))
        if short is None:
            notes.add("no CVE id", identifier)
            continue
        if record.get("withdrawn"):
            notes.add("withdrawn", identifier)
            continue
        decided, left_out = osv.statements(record, releases)
        for reason, item in left_out:
            unusable.add(reason, f"{identifier} {item}")
        for (release, package), (status, version) in decided.items():
            rows.append((release, package, short, _statement(status, version)))
        subscribers.extend((release, package, short, version) for (release, package), version in osv.subscribers(record, releases).items() if decided.get((release, package), ("",))[0] == FIXED)
        for key, listed in osv.published(record, releases).items():
            published.setdefault(key, set()).update(listed)
        if decided and with_meta:
            meta[short] = osv.summary(record)
    return rows, subscribers, published, meta, notes, unusable, len(batch)


def _published_ubuntu(rows: ReleaseRows, listed: dict[str, set[str]]) -> None:
    """The versions that the records list as affected, and the fixed ones."""
    for (package, _module), cves in rows.packages.items():
        known = {v for v in listed.get(package, ()) if versions.usable(versions.DEB, v)}
        known.update(version for status, version in cves.values() if status in (FIXED, SUBSCRIPTION))
        if known:
            rows.published[package] = sorted(known)


def read_ubuntu(
    path: Path, releases: Iterable[str], *, known: known_versions.Table | None = None, jobs: int = 1, with_meta: bool = False, least: int | None = None,
    vex: corrections.Lookup | None = None, before: dict[str, ReleaseRows] | None = None,
) -> FeedData:
    """Canonical's archive of all its OSV records, one file per CVE under osv/cve/.

    known is as in read_debian. vex finds the VEX document of a CVE, and before are the rows in use (corrections.py).
    """
    releases = tuple(releases)
    data = FeedData(rows=[ReleaseRows("ubuntu", release) for release in releases])
    by_release = {rows.release: rows for rows in data.rows}
    members = archive.members(path, config.MAX_UBUNTU_UNPACKED_BYTES, wanted=lambda name: "/cve/" in name and name.endswith(".json"))
    same: dict[Statement, Statement] = {}
    published: dict[str, dict[str, set[str]]] = {release: {} for release in releases}
    for rows, subscribers, listed, meta, notes, unusable, entries in archive.work_on(members, _ubuntu_batch, releases, with_meta, jobs=jobs):
        for release, package, short, statement in rows:
            # One object per version: two million statements share fifty thousand.
            by_release[release].add(package, short, same.setdefault(statement, statement))
        for release, package, short, version in subscribers:
            by_release[release].subscribers.setdefault(package, {})[short] = version
        for (release, package), found in listed.items():
            published[release].setdefault(package, set()).update(found)
        data.meta.update(meta)
        data.notes.merge(notes)
        data.unusable.merge(unusable)
        data.entries += entries
    for rows in data.rows:
        rows.how = ALL
        _published_ubuntu(rows, published[rows.release])
    _add_known(data, known)
    data.check("ubuntu", LEAST_UBUNTU if least is None else least)
    for rows in data.rows:
        corrections.apply(rows, data.notes, vex=vex, before=(before or {}).get(rows.release))
    return data


# --- Red Hat -----------------------------------------------------------------------


def _redhat_batch(batch: list[tuple[str, bytes]], majors: tuple[str, ...]) -> tuple[list[tuple], dict[str, dict], Notes, Notes, int]:
    rows: list[tuple[str, str, str, str, Statement]] = []
    meta: dict[str, dict[str, object]] = {}
    notes, unusable = Notes(), Notes()
    for name, raw in batch:
        try:
            document = parse_json(raw)
            identifier = redhat_vex.cve_of(document)
            decided, left_out = redhat_vex.statements(document, majors)
            summary = redhat_vex.summary(document)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            unusable.add("not a VEX document of the known form", f"{name}: {type(exc).__name__}: {exc}")
            continue
        short = short_id(identifier)
        if short is None:
            notes.add("no CVE id", identifier)
            continue
        for reason, item in left_out:
            (unusable if "unusable" in reason else notes).add(reason, f"{identifier} {item}")
        rows.extend((release, package, module, short, _statement(*decision)) for (release, package, module), decision in decided.items())
        if summary is not None:
            meta[short] = summary
    return rows, meta, notes, unusable, len(batch)


def read_redhat(path: Path, majors: Iterable[str], *, jobs: int = 1, least: int | None = None) -> FeedData:
    """The archive of all VEX documents. Minor releases come from the data: each gets a file of its own."""
    majors = tuple(majors)
    by_release = {major: ReleaseRows("rhel", major) for major in majors}
    data = FeedData()
    members = archive.members(path, config.MAX_REDHAT_UNPACKED_BYTES, wanted=lambda name: re.search(r"(?:^|/)cve-[0-9-]+\.json$", name) is not None)
    for rows, meta, notes, unusable, entries in archive.work_on(members, _redhat_batch, majors, jobs=jobs):
        for release, package, module, short, statement in rows:
            if release not in by_release:
                by_release[release] = ReleaseRows("rhel", release)
            by_release[release].add(package, short, statement, module)
        data.meta.update(meta)
        data.notes.merge(notes)
        data.unusable.merge(unusable)
        data.entries += entries
    data.rows = [by_release[release] for release in sorted(by_release, key=lambda r: [int(p) for p in r.split(".")])]
    data.check("redhat", LEAST_REDHAT if least is None else least)
    return data


# --- Alpine ------------------------------------------------------------------------


def read_alpine(paths: dict[str, Path], release: str, *, indexes: Iterable[Path] = (), least: int | None = None) -> FeedData:
    """The secdb files of one release, by repository.

    indexes are the lists of its packages (APKINDEX.tar.gz). Without them the
    rows do not say which versions the release has.
    """
    rows = ReleaseRows("alpine", release)
    data = FeedData(rows=[rows])
    for repo, path in sorted(paths.items()):
        document = _load(path)
        packages = document.get("packages") if isinstance(document, dict) else None
        if not isinstance(packages, list) or alpine.release_of(document) != release or document.get("reponame") != repo:
            raise FeedError(f"alpine: the file for v{release}/{repo} names {document.get('distroversion')!r} and {document.get('reponame')!r}" if isinstance(document, dict) else f"alpine: {path.name} is not a JSON object")
        for item in packages:
            data.entries += 1
            package = item.get("pkg") if isinstance(item, dict) else None
            name = package.get("name") if isinstance(package, dict) else None
            fixes = package.get("secfixes") if isinstance(package, dict) else None
            if not valid_package(name) or not isinstance(fixes, dict):
                data.unusable.add("package without a usable name or secfixes", str(name))
                continue
            for version, identifiers in fixes.items():
                shorts = [short for entry in identifiers or [] for word in alpine.identifiers(entry) if (short := short_id(word))]
                others = [word for entry in identifiers or [] for word in alpine.identifiers(entry) if not short_id(word)]
                for word in others:
                    data.notes.add("no CVE id", f"{name} {word}")
                decision = alpine.decide(version)
                if decision is None:
                    data.notes.add("fixed version that is not an Alpine version", f"{name} {version}")
                    for short in shorts:
                        rows.add(name, short, (UNDETERMINED, ""))
                    continue
                for short in shorts:
                    known = rows.packages.get((name, ""), {}).get(short)
                    if known is not None and known[0] == UNDETERMINED:
                        continue  # the version nobody can read may be the higher one
                    fixed = decision[1]
                    if known is not None:
                        data.notes.add("one CVE under two versions, the higher one stands", f"{name} CVE-{short}")
                        fixed = alpine.higher(known[1] or None, fixed)
                    rows.add(name, short, (FIXED, fixed) if fixed else (NOT_AFFECTED, ""))
    if indexes:
        rows.how = LATEST
        for path in indexes:
            try:
                found = alpine.index_versions(path, config.MAX_ALPINE_INDEX_BYTES)
            except (OSError, ValueError, EOFError, tarfile.TarError, zlib.error) as exc:
                raise FeedError(f"alpine: {Path(path).name} is no index of packages: {exc}") from None
            for package, version in found.items():
                if (package, "") in rows.packages:
                    known = alpine.higher(rows.published.get(package, [""])[0] or None, version)
                    rows.published[package] = [known or version]
    data.check(f"alpine {release}", LEAST_ALPINE if least is None else least)
    return data


# --- CISA KEV ----------------------------------------------------------------------

_DAY_RE = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])", re.ASCII)


def read_kev(path: Path, *, least: int | None = None) -> tuple[list[dict[str, object]], str, Notes]:
    """(entries for the signals file, release time of the catalogue, notes)."""
    document = _load(path)
    listed = document.get("vulnerabilities") if isinstance(document, dict) else None
    released = document.get("dateReleased") if isinstance(document, dict) else None
    if not isinstance(listed, list) or not isinstance(released, str) or document.get("count") != len(listed):
        raise FeedError("kev: the catalogue does not have the known form, or count is not the number of its entries")
    out: dict[str, dict[str, object]] = {}
    notes, unusable = Notes(), 0
    for item in listed:
        short = short_id(item.get("cveID")) if isinstance(item, dict) else None
        added, due = (item.get("dateAdded"), item.get("dueDate")) if isinstance(item, dict) else (None, None)
        ransomware = item.get("knownRansomwareCampaignUse") if isinstance(item, dict) else None
        if short is None or not isinstance(added, str) or not _DAY_RE.fullmatch(added) or ransomware not in ("Known", "Unknown"):
            unusable += 1
            notes.add("entry without a usable id, date or ransomware flag", json.dumps(item)[:120])
            continue
        entry: dict[str, object] = {"id": short, "added": added}
        if isinstance(due, str) and _DAY_RE.fullmatch(due):
            entry["due"] = due
        entry["ransomware"] = ransomware == "Known"
        out[short] = entry
    least = LEAST_KEV if least is None else least
    if len(out) < least or unusable > len(listed) * 0.01:
        raise FeedError(f"kev: {len(out)} usable and {unusable} unusable entries, at least {least} usable ones are expected")
    return [out[short] for short in sorted(out)], released, notes

