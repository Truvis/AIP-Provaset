"""Flaws of software that no distribution packages, from records in the OSV form.

- server-software: programs by their name and the version of the project
  (Bitnami). For installations from an archive, containers, Windows.
- libraries: packages of npm, PyPI, Maven and five others (GitHub Advisory
  Database). For what an application brings along.
- malicious-packages: packages that are malware themselves (OpenSSF). Most have
  no CVE, so no other source of the pipeline knows them.

A zip of the OSV bucket holds records of several publishers with several
licences. Only records whose id begins with the prefix of the publisher are
read, so nothing under other terms gets in.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterator

from .. import config
from ..bundles.archive import work_on
from ..bundles.meta import one_line
from ..bundles.model import FeedError
from .model import Made, cves, put, version
from .stream import zip_members

BITNAMI, GITHUB, MALWARE = "BIT-", "GHSA-", "MAL-"
SEVERITIES = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low", "none": "info"}
# Every version is affected: the flaw is in the package itself.
ALL = [{"introduced": "0"}]
_ID = re.compile(r"[A-Z]+-[A-Za-z0-9._:+-]{1,120}", re.ASCII)
_PACKAGE = re.compile(r"[!-~]{1,250}", re.ASCII)
# More single versions than this for one flaw is no list that a person can check.
MAX_VERSIONS = 3000


def _ranges(affected: dict[str, Any]) -> list[dict[str, str]] | None:
    """[{"introduced", "fixed" or "last_affected"}], [] when there is none, None when one cannot be read.

    The events of one range are in the order of the versions, as the OSV form
    asks: each "introduced" is closed by the next "fixed" or "last_affected".
    """
    out: list[dict[str, str]] = []
    for item in affected.get("ranges") or []:
        if item.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue  # commits of a repository
        begun: str | None = None
        for event in item.get("events") or []:
            (kind, value), = event.items() if len(event) == 1 else (("", ""),)
            if version(value) is None or kind not in ("introduced", "fixed", "last_affected", "limit"):
                return None
            if kind == "introduced":
                if begun is not None:
                    return None
                begun = value
            elif kind in ("fixed", "last_affected"):
                if begun is None:
                    return None
                out.append({"introduced": begun, kind: value})
                begun = None
        if begun is not None:
            out.append({"introduced": begun})
    return out


def _severity(record: dict[str, Any]) -> str | None:
    word = (record.get("database_specific") or {}).get("severity")
    return SEVERITIES.get(word.lower()) if isinstance(word, str) else None


def _statements(record: dict[str, Any], prefix: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """(package, statement) of one record. Raises ValueError when the form is another one."""
    identifier = record["id"]
    if not _ID.fullmatch(identifier):
        raise ValueError("the id cannot be read")
    aliases = [a for a in record.get("aliases") or [] if isinstance(a, str)]
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        ecosystem, name = package.get("ecosystem"), package.get("name")
        # Malware imitates a name with letters of another alphabet. Such a name has to stay as it is.
        fine = isinstance(name, str) and (_PACKAGE.fullmatch(name) or (prefix == MALWARE and len(name) <= 250 and " " not in name and one_line(name) == name))
        if not fine or not isinstance(ecosystem, str):
            raise ValueError(f"the package {str(name)[:60]!r} cannot be read")
        ranges = _ranges(affected)
        listed = affected.get("versions") or []
        if ranges is None or any(version(v) is None for v in listed) or len(listed) > MAX_VERSIONS:
            raise ValueError(f"the versions of {name[:60]} cannot be read")
        statement: dict[str, Any] = {"id": identifier}
        put(statement, cve=cves(aliases), severity=_severity(record))
        if prefix == MALWARE and listed and ALL[0] not in ranges:
            # Somebody took over a package that is fine otherwise. The list says which versions are bad.
            put(statement, versions=sorted(set(listed)))
        elif ranges:
            # With a range the versions are only those that OSV knew on that day, so a later one would be missed.
            put(statement, ranges=ranges)
        elif listed:
            put(statement, versions=sorted(set(listed)))
        else:
            raise ValueError(f"no version of {name[:60]} is named")
        # Bitnami has one name space. "npm/@scope/name", "Maven/group:name" and "PyPI/name" for the others.
        yield (name if prefix == BITNAMI else f"{ecosystem.partition(':')[0]}/{name}"), statement


def _read_batch(batch: list[tuple[str, bytes]], prefix: str) -> tuple[int, list[str], list[tuple[str, dict[str, Any]]], list[str]]:
    found, bad, withdrawn = [], [], []
    for name, raw in batch:
        try:
            record = json.loads(raw)
            if record.get("withdrawn"):
                withdrawn.append(name)
                continue
            found.extend(list(_statements(record, prefix)))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            bad.append(f"{name}: {str(exc)[:140]}")
    return len(batch), withdrawn, found, bad


def read(paths: list[Path], prefix: str, *, jobs: int = 1) -> Made:
    """All statements of one publisher in one or several zips, one line per package."""
    made = Made()
    packages: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for path in paths:
        members = zip_members(path, config.MAX_OSV_ZIP_UNPACKED_BYTES, wanted=lambda n: n.startswith(prefix) and n.endswith(".json") and "/" not in n, max_member=config.MAX_OSV_RECORD_BYTES)
        for count, withdrawn, found, bad in work_on(members, _read_batch, prefix, jobs=jobs):
            made.entries += count
            for name in withdrawn:
                made.notes.add("record that its publisher took back", name)
            for package, statement in found:
                known = packages[package][statement["id"]]
                if statement not in known:  # a record about two ecosystems is in two zips
                    known.append(statement)
            for example in bad:
                made.unusable.add("record that does not have the known form", example)
    if not made.entries:
        raise FeedError(f"no record with the prefix {prefix} in {', '.join(Path(p).name for p in paths)}")
    for package in sorted(packages):
        flaws = [_merged(statements) for _, statements in sorted(packages[package].items())]
        if prefix == MALWARE:
            made.add(_malware(package, flaws))
        else:
            made.add({"id": package, "flaws": flaws})
    return made


def _merged(statements: list[dict[str, Any]]) -> dict[str, Any]:
    """One record can name a package several times, once per line of versions."""
    first = dict(statements[0])
    for other in statements[1:]:
        for key in ("ranges", "versions"):
            if key in other:
                first[key] = first.get(key, []) + [v for v in other[key] if v not in first.get(key, [])]
    return first


def _malware(package: str, flaws: list[dict[str, Any]]) -> dict[str, Any]:
    line: dict[str, Any] = {"id": package, "notices": [f["id"] for f in flaws]}
    whole = any(f.get("ranges") == ALL for f in flaws)
    versions = sorted({v for f in flaws for v in f.get("versions", [])})
    ranges = [r for f in flaws for r in f.get("ranges", []) if r != ALL[0]]
    if whole:
        line["every_version"] = True
    else:
        put(line, versions=versions, ranges=ranges)
    return line


