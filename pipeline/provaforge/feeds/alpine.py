"""Alpine secdb (https://secdb.alpinelinux.org/v<release>/<repo>.json).

Each file lists, per source package, the version that fixed each CVE. The
key "0" means the package was never affected in that release. A CVE with no
entry gets no row: secdb does not say whether it is unfixed or irrelevant.
When a package lists one CVE under two versions, the higher one counts: the
first fix did not hold.
"""

from __future__ import annotations

import tarfile
from pathlib import Path
from typing import Any

from .. import versions
from . import make_row, skip, valid_package

SOURCE_NAME = "alpine-secdb"
# https://secdb.alpinelinux.org/license.txt, read on 2026-12-25.
LICENCE = "CC-BY-SA-4.0, Alpine Linux secdb (share-alike applies to derived data)"


def identifiers(entry: Any) -> list[str]:
    """Identifiers of one secfixes entry. One string can hold several, separated by spaces."""
    return entry.split() if isinstance(entry, str) else []


def find_fixes(document: dict[str, Any], cve_id: str) -> list[dict[str, str]]:
    """[{package, fixed}] for one CVE in one secdb file, in file order."""
    out: list[dict[str, str]] = []
    for item in document.get("packages") or []:
        pkg = item.get("pkg") if isinstance(item, dict) else None
        if not isinstance(pkg, dict):
            continue
        secfixes = pkg.get("secfixes")
        if not isinstance(secfixes, dict):
            continue
        for version, ids in secfixes.items():
            if any(cve_id in identifiers(entry) for entry in ids or []):
                out.append({"package": str(pkg.get("name", "")), "fixed": str(version)})
    return out


def trim(document: dict[str, Any], cve_ids: list[str]) -> dict[str, Any]:
    """A secdb file reduced to the secfixes entries that name one of the given CVEs."""
    out = {key: value for key, value in document.items() if key != "packages"}
    packages = []
    for item in document.get("packages") or []:
        pkg = item.get("pkg") if isinstance(item, dict) else None
        if not isinstance(pkg, dict) or not isinstance(pkg.get("secfixes"), dict):
            continue
        kept = {}
        for version, ids in pkg["secfixes"].items():
            hits = [entry for entry in ids or [] if any(cve in identifiers(entry) for cve in cve_ids)]
            if hits:
                kept[version] = hits
        if kept:
            packages.append({"pkg": {"name": pkg.get("name"), "secfixes": kept}})
    out["packages"] = packages
    return out


def decide(fixed: str) -> tuple[str, str | None] | None:
    """(status, fixed version) for a key of secfixes, None when it is no version."""
    if fixed == "0":
        return "not_affected", None
    return ("fixed", fixed) if versions.usable(versions.APK, fixed) else None


def higher(a: str | None, b: str | None) -> str | None:
    """The higher of two fixed versions. None stands for "never affected" and is lower than any."""
    if a is None or b is None:
        return a or b
    return versions.highest(versions.APK, [a, b])


def address(url: str, release: str, repo: str) -> str:
    """The address of a file of one release: v3.24, or edge for the development line."""
    return url.format(release=release, repo=repo).replace("/vedge/", "/edge/")


def index_versions(path: Path, max_bytes: int) -> dict[str, str]:
    """Source package -> the version that a repository holds now, from its APKINDEX.tar.gz.

    The file is a few gzip members with a signature, a description and the
    index. Lines are one letter, a colon and a value: P name, V version, o the
    source package.
    """
    out: dict[str, str] = {}
    with tarfile.open(path, "r:gz") as archive:
        member = next((m for m in archive if m.name == "APKINDEX" and m.isreg()), None)
        if member is None or member.size > max_bytes:
            raise ValueError("no APKINDEX of a usable size in the archive")
        handle = archive.extractfile(member)
        assert handle is not None
        text = handle.read(max_bytes).decode("utf-8")
    for stanza in text.split("\n\n"):
        fields = {line[0]: line[2:] for line in stanza.split("\n") if line[1:2] == ":"}
        name, version = fields.get("o") or fields.get("P"), fields.get("V")
        if not name or not version or not valid_package(name) or not versions.usable(versions.APK, version):
            continue
        out[name] = higher(out.get(name), version) or version
    return out


def release_of(document: dict[str, Any]) -> str:
    """"3.20" for a file whose distroversion is "v3.20"."""
    return str(document.get("distroversion", "")).lstrip("v")


def rows_from(cve_id: str, files: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rows from secdb files. Each element of files is {"url": ..., "document": ...}."""
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    # (release, package) -> its row. Both repositories may name a package.
    decided: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in files:
        document = entry["document"]
        release = release_of(document)
        if not release or release == "edge":
            continue
        for fix in find_fixes(document, cve_id):
            package, fixed = fix["package"], fix["fixed"]
            item = f"alpine {release}: {package}"
            if not valid_package(package):
                skipped.append(skip(SOURCE_NAME, item, "package name does not fit the row schema"))
                continue
            decision = decide(fixed)
            if decision is None:
                skipped.append(skip(SOURCE_NAME, item, f"fixed version {fixed!r} is not an Alpine version"))
                continue
            status, version = decision
            known = decided.get((release, package))
            if known is not None:
                if higher(known["fixed"], version) != known["fixed"]:
                    known.update(fixed=version, status=status)
                skipped.append(skip(SOURCE_NAME, item, f"two fix entries, the higher one stands: {known['fixed'] or '0'}"))
                continue
            row = make_row(
                ecosystem="apk", distro="alpine", release=release, package=package, package_kind="source", introduced=None,
                fixed=version, status=status, source_name=SOURCE_NAME, source_url=entry["url"], licence=LICENCE,
            )
            decided[(release, package)] = row
            rows.append(row)
    return rows, skipped
