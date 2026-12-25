"""Alpine secdb (https://secdb.alpinelinux.org/v<release>/<repo>.json).

Each file lists, per source package, the version that fixed each CVE. The
key "0" means the package was never affected in that release. A CVE with no
entry gets no row: secdb does not say whether it is unfixed or irrelevant.
"""

from __future__ import annotations

from typing import Any

from . import make_row, skip, valid_package, valid_version

SOURCE_NAME = "alpine-secdb"
# secdb.alpinelinux.org publishes no licence statement for the data.
LICENCE = "unstated"


def _ids(entry: Any) -> list[str]:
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
            if any(cve_id in _ids(entry) for entry in ids or []):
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
            hits = [entry for entry in ids or [] if any(cve in _ids(entry) for cve in cve_ids)]
            if hits:
                kept[version] = hits
        if kept:
            packages.append({"pkg": {"name": pkg.get("name"), "secfixes": kept}})
    out["packages"] = packages
    return out


def release_of(document: dict[str, Any]) -> str:
    """"3.20" for a file whose distroversion is "v3.20"."""
    return str(document.get("distroversion", "")).lstrip("v")


def rows_from(cve_id: str, files: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rows from secdb files. Each element of files is {"url": ..., "document": ...}."""
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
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
            if (release, package) in seen:
                skipped.append(skip(SOURCE_NAME, item, f"second fix entry {fixed!r} ignored, the first one stands"))
                continue
            common = dict(
                ecosystem="apk",
                distro="alpine",
                release=release,
                package=package,
                package_kind="source",
                introduced=None,
                source_name=SOURCE_NAME,
                source_url=entry["url"],
                licence=LICENCE,
            )
            if fixed == "0":
                rows.append(make_row(fixed=None, status="not_affected", **common))
            elif valid_version(fixed):
                rows.append(make_row(fixed=fixed, status="fixed", **common))
            else:
                skipped.append(skip(SOURCE_NAME, item, f"fixed version {fixed!r} does not fit the row schema"))
                continue
            seen.add((release, package))
    return rows, skipped
