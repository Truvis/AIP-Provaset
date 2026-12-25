"""OSV records for Ubuntu (https://api.osv.dev/v1/vulns/UBUNTU-<CVE id>).

Canonical publishes one record per CVE with an "affected" entry per release
and source package. A release that is not affected has no entry, and neither
has one that nobody has looked at. The record does not tell the two apart, so
no row is made for such a release and the gap is listed.
"""

from __future__ import annotations

import re
from typing import Any

from . import make_row, skip, valid_package, valid_version

SOURCE_NAME = "osv-ubuntu"
LICENCE = "CC-BY-SA-4.0, Canonical ubuntu-security-notices via OSV (share-alike applies to derived data)"

_RELEASE_RE = re.compile(r"^[0-9]{2}\.[0-9]{2}$")


def parse_ecosystem(ecosystem: str) -> tuple[str, str] | None:
    """("22.04", "standard") for "Ubuntu:22.04:LTS", ("16.04", "pro") for "Ubuntu:Pro:16.04:LTS".

    Other Pro variants (FIPS, FIPS-updates, Realtime and so on) ship their own
    builds with their own versions and return None.
    """
    parts = ecosystem.split(":")
    if not parts or parts[0] != "Ubuntu":
        return None
    rest = [p for p in parts[1:] if p != "LTS"]
    if len(rest) == 1 and _RELEASE_RE.match(rest[0]):
        return rest[0], "standard"
    if len(rest) == 2 and rest[0] == "Pro" and _RELEASE_RE.match(rest[1]):
        return rest[1], "pro"
    return None


def references(document: dict[str, Any]) -> list[str]:
    return [r["url"] for r in document.get("references") or [] if isinstance(r, dict) and isinstance(r.get("url"), str)]


def _range(affected: dict[str, Any]) -> tuple[str | None, str | None] | str:
    """(introduced, fixed) of an affected entry, or a string saying why it cannot be used."""
    ranges = [r for r in affected.get("ranges") or [] if isinstance(r, dict) and r.get("type") == "ECOSYSTEM"]
    if len(ranges) != 1:
        return f"{len(ranges)} ECOSYSTEM ranges, expected one"
    introduced: list[str] = []
    fixed: list[str] = []
    for event in ranges[0].get("events") or []:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            introduced.append(str(event["introduced"]))
        elif "fixed" in event:
            fixed.append(str(event["fixed"]))
        else:
            return "range uses " + "/".join(sorted(event)) + ", first fixed version not stated"
    if len(introduced) != 1 or len(fixed) > 1:
        return "range is not a single introduced/fixed pair"
    return (None if introduced[0] == "0" else introduced[0]), (fixed[0] if fixed else None)


def rows_from(
    cve_id: str, document: dict[str, Any], source_url: str, releases: tuple[str, ...] = ()
) -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, list[str]]]:
    """Rows, skipped items and binary package hints ({source package: [binary names]}).

    releases are the Ubuntu releases that should have a row. One without an
    entry for a package that the record lists elsewhere is a skipped item.
    """
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    binaries: dict[str, list[str]] = {}

    # (release, package) -> {"standard": affected entry, "pro": affected entry}
    grouped: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for affected in document.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict):
            continue
        ecosystem = str(package.get("ecosystem", ""))
        name = str(package.get("name", ""))
        parsed = parse_ecosystem(ecosystem)
        if parsed is None:
            skipped.append(skip(SOURCE_NAME, f"{ecosystem}: {name}", "not a standard or Pro release stream"))
            continue
        release, variant = parsed
        if not valid_package(name):
            skipped.append(skip(SOURCE_NAME, f"{ecosystem}: {name}", "package name does not fit the row schema"))
            continue
        grouped.setdefault((release, name), {})[variant] = affected
        specific = affected.get("ecosystem_specific")
        if isinstance(specific, dict):
            for binary in specific.get("binaries") or []:
                if isinstance(binary, dict) and isinstance(binary.get("binary_name"), str):
                    names = binaries.setdefault(name, [])
                    if binary["binary_name"] not in names:
                        names.append(binary["binary_name"])

    for (release, name) in sorted(grouped, key=lambda key: ([int(p) for p in key[0].split(".")], key[1])):
        variants = grouped[(release, name)]
        # The standard archive decides when it has the release. A Pro entry is
        # used for releases that only Pro still covers.
        affected = variants.get("standard") or variants["pro"]
        item = f"ubuntu {release}: {name}"
        parsed_range = _range(affected)
        if isinstance(parsed_range, str):
            skipped.append(skip(SOURCE_NAME, item, parsed_range))
            continue
        introduced, fixed = parsed_range
        if introduced is not None and not valid_version(introduced):
            skipped.append(skip(SOURCE_NAME, item, f"introduced version {introduced!r} does not fit the row schema"))
            continue
        if fixed is not None and not valid_version(fixed):
            skipped.append(skip(SOURCE_NAME, item, f"fixed version {fixed!r} does not fit the row schema"))
            continue
        rows.append(
            make_row(
                ecosystem="deb",
                distro="ubuntu",
                release=release,
                package=name,
                package_kind="source",
                introduced=introduced,
                fixed=fixed,
                status="fixed" if fixed is not None else "unfixed",
                source_name=SOURCE_NAME,
                source_url=source_url,
                licence=LICENCE,
            )
        )
    covered = set(grouped)
    for name in sorted({name for _, name in grouped}):
        for release in releases:
            if (release, name) not in covered:
                skipped.append(
                    skip(SOURCE_NAME, f"ubuntu {release}: {name}",
                         "the record has no entry for this release, which usually means not affected; "
                         "without a row the scanner answers version_unknown there")
                )
    for names in binaries.values():
        names.sort()
    return rows, skipped, binaries
