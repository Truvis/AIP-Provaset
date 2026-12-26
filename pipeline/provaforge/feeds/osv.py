"""OSV records for Ubuntu (https://api.osv.dev/v1/vulns/UBUNTU-<CVE id>).

Canonical publishes one record per CVE with an "affected" entry per release
and source package. A release that is not affected has no entry, and neither
has one that nobody has looked at. The record does not tell the two apart, so
no row is made for such a release and the gap is listed.
"""

from __future__ import annotations

import re
from typing import Any

from .. import cvss, versions
from . import make_row, skip, valid_package, valid_version

SOURCE_NAME = "osv-ubuntu"
LICENCE = "CC-BY-SA-4.0, Canonical ubuntu-security-notices via OSV (share-alike applies to derived data)"

_RELEASE_RE = re.compile(r"^[0-9]{2}\.[0-9]{2}$")
ESM = re.compile(r"esm[0-9]")  # the mark of a build for subscribers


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


def statements(document: dict[str, Any], releases: tuple[str, ...]) -> tuple[dict[tuple[str, str], tuple[str, str | None]], list[tuple[str, str]]]:
    """(release, package) -> (status, version) for a bundle, and what could not be used.

    status is fixed, unfixed, fixed_subscription, range or undetermined. The
    standard archive decides when it has a fix. A fix that only Ubuntu Pro has
    is written as fixed_subscription: the host is affected, and only
    subscribers get the package. A range has "<introduced> <fixed>" or
    "<introduced> " as its version. undetermined stands for a package whose
    entries cannot be read.
    """
    found: dict[tuple[str, str], dict[str, str | None]] = {}
    ranges: dict[tuple[str, str], str] = {}
    left_out: list[tuple[str, str]] = []
    unreadable: set[tuple[str, str]] = set()
    for affected in document.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict):
            left_out.append(("affected entry without a package", ""))
            continue
        parsed = parse_ecosystem(str(package.get("ecosystem", "")))
        if parsed is None or parsed[0] not in releases:
            continue
        release, variant = parsed
        name = package.get("name")
        item = f"{package.get('ecosystem')}: {name}"
        if not valid_package(name):
            left_out.append(("package name that is none", item))
            continue
        limits = _range(affected)
        if isinstance(limits, str):
            left_out.append((limits, item))
            unreadable.add((release, name))
            continue
        introduced, fixed = limits
        if any(v is not None and not versions.usable(versions.DEB, v) for v in limits):
            left_out.append(("version that is not a Debian version", item))
            unreadable.add((release, name))
            continue
        if introduced is not None:
            if fixed is not None and versions.compare(versions.DEB, introduced, fixed) >= 0:
                left_out.append(("range that ends before it starts", item))
                unreadable.add((release, name))
            elif variant == "standard" or (release, name) not in ranges:
                ranges[(release, name)] = f"{introduced} {fixed or ''}"
            continue
        found.setdefault((release, name), {})[variant] = fixed
    out: dict[tuple[str, str], tuple[str, str | None]] = {key: ("range", limits) for key, limits in ranges.items()}
    for key, variants in found.items():
        if variants.get("standard"):
            out[key] = ("fixed", variants["standard"])
        elif variants.get("pro"):
            out[key] = ("fixed_subscription", variants["pro"])
        else:
            out[key] = ("unfixed", None)
    for key in unreadable - out.keys():
        out[key] = ("undetermined", None)
    return out, left_out


def subscribers(document: dict[str, Any], releases: tuple[str, ...]) -> dict[tuple[str, str], str]:
    """(release, package) -> the version with the fix for subscribers, where everybody got it in another one.

    statements has the one for everybody. A machine of a subscriber can have had the fix before.
    """
    found: dict[tuple[str, str], dict[str, str | None]] = {}
    for affected in document.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        parsed = parse_ecosystem(str(package.get("ecosystem", ""))) if isinstance(package, dict) else None
        if parsed is None or parsed[0] not in releases or not valid_package(package.get("name")):
            continue
        limits = _range(affected)
        if not isinstance(limits, str) and limits[0] is None and limits[1] is not None and versions.usable(versions.DEB, limits[1]):
            found.setdefault((parsed[0], package["name"]), {})[parsed[1]] = limits[1]
    return {key: pro for key, v in found.items() if v.get("standard") and (pro := v.get("pro")) and pro != v["standard"] and ESM.search(pro)}


def published(document: dict[str, Any], releases: tuple[str, ...]) -> dict[tuple[str, str], set[str]]:
    """(release, package) -> the versions that a record lists. Each entry lists every published version that has the flaw, so that all records together have nearly all versions of a release."""
    out: dict[tuple[str, str], set[str]] = {}
    for affected in document.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict):
            continue
        parsed = parse_ecosystem(str(package.get("ecosystem", "")))
        listed = affected.get("versions")
        if parsed is not None and parsed[0] in releases and valid_package(package.get("name")) and isinstance(listed, list):
            out.setdefault((parsed[0], package["name"]), set()).update(v for v in listed if isinstance(v, str))
    return out


_PRIORITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "info"}


def summary(document: dict[str, Any]) -> dict[str, Any]:
    """{title, severity, cvss_v3, vector, references} of a record, as far as it has them."""
    out: dict[str, Any] = {"title": str(document.get("details") or "")[:1000], "references": references(document)}
    for item in document.get("severity") or []:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "CVSS_V3" and "vector" not in out:
            score = cvss.base_score(str(item.get("score", "")))
            if score is not None:
                out.update(cvss_v3=score, vector=item["score"])
        elif item.get("type") == "Ubuntu" and item.get("score") in _PRIORITY:
            out["severity"] = _PRIORITY[item["score"]]
    return out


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
