"""Debian security tracker data (https://security-tracker.debian.org/tracker/data/json).

The dump is one JSON object: source package -> CVE id -> entry. An entry
lists, per release codename, a status and a fixed version for the source
package. The dump only carries releases the security team still tracks.
"""

from __future__ import annotations

from typing import Any

from ..config import DEBIAN_TRACKER_CVE_URL
from . import make_row, skip, valid_package, valid_version

SOURCE_NAME = "debian-security-tracker"
# The tracker publishes no licence statement for its data.
LICENCE = "unstated"

# Codename -> os-release VERSION_ID. Unstable ("sid") has no VERSION_ID and gets no row.
CODENAMES = {
    "buster": "10",
    "bullseye": "11",
    "bookworm": "12",
    "trixie": "13",
    "forky": "14",
    "duke": "15",
}


def extract_cve(tracker: dict[str, Any], cve_id: str) -> dict[str, Any]:
    """Return {source package: entry} for one CVE. This is also the trimmed form kept as evidence."""
    out: dict[str, Any] = {}
    for package in sorted(tracker):
        entries = tracker[package]
        if isinstance(entries, dict) and cve_id in entries:
            out[package] = entries[cve_id]
    return out


def trim(tracker: dict[str, Any], cve_ids: list[str]) -> dict[str, Any]:
    """A tracker dump reduced to the given CVEs, in the dump's own shape."""
    out: dict[str, Any] = {}
    for package in sorted(tracker):
        entries = tracker[package]
        if not isinstance(entries, dict):
            continue
        kept = {cve: entries[cve] for cve in cve_ids if cve in entries}
        if kept:
            out[package] = kept
    return out


def rows_from(cve_id: str, entries: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rows for one CVE from extract_cve() output."""
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    url = DEBIAN_TRACKER_CVE_URL.format(id=cve_id)
    for package in sorted(entries):
        entry = entries[package]
        if not valid_package(package):
            skipped.append(skip(SOURCE_NAME, package, "package name does not fit the row schema"))
            continue
        releases = entry.get("releases") if isinstance(entry, dict) else None
        if not isinstance(releases, dict):
            continue
        for codename in sorted(releases, key=lambda c: (int(CODENAMES.get(c, "999")), c)):
            release = releases[codename]
            item = f"{package}/{codename}"
            if codename == "sid":
                continue
            if codename not in CODENAMES:
                skipped.append(skip(SOURCE_NAME, item, "unknown release codename"))
                continue
            status = release.get("status")
            fixed = release.get("fixed_version")
            common = dict(
                ecosystem="deb",
                distro="debian",
                release=CODENAMES[codename],
                package=package,
                package_kind="source",
                introduced=None,
                source_name=SOURCE_NAME,
                source_url=url,
                licence=LICENCE,
            )
            if status == "resolved":
                if fixed == "0":
                    # The tracker writes 0 when the release never had the vulnerable code.
                    rows.append(make_row(fixed=None, status="not_affected", **common))
                elif valid_version(fixed):
                    rows.append(make_row(fixed=fixed, status="fixed", **common))
                else:
                    skipped.append(skip(SOURCE_NAME, item, f"resolved without a usable fixed version ({fixed!r})"))
            elif status == "open":
                rows.append(make_row(fixed=None, status="unfixed", **common))
            else:
                skipped.append(skip(SOURCE_NAME, item, f"status {status!r} gives no decision"))
    return rows, skipped
