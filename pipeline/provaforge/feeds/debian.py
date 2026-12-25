"""Debian security tracker data (https://security-tracker.debian.org/tracker/data/json).

The dump is one JSON object: source package -> CVE id -> entry. An entry
lists, per release codename, a status and a fixed version for the source
package. The dump only carries releases the security team still tracks.

"urgency" matters for one value. Debian writes "unimportant" when the flaw
does not reach the binary packages it ships, for example because the code is
not built, or when it is no issue in practice
(https://security-team.debian.org/security_tracker.html). Such an entry stays
"open" for ever and must never become a finding.
"""

from __future__ import annotations

from typing import Any

from .. import versions
from ..config import DEBIAN_TRACKER_CVE_URL
from . import make_row, skip, valid_package

SOURCE_NAME = "debian-security-tracker"
# The tracker publishes no licence statement for its data.
LICENCE = "unstated"

UNIMPORTANT = "unimportant"

# Codename -> os-release VERSION_ID. Unstable ("sid") has no VERSION_ID and gets no row.
CODENAMES = {
    "buster": "10",
    "bullseye": "11",
    "bookworm": "12",
    "trixie": "13",
    "forky": "14",
    "duke": "15",
}


def decide(release: Any) -> tuple[str, str | None] | str:
    """(status, fixed version) for one release of one entry, or the reason why it gives no decision.

    status is one of the row schema: fixed, unfixed or not_affected.
    """
    if not isinstance(release, dict):
        return "the entry for the release is not an object"
    status, fixed = release.get("status"), release.get("fixed_version")
    if status not in ("open", "resolved", "undetermined"):
        return f"status {status!r} is not known"
    if release.get("urgency") == UNIMPORTANT:
        return "not_affected", None
    if status == "undetermined":
        return "status 'undetermined' gives no decision"
    if status == "open":
        return "unfixed", None
    if fixed == "0":
        # The tracker writes 0 when the release never had the vulnerable code.
        return "not_affected", None
    if not isinstance(fixed, str) or not versions.usable(versions.DEB, fixed):
        return f"resolved without a usable fixed version ({fixed!r})"
    return "fixed", fixed


def published(release: Any) -> list[str]:
    """The versions that one release has in its archive and its security archive, from the entry of any CVE."""
    known = release.get("repositories") if isinstance(release, dict) else None
    return [v for v in known.values() if isinstance(v, str) and versions.usable(versions.DEB, v)] if isinstance(known, dict) else []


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
            decision = decide(release)
            if isinstance(decision, str):
                skipped.append(skip(SOURCE_NAME, item, decision))
                continue
            status, fixed = decision
            rows.append(make_row(fixed=fixed, status=status, **common))
            if release.get("urgency") == UNIMPORTANT and release.get("fixed_version") != "0":
                skipped.append(skip(SOURCE_NAME, item, "Debian calls it unimportant: the flaw does not reach the binary packages or is no issue in practice"))
    return rows, skipped
