"""Red Hat Security Data API, one CVE document (access.redhat.com/hydra/rest/securitydata/cve/<id>.json).

affected_release lists the fixed build per product. package_state lists the
products with no fix: not affected, will not fix, and so on. Package names in
this feed are source package names; binary packages carry the same version.
"""

from __future__ import annotations

import re
from typing import Any

from ..rpmversion import highest
from . import make_row, skip, valid_package, valid_version

SOURCE_NAME = "redhat-security-data"
LICENCE = "CC-BY-4.0, attribution to Red Hat required (access.redhat.com/security/data)"

_PRODUCT_RE = re.compile(r"^Red Hat Enterprise Linux ([0-9]+)(?:\.([0-9]+))?(?: (.+))?$")
# name-epoch:version-release. The name may contain hyphens; version and release may not.
_NEVRA_RE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9+._-]*)-(?P<evr>[0-9]+:[^-:/\s]+-[^-:/\s]+)$")

_UNFIXED_STATES = {"affected", "fix deferred", "will not fix", "out of support scope"}


def parse_package(value: str) -> tuple[str, str] | None:
    """Split "openssh-0:8.7p1-38.el9_4.1" into ("openssh", "0:8.7p1-38.el9_4.1").

    Returns None for module streams ("nginx:1.20-...") and container images
    ("openshift/ose-...:..."), which are not RPM package versions.
    """
    match = _NEVRA_RE.match(value.strip())
    if match is None:
        return None
    return match.group("name"), match.group("evr")


def _release_of(product_name: str) -> tuple[str, bool] | None:
    """(release, is_mainline) for a RHEL product name, None for any other product.

    "Red Hat Enterprise Linux 9" is mainline release "9". A minor stream such
    as "Red Hat Enterprise Linux 9.2 Extended Update Support" is release
    "9.2". A major release under a support add-on, such as "Red Hat Enterprise
    Linux 7 Extended Lifecycle Support", is release "7" and not mainline.
    """
    match = _PRODUCT_RE.match(product_name.strip())
    if match is None:
        return None
    major, minor, suffix = match.groups()
    if minor is not None:
        return f"{major}.{minor}", False
    return major, suffix is None


def rows_from(cve_id: str, document: dict[str, Any], source_url: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    # (release, package) -> {fixed version: is_mainline}
    fixes: dict[tuple[str, str], dict[str, bool]] = {}
    for entry in document.get("affected_release") or []:
        if not isinstance(entry, dict):
            continue
        product = str(entry.get("product_name", ""))
        target = _release_of(product)
        if target is None:
            continue
        release, mainline = target
        raw = str(entry.get("package", ""))
        parsed = parse_package(raw)
        if parsed is None:
            # The plain row for the same release and package stays. The scanner
            # does not compare a module build with it (SPEC section 5).
            skipped.append(skip(SOURCE_NAME, f"{product}: {raw}", "module stream or container image, not an RPM version"))
            continue
        name, evr = parsed
        if not valid_package(name) or not valid_version(evr):
            skipped.append(skip(SOURCE_NAME, f"{product}: {raw}", "name or version does not fit the row schema"))
            continue
        versions = fixes.setdefault((release, name), {})
        versions[evr] = versions.get(evr, False) or mainline

    def common(release: str, package: str) -> dict[str, Any]:
        return dict(
            ecosystem="rpm",
            distro="rhel",
            release=release,
            package=package,
            package_kind="source",
            introduced=None,
            source_name=SOURCE_NAME,
            source_url=source_url,
            licence=LICENCE,
        )

    decided: set[tuple[str, str]] = set()
    for (release, package), versions in fixes.items():
        mainline_versions = [v for v, is_main in versions.items() if is_main]
        candidates = mainline_versions or list(versions)
        # Two fixed builds for one release and package, for example one per
        # minor release. The higher one never calls an unfixed host fixed. It
        # does report a host that stays on the older minor release and has
        # the lower build, so the choice is written down for the reviewer.
        fixed = highest(sorted(candidates))
        if len(candidates) > 1:
            others = ", ".join(sorted(c for c in candidates if c != fixed))
            skipped.append(
                skip(SOURCE_NAME, f"rhel {release}: {package}", f"the row holds the highest fixed version {fixed}; {others} is a fix as well")
            )
        rows.append(make_row(fixed=fixed, status="fixed", **common(release, package)))
        decided.add((release, package))

    for entry in document.get("package_state") or []:
        if not isinstance(entry, dict):
            continue
        product = str(entry.get("product_name", ""))
        target = _release_of(product)
        if target is None:
            continue
        release, _mainline = target
        package = str(entry.get("package_name", ""))
        state = str(entry.get("fix_state", "")).strip().lower()
        item = f"{product}: {package}"
        if "/" in package or ":" in package or not valid_package(package):
            skipped.append(skip(SOURCE_NAME, item, "module stream or container image, not an RPM package"))
            continue
        if (release, package) in decided:
            continue
        if state == "not affected":
            rows.append(make_row(fixed=None, status="not_affected", **common(release, package)))
        elif state in _UNFIXED_STATES:
            rows.append(make_row(fixed=None, status="unfixed", **common(release, package)))
        else:
            skipped.append(skip(SOURCE_NAME, item, f"fix state {entry.get('fix_state')!r} gives no decision"))
            continue
        decided.add((release, package))
    return rows, skipped


def references(document: dict[str, Any]) -> list[str]:
    """Reference URLs. The API returns them as newline-separated strings."""
    out: list[str] = []
    for block in document.get("references") or []:
        if isinstance(block, str):
            out.extend(line.strip() for line in block.splitlines() if line.strip())
    return out


def cvss(document: dict[str, Any]) -> dict[str, Any] | None:
    block = document.get("cvss3")
    if not isinstance(block, dict):
        return None
    try:
        score = float(block.get("cvss3_base_score"))
    except (TypeError, ValueError):
        return None
    vector = block.get("cvss3_scoring_vector")
    if not isinstance(vector, str):
        return None
    return {"version": "3", "score": score, "vector": vector, "severity": "", "source": "redhat"}


def text_for_model(document: dict[str, Any]) -> str:
    """Statement, mitigation and details of the document as labelled plain text."""
    parts: list[str] = []
    statement = document.get("statement")
    if isinstance(statement, str) and statement.strip():
        parts.append("Statement: " + statement.strip())
    mitigation = document.get("mitigation")
    if isinstance(mitigation, dict):
        mitigation = mitigation.get("value")
    if isinstance(mitigation, str) and mitigation.strip():
        parts.append("Mitigation: " + mitigation.strip())
    seen: set[str] = set()
    for detail in document.get("details") or []:
        if isinstance(detail, str) and detail.strip() and detail.strip() not in seen:
            seen.add(detail.strip())
            parts.append("Details: " + detail.strip())
    return "\n\n".join(parts)
