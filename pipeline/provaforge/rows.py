"""Stage 3, rows: deterministic applicability rows from the structured feeds.

No model is involved. Every row carries the feed it came from, a URL and a
licence note. What a feed said that could not become a row is written to the
"skipped" list of rows.json with the reason.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import config, schemas
from .feeds import alpine, debian, osv, redhat, redhat_vex, skip
from .feeds import cve as cve_feed
from .research import (
    KIND_ALPINE,
    KIND_CVE,
    KIND_DEBIAN,
    KIND_ELTS,
    KIND_OSV,
    KIND_REDHAT,
    KIND_REDHAT_VEX,
    VEX_MAJORS,
    Evidence,
    load_evidence,
)
from .scope import Scope
from .util import write_json
from .workdir import WorkDir

ROW_REF = schemas.DETECTION_REF + "#/$defs/row"
_DISTRO_ORDER = {"debian": 0, "ubuntu": 1, "rhel": 2, "alpine": 3}
_ID_BAD = re.compile(r"[^a-z0-9._+-]+")


def _release_parts(release: str) -> list[int]:
    return [int(part) if part.isdigit() else 0 for part in release.split(".")]


def _sort_key(row: dict[str, Any]) -> tuple:
    """Distribution rows first, a minor release before its major release, product rows last.

    Among rows for one package the scanner lets the first match decide, and
    "9" also matches a host on 9.2, so the more specific row has to come
    first. Rows for different packages do not hide each other.
    """
    if row["ecosystem"] == "product":
        return (9, 0, 0, _release_parts(row["introduced"] or "0"), row["package"])
    parts = _release_parts(row["release"])
    order = _DISTRO_ORDER.get(row["distro"], 8)
    specific_first = -len(parts) if row["distro"] == "rhel" else 0
    return (order, parts[0], specific_first, parts, row["package"], row.get("module") or "")


def _slug(text: str) -> str:
    return _ID_BAD.sub("-", text.lower()).strip("-")


def assign_ids(rows: list[dict[str, Any]]) -> None:
    """Give each row an id that is unique in the detection and says what the row is for."""
    bases = []
    for row in rows:
        if row["ecosystem"] == "product":
            bases.append(f"{_slug(row['package'])}-upstream")
        else:
            bases.append(f"{_slug(row['distro'])}-{_slug(row['release'])}")
    used: set[str] = set()
    for row, base in zip(rows, bases):
        candidate = base if bases.count(base) == 1 else f"{base}-{_slug(row['package'])}"
        if row.get("module"):
            candidate += "-" + _slug(row["module"].partition(":")[2])
        candidate = candidate[:60] or "row"
        final, counter = candidate, 2
        while final in used:
            final = f"{candidate}-{counter}"
            counter += 1
        used.add(final)
        row["id"] = final


def _in_scope(rows: list[dict[str, Any]], scope: Scope) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Keep the rows of packages in scope when the CVE affects one of them.

    One CVE can list dozens of packages. The condition that is drafted later
    is about the software in scope, and it says nothing about the others: a
    detection for nginx with a row for haproxy would judge haproxy by the
    nginx configuration. Without any package in scope, which happens for an id
    given by hand, every row stays.
    """
    if not any(row["ecosystem"] != "product" and scope.has_package(row["package"]) for row in rows):
        return rows, []
    kept: list[dict[str, Any]] = []
    left_out: dict[tuple[str, str], int] = {}
    for row in rows:
        if row["ecosystem"] == "product" or scope.has_package(row["package"]):
            kept.append(row)
        else:
            key = (row["source"]["name"], row["package"])
            left_out[key] = left_out.get(key, 0) + 1
    skipped = [
        skip(source, package, f"the CVE affects this package too and it is not in scope: {count} rows left out")
        for (source, package), count in sorted(left_out.items())
    ]
    return kept, skipped


def build_rows(evidence: Evidence, scope: Scope) -> dict[str, Any]:
    """Rows, skipped feed items and hints for one evidence bundle. A pure function of the bundle."""
    cve_id = evidence.cve
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    binaries: dict[str, list[str]] = {}

    for item in evidence.items(KIND_DEBIAN):
        new, skips = debian.rows_from(cve_id, evidence.data(item) or {})
        rows += new
        skipped += skips

    named = {(row["release"], row["package"]) for row in rows}
    for item in evidence.items(KIND_ELTS):
        new, skips = debian.rows_of_older(cve_id, evidence.data(item) or {})
        rows += [row for row in new if (row["release"], row["package"]) not in named]  # where Debian itself still speaks, it counts
        skipped += skips
    for item in evidence.items(KIND_ELTS, status="failed"):
        skipped.append(skip(debian.OLDER_NAME, item["url"], f"could not be read, so Debian 9, 10 and 11 have no rows: {item.get('error', '')}"))

    for item in evidence.items(KIND_OSV):
        new, skips, hints = osv.rows_from(cve_id, evidence.data(item) or {}, item["url"], scope.ubuntu_releases)
        rows += new
        skipped += skips
        for package, names in hints.items():
            binaries.setdefault(package, [])
            binaries[package] = sorted(set(binaries[package]) | set(names))

    vex = evidence.items(KIND_REDHAT_VEX)
    for item in vex:
        new, skips = redhat_vex.rows_from(cve_id, evidence.data(item) or {}, item["url"], VEX_MAJORS)
        rows += new
        skipped += skips
    for item in evidence.items(KIND_REDHAT):
        new, skips = redhat.rows_from(cve_id, evidence.data(item) or {}, item["url"])
        if vex:
            # The VEX document decides about the current major releases, with
            # module streams. The API still knows the older ones.
            new = [row for row in new if row["release"].split(".")[0] not in VEX_MAJORS]
            skips = [s for s in skips if "module stream" not in s["reason"]]
        rows += new
        skipped += skips
    for item in evidence.items(KIND_REDHAT_VEX, status="failed"):
        skipped.append(skip(redhat_vex.SOURCE_NAME, item["url"], f"could not be read, so the rows come from the API and have no module streams: {item.get('error', '')}"))

    alpine_files = [{"url": item["url"], "document": evidence.data(item) or {}} for item in evidence.items(KIND_ALPINE)]
    new, skips = alpine.rows_from(cve_id, alpine_files)
    rows += new
    skipped += skips

    for item in evidence.items(KIND_CVE):
        record = cve_feed.parse_cve_record(evidence.data(item) or {})
        new, skips = cve_feed.product_rows(record, scope.product_matches(), config.CVE_ORG_URL.format(id=cve_id))
        rows += new
        skipped += skips

    rows, out_of_scope = _in_scope(rows, scope)
    skipped += out_of_scope
    rows.sort(key=_sort_key)
    assign_ids(rows)

    valid: list[dict[str, Any]] = []
    for row in rows:
        errors = schemas.schema_errors(ROW_REF, row)
        if errors:
            skipped.append(
                {"source": row["source"]["name"], "item": row["id"], "reason": "row fails the schema: " + "; ".join(errors[:3])}
            )
        else:
            valid.append(row)

    return {"cve": cve_id, "rows": valid, "skipped": skipped, "hints": {"binaries": binaries}}


def rows(work: Path, cve_id: str, *, scope: Scope) -> dict[str, Any]:
    """Write <work>/<id>/rows.json and return its content."""
    evidence = load_evidence(work, cve_id)
    result = build_rows(evidence, scope)
    write_json(WorkDir(Path(work)).cve(cve_id).rows, result)
    return result
