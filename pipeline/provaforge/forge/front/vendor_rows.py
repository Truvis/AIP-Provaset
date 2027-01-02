"""Rows for the packages of a maker: docker-ce, mongodb-org-server, grafana-enterprise.

The feeds of the distributions know their own packages only. A check made from
them alone is silent about a machine that has the maker's package, and nobody
sees that. The CVE record has the affected versions of the project in a form
that code can read, and the maker's packages carry these numbers.

    8.0 with lessThan 8.0.17             introduced 8.0, fixed 8.0.17
    4.2 without an end, then 4.4 to X    introduced 4.2, fixed X. No version between them has a fix
    ">= 20.0.0, <= 20.10.27"             fixed 20.10.28: the next number after the last affected one

The bounds are versions of the project without a revision, so they hold for
every build of it (docs/SPEC.md section 5.2). No claim and no model is involved.
"""

from __future__ import annotations

import functools
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ... import config, versions
from ...feeds import cve as cve_feed
from .. import upstream

Span = tuple[str | None, str | None]  # first affected version of the project, first one that is not
MARK = re.compile(r"-vendor(-[0-9]+)?$")
MAX_ROWS = 400  # a check holds 512 rows
_WORD = re.compile(r"(>=|<=|<|>|=)?\s*v?([0-9][0-9A-Za-z.]*)")


@lru_cache(maxsize=1)
def table() -> dict[str, Any]:
    return yaml.safe_load((Path(__file__).resolve().parent / "vendors.yaml").read_text(encoding="utf-8"))


def is_vendor(row: dict[str, Any]) -> bool:
    """Whether a row was made here."""
    return bool(MARK.search(row.get("id") or ""))


def _next(version: str) -> str:
    """The number after the last affected one: 20.10.28 for 20.10.27."""
    head, dot, last = version.rpartition(".")
    return f"{head}{dot}{int(last) + 1}"


def _less(a: str, b: str) -> bool:
    return versions.compare(versions.DEB, a, b) < 0


def _of_entry(version: dict[str, Any]) -> tuple[Span, bool] | str:
    """(span, whether its end is known) of one entry of a CVE record, or why it cannot be read."""
    start = str(version.get("version") or "").strip()
    if start.lower() in ("", "*", "n/a", "unspecified", "unknown"):
        start = "0"
    end = next((str(version[k]).strip() for k in ("lessThan", "lessThanOrEqual") if version.get(k)), None)
    if version.get("changes"):
        return "the range lists changes inside it"
    if end and end != "*":
        first = _WORD.search(start)
        low = first.group(2) if first else None
        if not upstream.is_project_version(end) or not low or not re.search(r"[0-9]$", end):
            return f"{start} to {end} are no plain versions"
        return ((None if low == "0" else low, end if version.get("lessThan") else _next(end)), True)
    parts = [(sign, number) for sign, number in _WORD.findall(start) if upstream.is_project_version(number)]
    if not parts or not all(re.fullmatch(r"[0-9.]*[0-9]", n) for _, n in parts):
        return f"{start!r} is no plain version"
    low = next((n for sign, n in parts if sign in (">=", ">")), None)
    high = next((n if sign == "<" else _next(n) for sign, n in parts if sign in ("<", "<=")), None)
    if high:
        return ((low, high), True)
    alone = parts[0][1]
    if low is None and alone.count(".") >= 2:
        return ((alone, _next(alone)), True)  # one version, such as "= 27.1.0"
    return ((low or alone, None), False)  # a branch, or everything from here on


def spans(affected: list[dict[str, Any]], names: list[str]) -> tuple[list[Span], list[str]]:
    """The affected versions of the project, joined where nothing repaired lies between them, and what could not be read."""
    found: list[tuple[Span, bool]] = []
    notes = []
    for entry in affected:
        said = {str(entry.get(key) or "").strip().lower() for key in ("product", "packageName")}
        if not said & set(names):
            continue
        if entry.get("defaultStatus") == "affected":
            notes.append("The CVE record lists the versions that are not affected, which code does not turn round.")
            continue
        for version in entry.get("versions") or []:
            if isinstance(version, dict) and version.get("status") == "affected":
                got = _of_entry(version)
                if isinstance(got, str):
                    notes.append(f"The CVE record has a range that code cannot read: {got}.")
                else:
                    found.append(got)
    found.sort(key=functools.cmp_to_key(lambda x, y: versions.compare(versions.DEB, x[0][0] or "0", y[0][0] or "0")))
    out: list[Span] = []
    waiting: str | None = None
    open_end = False
    for (low, high), _ in found:
        if high is None:
            waiting, open_end = (low if not open_end else waiting), True
            continue
        if open_end:
            low, open_end = waiting, False  # no version of the branches before it has a fix
        if out and out[-1][1] is not None and (low is None or not _less(out[-1][1], low)):
            last = out.pop()
            low, high = last[0], high if _less(last[1], high) else last[1]  # type: ignore[arg-type]
        out.append((low, high))
    if open_end:
        out.append((waiting, None))
    return out, list(dict.fromkeys(notes))


def rows_for(record: Any, cve: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Rows for every package of a maker whose program the CVE record names, and what a person should know."""
    rows: list[dict[str, Any]] = []
    notes: list[str] = []
    for vendor in table()["vendors"]:
        found, unread = spans(record.affected, vendor["products"])
        notes += unread
        if not found:
            continue
        for package in vendor["packages"]:
            for distro, releases in table()["releases"].items():
                if (distro == "rhel") != (package["ecosystem"] == "rpm"):
                    continue
                for release in releases:
                    for number, (low, high) in enumerate(found, start=1):
                        epoch = f"{package['epoch']}:" if package["epoch"] else ""
                        rows.append({
                            "id": f"{distro}-{release}-{package['package']}"[:52] + "-vendor" + (f"-{number}" if number > 1 else ""), "ecosystem": package["ecosystem"], "distro": distro, "release": release,
                            "package": package["package"], "package_kind": "binary", "introduced": f"{epoch}{low}" if low else None, "fixed": f"{epoch}{high}" if high else None,
                            "status": "fixed" if high else "unfixed",
                            "source": {"name": cve_feed.SOURCE_NAME, "url": config.CVE_ORG_URL.format(id=cve), "licence": cve_feed.LICENCE}})
        notes.append(f"The packages of the maker ({', '.join(dict.fromkeys(p['package'] for p in vendor['packages']))}) got rows from the versions of the CVE record: "
                     + ", ".join(f"{low or 'the first version'} to {high or 'no end'}" for low, high in found) + ".")
    if len(rows) > MAX_ROWS:
        return [], [*notes, f"The CVE record gives {len(rows)} rows for the packages of the maker, more than a check can hold. None was added."]
    return rows, notes


def add(rows: list[dict[str, Any]], more: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows of a flaw with those of the maker behind them. A package that a feed names on a release keeps its row there."""
    plain = [r for r in rows if not is_vendor(r)]
    named = {(r["distro"], r["release"].split(".")[0] if r["ecosystem"] == "rpm" else r["release"], b) for r in plain if r["distro"] for b in [r["package"], *(r.get("binaries") or [])]}
    return plain + [r for r in more if (r["distro"], r["release"], r["package"]) not in named]
