"""Parsers for the structured feeds the pipeline reads.

Each module turns one feed's native format into plain Python data. Row
generators return (rows, skipped): rows are in the detection schema's row
shape, and skipped lists what the feed said that could not be turned into a
row, with the reason, so nothing is dropped silently.
"""

from __future__ import annotations

import re
from typing import Any

_VERSION_RE = re.compile(r"^[A-Za-z0-9.+:~^_-]{1,128}$")
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$")

# In front of a package name: the statement is about the binary package with
# this name, because the feed does not say which source it was built from.
BINARY = "binary:"


def valid_version(value: Any) -> bool:
    """True when value fits the detection schema's version pattern."""
    return isinstance(value, str) and bool(_VERSION_RE.match(value))


def valid_package(value: Any) -> bool:
    return isinstance(value, str) and bool(_PACKAGE_RE.match(value))


def split_kind(package: str) -> tuple[str, bool]:
    """(name, is it a binary package?) of a package in a statement."""
    return package.removeprefix(BINARY), package.startswith(BINARY)


def skip(source: str, item: str, reason: str) -> dict[str, str]:
    return {"source": source, "item": item, "reason": reason}


def make_row(
    *,
    ecosystem: str,
    distro: str | None,
    release: str | None,
    package: str,
    package_kind: str | None,
    introduced: str | None,
    fixed: str | None,
    status: str,
    source_name: str,
    source_url: str,
    licence: str,
) -> dict[str, Any]:
    """One applicability row in schema key order. The id is assigned later, in rows.py."""
    return {
        "id": "",
        "ecosystem": ecosystem,
        "distro": distro,
        "release": release,
        "package": package,
        "package_kind": package_kind,
        "introduced": introduced,
        "fixed": fixed,
        "status": status,
        "source": {"name": source_name, "url": source_url, "licence": licence},
    }
