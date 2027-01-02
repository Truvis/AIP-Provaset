"""How large each list is, for a batch that has nothing to be compared with.

A first batch, and the first one after all version data was taken out, shows no
row that went away. Half a list would look like a whole one. So
data/list_sizes.json says how many rows and packages each system had on one day,
and the gate closes when a list is more than a tenth below that. Lists grow, so
the numbers stay good for a floor. Make them again when a system is added, or when a rule
takes rows away:

    python -m provaforge.bundles.sizes dist/bundles > pipeline/provaforge/data/list_sizes.json

The rows about Windows, devices, programs and libraries come from rules that are
typed by hand, so they get fewer as well as more, and the gate leaves them a quarter.
"""

from __future__ import annotations

import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..util import parse_json, pretty_json, read_json

TABLE = Path(__file__).resolve().parents[1] / "data" / "list_sizes.json"


@lru_cache(maxsize=1)
def table() -> dict[str, dict[str, int]]:
    """Path of a file, or "meta" -> {"entries", "packages"}. A release of Red Hat counts with its minor releases."""
    return dict(parse_json(TABLE.read_bytes())["lists"])


def expected(group: str) -> int | None:
    """How many entries a list had, None when nobody has counted it."""
    known = table().get(group)
    return known["entries"] if known else None


def count(directory: Path) -> dict[str, Any]:
    """The table for the batch in a directory."""
    from . import files, makers
    from .report import group_of

    manifest = read_json(Path(directory) / "manifest.json")
    lists: dict[str, dict[str, int]] = {}
    named: set[str] = set()  # by a row about a package
    for entry in sorted(manifest["bundles"], key=lambda e: e["kind"] != "rows"):
        if entry["kind"] == "rows" and files.format_of(directory, entry) == makers.FORMAT:
            statements = makers.read(directory, entry)
            lists[entry["path"]] = {"entries": len(statements), "packages": len(statements.lines)}
            continue
        known = lists.setdefault(group_of(entry["path"]), {"entries": 0, "packages": 0})
        if entry["kind"] == "rows":
            rows = files.read_rows(directory, entry)
            known["entries"] += len(rows)
            known["packages"] = max(known["packages"], len(rows.packages))
            named.update(cve for cves in rows.packages.values() for cve in cves)
        elif entry["kind"] == "meta":
            # The titles of a batch without the other kinds are no damaged list.
            known["entries"] += len(named & files.read_meta(directory, entry).keys())
        else:
            known["entries"] += entry["records"]
    return {"note": "Rows and packages of each list on one day. pipeline/provaforge/bundles/sizes.py says how to make it again.", "counted_on": manifest.get("made_on") or max(e["feed_time"] for e in manifest["bundles"])[:10], "lists": lists}


if __name__ == "__main__":
    sys.stdout.buffer.write(pretty_json(count(Path(sys.argv[1]))))
