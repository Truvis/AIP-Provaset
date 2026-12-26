"""The rows file about programs, and a summary of what could not be read."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .. import register
from ..bundles import files
from ..bundles.model import FeedError
from ..cvelist.record import Read, records
from ..cvelist.write import FEED, FORMAT, LICENCE, URL, check_directory
from ..util import write_json
from . import reader

DISTRO = "programs"
SCHEME = "early2"
SUMMARY = "programs.json"


def write(archive: Path, directory: Path, feed_time: str, *, table: Path = reader.TABLE, least: int = 400_000) -> dict[str, Any]:
    """Read the CVE List once and write rows/programs-all.jsonl.gz with a line for each program that has a flaw."""
    directory = check_directory(directory)
    programs = reader.load(table)
    seen, found = Read(), reader.Reader(programs)
    for record in records(Path(archive), seen):
        found.take(record)
    if seen.files < least:
        raise FeedError(f"only {seen.files} records, at least {least} are expected: the archive is cut off or has another structure")
    lines = [reader.line(p, found.said[p.id]) for p in sorted(programs, key=lambda p: p.id) if found.said[p.id]]
    lines = [{k: v for k, v in line.items() if k != "scheme" or v != SCHEME} for line in lines]
    more = []
    for feed in sorted({s for p in programs for s in p.sources}):
        source = register.load().of_feed(feed)
        more.append({"feed": feed, "feed_time": feed_time, "url": source.data["address"], "licence": source.licence, "attribution": source.attribution()})
    header = {
        "kind": "rows", "schema_version": FORMAT, "distro": DISTRO, "release": "all", "ecosystem": "program", "package_kind": "binary",
        "scheme": SCHEME, "feed": FEED, "feed_time": feed_time, "url": URL, "licence": LICENCE, **({"more": more} if more else {}),
    }  # fmt: skip
    files.write(directory, f"rows/{DISTRO}-all.jsonl.gz", b"\n".join([files.dump(header), *map(files.dump, lines)]) + b"\n", len(lines), header)
    summary = {
        p.id: {
            "flaws": len(found.said[p.id]), "typed": len(p.typed), "undetermined": sum(s.empty for s in found.said[p.id].values()), "not_read": found.notes[p.id].as_list(),
        }
        for p in programs
    }  # fmt: skip
    write_json(directory / SUMMARY, {"feed": FEED, "feed_time": feed_time, "programs": summary})
    return summary
