"""The rows file about programs, and a summary of what could not be read."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .. import register
from ..bundles import files, makers
from ..bundles.model import FeedError
from ..cvelist.record import Read, from_document, records
from ..cvelist.write import FEED, FORMAT, LICENCE, URL, check_directory
from ..util import write_json
from . import reader

DISTRO = "programs"
SCHEME = "early2"
SUMMARY = "programs.json"


def write(archive: Path, directory: Path, feed_time: str, *, table: Path = reader.TABLE, libraries: Path = reader.LIBRARIES, least: int = 400_000) -> dict[str, Any]:
    """Read the CVE List once and write rows/programs-all.jsonl.gz and, for libraries, rows/maven-all.jsonl.gz and so on,
    with a line for each program or library that has a flaw."""
    directory = check_directory(directory)
    programs = [*reader.load(table), *reader.load(libraries)]
    seen, found = Read(), reader.Reader(programs)
    for record in records(Path(archive), seen):
        found.take(record)
    if seen.files < least:
        raise FeedError(f"only {seen.files} records, at least {least} are expected: the archive is cut off or has another structure")
    for kind in ("", *reader.KINDS):
        some = [p for p in programs if p.kind == kind and found.said[p.id]]
        if some:
            _file(directory, kind, some, found, feed_time)
    summary = {
        p.id: {
            "flaws": len(found.said[p.id]), "typed": len(p.typed), "undetermined": sum(s.empty for s in found.said[p.id].values()), "not_read": found.notes[p.id].as_list(),
        }
        for p in programs
    }  # fmt: skip
    write_json(directory / SUMMARY, {"feed": FEED, "feed_time": feed_time, "programs": summary})
    return summary


def of_flaws(documents: list[Any], directory: Path, feed_time: str) -> list[str]:
    """The same files from the records of a few flaws, and the programs that have one of them. A proof of a real test needs the lines that a
    release has about its flaws (lab/realtests/prove.py --rows), and no more: the whole list has over 400,000 records."""
    directory = check_directory(directory)
    programs = [*reader.load(), *reader.load(reader.LIBRARIES)]
    found, ids, out = reader.Reader(programs), set(), []
    for record in filter(None, map(from_document, documents)):
        ids.add(record.id)
        found.take(record)
    for kind in ("", *reader.KINDS):
        if some := [p for p in programs if p.kind == kind and ids & found.said[p.id].keys()]:
            _file(directory, kind, some, found, feed_time)
            out += [f"{p.name}, {directory / 'rows' / (kind or DISTRO)}-all.jsonl.gz" for p in some]
    return out


def _file(directory: Path, kind: str, programs: list[reader.Program], found: reader.Reader, feed_time: str) -> None:
    lines = [reader.line(p, found.said[p.id]) for p in sorted(programs, key=lambda p: p.id)]
    lines = [{k: v for k, v in line.items() if k != "scheme" or v != SCHEME} for line in lines]
    more = []
    for feed in sorted({s for p in programs for s in p.sources}):
        source = register.load().of_feed(feed)
        more.append({"feed": feed, "feed_time": feed_time, "url": source.data["address"], "licence": source.licence, "attribution": source.attribution()})
    distro = kind or DISTRO
    header = {
        "kind": "rows", "schema_version": FORMAT, "distro": distro, "release": "all", "ecosystem": "lib" if kind else "program", "package_kind": "binary",
        "scheme": SCHEME, "feed": FEED, "feed_time": feed_time, "url": URL, "licence": LICENCE, **({"more": more} if more else {}),
    }  # fmt: skip
    path, raw = f"rows/{distro}-all.jsonl.gz", b"\n".join([files.dump(header), *map(files.dump, lines)]) + b"\n"
    makers.check(path, raw)
    files.write(directory, path, raw, len(lines), header)
