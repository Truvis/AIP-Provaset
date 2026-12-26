"""python -m provaforge.cvelist: rows from one archive of the CVE List, for work and research.

    python -m provaforge.cvelist rows cvelist.tar.gz /tmp/work/new --feed-time 2026-12-25T00:00:00Z
    python -m provaforge.cvelist texts cvelist.tar.gz /tmp/work/new [/tmp/work/more]...
    python -m provaforge.cvelist programs cvelist.tar.gz /tmp/work/programs --feed-time 2026-12-25T00:00:00Z
    python -m provaforge.cvelist gate /tmp/work/old /tmp/work/new
    python -m provaforge.cvelist vectors /tmp/work/new [/tmp/work/more]... --out questions.json

The archive is one download: https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main
"rows" refuses a content directory and a directory with an index: the files get into the
content through "provaforge bundle --prepared DIRECTORY", with its change report and the
approval of a person. "programs" does the same for the programs of data/windows_programs.yaml. "texts" puts the titles and severities of the flaws beside them. "gate"
compares two directories before that, and ends with 1 when a person has to look.
"vectors" writes the answers of the reference for the test of the scanner (vectors.py).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..bundles.model import MAX_UNUSABLE_SHARE, FeedError
from ..util import PipelineError, parse_rfc3339, rfc3339
from . import boxes, devices, programs, vmware, windows, write
from .record import Read, records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.cvelist", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    rows = commands.add_parser("rows", help="write rows files and a summary")
    rows.add_argument("archive", type=Path)
    rows.add_argument("directory", type=Path)
    rows.add_argument("--feed-time", required=True, help="when the list was fetched, for example 2026-12-25T00:00:00Z")
    rows.add_argument("--reviewed", type=Path, help="JSON list of rare bounds that a person has looked at")
    rows.add_argument("--shelf", type=Path, help="directory of \"python -m provaforge.advisories fetch\": what the makers say themselves is put in for network systems")
    rows.add_argument("--least", type=int, default=400_000, help="fewer records mean that the archive is cut off (default: %(default)s)")
    kept = commands.add_parser("programs", help="write one rows file about the programs on Windows that the scanner reads")
    kept.add_argument("archive", type=Path)
    kept.add_argument("directory", type=Path)
    kept.add_argument("--feed-time", required=True, help="when the list was fetched")
    kept.add_argument("--least", type=int, default=400_000, help="fewer records mean that the archive is cut off (default: %(default)s)")
    say = commands.add_parser("texts", help="write the titles and severities of the flaws that the files of directories name")
    say.add_argument("archive", type=Path)
    say.add_argument("directories", type=Path, nargs="+")
    gate = commands.add_parser("gate", help="compare two directories")
    gate.add_argument("before", type=Path)
    gate.add_argument("after", type=Path)
    asked = commands.add_parser("vectors", help="write questions about the files with the answers of the reference")
    asked.add_argument("directories", type=Path, nargs="+")
    asked.add_argument("--out", type=Path, required=True)
    asked.add_argument("--flaws", type=int, help="only so many flaws of each kind from each file, as in internal/makers/testdata (there it is 4)")
    args = parser.parse_args(argv)
    try:
        if args.command == "vectors":
            from . import vectors  # here, because it reads the products of Microsoft too

            args.out.write_text(vectors.dump(vectors.make(args.directories, args.flaws)), encoding="utf-8")
            return 0
        if args.command == "programs":
            return _programs(args)
        if args.command == "texts":
            from . import texts

            for directory, number in texts.write(args.archive, args.directories).items():
                print(f"{directory}: {number} flaws have a text")
            return 0
        if args.command == "gate":
            reasons = write.gate(args.before, args.after)
            print("\n".join(reasons) or "nothing stops the new files")
            return 1 if reasons else 0
        return _rows(args)
    except (PipelineError, FeedError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _programs(args: argparse.Namespace) -> int:
    write.check_directory(args.directory)
    seen, reader = Read(), programs.Reader()
    for record in records(args.archive, seen):
        reader.take(record)
    if seen.files < args.least:
        raise FeedError(f"only {seen.files} records, at least {args.least} are expected: the archive is cut off or has another structure")
    summary = programs.write(args.directory, reader, rfc3339(parse_rfc3339(args.feed_time)))
    for name, item in summary["programs"].items():
        print(f"{name}: {item['flaws']} flaws, {item['without_a_version']} without a version, {item['else_unknown']} only for the versions that are named")
    return 0


def _rows(args: argparse.Namespace) -> int:
    write.check_directory(args.directory)
    feed_time = rfc3339(parse_rfc3339(args.feed_time))
    from ..advisories import network  # here, because it reads the tables of this package
    from ..advisories.shelf import Shelf

    shelf = Shelf(args.shelf, offline=True) if args.shelf else None
    seen, win, dev = Read(), windows.Reader(write.read_reviewed(args.reviewed)), devices.Reader(network.builds(shelf) if shelf else None)
    for record in records(args.archive, seen):
        win.take(record)
        dev.take(record)
    if seen.files < args.least:
        raise FeedError(f"only {seen.files} records, at least {args.least} are expected: the archive is cut off or has another structure")
    if len(seen.unusable) > seen.files * MAX_UNUSABLE_SHARE:
        raise FeedError(f"{len(seen.unusable)} of {seen.files} records do not have the known form")
    boxes.merge(dev, boxes.typed())
    summary, times = write.write_windows(args.directory, win.result(), feed_time), {}
    if shelf:
        summary["makers"] = {}
        for item in network.merge(shelf, dev):
            times[item.feed] = shelf.time(network.PUBLISHER[item.feed])
            summary["makers"][item.feed] = {"documents": item.documents, "unusable": item.unusable.as_list(), "did": dict(sorted(item.did.items())), "compared": item.compared, "differ": item.differ.as_list()}
        times[vmware.FEED] = shelf.time("virten")
    boxes.merge(dev, boxes.typed(), last=True)
    summary = write.write_devices(args.directory, dev, feed_time, summary, times)
    print(f"{seen.files} records, {seen.rejected} rejected or withdrawn, {len(seen.unusable)} not usable")
    for name, item in {**summary["releases"], **summary["systems"]}.items():
        print(f"{name}: {item['statements']} statements, {item['unreadable']} not readable" + (f", {len(item['rare'])} rare bounds" if "rare" in item else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
