"""python -m provaforge.cvelist: rows from one archive of the CVE List, for work and research.

    python -m provaforge.cvelist rows cvelist.tar.gz /tmp/work/new --feed-time 2026-12-25T00:00:00Z
    python -m provaforge.cvelist gate /tmp/work/old /tmp/work/new

The archive is one download: https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main
"rows" refuses a content directory and a directory with an index. "gate" says
why new files must not replace older ones without a person, and ends with 1.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..bundles.model import MAX_UNUSABLE_SHARE, FeedError
from ..util import PipelineError, parse_rfc3339, rfc3339
from . import devices, windows, write
from .record import Read, records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.cvelist", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    rows = commands.add_parser("rows", help="write rows files and a summary")
    rows.add_argument("archive", type=Path)
    rows.add_argument("directory", type=Path)
    rows.add_argument("--feed-time", required=True, help="when the list was fetched, for example 2026-12-25T00:00:00Z")
    rows.add_argument("--reviewed", type=Path, help="JSON list of rare bounds that a person has looked at")
    rows.add_argument("--least", type=int, default=400_000, help="fewer records mean that the archive is cut off (default: %(default)s)")
    gate = commands.add_parser("gate", help="compare two directories")
    gate.add_argument("before", type=Path)
    gate.add_argument("after", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "gate":
            reasons = write.gate(args.before, args.after)
            print("\n".join(reasons) or "nothing stops the new files")
            return 1 if reasons else 0
        return _rows(args)
    except (PipelineError, FeedError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _rows(args: argparse.Namespace) -> int:
    write.check_directory(args.directory)
    feed_time = rfc3339(parse_rfc3339(args.feed_time))
    seen, win, dev = Read(), windows.Reader(write.read_reviewed(args.reviewed)), devices.Reader()
    for record in records(args.archive, seen):
        win.take(record)
        dev.take(record)
    if seen.files < args.least:
        raise FeedError(f"only {seen.files} records, at least {args.least} are expected: the archive is cut off or has another structure")
    if len(seen.unusable) > seen.files * MAX_UNUSABLE_SHARE:
        raise FeedError(f"{len(seen.unusable)} of {seen.files} records do not have the known form")
    summary = write.write_devices(args.directory, dev, feed_time, write.write_windows(args.directory, win.result(), feed_time))
    print(f"{seen.files} records, {seen.rejected} rejected or withdrawn, {len(seen.unusable)} not usable")
    for name, item in {**summary["releases"], **summary["systems"]}.items():
        print(f"{name}: {item['statements']} statements, {item['unreadable']} not readable" + (f", {len(item['rare'])} rare bounds" if "rare" in item else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
