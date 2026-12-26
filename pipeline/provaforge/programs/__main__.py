"""python -m provaforge.programs: rows about programs that no distribution packages."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..bundles.model import FeedError
from ..util import PipelineError, parse_rfc3339, rfc3339
from . import __doc__ as about
from . import write


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.programs", description=about, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    rows = commands.add_parser("rows", help="write rows/programs-all.jsonl.gz and a summary")
    rows.add_argument("archive", type=Path, help="the archive of the CVE List, as for python -m provaforge.cvelist rows")
    rows.add_argument("directory", type=Path)
    rows.add_argument("--feed-time", required=True, help="when the list was fetched, for example 2026-12-25T00:00:00Z")
    rows.add_argument("--least", type=int, default=400_000, help="fewer records mean that the archive is cut off (default: %(default)s)")
    args = parser.parse_args(argv)
    try:
        summary = write.write(args.archive, args.directory, rfc3339(parse_rfc3339(args.feed_time)), least=args.least)
    except (PipelineError, FeedError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for name, item in summary.items():
        print(f"{name}: {item['flaws']} flaws, {item['typed']} typed, {item['undetermined']} without a usable version")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
