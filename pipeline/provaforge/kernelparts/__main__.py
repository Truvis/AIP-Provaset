"""python -m provaforge.kernelparts: write kernel.jsonl.gz, the parts of the kernel that flaws are in."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..bundles.model import FeedError
from ..util import PipelineError
from . import __doc__ as about
from .write import build


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.kernelparts", description=about, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", type=Path, help="where kernel.jsonl.gz goes")
    parser.add_argument("--work", type=Path, default=Path("work/kernel"), help="where downloads and extracts are, about 60 MB (default: %(default)s)")
    parser.add_argument("--offline", action="store_true", help="use what is there and open no connection")
    parser.add_argument("--only", nargs="+", metavar="TREE", help="only these trees, for a trial")
    args = parser.parse_args(argv)
    try:
        summary = build(args.work, args.directory, offline=args.offline, only=args.only)
    except (PipelineError, FeedError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
