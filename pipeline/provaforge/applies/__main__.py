"""python -m provaforge.applies: check, pack and carry on the files about what flaws take."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from ..bundles import files
from ..bundles.model import FeedError
from ..util import PipelineError, parse_json
from . import __doc__ as about
from . import carry, write


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m provaforge.applies", description=about, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check", help="hold files against the rules of the scanner, and say what a person should look at")
    p.add_argument("files", nargs="+", type=Path)
    p = sub.add_parser("write", help="pack files into a directory that provaforge bundle takes with --prepared")
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--time", help="the time of the data, like 2026-12-26T21:00:00Z (default: the one in the file)")
    p.add_argument("files", nargs="*", type=Path, help="(default: every file in data/applies)")
    p = sub.add_parser("carry", help="let flaws keep what was read about them in a new version, where their files are the same")
    p.add_argument("file", type=Path)
    p.add_argument("--package", required=True)
    p.add_argument("--from", required=True, dest="before", metavar="VERSION")
    p.add_argument("--to", required=True, dest="version", metavar="VERSION")
    p.add_argument("--old", required=True, type=Path, help="the unpacked source of the version that was read")
    p.add_argument("--new", required=True, type=Path, help="the unpacked source of the new version")
    p.add_argument("--names", type=Path, help='JSON: {"CVE-...": [files that its repair changes]}. Without it the whole sources have to be the same')
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "check":
            for path in args.files:
                contents, warnings = write.check(path, date.today())
                print(f"{path}: {len(contents.conditions)} conditions, {len(contents.proven())} of them proven, {len(contents)} flaws")
                for text in warnings:
                    print(f"  look at: {text}")
        elif args.command == "write":
            entries = write.write(args.files or sorted(write.DATA.glob("*.jsonl")), args.out, args.time)
            print(json.dumps(entries, indent=2))
        else:
            write.check(args.file)
            lines = [parse_json(line) for line in args.file.read_bytes().splitlines()]
            if args.names:
                names = parse_json(args.names.read_bytes())
                out, again = carry.carry(lines, args.package, args.before, args.version, lambda cve: carry.same_files(args.old, args.new, names.get(cve, ())))
            else:
                same = carry.same_trees(args.old, args.new)
                out, again = carry.carry(lines, args.package, args.before, args.version, lambda cve: same)
            args.file.write_bytes(b"".join(files.dump(line) + b"\n" for line in out))
            write.check(args.file)
            print(f"{args.package} {args.version}: {len(again)} flaws have to be read again" + (": " + ", ".join(again) if again else ""))
    except (PipelineError, FeedError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
