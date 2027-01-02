"""python -m provaforge.applies: check, pack and carry on the files about what flaws take."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from ..bundles import files
from ..bundles.model import FeedError
from ..util import PipelineError, parse_json
from . import __doc__ as about
from . import carry, places, work, write


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m provaforge.applies", description=about, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check", help="hold files against the rules of the scanner, and say what a person should look at")
    p.add_argument("files", nargs="+", type=Path)
    p = sub.add_parser("write", help="pack files into a directory that provaforge bundle takes with --prepared")
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--time", help="the time of the data, like 2026-12-26T21:00:00Z (default: the one in the file)")
    p.add_argument("files", nargs="*", type=Path, help="(default: every file in data/applies)")
    p = sub.add_parser("carry", help="let flaws of a package that is no kernel keep what was read about them in a new version, where the files are the same")
    p.add_argument("file", type=Path)
    p.add_argument("--package", required=True)
    p.add_argument("--from", required=True, dest="before", metavar="VERSION")
    p.add_argument("--to", required=True, dest="version", metavar="VERSION")
    p.add_argument("--old", required=True, type=Path, help="the unpacked source of the version that was read")
    p.add_argument("--new", required=True, type=Path, help="the unpacked source of the new version")
    p.add_argument("--names", type=Path, help='JSON: {"CVE-...": [files that its repair changes]}. Without it the whole sources have to be the same')
    p.add_argument("--gates", type=Path, help='JSON: {"condition": [files that ask for it, [] when none does]}, for every condition of the flaws in --names')
    p = sub.add_parser("places", help="write down which pieces of the source the repair of each flaw of the kernel touches (needs git)", description=places.__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", type=Path)
    p.add_argument("--read", required=True, metavar="VERSION", help="the build that was read")
    p.add_argument("--work", type=Path, default=Path("work/applies"), help="directory of the records and the diffs, 100 MB (default: %(default)s)")
    p.add_argument("--only", type=Path, help="JSON: a list of flaws (default: every flaw of the kernel that was read for this build)")
    p.add_argument("--source", type=Path, help="the package linux-source of this build, when it is on the disk")
    p.add_argument("--offline", action="store_true")
    p = sub.add_parser("follow", help="carry what was read about the kernel to every build that Debian or Ubuntu has now, and write down what waits for a reader")
    p.add_argument("file", type=Path)
    p.add_argument("--work", type=Path, default=Path("work/applies"), help="directory of the downloads (default: %(default)s)")
    p.add_argument("--left", type=Path, metavar="FILE", help="write one line of JSON for each flaw that waits: the old condition, its repair, and what is in the way (needs git)")
    p.add_argument("--packages", type=Path, metavar="DIR", help="a directory with packages linux-source that were fetched before")
    p.add_argument("--rows", type=Path, metavar="FILE", help="the version data of this release, rows/<distro>-<release>.jsonl.gz (default: ask the distribution)")
    p.add_argument("--dry-run", action="store_true", help="leave the file as it is")
    p = sub.add_parser("back", help="carry what was read about the kernel to the builds before it, for a machine that is behind")
    p.add_argument("file", type=Path)
    p.add_argument("--since", required=True, metavar="VERSION", help="the oldest build to go to")
    p.add_argument("--work", type=Path, default=Path("work/applies"), help="directory of the downloads (default: %(default)s)")
    p.add_argument("--packages", type=Path, metavar="DIR", help="a directory with packages linux-source that were fetched before")
    p.add_argument("--rows", type=Path, metavar="FILE", help="the version data of this release (default: ask the distribution)")
    p.add_argument("--dry-run", action="store_true", help="leave the file as it is")
    p = sub.add_parser("job", help="say as JSON which build of the kernel waits for a reader. Reads no source")
    p.add_argument("file", type=Path)
    p.add_argument("--work", type=Path, default=Path("work/applies"))
    p.add_argument("--rows", type=Path, metavar="FILE", help="the version data of this release (default: ask the distribution)")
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
        elif args.command == "places":
            write.check(args.file)
            only = set(parse_json(args.only.read_bytes())) if args.only else None
            head = parse_json(args.file.read_bytes().split(b"\n", 1)[0])
            print(json.dumps(places.update(args.file, carry.folder_of(head) / "places.jsonl", args.read, args.work, only=only, offline=args.offline, source=args.source), indent=2))
        elif args.command in ("follow", "back", "job"):
            write.check(args.file)
            now = datetime.now(timezone.utc)
            if args.command == "job":
                print(json.dumps(work.job(args.file, args.work, args.rows), indent=2))
            elif args.command == "back":
                print("\n".join(work.back(args.file, args.work, now, args.since, folder=args.packages, keep=args.dry_run, rows=args.rows)))
            else:
                print("\n".join(work.follow(args.file, args.work, now, left=args.left, folder=args.packages, keep=args.dry_run, rows=args.rows)))
            write.check(args.file)
        else:
            write.check(args.file)
            lines = [parse_json(line) for line in args.file.read_bytes().splitlines()]
            names, gates = (parse_json(path.read_bytes()) if path else None for path in (args.names, args.gates))
            result = carry.carry(lines, args.package, args.before, args.version, args.old, args.new, names, gates)
            args.file.write_bytes(b"".join(files.dump(line) + b"\n" for line in result.lines))
            write.check(args.file)
            print(f"{args.package} {args.version}: {len(result.again)} flaws have to be read again")
            for cve, why in result.again.items():
                print(f"  {cve}: {why}")
            if result.not_looked_at:
                print(f"{len(result.not_looked_at)} files changed, and nobody named them. Look whether one of them lets somebody in:")
                print("\n".join(f"  {name}" for name in result.not_looked_at))
    except (PipelineError, FeedError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
