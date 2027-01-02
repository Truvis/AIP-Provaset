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
from . import carry, join, kernelpackets, lot, make, places, whole, work, write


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
    p = sub.add_parser("packets", help="make folders for the readers of flaws that nobody has read (docs/READINGS.md)")
    p.add_argument("--rows", required=True, type=Path, metavar="DIR", help="the version data: DIR/debian-12.jsonl.gz and so on")
    p.add_argument("--servers", required=True, type=Path, metavar="DIR", help="the packages of usual servers: DIR/debian-12*.txt with lines PROGRAM SOURCE")
    p.add_argument("--work", type=Path, default=Path("work/readings"), help="where the folders and the notes lie (default: %(default)s)")
    p.add_argument("--first", default="", metavar="A,B", help="programs to begin with. Behind them come those with the fewest flaws")
    p.add_argument("--most", type=int, default=600, help="how many flaws (default: %(default)s)")
    p.add_argument("--only", default="", metavar="A,B", help="read the sources of these programs alone, so that several runs can share the work, and make no packet of many programs")
    p.add_argument("--pack", action="store_true", help="read no source: make the packets of the programs that are done, and count")
    p.add_argument("--offline", action="store_true")
    p = sub.add_parser("kernel", help="make the same folders for flaws of the kernel", description=kernelpackets.__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--release", required=True, metavar="NAME", help="ubuntu-24.04")
    p.add_argument("--build", required=True, metavar="VERSION", help="the build that is read, the newest one that machines have")
    p.add_argument("--rows", required=True, type=Path, metavar="DIR", help="the version data: DIR/ubuntu-24.04.jsonl.gz and the other systems")
    p.add_argument("--work", type=Path, default=Path("work/readings"))
    p.add_argument("--most", type=int, default=200, help="how many flaws (default: %(default)s)")
    p.add_argument("--only", type=Path, metavar="FILE", help="JSON: a list of flaws without CVE- in front. They are not asked for their age")
    p.add_argument("--attacked", type=Path, metavar="FILE", help="JSON: a list of flaws that attackers use. They are read at once, whatever their age")
    p.add_argument("--name", default="", help="how the packets are called (default: kernel-RELEASE)")
    p = sub.add_parser("join", help="compare what the readers of a packet said, and write it down", description=join.__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("packet", help="its name, such as openssh-1")
    p.add_argument("--work", type=Path, default=Path("work/readings"))
    p.add_argument("--dollars", type=float, default=0.0, help="what its readings cost, all together, for the page about the progress")
    p = sub.add_parser("lot", help="read 300 calm answers of a system once more before they may say more than \"Only if\"", description=lot.__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("do", choices=["draw", "hear", "settle", "wrong", "cause", "status"])
    p.add_argument("what", nargs="*", help="draw SYSTEM, hear LOT, settle LOT CVE, wrong SYSTEM PACKET CVE, cause LOT")
    p.add_argument("--work", type=Path, default=Path("work/readings"))
    p.add_argument("--wrong", choices=["ours", "fresh"])
    p.add_argument("--why", default="")
    p.add_argument("--test", default="")
    p.add_argument("--after", action="store_true", help="cause: the number is a line of lots.jsonl about a wrong answer after a release")
    p = sub.add_parser("whole", help="write the whole file of each release, with the answers of its packets, for a person to read")
    p.add_argument("--out", required=True, type=Path)
    return parser


def _packets(args: argparse.Namespace, now: datetime) -> int:
    names = lambda text: [name for name in text.split(",") if name]  # noqa: E731
    what = make.plan(args.rows, args.servers, args.work, names(args.first), args.most)
    if not args.pack:
        make.run(what, now, only=names(args.only) or None, offline=args.offline)
    if args.only:
        return 0
    for one in make.pack(what):
        print(f"{one['name']}: {one['flaws']} flaws, {one['tokens']} tokens" + ("" if one["guarded"] else ", without hidden known answers: nothing of it goes into a lot"))
    if (path := make.code_packet(what, now)) is not None:
        print(f"{path}: the answers of code")
    print(make.show(make.count(what)))
    return 0


def _lot(args: argparse.Namespace, now: datetime) -> int:
    want = {"draw": 1, "hear": 1, "settle": 2, "wrong": 3, "cause": 1, "status": 0}[args.do]
    if len(args.what) != want or args.do in ("hear", "settle", "cause") and not args.what[0].isdigit():
        raise PipelineError(f"lot {args.do} takes something else. See python -m provaforge.applies lot --help")
    if args.do == "draw":
        return lot.start(args.what[0], args.work, now, data=write.DATA)
    if args.do == "hear":
        return lot.hear(int(args.what[0]), args.work, now, data=write.DATA)
    if args.do == "settle":
        return lot.settle(int(args.what[0]), args.what[1], args.wrong or "", args.why, now, data=write.DATA)
    if args.do == "wrong":
        return lot.found(*args.what, args.why, now, data=write.DATA)
    if args.do == "cause":
        return lot.cause(int(args.what[0]), args.test, now, after=args.after, data=write.DATA)
    print("\n".join(lot.status(write.DATA)) or "no lot was drawn yet")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    now = datetime.now(timezone.utc)
    try:
        if args.command == "check":
            for path in args.files:
                contents, warnings = write.check(path, date.today())
                print(f"{path}: {len(contents.conditions)} conditions, {len(contents.proven())} of them proven, {len(contents)} flaws")
                for text in warnings:
                    print(f"  look at: {text}")
        elif args.command == "write":
            entries = write.write(args.files or write.sources(), args.out, args.time)
            print(json.dumps(entries, indent=2))
        elif args.command == "packets":
            return _packets(args, now)
        elif args.command == "kernel":
            only, attacked = (parse_json(path.read_bytes()) if path else None for path in (args.only, args.attacked))
            kernelpackets.make(args.release, args.build, args.work, args.rows, now, most=args.most, only=only, attacked=set(attacked or ()), name=args.name)
        elif args.command == "join":
            return join.join(args.packet, args.work, now, dollars=args.dollars)
        elif args.command == "lot":
            return _lot(args, now)
        elif args.command == "whole":
            args.out.mkdir(parents=True, exist_ok=True)
            for release, number in whole.check().items():
                (args.out / f"{release}.jsonl").write_bytes(b"".join(files.dump(line) + b"\n" for line in whole.lines_of(release)))
                print(f"{release}: {number} flaws")
        elif args.command == "places":
            write.check(args.file)
            only = set(parse_json(args.only.read_bytes())) if args.only else None
            head = parse_json(args.file.read_bytes().split(b"\n", 1)[0])
            print(json.dumps(places.update(args.file, carry.folder_of(head) / "places.jsonl", args.read, args.work, only=only, offline=args.offline, source=args.source), indent=2))
        elif args.command in ("follow", "back", "job"):
            write.check(args.file)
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
