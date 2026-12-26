"""The matrix lab: old versions of services in system containers, scanned and compared with what is true.

    python3 lab/matrix check                 read the table and say what is wrong in it. Needs nothing
    python3 lab/matrix plan                  the groups, their memory, and what would be tested
    python3 lab/matrix lock                  write the checksums of new rows into files.lock.yaml
    python3 lab/matrix run                   all of it, with a page at the end
    python3 lab/matrix page DIR              write the page again from the files of a run
    python3 lab/matrix memory                measure 10, 20 and 40 machines at rest
    python3 lab/matrix remove                take every container of the lab away

README.md explains it. Exit status of "run": 0 no answer hides a flaw and every
machine was tested, 1 an answer hides a flaw or a machine changed or was lost,
2 the lab could not work, 3 some machines were not tested.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import fnmatch
import json
import os
import signal
import sys
from collections.abc import Iterator
from pathlib import Path

import judge
import lock
import memory
import page
import table
from archive import PORT, Archive, ArchiveError
from incus import Incus, IncusError
from machines import REPO, Maker, NotReached, NotSealed, log
from run import AROUND, KEEP_FREE, SCANNER, Run, available_mb, groups, scan_key

WORK = Path(os.environ.get("PROVASET_MATRIX_DIR") or REPO / "lab/.out/matrix")


def _chosen(whole: table.Table, only: list[str]) -> list[table.Machine]:
    """--only takes patterns for a machine, a row, a service or a system: "openssh*", "debian-12", "*--broken"."""
    out = [m for m in whole.machines
           if not only or any(fnmatch.fnmatch(name, pattern) for pattern in only for name in (m.id, m.build.id, m.build.service_id, m.build.base_id))]
    if not out:
        raise table.TableError(f"nothing in the table fits {' '.join(only)}")
    return out


def _load() -> table.Table:
    whole = table.load()
    whole.data["lock"] = lock.read()
    return whole


def _check(_: argparse.Namespace) -> int:
    whole = _load()
    missing = [b.id for b in whole.builds if b.id not in whole.data["lock"]]
    print(f"{len(whole.machines)} machines from {len(whole.builds)} rows, {len({b.service_id for b in whole.builds})} services, {len({b.base_id for b in whole.builds})} systems, "
          f"{len({c for m in whole.machines for c in m.truths})} flaws. The table is in order.")
    if missing:
        print(f"Without a checksum: {', '.join(missing)}. Next: python3 lab/matrix lock")
    return 1 if missing else 0


def _plan(args: argparse.Namespace) -> int:
    machines, budget = _chosen(_load(), args.only), args.memory or available_mb() - KEEP_FREE - 2 * SCANNER
    planned = groups(machines, budget, args.at_once)
    print(f"{budget} MB for machines at the same time. {len(planned)} groups:")
    for number, group in enumerate(planned, 1):
        print(f"{number:3}  {sum(m.memory + AROUND for m in group):5} MB  {', '.join(m.id for m in group)}")
    return 0


def _lock(args: argparse.Namespace) -> int:
    whole, bad = _load(), 0
    entries = dict(whole.data["lock"])
    archive = Archive(args.work / "archive", whole.data["hosts"])
    for build in whole.builds:
        if build.id in entries and not args.again:
            continue
        try:
            entries[build.id] = lock.of(build, archive)
            print(f"{build.id}: {len(entries[build.id])} files")
        except (ArchiveError, FileNotFoundError) as exc:
            bad += 1
            print(f"{build.id}: {exc}")
    lock.write({b.id: entries[b.id] for b in whole.builds if b.id in entries})
    return 1 if bad else 0


@contextlib.contextmanager
def _alone(work: Path) -> Iterator[None]:
    """Two runs would take each other's containers away."""
    work.mkdir(parents=True, exist_ok=True)
    with (work / "lock").open("w") as guard:
        try:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise NotReached("the lab works already, in another window") from None
        yield


def _maker(args: argparse.Namespace, whole: table.Table, archive: Archive) -> Maker:
    """Only for somebody who holds the port of the archive: that is what keeps two labs on one machine apart, also with two work directories."""
    key = scan_key(args.work)
    maker = Maker(Incus(os.environ.get("PROVASET_MATRIX_INCUS", "incus")), archive, whole.data, " ".join(key.with_suffix(".pub").read_text(encoding="utf-8").split()[:2]))
    maker.sweep()
    return maker


def _ended(*_: object) -> None:
    """An ordinary "kill" and a closed terminal end the lab like Ctrl-C: it takes its containers away first. The next signal does not disturb that."""
    for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def _run(args: argparse.Namespace) -> int:
    whole = _load()
    machines = _chosen(whole, args.only)
    if not args.scanner.is_file():
        raise NotReached(f"{args.scanner} is not there. README.md says where to get the scanner")
    if not (args.content / "detections").is_dir():
        raise NotReached(f"{args.content} has no detections")
    out = args.out or args.work / ("part" if args.only else "last")  # a part never replaces the results of a whole run
    with _alone(args.work), Archive(args.work / "archive", whole.data["hosts"], port=PORT) as archive:
        run = Run(_maker(args, whole, archive), args.scanner.resolve(), args.content.resolve(), scan_key(args.work), out, jobs=args.jobs, most=args.at_once,
                  budget=args.memory, keep_wrong=args.keep_wrong, keep_builds=args.keep_builds, views=args.views)
        results = run.go(machines)
    _page_of(out)
    total = page.counts(results)
    states = [e for e in results["machines"].values()]
    print("\n".join(f"{total[word]:5}  {judge.WORDS[word]}" for word in page.ORDER))
    print(f"{sum(e['state'] != 'scanned' for e in states):5}  machines were not tested\nResults: {out / 'results.json'}\nPage:    {out / 'page.html'}")
    if total[judge.DANGEROUS] or any(e.get("harm") or e["state"] == "lost" for e in states):
        return 1
    return 3 if any(e["state"] != "scanned" or any(v.get("error") for v in e["views"].values()) for e in states) else 0


def _page_of(directory: Path) -> None:
    expected, results = (json.loads((directory / name).read_text(encoding="utf-8")) for name in ("expectations.json", "results.json"))
    (directory / "page.html").write_text(page.page(expected, results), encoding="utf-8")


def _page(args: argparse.Namespace) -> int:
    _page_of(args.directory)
    print(args.directory / "page.html")
    return 0


def _memory(args: argparse.Namespace) -> int:
    whole = _load()
    with _alone(args.work), Archive(args.work / "archive", whole.data["hosts"], port=PORT) as archive:
        found = memory.measure(_maker(args, whole, archive), args.system, sorted(set(args.count)))
    print("| Machines at rest | Memory still available, MB | Less for each, MB | Its programs, MB | The kernel for it, MB |\n| --- | --- | --- | --- | --- |")
    for line in found:
        print("| " + " | ".join(str(line.get(k) if line.get(k) is not None else "") for k in ("machines", "available_mb", "each_mb", "processes_mb", "kernel_mb")) + " |")
    return 0


def _remove(args: argparse.Namespace) -> int:
    incus, whole = Incus(os.environ.get("PROVASET_MATRIX_INCUS", "incus")), _load()
    with _alone(args.work), Archive(args.work / "archive", whole.data["hosts"], port=PORT):  # nobody else works with these containers
        for name in sorted(incus.names()):
            if args.systems or not name.startswith("base-"):
                log(f"removing {name}")
                incus.delete(name)
        for base in whole.data["bases"]:  # one that was read in when somebody stopped the lab
            incus.delete_image(f"base-{base.replace('.', '-')}-image")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 lab/matrix", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, default=WORK, help="where files, keys and results are kept (default: lab/.out/matrix)")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, func, text: str) -> argparse.ArgumentParser:  # type: ignore[no-untyped-def]
        out = commands.add_parser(name, help=text)
        out.set_defaults(func=func)
        return out

    def choice(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--only", nargs="+", default=[], metavar="PATTERN", help="machines, rows, services or systems, for example: openssh debian-12 '*--broken'")
        sub.add_argument("--memory", type=int, metavar="MB", help="for all machines of a group (default: what is free now, less a reserve)")
        sub.add_argument("--at-once", type=int, default=10, metavar="N", help="machines at the same time (default: 10)")

    add("check", _check, "read the table")
    choice(add("plan", _plan, "show the groups"))
    add("lock", _lock, "write the checksums of new rows").add_argument("--again", action="store_true", help="also those that are there")
    run = add("run", _run, "make, prove, scan, compare, remove")
    choice(run)
    run.add_argument("--scanner", type=Path, default=REPO / "bin/provaset", help="the program (default: bin/provaset)")
    run.add_argument("--content", type=Path, default=REPO / "content", help="a content directory (default: content/ of this tree, unsigned)")
    run.add_argument("--out", type=Path, help="directory for the results (default: last/ in --work, with --only part/). The same one goes on with an interrupted run")
    run.add_argument("--views", nargs="+", choices=["user", "root"], help="who asks: the scan account, the administrator, or both (default)")
    run.add_argument("--jobs", type=int, default=2, help="scans at the same time (default: 2)")
    run.add_argument("--keep-wrong", action="store_true", help="keep a machine, stopped, when an answer hides a flaw")
    run.add_argument("--keep-builds", action="store_true", help="keep the installed services for the next run. Costs disk")
    add("page", _page, "write the page again").add_argument("directory", type=Path)
    mem = add("memory", _memory, "measure machines at rest")
    mem.add_argument("--count", type=int, nargs="+", default=[10, 20, 40])
    mem.add_argument("--system", default="debian-12")
    add("remove", _remove, "take every container away").add_argument("--systems", action="store_true", help="also the systems that others are made from")
    args = parser.parse_args(argv)
    before = {signal.SIGINT: signal.getsignal(signal.SIGINT), **{number: signal.signal(number, _ended) for number in (signal.SIGTERM, signal.SIGHUP)}}
    try:
        return int(args.func(args))
    except (table.TableError, NotReached, NotSealed, IncusError, ArchiveError) as exc:
        print(f"STOPPED: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        with contextlib.suppress(OSError):
            print("Interrupted. Its machines are gone. The same command goes on, and \"remove\" takes the rest away.", file=sys.stderr)
        return 2
    finally:
        for number, old in before.items():
            signal.signal(number, old)


if __name__ == "__main__":
    sys.exit(main())
