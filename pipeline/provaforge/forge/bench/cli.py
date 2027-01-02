"""python -m provaforge.forge attack, and bench: run, compare, hold-back, replay."""

from __future__ import annotations

import argparse
from pathlib import Path

from ...util import PipelineError, read_json
from ..back.attacks.rows import Published
from ..back.cli import lab_of, scanner_of
from ..back.scanner import REPO
from . import holdback, released, replay, run


def _run(args: argparse.Namespace) -> int:
    scanner = scanner_of(args)
    lab = lab_of(args, scanner)
    if lab is not None and args.keep:
        lab.kept = Path(args.keep) / "lab"
    earlier = read_json(Path(args.earlier)) if args.earlier else None
    document, more = run.run(scanner, lists=Published(Path(args.lists) if args.lists else None), lab=lab, front=Path(args.work) if args.work else None, held_back=Path(args.held_back) if args.held_back else None,
                             model=args.model, effort=args.effort, earlier=earlier, only=args.cve or None, work=Path(args.keep) if args.keep else None)
    run.write(Path(args.out), document, more)
    print(run.page(document, more))
    return 1 if document["totals"]["wrong_safe"] or more["worse"] else 0


def _compare(args: argparse.Namespace) -> int:
    found = run.worse(read_json(Path(args.earlier)), read_json(Path(args.now)))
    print("\n".join(found) or "not worse")
    return 1 if found else 0


def _replay(args: argparse.Namespace) -> int:
    scanner = scanner_of(args)
    lab = None if args.no_lab else lab_of(args, scanner, always=True)
    result = replay.run(Path(args.detections), scanner, lab, Published(Path(args.lists) if args.lists else None), Path(args.out), args.cve, args.quick)
    total = result["summary"]
    for cve, entry in total["by_flaw"].items():
        print(f"{cve}: {entry['found']} of {entry['total']}" + (f", not found: {', '.join(entry['not_found'])}" if entry["not_found"] else ""))
    print(f"{total['found']} of {total['total']} counterexamples. Of the {total['learned_elsewhere']} whose class another flaw has too, {total['learned_elsewhere_found']}.")
    return 0


def _hold_back(args: argparse.Namespace) -> int:
    digest = holdback.draw(args.count, args.branch, Path(args.out))
    print(f"{args.count} flaws are held back. sha256 {digest}")
    return 0


def _attack(args: argparse.Namespace) -> int:
    scanner = scanner_of(args)
    folder = Path(args.detections)
    paths = [folder / f"{cve}.json" for cve in args.cve] if args.cve else sorted(folder.glob("*.json"))
    lab = lab_of(args, scanner)
    if lab is not None:
        lab.kept = Path(args.out).with_suffix(".lab")
    result = released.run(paths, scanner, lab, Published(Path(args.lists) if args.lists else None), Path(args.out), Path(args.work) if args.work else None)
    print(released.page(result))
    for cve, entry in result["checks"].items():
        for bad in entry["wrong_safe"]:
            print(f"{cve}: {bad['id']}: {bad['build']}: " + ", ".join(f"{v} {a}" for v, a in bad["answers"].items()))
    return 1 if any(e["wrong_safe"] for e in result["checks"].values()) else 0


def register(commands: argparse._SubParsersAction) -> None:
    bench = commands.add_parser("bench", help="the benchmark, and the proof of the library on old checks").add_subparsers(dest="bench", required=True)

    def common(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--scanner", help="scanner binary (default: PROVASET_BIN, else bin/provaset)")
        parser.add_argument("--evaluator", help="lab/tools/evalmany built from the tree of the scanner (default: PROVASET_EVALMANY, else built when there is a Go tool)")
        parser.add_argument("--lists", help="directory with the published versions, as lab/tools/published_versions.py --cache keeps it")
        parser.add_argument("--lab", action="store_true", help="build machines in containers. The images come from lab/e2e.py")
        parser.add_argument("--image-prefix", default="provaset-forge-lab")
        parser.add_argument("--jobs", type=int, default=2)
        parser.add_argument("--patience", type=int, default=60, metavar="MINUTES", help="how long the lab waits while the load is above 12, before it goes on with one container")

    whole = commands.add_parser("attack", help="the library, mutations and other machines against checks that exist. Exit status 1: a wrong safe answer")
    common(whole)
    whole.add_argument("cve", nargs="*", help="only these checks")
    whole.add_argument("--detections", default=str(REPO / "content" / "detections"))
    whole.add_argument("--work", help="work directory of a front half, for the forms of flaws outside of the known set")
    whole.add_argument("--out", required=True, help="the result. A check that is there already is not run again")
    whole.set_defaults(func=_attack)
    one = bench.add_parser("run", help="the known set and the planted errors, one score")
    common(one)
    one.add_argument("cve", nargs="*", help="only these flaws of the known set")
    one.add_argument("--out", required=True, help="benchmark.json. The page and the details stand next to it")
    one.add_argument("--earlier", help="an earlier benchmark.json to compare with")
    one.add_argument("--work", help="work directory of a front half whose forms are measured")
    one.add_argument("--keep", help="directory for the documents of each flaw. A flaw that is there with the same form, rows, code and scanner is not run again")
    one.add_argument("--held-back", help="the hidden part, a file outside of the repository")
    one.add_argument("--model", default="none", help="the model that made the readings of --work")
    one.add_argument("--effort", default="none")
    one.set_defaults(func=_run)
    two = bench.add_parser("compare", help="what is worse in the second score")
    two.add_argument("earlier")
    two.add_argument("now")
    two.set_defaults(func=_compare)
    hidden = bench.add_parser("hold-back", help="draw flaws whose names nobody sees, into a file outside of the repository")
    hidden.add_argument("--count", type=int, default=6)
    hidden.add_argument("--branch", default="det-2", help="branch with the dossiers of batch 2")
    hidden.add_argument("--out", required=True)
    hidden.set_defaults(func=_hold_back)
    old = bench.add_parser("replay", help="run the library against the checks before their repair")
    common(old)
    old.add_argument("cve", nargs="*")
    old.add_argument("--detections", required=True, help="content/detections of a checkout of commit 0dd90a2")
    old.add_argument("--out", required=True)
    old.add_argument("--no-lab", action="store_true")
    old.add_argument("--quick", action="store_true", help="only the steps that replay.yaml names")
    old.set_defaults(func=_replay)


__all__ = ["register", "PipelineError"]
