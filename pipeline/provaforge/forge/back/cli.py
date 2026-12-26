"""python -m provaforge.forge back: one flaw from its form to its score."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from ...util import PipelineError, read_json
from . import engine
from .attacks.rows import Published
from .scanner import Scanner, find_binary


def scanner_of(args: argparse.Namespace) -> Scanner:
    path = Path(args.scanner) if args.scanner else find_binary()
    if path is None:
        raise PipelineError("no scanner: run make build, or name one with --scanner or PROVASET_BIN")
    out = Scanner(path, args.evaluator)
    out.build_evaluator()
    return out


def lab_of(args: argparse.Namespace, scanner: Scanner, *, always: bool = False) -> Any:
    if not (args.lab or always):
        return None
    from .container import Lab

    return Lab(scanner, image_prefix=args.image_prefix, jobs=args.jobs)


def _dress(check: dict[str, Any], evidence: Any, claims: dict[str, Any], form: dict[str, Any]) -> dict[str, Any]:
    """What only the evidence knows, and a test for each bound of the rows, both made by the front half."""
    from ..front import build

    out = build.dress(check, evidence, claims, form)
    out["tests"] = out["tests"] + [t | {"_allowed": [t["expect"]["verdict"]]} for t in build.row_tests(out, build.MAX_TESTS - len(out["tests"]))]
    return out


def _run(args: argparse.Namespace) -> int:
    from ..front import review

    scanner = scanner_of(args)
    for cve in args.cve:
        where = engine.forge_dir(Path(args.work), cve)
        form = read_json(where.form)
        options = engine.options_of(form, read_json(where.claims) if where.claims.is_file() else None, Published(Path(args.lists) if args.lists else None), lab_of(args, scanner))
        options.dress, options.review = _dress, review.write
        path = engine.run(Path(args.work), cve, scanner, options=options)
        score = read_json(path)
        print(f"{cve}: {score['decision'].replace('_', ' ')}, {score['tier'] or 'no tier'}. {score['tier_why']}")
        print(f"  {where.page}")
    return 0


def register(commands: argparse._SubParsersAction) -> None:
    back = commands.add_parser("back", help="states, check, proof, attacks and score of a filled form")
    back.add_argument("cve", nargs="+")
    back.add_argument("--work", required=True, help="the work directory of the pipeline, with <CVE>/forge/form.json")
    back.add_argument("--scanner", help="scanner binary (default: PROVASET_BIN, else bin/provaset)")
    back.add_argument("--evaluator", help="lab/tools/evalmany built from the tree of the scanner")
    back.add_argument("--lists", help="directory with the published versions")
    back.add_argument("--lab", action="store_true", help="prove the states and attack the check on machines in containers")
    back.add_argument("--image-prefix", default="provaset-forge-lab")
    back.add_argument("--jobs", type=int, default=2)
    back.set_defaults(func=_run)
