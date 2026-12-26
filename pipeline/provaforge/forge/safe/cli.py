"""python -m provaforge.forge safe-test make | prove

    make     the harmless test from public.json, with its states, or the reason why there is none
    prove    real services in containers, then the gate. Exit status 1: the test is refused
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from ...config import ENV_PROVASET_BIN
from ...util import PipelineError, read_json, require_cve_id, rfc3339, utc_now, write_json
from .. import contracts
from ..back.scanner import Scanner
from ..front.chain import forge_dir, keep
from . import carry, gate, lab
from . import make as maker


def _make(args: argparse.Namespace) -> int:
    folder = forge_dir(Path(args.work), require_cve_id(args.id))
    if not folder.public.is_file():
        raise PipelineError(f"{folder.public} does not exist; run public first")
    document = keep(folder.safetest, maker.make(read_json(folder.public), made_at=rfc3339(utc_now())))
    print(folder.safetest)
    if document["test"] is None:
        print(f"  no test: {document['why']}")
    else:
        print(f"  asks {document['test']['service']}: {', '.join((q['kind'] + ' ' + q.get('name', '')).strip() for q in document['test']['questions'])}. {len(document['states'])} states")
    for entry in document["never"]:
        print(f"  never: {entry['why']}")
    for line in document["needs_person"]:
        print(f"  for a person: {line}")
    return 0


def _prove(args: argparse.Namespace) -> int:
    cve = require_cve_id(args.id)
    folder = forge_dir(Path(args.work), cve)
    document = read_json(folder.safetest)
    if document["test"] is None:
        raise PipelineError(f"{cve} has no harmless test: {document['why']}")
    problems = contracts.chain_problems({"public": read_json(folder.public), "safetest": document})
    if problems:
        raise PipelineError("; ".join(problems))
    scanner = Scanner(args.scanner or os.environ.get(ENV_PROVASET_BIN, "").strip() or "bin/provaset")
    detection = carry.detection(folder, cve, document["test"], Path(args.detections) if args.detections else None)
    lint = carry.lint(scanner, detection)
    runs, reasons = ([], {}) if lint else lab.run(cve, detection, str(scanner.binary), programs=Path(args.programs), only=args.only)
    if args.only:
        for run in runs:
            print(run)
        return 0
    proof = gate.decide(document, runs, lint, reasons, made_at=rfc3339(utc_now()), scanner=scanner.version())
    write_json(folder.safeproof, proof)
    print(folder.safeproof)
    for run in proof["runs"]:
        print(f"  {run['state']:<32} {run['machine']:<26} {run['outcome']:<16} {run['verdict'] or '-':<10} {run['result']}: {run['why']}")
    for line in proof["gate"]:
        print(f"  {'yes' if line['passed'] else 'NO ':<4} {line['line'].replace('_', ' ')}: {line['detail']}")
    print(f"  {proof['decision']}")
    return 0 if proof["decision"] != "refuse" else 1


def register(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("safe-test", help="the harmless test of a flaw: make it from public research, prove it on real services")
    steps = parser.add_subparsers(dest="step", required=True)
    for name, func, text in (("make", _make, "the test and its states from public.json"), ("prove", _prove, "real services in containers, then the gate")):
        step = steps.add_parser(name, help=text)
        step.add_argument("--work", default="work", help="the work directory (default: work)")
        step.add_argument("--id", required=True, metavar="CVE")
        step.set_defaults(func=func)
        if name == "prove":
            step.add_argument("--scanner", help=f"the scanner ({ENV_PROVASET_BIN}, else bin/provaset)")
            step.add_argument("--detections", help="where released detections are, for a flaw that has one (default: content/detections of the repository)")
            step.add_argument("--programs", default="work/programs", help="where the programs of the projects are kept, outside of the repository or in a directory that git ignores (default: work/programs)")
            step.add_argument("--only", metavar="MACHINE", help="one machine, printed and not written down")
