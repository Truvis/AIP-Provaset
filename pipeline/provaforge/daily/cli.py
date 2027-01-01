"""python -m provaforge.daily: the steps of the run that are code."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from .. import ledger
from ..util import PipelineError
from . import attack, place, preflight, worklist

ROOT = preflight.ROOT
CONTENT = ROOT / "content"


def _preflight(args: argparse.Namespace) -> int:
    lines = preflight.look(args.start, args.name_prefix, args.image_prefix)
    code, text = preflight.verdict(lines)
    for line in lines:
        print(f"{line.state:8} {line.what:13} {line.text}")
    print(text)
    return code


def _hosts(args: argparse.Namespace) -> int:
    print("\n".join(preflight.hosts()))
    return 0


def _worklist(args: argparse.Namespace) -> int:
    ledger.read(args.content / "ledger.jsonl")
    first = []
    if args.again:
        for line in json.loads(args.again.read_text(encoding="utf-8")):
            first.append(worklist.Candidate(line["id"], line["from"], line["why"]))
    document = worklist.make(args.content, args.day, worklist.online(args.work), reports=args.reports, first=first, most=args.most)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(worklist.text(document))
    if args.write:
        print(f"{worklist.put_off(document, args.run, args.content)} of them were written into the ledger as put off")
    return 0


def _place(args: argparse.Namespace) -> int:
    line = place.place(args.work, args.content, args.cve, run=args.run, source=args.source, scanner=args.scanner, day=args.day, tests=args.test, lists=args.lists)
    print(f"{args.cve}: placed. {line['why']}")
    return 0


def _machines(args: argparse.Namespace) -> int:
    """The plain machines of the lab, for a reader who has seen nothing else. Exit status 3: the answer is missing."""
    from ..forge.front import witness

    folder, against = witness.ask(args.work, args.cve)
    if against is None:
        print(f"{args.cve}: waiting for an answer in {folder}")
        return 3
    for text in against:
        print(text)
    print(f"{args.cve}: the reader and the lab {'do not agree' if against else 'say the same'}")
    return 1 if against else 0


def _scanner(args: argparse.Namespace) -> Any:
    from ..forge.back.scanner import Scanner

    out = Scanner(args.scanner)
    out.build_evaluator()
    return out


def _attacked(args: argparse.Namespace) -> int:
    """What the attacker needs: whether there is a check to attack, and whether what was tried is enough."""
    raw, _, wrong = place.checked(args.work, args.cve)
    if raw and not wrong:
        print(f"the check: {attack.accepted(args.work, args.cve)}")
        seen, wrong = attack.looked_at(args.work, args.cve, _scanner(args))
        for one in seen:
            print(f"{one['number']}. {one['name']}: {one['truth']}, as root {one['answers'].get('live_root')}, without rights {one['answers'].get('live_user')}")
    for text in wrong:
        print(text)
    return 1 if wrong else 0


def _ask(args: argparse.Namespace) -> int:
    """Looks at a machine of the attacker, writes the attempt down, and says what the check answers."""
    from ..forge.back.container import LabError

    try:
        if args.make:
            one = attack.ask_kernel(args.work, args.cve, _scanner(args), name=args.attempt, what=args.what, make=args.make, fixed=args.fixed)
        elif args.container:
            one = attack.ask(args.work, args.cve, args.container, _scanner(args), name=args.attempt, what=args.what, arguments=args.arguments, file=args.file, process=args.process, says=args.says, because=args.because)
        else:
            raise PipelineError("name a container, or with --make what is done on a machine with the kernel of this flaw")
    except LabError as exc:
        raise PipelineError(str(exc)) from None
    print(attack.told(one))
    return 0


def _changed(args: argparse.Namespace) -> int:
    found = place.changed(args.work, args.content)
    reasons: dict[str, str] = {}
    for cve, weight, why in found:
        print(f"{cve} {weight}: {why}")
        if weight == "must":
            reasons.setdefault(cve, why)
    if args.out:
        args.out.write_text(json.dumps([{"id": cve, "from": "changed", "why": why[:400]} for cve, why in reasons.items()], indent=2) + "\n", encoding="utf-8")
    print(f"{len(reasons)} checks have to be made again")
    return 0


def digest(content: Path, day: date, run: str) -> str:
    """The text at the end of a run, from the ledger and from nothing that anybody remembers."""
    entries = [e for e in ledger.read(content / "ledger.jsonl") if e["day"] == day.isoformat() and e["run"] == run]
    last = {e["id"]: e for e in entries}
    lines = [f"Run of {day.isoformat()} ({run})"]
    for state, title in (("built", "Built"), ("put_off", "Put off"), ("out", "Left out for good")):
        some = [e for e in last.values() if e["state"] == state]
        bulk = Counter(e["why"] for e in some)
        lines.append(f"\n{title}: {len(some)}")
        for why, count in bulk.items():
            names = [e["id"] for e in some if e["why"] == why]
            about = f"{', '.join(names[:3])}{f' and {count - 3} more' if count > 3 else ''}"
            again = {e.get("again") for e in some if e["why"] == why} - {None}
            lines.append(f"- {about}: {why}" + (f" Again on {min(again)}." if again else ""))
    return "\n".join(lines)


def _digest(args: argparse.Namespace) -> int:
    print(digest(args.content, args.day, args.run))
    return 0


def parser() -> argparse.ArgumentParser:
    out = argparse.ArgumentParser(prog="python -m provaforge.daily", description="The steps of the run that builds checks. docs/RUN-PROMPTS.md is the procedure")
    sub = out.add_subparsers(dest="command", required=True)

    def add(name: str, func: Any, text: str) -> argparse.ArgumentParser:
        one = sub.add_parser(name, help=text, description=text)
        one.add_argument("--content", type=Path, default=CONTENT)
        one.add_argument("--day", type=date.fromisoformat, default=date.today())
        one.set_defaults(func=func)
        return one

    one = add("preflight", _preflight, "can this session work? Exit status 0 yes, 1 something is missing, 2 no lab")
    one.add_argument("--start", action="store_true", help="start Docker, build the scanner, and take away what an earlier run left")
    one.add_argument("--image-prefix", default="provaset-forge-lab")
    one.add_argument("--name-prefix", default="provaset-forge")
    add("hosts", _hosts, "every host that a run may ask, for the network settings of a cloud environment")
    one = add("worklist", _worklist, "what to work on, in order, with the reason")
    one.add_argument("--run", required=True, choices=("daily", "weekly"))
    one.add_argument("--reports", type=Path, action="append", default=[], help="a file or a directory with threat reports. Only numbers of flaws are taken")
    one.add_argument("--again", type=Path, default=None, help="what the step changed has written: older checks come first")
    one.add_argument("--most", type=int, default=worklist.MOST)
    one.add_argument("--write", action="store_true", help="put flaws that no package has off in the ledger")
    one.add_argument("--work", type=Path, default=ROOT / "work", help="its cache is that of the steps research and rows")
    one.add_argument("--out", type=Path, default=ROOT / "work" / "worklist.json")
    one = add("machines", _machines, "the plain machines of the lab for one more reader, who sees only the words of the pages and of the program. Exit status 3: a folder waits for an answer, 1: it speaks against the lab")
    one.add_argument("cve")
    one.add_argument("--work", type=Path, default=ROOT / "work")
    one = add("attacked", _attacked, "the attempts of the attacker with their truth and the answers of the check, and whether they are enough")
    one.add_argument("cve")
    one.add_argument("--work", type=Path, default=ROOT / "work")
    one.add_argument("--scanner", type=Path, default=ROOT / "bin" / "provaset")
    one = add("ask", _ask, "look at a machine of the attacker, write the attempt down, and say what the check answers")
    one.add_argument("cve")
    one.add_argument("container", nargs="?", default="", help="a container made from an image of the lab, without a network")
    one.add_argument("--attempt", required=True, metavar="NAME", help="a name of a few words")
    one.add_argument("--what", required=True, help="what was changed, in one sentence")
    one.add_argument("--file", default="", help="the settings file of the instance that counts. Default: the packaged one")
    one.add_argument("--arguments", default="", help="in place of --file: the arguments with which the instance that counts was started")
    one.add_argument("--process", default="", help="a pattern for pgrep -f that finds this instance. Default: that of the recipe")
    one.add_argument("--says", default="", choices=["", *attack.WORDS], help="only when the program and the pages are wrong about this machine: what it is")
    one.add_argument("--because", default="", help="with --says: the reason in one sentence. It can keep the check back, and never counts for it")
    one.add_argument("--make", default="", metavar="SHELL", help="a check about the kernel: what is done on a machine with the kernel of this flaw, as a line of shell")
    one.add_argument("--fixed", action="store_true", help="with --make: the kernel with the repair")
    one.add_argument("--work", type=Path, default=ROOT / "work")
    one.add_argument("--scanner", type=Path, default=ROOT / "bin" / "provaset")
    one = add("place", _place, "put a check that passed the gate and the attack into the content, with its proof and its line")
    one.add_argument("cve")
    one.add_argument("--work", type=Path, default=ROOT / "work")
    one.add_argument("--run", required=True, choices=ledger.RUNS)
    one.add_argument("--from", required=True, choices=sorted(ledger.SOURCES), dest="source")
    one.add_argument("--test", action="append", default=[], help="the name of a real test in content/tests that belongs to it")
    one.add_argument("--scanner", type=Path, default=ROOT / "bin" / "provaset")
    one.add_argument("--lists", type=Path, default=None, help="the lists of published versions that the back half had. Default: lists in the work directory")
    one = add("changed", _changed, "which older checks have to be made again. The pages and rows of today have to be in the work directory")
    one.add_argument("--work", type=Path, default=ROOT / "work")
    one.add_argument("--out", type=Path, default=None, help="write them for worklist --again")
    one = add("digest", _digest, "what the run says at its end, from the ledger")
    one.add_argument("--run", required=True, choices=ledger.RUNS)
    return out


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except (PipelineError, ledger.LedgerError) as exc:
        print(f"daily: {exc}", file=sys.stderr)
        return 1
