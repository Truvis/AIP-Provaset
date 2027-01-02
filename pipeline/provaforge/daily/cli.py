"""python -m provaforge.daily: the steps of the run that are code."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from .. import ledger
from ..util import PipelineError, read_json
from . import ask as asking
from . import doors, place, preflight, publish, refresh, tree, worklist
from .github import GitHub
from .issues import wrong_checks

ROOT = tree.CLONE
CONTENT = ROOT / "content"
SCANNER = tree.CODE / "bin" / "provaset"
# These decide what is published. They run from the clean tree, so that nothing an agent changed in the clone has a say.
DECIDES = ("attacked", "place", "place-test", "save", "publish")


def _hub(args: argparse.Namespace) -> GitHub:
    return GitHub(args.repo or tree.name_of_origin())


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
    more = [line for one in tree.left() if one.branch != tree.branch() for line in one.lines]
    document = worklist.make(args.content, args.day, worklist.online(args.work), reports=args.reports, first=first, more=more, most=args.most)
    _keep(args.out, document)
    print(worklist.text(document))
    if args.write:
        print(f"{worklist.put_off(document, args.run, args.content)} lines were written into the ledger")
    return 0


def _keep(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _sift(args: argparse.Namespace) -> int:
    document, told = worklist.sift(worklist.read(args.list), args.work, args.content, args.run)
    _keep(args.list, document)
    for name in told:
        print(f"{name}: no page names its condition. It was put off")
    print("Left: " + ", ".join(one["id"] for one in document["work"]))
    return 0


def _place(args: argparse.Namespace) -> int:
    _heard(args)
    line = place.place(args.work, args.content, args.cve, run=args.run, source=args.source, scanner=args.scanner, day=args.day, tests=args.test)
    print(f"{args.cve}: placed. It says more than the version: {'yes' if line['check']['says'] == 'condition' else 'no'}")
    return 0


def _heard(args: argparse.Namespace) -> None:
    """The answers in the file of the attacker have to be those that the program gave."""
    if wrong := asking.heard(args.work, args.cve):
        raise PipelineError("; ".join(wrong)[:600])


def _place_test(args: argparse.Namespace) -> int:
    _heard(args)
    print(f"{args.cve}: {doors.place_test(args.work, args.content, args.cve, args.test, run=args.run, source=args.source, scanner=args.scanner, day=args.day)['why']}")
    return 0


def _attacked(args: argparse.Namespace) -> int:
    """What the attacker needs: which text of the check or the test counts, and whether the file is in order."""
    import hashlib

    if args.test:
        raw, _, _, wrong = doors.checked(args.work, args.content, args.cve, args.test)
    else:
        raw, _, wrong = place.checked(args.work, args.cve)
    if raw:
        print(f"check_sha256 {hashlib.sha256(raw).hexdigest()}")
    wrong = [*wrong, *asking.heard(args.work, args.cve)]
    for text in wrong:
        print(text)
    return 1 if wrong else 0


def _ask(args: argparse.Namespace) -> int:
    names = args.attempt or ["without a name"]
    if args.test:
        if not args.machine:
            raise PipelineError("name the machine: ssh://ACCOUNT@ADDRESS, or the address of its web page")
        return asking.ask_test(args.work, args.content, args.cve, args.test, args.machine, args.scanner, names[0], args.ssh_key)
    path = _which(args)
    if args.make:
        return asking.ask_guest(args.work, args.content, args.cve, path, args.scanner, args.make, args.attempt, fixed=args.fixed)
    if not args.machine:
        raise PipelineError("name a container, or with --make what is to be done on a machine with the kernel of this flaw")
    return asking.ask(args.work, args.cve, path, args.machine, args.scanner, names[0])


def _which(args: argparse.Namespace) -> Path:
    """The check that is asked: the one that is in the content, or the one that this run has just built."""
    if args.published:
        path = args.content / "added" / "detections" / f"{args.cve}.json"
        path = path if path.is_file() else args.content / "detections" / f"{args.cve}.json"
        if not path.is_file():
            raise PipelineError(f"{args.cve} has no check in the content")
        return path
    if not place.checked(args.work, args.cve)[0]:
        raise PipelineError(f"{args.cve} has no check of this run that passed the gate. One that is in the content: --published")
    return args.work / args.cve / "forge" / "detection" / "accepted" / f"{args.cve}.json"


def _refresh(args: argparse.Namespace) -> int:
    return refresh.fetch(args.work, args.content, args.cve or None)


def _changed(args: argparse.Namespace) -> int:
    found = refresh.changed(args.work, args.content, args.day)
    reasons: dict[str, str] = {}
    for cve, weight, why in found:
        print(f"{cve} {weight}: {why}")
        if weight == "must":
            reasons.setdefault(cve, why)
    if args.out:
        _keep_list(args.out, [{"id": cve, "from": "changed", "why": why[:400]} for cve, why in reasons.items()])
    print(f"{len(reasons)} checks have to be made again")
    return 0


def _keep_list(path: Path, some: list[dict[str, Any]]) -> None:
    path.write_text(json.dumps(some, indent=2) + "\n", encoding="utf-8")


def _issues(args: argparse.Namespace) -> int:
    for line in wrong_checks(_hub(args), args.content) or ["nobody has reported a wrong check"]:
        print(line)
    return 0


def _save(args: argparse.Namespace) -> int:
    print(tree.save(args.day))
    return 0


def _publish(args: argparse.Namespace) -> int:
    return publish.publish(_hub(args), tree.CLONE, args.scanner, args.day, body=args.body, patience=args.wait)


def _rule(args: argparse.Namespace) -> int:
    return publish.rule(_hub(args), args.make)


LONG = 7  # runs without a new check, after which the digest says what stood in the way most often


def digest(content: Path, entries: list[dict[str, Any]], day: date, work: Path | None = None) -> str:
    """The text at the end of a run, from the ledger and from nothing that anybody remembers. entries: the lines that are not in main yet,
    whatever day they have and whatever the run was called."""
    last = {e["id"]: e for e in entries}
    book = ledger.read(content / "ledger.jsonl")
    count, since = ledger.since_built(book)
    lines = [f"Run of {day.isoformat()}" + (f" ({', '.join(sorted({e['run'] for e in entries}))})" if entries else "")]
    lines.append(f"Runs since the last new check or test: {count}" + (f" (it is of {since})" if since else ", and none was made before"))
    if count >= LONG:
        often = Counter((e.get("needs") or [e["why"].split(". ")[0][:120]])[0] for e in book if e["state"] == "put_off" and e["day"] > since)
        lines.append("What stood in the way most often: " + "; ".join(f"{what} ({n})" for what, n in often.most_common(3)))
    for state, title in (("built", "Built"), ("stays", "Stays, and is looked at again"), ("tested", "Only a real test"), ("put_off", "Put off"), ("out", "Left out for good")):
        some = [e for e in last.values() if ("stays" if e["state"] == "built" and "again" in e else e["state"]) == state]
        if not some and state in ("stays", "tested"):
            continue
        bulk = Counter(e["why"] for e in some)
        lines.append(f"\n{title}: {len(some)}")
        for why, number in bulk.items():
            names = [e["id"] for e in some if e["why"] == why]
            about = f"{', '.join(names[:3])}{f' and {number - 3} more' if number > 3 else ''}"
            again = {e.get("again") for e in some if e["why"] == why} - {None}
            lines.append(f"- {about}: {why}" + (f" Again on {min(again)}." if again else ""))
    orders = _orders_on_pages(work) if work else []
    if orders:
        lines.append("\nPages that tried to give a reader an order:")
        lines += [f"- {line}" for line in orders]
    return "\n".join(lines)


def _orders_on_pages(work: Path) -> list[str]:
    """What the readers noticed, from their answers. The sentence itself is not repeated, because this text is read by programs too."""
    out = []
    for path in sorted(Path(work).glob("CVE-*/forge/claims.json")):
        claims = read_json(path)
        found: dict[int, set[str]] = {}
        for one in claims.get("instructions_found", []):
            found.setdefault(one["page"], set()).add(one["reader"])
        pages = (claims.get("evidence") or {}).get("pages") or []
        out += [f"{path.parents[1].name}, page {number}{' (' + pages[number - 1]['url'] + ')' if 0 < number <= len(pages) else ''}, seen by {', '.join(sorted(readers))}. Nothing that it says was used" for number, readers in sorted(found.items())]
    return out


def _digest(args: argparse.Namespace) -> int:
    print(digest(args.content, tree.new_lines(), args.day, args.work))
    for one in tree.left():
        if one.branch != tree.branch():
            print(f"\nNot in main: {one.branch}, {len(one.lines)} lines" + (". It is older than a week, so a person decides" if one.waits_for_a_person(args.day) else ""))
    return 0


def parser() -> argparse.ArgumentParser:
    out = argparse.ArgumentParser(prog="python -m provaforge.daily", description="The steps of the run that builds checks. docs/RUN-PROMPTS.md is the procedure")
    sub = out.add_subparsers(dest="command", required=True)

    def add(name: str, func: Any, text: str, *, work: bool = False, cve: bool = False, placed: bool = False, hub: bool = False, scanner: bool = False) -> argparse.ArgumentParser:
        one = sub.add_parser(name, help=text, description=text)
        one.add_argument("--content", type=Path, default=CONTENT)
        one.add_argument("--day", type=date.fromisoformat, default=date.today())
        if cve:
            one.add_argument("cve")
        if work:
            one.add_argument("--work", type=Path, default=ROOT / "work")
        if scanner:
            one.add_argument("--scanner", type=Path, default=SCANNER)
        if placed:
            one.add_argument("--run", required=True, choices=ledger.RUNS)
            one.add_argument("--from", required=True, choices=sorted(ledger.SOURCES), dest="source")
        if hub:
            one.add_argument("--repo", default=None, help="OWNER/REPO. Default: the one of origin")
        one.set_defaults(func=func)
        return one

    one = add("preflight", _preflight, "can this session work? Exit status 0 yes, 1 something is missing, 2 no lab")
    one.add_argument("--start", action="store_true", help="start Docker, build the scanner, and take away what an earlier run left")
    one.add_argument("--image-prefix", default="provaset-forge-lab")
    one.add_argument("--name-prefix", default="provaset-forge")
    add("hosts", _hosts, "every host that a run may ask, for the network settings of a cloud environment")
    one = add("worklist", _worklist, "what to work on, in order, with the reason", work=True)
    one.add_argument("--run", required=True, choices=("daily", "weekly"))
    one.add_argument("--reports", type=Path, action="append", default=[], help="a file or a directory with threat reports. Only numbers of flaws are taken")
    one.add_argument("--again", type=Path, default=None, help="what the step changed has written: older checks come first")
    one.add_argument("--most", type=int, default=worklist.MOST)
    one.add_argument("--write", action="store_true", help="write the lines of the flaws that code settles")
    one.add_argument("--out", type=Path, default=ROOT / "work" / "worklist.json")
    one = add("sift", _sift, "put flaws of conditions off whose pages do not name the condition, and take spare ones in their place", work=True)
    one.add_argument("--run", required=True, choices=("daily", "weekly"))
    one.add_argument("--list", type=Path, default=ROOT / "work" / "worklist.json")
    one = add("attacked", _attacked, "which text the attacker has to attack, and whether attacker.json is in order", work=True, cve=True)
    one.add_argument("--test", default=None, help="a real test that stands alone")
    one = add("ask", _ask, "what the check of a flaw says about a container that runs here, or about a virtual machine with the kernel of this flaw. The answers are kept for the last gate", work=True, cve=True, scanner=True)
    one.add_argument("machine", nargs="?", help="a container, or with --test the address of a machine")
    one.add_argument("--attempt", action="append", default=[], metavar="NAME", help="the name of the attempt in attacker.json")
    one.add_argument("--published", action="store_true", help="ask the check that is in the content")
    one.add_argument("--make", action="append", default=[], metavar="SHELL", help="a check about the kernel: one state of a virtual machine, as a line of shell. Can be repeated, each with its --attempt, and one start goes through all of them")
    one.add_argument("--fixed", action="store_true", help="with --make: the kernel with the repair")
    one.add_argument("--test", default=None, metavar="NAME", help="ask a real test in place of the check")
    one.add_argument("--ssh-key", type=Path, default=None, help="with --test: the key for ssh://")
    one = add("place", _place, "put a check that passed the gate and the attack into the content, with its proof and its line", work=True, cve=True, placed=True, scanner=True)
    one.add_argument("--test", action="append", default=[], help="the name of a real test in content/tests that belongs to it")
    one = add("place-test", _place_test, "a real test without a check: look at its proof and its attack, and write its line", work=True, cve=True, placed=True, scanner=True)
    one.add_argument("--test", required=True)
    one = add("refresh", _refresh, "fetch the pages, the manuals and the rows behind every check that is there, one flaw after the other", work=True)
    one.add_argument("cve", nargs="*")
    one = add("changed", _changed, "which older checks have to be made again. Refresh comes first", work=True)
    one.add_argument("--out", type=Path, default=None, help="write them for worklist --again")
    add("issues", _issues, "what users reported as wrong: the number of the flaw, the system and the version, and nothing else of their text", hub=True)
    add("save", _save, "commit what the run has made, take main in, and push the branch")
    one = add("publish", _publish, "save, look at everything as GitHub will, open the pull request, wait for its checks, merge. Exit status 3: start it again", hub=True, scanner=True)
    one.add_argument("--body", type=Path, default=None, help="the text of the pull request. Default: the digest")
    one.add_argument("--wait", type=int, default=540, help="seconds")
    one = add("rule", _rule, "for the owner: whether main is held by a rule, and with --make the rule itself", hub=True)
    one.add_argument("--make", action="store_true")
    add("digest", _digest, "what the run says at its end, from the ledger", work=True)
    return out


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args = parser().parse_args(argv)
    try:
        if args.command in DECIDES and "PROVASET_CLONE" not in os.environ:
            tree.only_content()
            where = tree.clean()
            environment = {**os.environ, "PROVASET_CLONE": str(tree.CLONE), "PYTHONPATH": str(where / "pipeline")}
            return subprocess.run([sys.executable, "-P", "-m", "provaforge.daily", *argv], cwd=os.getcwd(), env=environment, check=False).returncode
        return args.func(args)
    except (PipelineError, ledger.LedgerError) as exc:
        print(f"daily: {exc}", file=sys.stderr)
        return 1
