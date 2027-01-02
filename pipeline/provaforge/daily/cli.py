"""python -m provaforge.daily: the steps of the run that are code."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from dataclasses import asdict
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Callable

from .. import ledger
from ..config import ENV_SCHEMA_DIR
from ..util import PipelineError, read_json
from . import ask as asking
from . import attack, backlog, claims, doors, place, preflight, progress, publish, readings, refresh, tree, worklist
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
    lines = preflight.look(args.start, args.name_prefix, args.image_prefix, args.run if args.run in ledger.LANES else "")
    code, text = preflight.verdict(lines)
    for line in lines:
        print(f"{line.state:8} {line.what:13} {line.text}")
    print(text)
    return code


def _hosts(args: argparse.Namespace) -> int:
    print("\n".join(preflight.hosts()))
    return 0


def _once(ask: Callable[[str], Any]) -> Callable[[str], Any]:
    """Asks for each address one time, so that a list can be made again in the same minute."""
    there: dict[str, Any] = {}

    def again(url: str) -> Any:
        if url not in there:
            there[url] = ask(url)
        return there[url]

    return again


def _worklist(args: argparse.Namespace) -> int:
    ledger.read(args.content / "ledger.jsonl")
    first = []
    if args.again:
        for line in json.loads(args.again.read_text(encoding="utf-8")):
            first.append(worklist.Candidate(line["id"], line["from"], line["why"]))
    ask, lane, here = _once(worklist.online(args.work)), args.run in ledger.LANES, tree.branch()
    hub = None if lane else _hub(args)
    said = ""

    def make() -> dict[str, Any]:
        more = [line for one in tree.left() if one.branch != tree.branch() for line in one.lines] + claims.lines(args.run)
        if lane:
            return backlog.make(args.content, args.day, ask, more=more, most=args.most)
        out = worklist.make(args.content, args.day, ask, reports=args.reports, first=first, more=more, most=args.most)
        if args.run == "daily" and (free := args.most - len(out["work"])) > 0:  # its own list is at its end, and then it takes what the lane for older flaws has
            out["work"] += [asdict(one) for one in backlog.candidates(backlog.batches(args.content, args.day, out["own"], more)[0], free)]
        return out

    document = make()
    if args.write and not here.startswith(tree.OF_RUNS):
        said = f"Nobody was told what this run takes: {here or 'no branch'} is no branch of a run"
    elif args.write:
        try:
            for _ in range(claims.TRIES):  # what another run has taken since is not in the next list
                if not claims.take([(one["id"], one["source"]) for one in document["work"]], args.run):
                    break
                document = make()
            else:
                raise claims.Unclaimed("others took the flaws of this list again and again")
        except claims.Unclaimed as exc:
            if lane:
                raise PipelineError(f"{exc}. Without it two runs work on the same flaw, and a lane is the guest here. So nothing was taken") from None
            said = f"Nobody could be told what this run takes: {exc}. Go on. A lane at work beside it may take one of these flaws too. Name it in the digest"
    if hub:
        document["build"] = readings.of_build(args.work, hub)
    _keep(args.out, document)
    print((backlog if lane else worklist).text(document))
    if said:
        print(said)
    if args.write:
        print(f"{worklist.put_off(document, args.run, args.content)} lines were written into the ledger")
    return 0


def _claims(args: argparse.Namespace) -> int:
    """Who works on what. Nothing else of a run is shown."""
    if args.take:
        if not args.run:
            raise PipelineError("name with --run what kind of run takes it")
        if theirs := claims.take([(name, args.source) for name in args.take], args.run):
            print(f"Somebody else works on {', '.join(theirs)}. Nothing was taken")
            return 1
        print(f"Taken: {', '.join(args.take)}")
        return 0
    if args.end:
        print(f"Free again: {', '.join(claims.end()) or 'nothing, this branch had no claim'}")
        return 0
    tree.fetch()
    for one in claims.open_():
        print(f"{one.text()}, {one.run}, at most until {(one.when + timedelta(days=claims.DAYS)).date()}")
    return 0


def _keep(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _sift(args: argparse.Namespace) -> int:
    def taken(name: str, source: str) -> bool:
        """Whether somebody else has a spare flaw that would come into the list now."""
        try:
            return tree.branch().startswith(tree.OF_RUNS) and bool(claims.take([(name, source)], args.run))
        except claims.Unclaimed:
            return False

    document, told = worklist.sift(worklist.read(args.list), args.work, args.content, args.run, taken)
    _keep(args.list, document)
    for name in told:
        print(f"{name}: no page names its condition. It was put off")
    print("Left: " + ", ".join(one["id"] for one in document["work"]))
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


def _place_test(args: argparse.Namespace) -> int:
    if wrong := asking.heard(args.work, args.cve):
        raise PipelineError("; ".join(wrong)[:600])
    print(f"{args.cve}: {doors.place_test(args.work, args.content, args.cve, args.test, run=args.run, source=args.source, scanner=args.scanner, day=args.day)['why']}")
    return 0


def _attacked(args: argparse.Namespace) -> int:
    """What the attacker needs: whether there is a check or a test to attack, and whether what was tried is enough."""
    import hashlib

    if args.test:
        raw, _, _, wrong = doors.checked(args.work, args.content, args.cve, args.test)
        if raw:
            print(f"check_sha256 {hashlib.sha256(raw).hexdigest()}")
        wrong = [*wrong, *asking.heard(args.work, args.cve)]
    else:
        raw, _, wrong = place.checked(args.work, args.cve)
    if raw and not wrong and not args.test:
        print(f"the check: {attack.accepted(args.work, args.cve)}")
        seen, wrong = attack.looked_at(args.work, args.cve, _scanner(args))
        for one in seen:
            print(f"{one['number']}. {one['name']}: {one['truth']}, as root {one['answers'].get('live_root')}, without rights {one['answers'].get('live_user')}")
    for text in wrong:
        print(text)
    return 1 if wrong else 0


def _ask(args: argparse.Namespace) -> int:
    """Looks at a machine of the attacker, writes the attempt down, and says what the check answers. Or asks a real test, or a check that is in the content."""
    from ..forge.back.container import LabError

    try:
        if args.test:
            if not args.machine:
                raise PipelineError("name the machine: ssh://ACCOUNT@ADDRESS, or the address of its web page")
            return asking.ask_test(args.work, args.content, args.cve, args.test, args.machine, args.scanner, args.attempt, args.ssh_key, args.what or "")
        if args.published:
            path = _published(args)
            if args.make:
                return asking.guest(args.work, args.content, args.cve, path, args.scanner, args.make, fixed=args.fixed)
            if args.machine:
                return asking.container(path, args.machine, args.scanner)
        elif args.make:
            print(attack.told(attack.ask_kernel(args.work, args.cve, _scanner(args), name=args.attempt, what=args.what, make=args.make, fixed=args.fixed)))
            return 0
        elif args.machine:
            print(attack.told(attack.ask(args.work, args.cve, args.machine, _scanner(args), name=args.attempt, what=args.what, arguments=args.arguments, file=args.file, process=args.process, says=args.says, because=args.because)))
            return 0
        raise PipelineError("name a container, or with --make what is done on a machine with the kernel of this flaw")
    except LabError as exc:
        raise PipelineError(str(exc)) from None


def _published(args: argparse.Namespace) -> Path:
    """The check that is in the content: the weekly run asks it, and has nothing of the run that built it."""
    path = next((path for path in (args.content / "added" / "detections" / f"{args.cve}.json", args.content / "detections" / f"{args.cve}.json") if path.is_file()), None)
    if path is None:
        raise PipelineError(f"{args.cve} has no check in the content")
    return path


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
    if first := refresh.of_nobody(args.content):
        print(f"{len(first)} checks in content/detections were not looked at: nobody has read them, and no run has made them, so there is no proof to compare with. Say so in the digest")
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


def _readings(args: argparse.Namespace) -> int:
    if args.gate:
        if args.lab is None:
            raise PipelineError("name with --lab the directory with the answers of the lab")
        return readings.read_gate(args.work, args.gate, args.lab, args.why)
    return readings.publish(_hub(args), args.work) if args.publish else readings.go_on(args.work, hub=_hub(args))


def _backlog(args: argparse.Namespace) -> int:
    print(backlog.build(args.judged, args.kev, args.day, args.out))
    return 0


def _progress(args: argparse.Namespace) -> int:
    page = progress.page(args.content, args.day, published=args.published, readings=args.readings, scans=args.scan)
    print(page)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(page + "\n", encoding="utf-8")
    return 0


def _rule(args: argparse.Namespace) -> int:
    return publish.rule(_hub(args), args.make)


LONG = 7  # runs without a new check, after which the digest says what stood in the way most often


def digest(content: Path, entries: list[dict[str, Any]], day: date, work: Path | None = None) -> str:
    """The text at the end of a run, from the ledger and from nothing that anybody remembers. entries: the lines that main did not have
    when the session began, whatever day they have and whatever the run was called."""
    last = {e["id"]: e for e in entries}
    book = ledger.read(content / "ledger.jsonl")
    lane = tree.lane_of(tree.branch())
    count, since = ledger.since_built(book, lane)
    lines = [f"Run of {day.isoformat()}" + (f" ({', '.join(sorted({e['run'] for e in entries}))})" if entries else "")]
    lines.append(f"Runs since the last new check or test: {count}" + (f" (it is of {since})" if since else ", and none was made before"))
    if count >= LONG:
        often = Counter((e.get("needs") or [e["why"].split(". ")[0][:120]])[0] for e in book if e["state"] == "put_off" and e["day"] > since and (e["run"] == lane if lane else e["run"] not in ledger.LANES))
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
    told = tree.CLONE / tree.FOR_THE_OWNER
    if told.is_file():
        print(f"For the owner: {told.read_text(encoding='utf-8').strip()}\n")
    print(digest(args.content, tree.new_lines(since=tree.began()), args.day, args.work))
    for one in tree.left():
        if one.branch != tree.branch():
            print(f"\nNot in main: {one.branch}, {len(one.lines)} lines" + (". It is older than a week, so a person decides" if one.waits_for_a_person(args.day) else "") + (", of another lane" if one.lane != tree.lane_of(tree.branch()) else ""))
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
    one.add_argument("--run", default="daily", choices=("daily", "weekly", *ledger.LANES), help="whose earlier branches are finished first")
    add("hosts", _hosts, "every host that a run may ask, for the network settings of a cloud environment")
    one = add("worklist", _worklist, "what to work on, in order, with the reason. With --write it is claimed, so that no other run takes the same", work=True, hub=True)
    one.add_argument("--run", required=True, choices=("daily", "weekly", *ledger.LANES))
    one.add_argument("--reports", type=Path, action="append", default=[], help="a file or a directory with threat reports. Only numbers of flaws are taken")
    one.add_argument("--again", type=Path, default=None, help="what the step changed has written: older checks come first")
    one.add_argument("--most", type=int, default=worklist.MOST)
    one.add_argument("--write", action="store_true", help="write the lines of the flaws that code settles")
    one.add_argument("--out", type=Path, default=ROOT / "work" / "worklist.json")
    one = add("sift", _sift, "put flaws of conditions off whose pages do not name the condition, and take spare ones in their place", work=True)
    one.add_argument("--run", required=True, choices=("daily", "weekly", *ledger.LANES))
    one.add_argument("--list", type=Path, default=ROOT / "work" / "worklist.json")
    add("machines", _machines, "the plain machines of the lab for one more reader, who sees only the words of the pages and of the program. Exit status 3: a folder waits for an answer, 1: it speaks against the lab", work=True, cve=True)
    one = add("attacked", _attacked, "the attempts of the attacker with their truth and the answers of the check, and whether they are enough", work=True, cve=True, scanner=True)
    one.add_argument("--test", default=None, help="a real test that stands alone: which text of it counts, and whether attacker.json is in order")
    one = add("ask", _ask, "look at a machine of the attacker, write the attempt down, and say what the check answers", work=True, cve=True, scanner=True)
    one.add_argument("machine", nargs="?", default="", help="a container made from an image of the lab, without a network. With --test the address of a machine")
    one.add_argument("--attempt", default="", metavar="NAME", help="a name of a few words")
    one.add_argument("--what", default="", help="what was changed, in one sentence")
    one.add_argument("--file", default="", help="the settings file of the instance that counts. Default: the packaged one")
    one.add_argument("--arguments", default="", help="in place of --file: the arguments with which the instance that counts was started")
    one.add_argument("--process", default="", help="a pattern for pgrep -f that finds this instance. Default: that of the recipe")
    one.add_argument("--says", default="", choices=["", *attack.WORDS], help="only when the program and the pages are wrong about this machine: what it is")
    one.add_argument("--because", default="", help="with --says: the reason in one sentence. It can keep the check back, and never counts for it")
    one.add_argument("--make", default="", metavar="SHELL", help="a check about the kernel: what is done on a machine with the kernel of this flaw, as a line of shell")
    one.add_argument("--fixed", action="store_true", help="with --make: the kernel with the repair")
    one.add_argument("--published", action="store_true", help="ask the check that is in the content. Nothing is written down")
    one.add_argument("--test", default=None, metavar="NAME", help="ask a real test in place of the check")
    one.add_argument("--ssh-key", type=Path, default=None, help="with --test: the key for ssh://")
    one = add("place", _place, "put a check that passed the gate and the attack into the content, with its proof and its line", work=True, cve=True, placed=True, scanner=True)
    one.add_argument("--test", action="append", default=[], help="the name of a real test in content/tests that belongs to it")
    one.add_argument("--lists", type=Path, default=None, help="the lists of published versions that the back half had. Default: lists in the work directory")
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
    one = add("readings", _readings, "a new build of the kernel: carry what code can show, and ask two readers about the rest. Exit status 3: a folder waits for an answer, start it again then", work=True, hub=True)
    one.add_argument("--publish", action="store_true", help="open the pull request. It is for the owner, and nothing merges it")
    one.add_argument("--gate", default="", metavar="NAME", help="write down that you have read a gate that changed, and that the lab has tried it. Needs --lab and --why")
    one.add_argument("--lab", type=Path, default=None, metavar="DIR", help="with --gate: the answers of the workflow lab-conditions for this build, as gh run download puts them there")
    one.add_argument("--why", default="", metavar="TEXT", help="with --gate: why it still asks for the same, in one or two sentences. The owner reads it first")
    one = add("rule", _rule, "for the owner: whether main is held by a rule and every check in it can come. With --make the policy and the rule, in two calls, and it asks on a terminal before each. Exit status 3: open a pull request again as it says, then start it again", hub=True)
    one.add_argument("--make", action="store_true")
    one = add("claims", _claims, "who works on which flaw")
    one.add_argument("--take", action="append", default=[], metavar="NAME", help="take a flaw that is on no list of a run, or the name of a package or a list. Exit status 1: somebody else has it")
    one.add_argument("--run", default="", choices=["", *claims.WORKS], help="with --take: the kind of run")
    one.add_argument("--from", default="by-name", choices=sorted(ledger.SOURCES), dest="source", help="with --take: why it is taken (default: by-name)")
    one.add_argument("--end", action="store_true", help="what the runs of this branch had is free again. Only when no session works on it any more")
    one = add("backlog", _backlog, "make the list of the attacked flaws of earlier years again, from public lists and from what readers wrote down")
    one.add_argument("--judged", type=Path, default=backlog.PATH, help="what decides about each flaw and what it waits for. Default: the list as it is")
    one.add_argument("--kev", type=Path, default=None, help="CISA's list as a file. Default: the one of today")
    one.add_argument("--out", type=Path, default=backlog.PATH)
    one = add("progress", _progress, "what scanners can get by now: attacked flaws with a check or a test, answers, and what the runs tried", hub=False)
    one.add_argument("--published", type=Path, default=None, metavar="DIR", help="a folder with what scanners pull (content). Default: the branch content-live of origin")
    one.add_argument("--readings", type=Path, default=None, metavar="FILE", help="what readings cost, and what was wrong in them. Default: the file of the repository, when there is one")
    one.add_argument("--scan", type=Path, action="append", default=[], metavar="REPORT", help="a report of the scanner as JSON: its answers on a real machine. Repeatable")
    one.add_argument("--out", type=Path, default=None, metavar="FILE", help="write the page as Markdown too")
    add("digest", _digest, "what the run says at its end, from the ledger", work=True)
    return out


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args = parser().parse_args(argv)
    try:
        if args.command in (*DECIDES, "digest") and (here := tree.branch()).startswith(readings.READINGS):
            raise PipelineError(readings.not_here(args.command, here))
        if args.command in DECIDES and "PROVASET_CLONE" not in os.environ:
            tree.only_content()
            where = tree.clean()
            # The schemas too: without a word they are looked for from the directory in which the command was started, and that is the clone.
            environment = {**os.environ, "PROVASET_CLONE": str(tree.CLONE), "PYTHONPATH": str(where / "pipeline"), ENV_SCHEMA_DIR: str(where / "schema")}
            code = subprocess.run([sys.executable, "-P", "-m", "provaforge.daily", *argv], cwd=os.getcwd(), env=environment, check=False).returncode
            if args.command in ("save", "publish") and (said := tree.follow()):
                print(said)
            return code
        return args.func(args)
    except (PipelineError, ledger.LedgerError) as exc:
        print(f"daily: {exc}", file=sys.stderr)
        return 1
