"""The ledger of the run that builds checks: content/ledger.jsonl.

One line for each decision about a flaw, in the order in which they were made. The
last line of a flaw is the one that counts. Nothing is ever changed or taken out, so
that no flaw is done twice, none is forgotten, and a person can see why.

schema/ledger.schema.json has the form. This module checks the same without any
package, because the rule for pull requests (onlyadds.py) runs without them.

    python -m provaforge.ledger check
    python -m provaforge.ledger add --id CVE-2026-0001 --run daily --from kev --state put_off --why "..." --again 2027-02-01
    python -m provaforge.ledger show --id CVE-2026-0001
    python -m provaforge.ledger alive --days 3       has a run written anything lately?
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

PATH = Path("content/ledger.jsonl")
MAX_BYTES = 8 * 1024 * 1024
CVE_RE = re.compile(r"^CVE-[0-9]{4}-([0-9]{4}|[1-9][0-9]{4,11})$")
DAY_RE = re.compile(r"^20[0-9]{2}-[0-9]{2}-[0-9]{2}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,79}$")
# What the run was, and why it took the flaw.
RUNS = ("daily", "weekly", "by-name")
SOURCES = {
    "kev": "new in CISA's list of attacked flaws",
    "reports": "a threat report calls it exploited",
    "condition": "one of the conditions that decide about many flaws",
    "attacked": "attacked, and the scanner could compare the version only",
    "test": "attacked, and its door can be tried without harm",
    "changed": "a page behind the check has changed",
    "wrong": "a user or a lab found the check wrong",
    "by-name": "somebody asked for it",
}
# built: the check is in content/added. tested: no check, and a real test in content/tests tries its door.
# put_off: later. It always names the day on which the work list offers it again, and may name what it needs.
# out: no check can say more than the version data, and nobody has to look again.
STATES = ("built", "tested", "put_off", "out")
SAYS = ("condition", "version")
AGAIN = 90  # days until a flaw is looked at again when nobody names a day
# What is missing is the session and not the flaw: no agents, a full disk, a limit on use. The next run looks at it again.
SESSION = "another-session"
FORMS = {"id": "CVE-YEAR-NUMBER", "day": "YYYY-MM-DD", "run": ", ".join(RUNS), "from": ", ".join(SOURCES), "state": ", ".join(STATES), "why": "one line of 10 to 500 characters without a long dash"}


# A run may only write behind what is there, so it cannot repair what is on main. A person can.
WHO = "A run may take out a line that it wrote itself today. One that is on main already is repaired by a person, on a branch whose name does not begin with daily/ or weekly/"


class LedgerError(Exception):
    """A line that does not belong into the ledger, in words."""


def problems(line: Any) -> list[str]:
    """What is wrong with one entry."""
    if not isinstance(line, dict):
        return ["it is no object"]
    out = []
    known = {"id", "day", "run", "from", "state", "why", "check", "test", "needs", "again", "rules"}
    if extra := sorted(line.keys() - known):
        out.append(f"unknown fields: {', '.join(map(str, extra))[:100]}")
    for name, ok in (
        ("id", lambda v: isinstance(v, str) and CVE_RE.match(v)), ("day", _is_day), ("run", lambda v: v in RUNS), ("from", lambda v: v in SOURCES), ("state", lambda v: v in STATES),
        ("why", lambda v: isinstance(v, str) and 10 <= len(v) <= 500 and v.isprintable() and "\u2014" not in v),
    ):  # fmt: skip
        if name not in line:
            out.append(f"{name} is missing")
        elif not ok(line[name]):
            out.append(f"{name} does not have its form: {FORMS[name]}")
    if "again" in line and not _is_day(line["again"]):
        out.append("again is no day")
    if line.get("state") == "put_off" and "again" not in line:
        out.append("what is put off names the day on which it is tried again, or nobody ever looks at it again")
    if "rules" in line and not (isinstance(line["rules"], str) and re.fullmatch(r"[0-9]{1,6}", line["rules"])):
        out.append("rules is no number")
    needs = line.get("needs", [])
    if not isinstance(needs, list) or len(needs) > 10 or not all(isinstance(n, str) and NAME_RE.match(n) for n in needs):
        out.append("needs is no list of names")
    check = line.get("check")
    if (line.get("state") == "built") != (check is not None):
        out.append("check belongs to a flaw that was built, and to no other")
    if check is not None:
        if not isinstance(check, dict) or check.keys() - {"sha256", "says", "tests"}:
            return [*out, "check does not have its form"]
        if not re.fullmatch(r"[0-9a-f]{64}", str(check.get("sha256", ""))) or check.get("says") not in SAYS:
            out.append("check names no digest, or not what it says")
        tests = check.get("tests", [])
        if not isinstance(tests, list) or len(tests) > 10 or not all(isinstance(n, str) and NAME_RE.match(n) for n in tests):
            out.append("check.tests is no list of names")
    test = line.get("test")
    if (line.get("state") == "tested") != (test is not None):
        out.append("test belongs to a flaw that a real test alone answers for, and to no other")
    elif test is not None and (not isinstance(test, dict) or test.keys() != {"name", "sha256"} or not NAME_RE.match(str(test["name"])) or not re.fullmatch(r"[0-9a-f]{64}", str(test["sha256"]))):
        out.append("test names no test, or no digest")
    return out


def rules_of_today() -> str:
    """The number of the rules by which readers work now. It is raised when they are told more or get other pages (forge/rules/reader.md)."""
    found = re.search(r'^version: "([0-9]+)"$', (Path(__file__).resolve().parent / "forge" / "rules" / "reader.md").read_text(encoding="utf-8"), re.M)
    return found[1] if found else "0"


def _is_day(value: Any) -> bool:
    if not isinstance(value, str) or not DAY_RE.match(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def parse(raw: bytes) -> list[dict[str, Any]]:
    """All entries. An error names the file and the line."""
    if len(raw) > MAX_BYTES:
        raise LedgerError(f"{PATH} has {len(raw)} bytes")
    if raw and not raw.endswith(b"\n"):
        raise LedgerError(f"the last line of {PATH} has no end")
    out = []
    for number, text in enumerate(raw.decode("utf-8").splitlines(), 1):
        try:
            line = json.loads(text)
        except ValueError:
            raise LedgerError(f"{PATH}, line {number} is not JSON. {WHO}") from None
        if wrong := problems(line):
            raise LedgerError(f"{PATH}, line {number}: {'; '.join(wrong)}. {WHO}")
        out.append(line)
    return out


def read(path: Path = PATH) -> list[dict[str, Any]]:
    return parse(Path(path).read_bytes()) if Path(path).is_file() else []


def last(lines: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The entry that counts for each flaw."""
    return {line["id"]: line for line in lines}


def appended(before: bytes, after: bytes) -> list[dict[str, Any]]:
    """The new entries of a ledger. Whatever was there has to be there still, to the byte, and stands first."""
    if not after.startswith(before):
        if set(before.splitlines()) <= set(after.splitlines()):
            raise LedgerError("every line is there, in another order: the lines of main come first, and the new ones behind them. \"python -m provaforge.daily save\" puts them so")
        raise LedgerError("a line of the ledger was changed or taken out. It only grows at its end")
    parse(after)
    return parse(after[len(before) :])


def joined(start: bytes, main: bytes, mine: bytes) -> bytes:
    """The ledger of a branch after main has grown: all of main, and behind it what the branch has written since it left main at start."""
    appended(start, mine), appended(start, main)
    there = set(main.splitlines(keepends=True))
    return main + b"".join(line for line in mine[len(start) :].splitlines(keepends=True) if line not in there)


def runs(lines: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """(day, run) of every run that wrote something, oldest first."""
    return sorted({(line["day"], line["run"]) for line in lines})


def since_built(lines: list[dict[str, Any]]) -> tuple[int, str]:
    """(how many runs have come and gone since the last new check or test, its day or "")"""
    made = [(line["day"], line["run"]) for line in lines if line["state"] in ("built", "tested") and line["from"] not in ("changed", "wrong")]
    return (len([r for r in runs(lines) if r > max(made)]), max(made)[0]) if made else (len(runs(lines)), "")


def alive(lines: list[dict[str, Any]], today: date, days: int) -> str:
    """"" when a run has written something lately, else what a person should know. GitHub asks this every day, because a session that never started cannot say so."""
    newest = max((line["day"] for line in lines), default="")
    if newest and date.fromisoformat(newest) >= today - timedelta(days=days):
        return ""
    return f"no run has written a line into {PATH} since {newest or 'the beginning'}. Look at the scheduled task, and at branches daily/ and weekly/ that were not merged"


def add(line: dict[str, Any], path: Path = PATH) -> None:
    if wrong := problems(line):
        raise LedgerError("; ".join(wrong))
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with Path(path).open("ab") as handle:
        handle.write((json.dumps(line, ensure_ascii=False) + "\n").encode())


def against_checks(content: Path) -> list[str]:
    """Where the ledger and the checks of the run do not say the same."""
    counts, out = last(read(Path(content) / "ledger.jsonl")), []
    there = {path.stem: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted((Path(content) / "added" / "detections").glob("*.json"))}
    for name, entry in counts.items():
        if entry["state"] == "tested" and not (Path(content) / "tests" / f"{entry['test']['name']}.json").is_file():
            out.append(f"the ledger says that the test {entry['test']['name']} answers for {name}, and there is no such test")
    for name, digest in there.items():
        entry = counts.get(name)
        if entry is None or entry["state"] != "built":
            out.append(f"{name} has a check, and the ledger does not say that it was built")
        elif entry["check"]["sha256"] != digest:
            out.append(f"{name}: the check is not the one that the ledger names")
    out += [f"the ledger says that {name} was built, and there is no check" for name, entry in counts.items() if entry["state"] == "built" and name not in there and not (Path(content) / "detections" / f"{name}.json").is_file()]
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.ledger", description="Read and extend the ledger of the run that builds checks")
    parser.add_argument("--content", type=Path, default=Path("content"), help="content directory (default: content)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="every line, and that checks and ledger say the same")
    p = sub.add_parser("show", help="every entry of one flaw, or the last day")
    p.add_argument("--id", default=None)
    p = sub.add_parser("add", help="one more entry")
    p.add_argument("--id", required=True)
    p.add_argument("--day", default=None, help="default: today")
    p.add_argument("--run", required=True, choices=RUNS)
    p.add_argument("--from", required=True, choices=sorted(SOURCES), dest="source")
    p.add_argument("--state", required=True, choices=("put_off", "out"), help="a built one is written by the step that puts the check in its place")
    p.add_argument("--why", required=True)
    p.add_argument("--again", default=None, metavar="DAY", help=f"when the work list offers it again. Without it: in {AGAIN} days, or at once when what it needs is there, and on the next day with --needs {SESSION}")
    p.add_argument("--needs", action="append", default=None, metavar="NAME", help="a work order, a lab recipe or a fact that is missing")
    p = sub.add_parser("alive", help="exit status 1 when no run has written anything for some days")
    p.add_argument("--days", type=int, default=3)
    args = parser.parse_args(argv)
    path = args.content / "ledger.jsonl"
    try:
        if args.command == "add":
            line = {"id": args.id, "day": args.day or date.today().isoformat(), "run": args.run, "from": args.source, "state": args.state, "why": args.why}
            if args.state == "put_off" and not args.again:
                args.again = (date.fromisoformat(line["day"]) + timedelta(days=1 if SESSION in (args.needs or []) else AGAIN)).isoformat()
            add(line | ({"again": args.again} if args.again else {}) | ({"needs": args.needs, "rules": rules_of_today()} if args.needs else {}), path)
            return 0
        lines = read(path)
        if args.command == "alive":
            if text := alive(lines, date.today(), args.days):
                print(f"ledger: {text}", file=sys.stderr)
            return 1 if text else 0
        if args.command == "show":
            day = max((line["day"] for line in lines), default="")
            for line in lines:
                if line["id"] == args.id if args.id else line["day"] == day:
                    print(json.dumps(line, ensure_ascii=False))
            return 0
        wrong = against_checks(args.content)
    except LedgerError as exc:
        wrong = [str(exc)]
    for text in wrong:
        print(f"ledger: {text}", file=sys.stderr)
    if not wrong:
        print(f"ledger: {len(lines)} entries about {len(last(lines))} flaws")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
