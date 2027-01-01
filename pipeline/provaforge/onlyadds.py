"""What a run that works without a person may put into the repository, and nothing else.

GitHub asks this program about every pull request (.github/workflows/only-adds.yml).
It runs there from the default branch, so a pull request cannot change the rules by
which it is judged. It reads the files of the pull request as data and starts none of
them. It needs Python and no package.

A pull request is one of the run when its branch begins with daily/ or weekly/, or
its title with "Checks of". Then it may hold these files and no others:

    content/added/detections/<CVE>.json    a check
    content/added/proofs/<CVE>.json        what was tried to prove it
    content/tests/<name>.json              a real test that no person has read
    content/tests/<name>.proof.json        its proof
    content/ledger.jsonl                   new lines at its end

A workflow, the engine, a key, an approval, a document, a file with the name of a
reader: each of them makes the check red, and the run does not merge what is red.

It adds, and it hardly takes away. A daily run changes and removes no check and no
test that is there. A weekly run makes checks again whose pages have changed, and may
take out two in two weeks (TAKEN_OUT, DAYS). One that would find less than before is
taken out and not rewritten, so that it counts. A test only gains flaws: what it asks
and how it judges is for a person, and so is every removal of a test. Whoever talks a
run into something cannot empty the content with it. More than that is a matter for a
person, who works on a branch with another name.

What this cannot do: tell a pull request of the run that calls itself something else.
docs/RUNBOOK.md section 7.3 says what stands against that.

    python -m provaforge.onlyadds --base origin/main          the run itself, before it pushes
    python -m provaforge.onlyadds --pull 12 --repo OWNER/REPO  on GitHub
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
from datetime import date, timedelta
from typing import Any

from . import ledger

BRANCHES = ("daily/", "weekly/")
TITLE = "Checks of "
MAX_FILES = 60
MAX_BYTES = 512 * 1024
TAKEN_OUT, DAYS = 2, 14  # checks that runs may take out in so many days
OLDEST = 7  # days. A new line of the ledger is from this week, or the two weeks above could be counted past
# What makes a test what it is. Only a person changes it.
OF_A_TEST = ("id", "door", "class", "at", "steps", "open_when", "shut_when", "says", "time_s")
CVE = r"CVE-[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,11})"
CHECK = re.compile(rf"content/added/detections/({CVE})\.json")
PROOF = re.compile(rf"content/added/proofs/({CVE})\.json")
TEST = re.compile(r"content/tests/([a-z0-9][a-z0-9-]{2,59})(\.proof)?\.json")
LEDGER = "content/ledger.jsonl"


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a name stands twice in one object")
    return out


def parse(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)


def claims(document: dict[str, Any]) -> list[str]:
    """What in a detection says more than a program may say. Package content has the same rules, and the scanner has the last word."""
    provenance, validation = document.get("provenance") or {}, document.get("validation") or {}
    out = []
    if provenance.get("reviewed_by"):
        out.append("it names a person who has read it")
    if provenance.get("authored_by") not in ("pipeline", "ai-assisted"):
        out.append("it does not say that a program made it")
    if validation.get("approved_by") or validation.get("may_lower"):
        out.append("it names a person who approved it, or wants to lower a priority")
    if validation.get("tier") not in ("T2", "T3"):
        out.append(f"it has the tier {str(validation.get('tier'))[:10]}")
    if document.get("probes"):
        out.append("it sends requests by itself")
    return out


def of_the_run(branch: str, title: str) -> bool:
    return branch.startswith(BRANCHES) or title.startswith(TITLE)


def file_problems(path: str, status: str, before: bytes | None, after: bytes | None) -> list[str]:
    """What is wrong with one changed file. before and after are None when there is none."""
    if not (CHECK.fullmatch(path) or PROOF.fullmatch(path) or TEST.fullmatch(path) or path == LEDGER):
        return ["a run without a person may not touch this file"]
    if status not in ("added", "modified", "removed") or path == LEDGER and status == "removed":
        return [f"it was {status}"]
    if status != "added" and before is None:
        return ["what was there cannot be read"]
    if status == "removed":
        if TEST.fullmatch(path):
            return ["only a person takes out a test, on a branch with another name"]
        return ["it names a person who has read it"] if _reader(before) else []
    if after is None:
        return ["it cannot be read"]
    if path == LEDGER:
        try:
            ledger.appended(before or b"", after)
        except (ledger.LedgerError, UnicodeDecodeError) as exc:
            return [str(exc)]
        return []
    if len(after) > MAX_BYTES:
        return [f"it has {len(after)} bytes"]
    try:
        document = parse(after)
    except (ValueError, RecursionError) as exc:
        return [f"it is not JSON: {exc}"[:200]]
    if not isinstance(document, dict):
        return ["it is no object"]
    if _reader(before):
        return ["a person has read what is there, and only a person changes it"]
    if match := CHECK.fullmatch(path):
        return ([] if document.get("id") == match.group(1) else ["it is about another flaw than its name says"]) + claims(document)
    if TEST.fullmatch(path) and not path.endswith(".proof.json"):
        out = ["it names a person who has read it"] if (document.get("provenance") or {}).get("reviewed_by") else []
        return out + ([] if document.get("class") == "asks" else ["only a test of the class asks may come without a person"]) + (_less_of_a_test(before, document) if before else [])
    return []


def _less_of_a_test(before: bytes, now: dict[str, Any]) -> list[str]:
    """A test that is there gains flaws and examples, and nothing else of it changes."""
    old = parse(before)
    out = [f"it changes {name} of a test that is there, and only a person does that" for name in OF_A_TEST if old.get(name) != now.get(name)]
    for part in ("flaws", "examples"):
        if any(one not in (now.get(part) or []) for one in old.get(part) or []):
            out.append(f"it takes {part} out of a test that is there, and only a person does that")
    return out


def _finds(raw: bytes | None) -> set[tuple[str, ...]]:
    """The packages of the systems about which a check can say that they have the flaw."""
    rows = ((parse(raw) if raw else {}).get("applicability") or {}).get("rows") or []
    return {tuple(str(row.get(k)) for k in ("ecosystem", "distro", "release", "package")) for row in rows if isinstance(row, dict) and row.get("status") != "not_affected"}


def _reader(raw: bytes | None) -> bool:
    try:
        document = parse(raw) if raw else {}
    except ValueError:
        return True
    return isinstance(document, dict) and bool((document.get("provenance") or {}).get("reviewed_by"))


def judge(changes: list[tuple[str, str, bytes | None, bytes | None]], branch: str = "", today: date | None = None) -> list[str]:
    """All problems of a pull request of the run. Only a branch weekly/ may change or take out a check that is there."""
    if not changes:
        return ["nothing was changed"]
    if len(changes) > MAX_FILES:
        return [f"{len(changes)} files, and one run makes at most {MAX_FILES}"]
    out = [f"{path}: {text}" for path, status, before, after in changes for text in file_problems(path, status, before, after)]
    if out:
        return out
    book = next(((before or b"", after or b"") for path, _, before, after in changes if path == LEDGER), (b"", b""))
    lines = ledger.appended(*book)
    if today:
        out += [f"{LEDGER}: a new line has the day {line['day']}, and the days of a run are at most {OLDEST} back" for line in lines if not today - timedelta(days=OLDEST) <= date.fromisoformat(line["day"]) <= today + timedelta(days=1)][:3]
    new = ledger.last(lines)
    # Each new check has its line in the ledger, and each line its check.
    gone = []
    for path, status, before, after in changes:
        if not (match := CHECK.fullmatch(path)):
            continue
        cve, entry = match.group(1), new.get(match.group(1))
        if entry is None:
            out.append(f"{path}: the ledger says nothing about it")
        elif status == "removed" and entry["state"] == "built":
            out.append(f"{path}: it was taken out, and the ledger says that it was built")
        elif status != "removed" and (entry["state"] != "built" or entry["check"]["sha256"] != hashlib.sha256(after or b"").hexdigest()):
            out.append(f"{path}: the ledger names another check")
        elif status != "added" and entry["from"] not in ("changed", "wrong"):
            out.append(f"{path}: it was there already, and the ledger does not say what changed or what was wrong")
        if status == "removed":
            gone.append(cve)
        elif status == "modified" and (less := sorted(_finds(before) - _finds(after))):
            out.append(f"{path}: it no longer finds {' '.join(less[0][1:])}. Take it out with its reason in the ledger, and it can be built again another day")
        if status != "added" and not branch.startswith("weekly/"):
            out.append(f"{path}: it was there already, and only the weekly run changes a check or takes one out")
    removed = {path for path, status, _, _ in changes if status == "removed"}
    out += [f"{path}: a proof goes only together with its check" for path in removed if (match := PROOF.fullmatch(path)) and f"content/added/detections/{match.group(1)}.json" not in removed]
    earlier = _taken_out(book[0], today or date.max)
    if gone and len(set(gone) | earlier) > TAKEN_OUT:
        out.append(f"{len(gone)} checks are taken out ({', '.join(gone[:5])}), and {len(earlier)} were in the last {DAYS} days. Runs may take out {TAKEN_OUT}. A person decides about more, on a branch with another name")
    # Each new or changed test has its line too, and where the test stands alone the line names these bytes.
    named = {name for line in lines if line["state"] == "built" for name in line["check"].get("tests", [])}
    alone = {line["test"]["name"]: line["test"]["sha256"] for line in lines if line["state"] == "tested"}
    for path, _, _, after in changes:
        match = TEST.fullmatch(path)
        if match and not match.group(2) and match.group(1) not in named and alone.get(match.group(1)) != hashlib.sha256(after or b"").hexdigest():
            out.append(f"{path}: the ledger does not name this test")
    return out


def _taken_out(raw: bytes, today: date) -> set[str]:
    """Flaws whose check a run has taken out in the last days, from the lines that are in main."""
    there: set[str] = set()
    out: set[str] = set()
    for line in ledger.parse(raw):
        if line["state"] == "built":
            there.add(line["id"])
        elif line["id"] in there:
            there.discard(line["id"])
            if today == date.max or date.fromisoformat(line["day"]) >= today - timedelta(days=DAYS):
                out.add(line["id"])
    return out


# --- where the files come from ------------------------------------------------------------------


def from_git(base: str) -> list[tuple[str, str, bytes | None, bytes | None]]:
    """The commits of this checkout since it left base. What is in no commit would not be judged, so there must be nothing of that kind."""

    def git(*args: str) -> bytes:
        return subprocess.run(["git", *args], capture_output=True, check=True).stdout

    if loose := git("status", "--porcelain").decode().splitlines():
        raise SystemExit(f"onlyadds: {len(loose)} files were changed and are in no commit: {', '.join(line[3:] for line in loose[:5])}. A run writes into content/ and saves it, and leaves everything else as it was")
    start = git("merge-base", base, "HEAD").decode().strip()
    words = git("diff", "--name-status", "--no-renames", "-z", start, "HEAD").decode().split("\0")[:-1]
    names = {"A": "added", "M": "modified", "D": "removed"}
    return [
        (path, names.get(kind, "changed in kind"), None if kind == "A" else git("cat-file", "blob", f"{start}:{path}"), None if kind == "D" else git("cat-file", "blob", f"HEAD:{path}"))
        for kind, path in zip(words[::2], words[1::2], strict=True)
    ]


def from_github(repo: str, number: int) -> tuple[str, str, list[tuple[str, str, bytes | None, bytes | None]]]:
    """Branch, title and files of a pull request. Asked with gh, which has the read-only token of the job."""

    def api(path: str, *args: str) -> Any:
        return json.loads(subprocess.run(["gh", "api", *args, f"repos/{repo}/{path}"], capture_output=True, check=True).stdout)

    def blob(ref: str, path: str) -> bytes | None:
        found = subprocess.run(["gh", "api", f"repos/{repo}/contents/{path}?ref={ref}"], capture_output=True, check=False)
        if found.returncode != 0:
            return None  # an answer that did not come is no file that is not there: file_problems refuses it
        entry = json.loads(found.stdout)
        if entry.get("type") != "file":
            return None
        if entry.get("encoding") != "base64":  # over 1 MB
            entry = api(f"git/blobs/{entry['sha']}")
        return base64.b64decode(entry["content"])

    pull = api(f"pulls/{number}")
    if not of_the_run(pull["head"]["ref"], pull["title"]):
        return pull["head"]["ref"], pull["title"], []
    if (pull["head"]["repo"] or {}).get("full_name") != pull["base"]["repo"]["full_name"]:
        raise SystemExit("onlyadds: a pull request of the run comes from this repository and not from a fork")
    files = [f for page in api(f"pulls/{number}/files?per_page=100", "--paginate", "--slurp") for f in page]
    start = api(f"compare/{pull['base']['sha']}...{pull['head']['sha']}")["merge_base_commit"]["sha"]
    allowed = len(files) <= MAX_FILES
    return pull["head"]["ref"], pull["title"], [
        (f["filename"], f["status"], blob(start, f["filename"]) if allowed and f["status"] != "added" else None, blob(pull["head"]["sha"], f["filename"]) if allowed and f["status"] != "removed" else None) for f in files
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.onlyadds", description="Check that a pull request of the run without a person only adds checks")
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--base", help="compare this checkout with the place where it left this branch, for example origin/main")
    which.add_argument("--pull", type=int, help="number of a pull request on GitHub")
    parser.add_argument("--repo", default=None, help="with --pull: OWNER/REPO")
    args = parser.parse_args(argv)
    if args.base:
        changes = from_git(args.base)
        branch = subprocess.run(["git", "branch", "--show-current"], capture_output=True, text=True, check=True).stdout.strip()
    else:
        if not args.repo or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
            parser.error("--pull needs --repo OWNER/REPO")
        branch, title, changes = from_github(args.repo, args.pull)
        if not of_the_run(branch, title):
            print("onlyadds: this is no pull request of the run that works without a person. Nothing to check here")
            return 0
    wrong = judge(changes, branch, date.today())
    for text in wrong:
        print(f"onlyadds: {text}", file=sys.stderr)
    if not wrong:
        print(f"onlyadds: {len(changes)} files, and all of them only add")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
