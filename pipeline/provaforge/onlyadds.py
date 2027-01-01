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
from typing import Any

from . import ledger

BRANCHES = ("daily/", "weekly/")
TITLE = "Checks of "
MAX_FILES = 60
MAX_BYTES = 512 * 1024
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
    if status == "removed":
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
        return out + ([] if document.get("class") == "asks" else ["only a test of the class asks may come without a person"])
    return []


def _reader(raw: bytes | None) -> bool:
    try:
        document = parse(raw) if raw else {}
    except ValueError:
        return True
    return isinstance(document, dict) and bool((document.get("provenance") or {}).get("reviewed_by"))


def judge(changes: list[tuple[str, str, bytes | None, bytes | None]]) -> list[str]:
    """All problems of a pull request of the run."""
    if not changes:
        return ["nothing was changed"]
    if len(changes) > MAX_FILES:
        return [f"{len(changes)} files, and one run makes at most {MAX_FILES}"]
    out = [f"{path}: {text}" for path, status, before, after in changes for text in file_problems(path, status, before, after)]
    if out:
        return out
    # Each new check has its line in the ledger, and each line its check.
    new = next((ledger.last(ledger.appended(before or b"", after or b"")) for path, _, before, after in changes if path == LEDGER), {})
    for path, status, _, after in changes:
        if not (match := CHECK.fullmatch(path)):
            continue
        entry = new.get(match.group(1))
        if entry is None:
            out.append(f"{path}: the ledger says nothing about it")
        elif status == "removed" and entry["state"] == "built":
            out.append(f"{path}: it was taken out, and the ledger says that it was built")
        elif status != "removed" and (entry["state"] != "built" or entry["check"]["sha256"] != hashlib.sha256(after or b"").hexdigest()):
            out.append(f"{path}: the ledger names another check")
    return out


# --- where the files come from ------------------------------------------------------------------


def from_git(base: str) -> list[tuple[str, str, bytes | None, bytes | None]]:
    """The commits of this checkout since it left base."""

    def git(*args: str) -> bytes:
        return subprocess.run(["git", *args], capture_output=True, check=True).stdout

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
            return None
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
    else:
        if not args.repo or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
            parser.error("--pull needs --repo OWNER/REPO")
        branch, title, changes = from_github(args.repo, args.pull)
        if not of_the_run(branch, title):
            print("onlyadds: this is no pull request of the run that works without a person. Nothing to check here")
            return 0
    wrong = judge(changes)
    for text in wrong:
        print(f"onlyadds: {text}", file=sys.stderr)
    if not wrong:
        print(f"onlyadds: {len(changes)} files, and all of them only add")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
