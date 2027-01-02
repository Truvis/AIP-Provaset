"""What may come into the repository without a person, and nothing else.

GitHub asks this program about every pull request (.github/workflows/only-adds.yml).
It runs there from the default branch, so a pull request cannot change the rules by
which it is judged. It reads the files of the pull request as data and starts none of
them. It needs Python and no package.

Who owns the repository may change everything: when they opened the pull request and
pushed last to it, or when they have approved what stands in it now. Everybody else,
also a program and also the run with an account of its own, may bring these files and
no others, whatever the branch is called:

    content/added/detections/<CVE>.json    a check
    content/added/proofs/<CVE>.json        what was tried to prove it
    content/tests/<name>.json              a real test that no person has read
    content/tests/<name>.proof.json        its proof
    content/ledger.jsonl                   new lines at its end

The same holds for the owner when the branch begins with daily/ or weekly/, or the
title with "Checks of": that is the run, which may work with the account of the owner.

A workflow, the engine, a key, an approval, a document, a file with the name of a
reader: each of them makes the check red, and nothing red is merged.

What this cannot do: tell a run with the account of the owner from the owner when it
calls its branch something else. docs/RUNBOOK.md section 7.3 says what stands against
that.

    python -m provaforge.onlyadds --base origin/main          the run itself, before it pushes
    python -m provaforge.onlyadds --pull 12 --repo OWNER/REPO --by LOGIN   on GitHub
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import urllib.parse
from typing import Any, Callable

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
    if any(not str(ref.get("url") if isinstance(ref, dict) else ref).startswith("https://") for ref in document.get("references") or []):
        out.append("it names a page without https")
    if document.get("probes"):
        out.append("it sends requests by itself")
    return out


def of_the_run(branch: str, title: str) -> bool:
    return branch.casefold().startswith(BRANCHES) or title.strip().casefold().startswith(TITLE.casefold())


def file_problems(path: str, status: str, before: bytes | None, after: bytes | None) -> list[str]:
    """What is wrong with one changed file. before and after are None when there is none."""
    if not (CHECK.fullmatch(path) or PROOF.fullmatch(path) or TEST.fullmatch(path) or path == LEDGER):
        return ["a run without a person may not touch this file"]
    if status not in ("added", "modified", "removed") or path == LEDGER and status == "removed":
        return [f"it was {status}"]
    if status != "added" and before is None:
        return ["what was there before cannot be read"]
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


Change = tuple[str, str, "bytes | None", "bytes | None"]


def judge(changes: list[Change], now: dict[str, bytes | None] | None = None) -> list[str]:
    """All problems of a pull request that no person stands behind. now has the files as
    they are today on the branch into which it goes: a person can have read one meanwhile."""
    if not changes:
        return ["nothing was changed"]
    if len(changes) > MAX_FILES:
        return [f"{len(changes)} files, and one run makes at most {MAX_FILES}"]
    out = [f"{path}: {text}" for path, status, before, after in changes for text in file_problems(path, status, before, after)]
    out += [f"{path}: a person has read it meanwhile, and only a person changes it" for path, raw in (now or {}).items() if path != LEDGER and _reader(raw)]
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


def from_git(base: str) -> tuple[list[Change], dict[str, bytes | None]]:
    """The commits of this checkout since it left base, and the same files as base has them now."""

    def git(*args: str) -> bytes:
        return subprocess.run(["git", *args], capture_output=True, check=True).stdout

    start = git("merge-base", base, "HEAD").decode().strip()
    words = git("diff", "--name-status", "--no-renames", "-z", start, "HEAD").decode().split("\0")[:-1]
    names = {"A": "added", "M": "modified", "D": "removed"}

    def files(ref: str) -> Callable[[str], bytes | None]:
        """Reads a file of a commit. None for what is not there, and for a link or another repository, as from GitHub."""
        plain = {line.partition("\t")[2] for line in git("ls-tree", "-r", "-z", ref).decode().split("\0") if line.startswith("100")}
        return lambda path: git("cat-file", "blob", f"{ref}:{path}") if path in plain else None

    before, after, now = files(start), files("HEAD"), files(base)
    changes = [(path, names.get(kind, "changed in kind"), before(path), after(path)) for kind, path in zip(words[::2], words[1::2], strict=True)]
    return changes, {path: now(path) for path, *_ in changes}


class GitHub:
    """A repository on GitHub, asked with gh, which has the read-only token of the job. An
    answer that is none ends the program with an error: not known is not "not there"."""

    def __init__(self, repo: str) -> None:
        self.repo = repo

    def ask(self, path: str, *args: str) -> Any:
        """What GitHub says, or None when it says that there is no such thing."""
        done = subprocess.run(["gh", "api", *args, f"repos/{self.repo}/{path}"], capture_output=True, check=False)
        if done.returncode == 0:
            return json.loads(done.stdout)
        said = done.stderr.decode("utf-8", "replace").strip()
        if "HTTP 404" in said:
            return None
        raise SystemExit(f"onlyadds: GitHub did not answer about {path[:100]}, so nothing is let through: {said[-200:]}")

    def need(self, path: str, *args: str) -> Any:
        if (found := self.ask(path, *args)) is None:
            raise SystemExit(f"onlyadds: GitHub knows nothing about {path[:100]}, so nothing is let through")
        return found

    def pages(self, path: str) -> list[Any]:
        return [x for page in self.need(f"{path}?per_page=100", "--paginate", "--slurp") for x in page]

    def blob(self, ref: str, path: str) -> bytes | None:
        """A file, or None when there is none and when it is a link or a folder."""
        entry = self.ask(f"contents/{urllib.parse.quote(path)}?ref={urllib.parse.quote(ref, safe='')}")
        if not isinstance(entry, dict) or entry.get("type") != "file":
            return None
        if entry.get("encoding") != "base64":  # over 1 MB
            entry = self.need(f"git/blobs/{entry['sha']}")
        return base64.b64decode(entry["content"])

    def owns(self, login: str, owner: dict[str, Any]) -> bool:
        """Whether an account may change the settings of the repository. That of a person has one owner."""
        if not login:
            return False
        if owner.get("type") == "User":
            return login.casefold() == str(owner.get("login", "")).casefold()
        return (self.ask(f"collaborators/{urllib.parse.quote(login, safe='')}/permission") or {}).get("permission") == "admin"

    def person(self, number: int, pull: dict[str, Any], by: str) -> str:
        """Why a person stands behind what is in a pull request now, or "". by is whose act has started the check: the last push, mostly."""
        owner, author = pull["base"]["repo"].get("owner") or {}, (pull.get("user") or {}).get("login", "")
        if self.owns(author, owner) and self.owns(by, owner):
            return f"{author} owns the repository and has opened it"
        last: dict[str, dict[str, Any]] = {}
        for review in self.pages(f"pulls/{number}/reviews"):
            if review.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
                last[(review.get("user") or {}).get("login", "")] = review
        for login, review in last.items():
            if review["state"] == "APPROVED" and review.get("commit_id") == pull["head"]["sha"] and login != author and self.owns(login, owner):
                return f"{login} owns the repository and has approved it as it is now"
        return ""


def from_github(hub: GitHub, number: int, pull: dict[str, Any]) -> tuple[list[Change], dict[str, bytes | None]]:
    """The files of a pull request, and the same ones on the branch into which it goes."""
    files = hub.pages(f"pulls/{number}/files")
    if len(files) > MAX_FILES:  # judge says so, and none is fetched
        return [(f["filename"], f["status"], None, None) for f in files], {}
    start, head = hub.need(f"compare/{pull['base']['sha']}...{pull['head']['sha']}")["merge_base_commit"]["sha"], pull["head"]["sha"]
    changes = [(f["filename"], f["status"], None if f["status"] == "added" else hub.blob(start, f["filename"]), None if f["status"] == "removed" else hub.blob(head, f["filename"])) for f in files]
    return changes, {f["filename"]: hub.blob(pull["base"]["ref"], f["filename"]) for f in files}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.onlyadds", description="Check that what comes without a person only adds checks")
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--base", help="compare this checkout with the place where it left this branch, for example origin/main")
    which.add_argument("--pull", type=int, help="number of a pull request on GitHub")
    parser.add_argument("--repo", default=None, help="with --pull: OWNER/REPO")
    parser.add_argument("--by", default="", help="with --pull: the account whose push or other act has started this check")
    args = parser.parse_args(argv)
    help_of_the_owner = ""
    if args.base:
        changes, now = from_git(args.base)
    else:
        if not args.repo or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
            parser.error("--pull needs --repo OWNER/REPO")
        hub = GitHub(args.repo)
        pull = hub.need(f"pulls/{args.pull}")
        run = of_the_run(pull["head"]["ref"], pull["title"])
        if not run and (why := hub.person(args.pull, pull, args.by)):
            print(f"onlyadds: {why}. Nothing to check here")
            return 0
        if (pull["head"]["repo"] or {}).get("full_name") != pull["base"]["repo"]["full_name"]:
            print("onlyadds: it comes from a fork, and nobody who owns the repository has approved it as it is now", file=sys.stderr)
            return 1
        if not run:
            help_of_the_owner = "onlyadds: everything else needs a person who owns the repository. Approve it on its page, then start this check again"
        changes, now = from_github(hub, args.pull, pull)
    wrong = judge(changes, now)
    for text in wrong:
        print(f"onlyadds: {text}", file=sys.stderr)
    if not wrong:
        print(f"onlyadds: {len(changes)} files, and all of them only add")
    elif help_of_the_owner:
        print(help_of_the_owner, file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
