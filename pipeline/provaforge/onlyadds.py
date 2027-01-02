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

The same holds for the owner when the branch begins with daily/, weekly/ or backlog/, or the
title with "Checks of": that is the run, which may work with the account of the owner.

Each branch of a run begins with the name of its lane (docs/BACKLOG.md):

    daily/     weekly/      the daily agent, and the look at older checks. They merge by themselves
    backlog/                checks for flaws of earlier years, beside the daily agent. The same files and the
                            same gate, and it merges by itself. It changes and takes out nothing that is there
    readings/  rows/        for a person. What readers say about "Does it apply here?", and version data,
                            lists and engine

A lane never gets more than the daily run has. In readings/ an answer can put a flaw behind the
others, and in rows/ a line can say "not affected", so the check is red there, as it is for
every other file. That the account of the owner has opened it counts for nothing there,
because the run may work with it. The owner approves it, or brings it in with a pull request
from a branch with another name. What such a branch holds beside its own kind of files is named.

What a lane has done says so in the ledger: a line of the run "backlog" comes from a branch
backlog/ and from no other. All runs together bring at most twelve new checks a day (NEW), a lane
beside the daily agent six of them (OF_LANES): a scanner that gets more refuses all of them.

Each check comes with its proof, which names these very bytes and says that every line of
the gate passed. So a check that did not go through the last gate does not get in by mistake.

It adds, and it hardly takes away. A daily run changes and removes no check and no
test that is there. A weekly run makes checks again whose pages have changed, at most
twelve in two weeks (MADE_AGAIN, DAYS), and may take out two (TAKEN_OUT). One whose
version rows would find less than before is taken out and not rewritten, so that it
counts. A test only gains flaws: what it asks and how it judges is for a person, and so
is every removal of a test. Whoever talks a run into something cannot empty the content
with it. More than that is a matter for a person, who works on a branch with another name.

A workflow, the engine, a key, an approval, a document, a file with the name of a
reader: each of them makes the check red, and nothing red is merged.

What this cannot do: tell a run with the account of the owner from the owner when it
calls its branch something else. docs/RUNBOOK.md section 7.3 says what stands against
that. And say whether the condition of a check that was made again still holds on every
open machine: no machine is asked here. The number in two weeks is what limits that.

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
from datetime import date, timedelta
from typing import Any, Callable

from . import ledger, versions

BRANCHES = ("daily/", "weekly/")  # the daily agent. Each of its runs finishes what an earlier one has left
LANES = ("backlog/",)  # beside it, and by itself. Nobody else finishes its branch, because its run can be at work
TITLE = "Checks of "
READINGS, ROWS = "readings/", "rows/"
FOR_A_PERSON = (READINGS, ROWS)  # branches of runs that only the owner takes in
NEW, OF_LANES = 12, 6  # new checks in a day: of all runs together, and of the lanes. A scanner takes 24 and 12 more for each day (internal/content/added.go)
MAX_FILES = 60
MAX_BYTES = 512 * 1024
TAKEN_OUT, MADE_AGAIN, DAYS = 2, 12, 14  # checks that runs may take out, and make again, in so many days. A run has six places
OLDEST = 7  # days. A new line of the ledger is from this week. What was done then can be a week younger than its line, so these days are added where DAYS are counted
# What makes a test what it is. Only a person changes it.
OF_A_TEST = ("id", "door", "class", "at", "steps", "open_when", "shut_when", "says", "time_s")
CVE = r"CVE-[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,11})"
CHECK = re.compile(rf"content/added/detections/({CVE})\.json")
PROOF = re.compile(rf"content/added/proofs/({CVE})\.json")
TEST = re.compile(r"content/tests/([a-z0-9][a-z0-9-]{2,59})(\.proof)?\.json")
LEDGER = "content/ledger.jsonl"


# What a lane for a person is made of. Whatever else is in its branch is named to the owner, who would not look for it there.
# It stops nothing that the owner has approved. ROWS may change the engine, and never what decides about a run, a key or a check.
_DECIDES = r"onlyadds|ledger|added|signing|approval|release|publish|deliver|realtests|daily/(?:place|attack|ask|publish|tree|github|gates|claims|doors)"
OF_A_PERSON = {
    READINGS: re.compile(r"pipeline/provaforge/data/applies/.+"),
    ROWS: re.compile(rf"(?!pipeline/provaforge/(?:{_DECIDES})\.py)(?!pipeline/provaforge/data/applies/|docs/RUN-PROMPTS\.md)(?:pipeline|internal|cmd|lab|schema|sources|docs|scripts)/.+|content/platforms\.json"),
}


def beside(branch: str, paths: list[str]) -> list[str]:
    """Files of a branch for a person that are not of the kind of its lane."""
    kind = next((rule for name, rule in OF_A_PERSON.items() if branch.casefold().startswith(name)), None)
    return [path for path in paths if kind and not kind.fullmatch(path)]


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a name stands twice in one object")
    return out


def parse(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)


# What provenance.model of published content says when a model wrote a part of it. Its name is for the work folder.
AGENT = "AI agent"


def claims(document: dict[str, Any]) -> list[str]:
    """What in a detection says more than a program may say. Package content has the same rules, and the scanner has the last word."""
    provenance, validation = document.get("provenance") or {}, document.get("validation") or {}
    out = []
    if provenance.get("reviewed_by"):
        out.append("it names a person who has read it")
    if provenance.get("authored_by") not in ("pipeline", "ai-assisted"):
        out.append("it does not say that a program made it")
    if provenance.get("model") not in (None, AGENT):
        out.append("it names a model")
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
    return branch.casefold().startswith((*BRANCHES, *LANES)) or title.strip().casefold().startswith(TITLE.casefold())


def file_problems(path: str, status: str, before: bytes | None, after: bytes | None) -> list[str]:
    """What is wrong with one changed file. before and after are None when there is none."""
    if not (CHECK.fullmatch(path) or PROOF.fullmatch(path) or TEST.fullmatch(path) or path == LEDGER):
        return ["a run without a person may not touch this file"]
    if status not in ("added", "modified", "removed") or path == LEDGER and status == "removed":
        return [f"it was {status}"]
    if status != "added" and before is None:
        return ["what was there before cannot be read"]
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


PLACE = ("ecosystem", "distro", "release", "package", "module")


def _rows(raw: bytes | None) -> list[dict[str, Any]]:
    """The rows by which a check can say that a machine has the flaw."""
    rows = ((parse(raw) if raw else {}).get("applicability") or {}).get("rows") or []
    return [row for row in rows if isinstance(row, dict) and row.get("status") != "not_affected"]


def _finds_less(before: bytes | None, after: bytes | None) -> list[str]:
    """Builds that the old rows call affected and the new ones do not. A build for which there was no repair may have one now."""
    now, out = _rows(after), []
    for row in _rows(before):
        here = [other for other in now if all(other.get(k) == row.get(k) for k in PLACE) and (not other.get("binaries") or set(row.get("binaries") or ["every one"]) <= set(other["binaries"]))]
        named = " ".join(str(row.get(k)) for k in PLACE[1:] if row.get(k))
        try:
            lost = not here or not _from(row, here) or row.get("fixed") and not any(_has(other, versions.below(_order(row), row["fixed"])) for other in here)
        except (versions.VersionError, KeyError, TypeError, ValueError):  # no version at all
            lost = not any(all(other.get(k) == row.get(k) for k in ("introduced", "fixed")) for other in here)
        if lost:
            out.append(named if not here else f"{named} from {row.get('introduced') or 'the first version'} to {row.get('fixed') or 'the last one'}")
    return sorted(set(out))


def _order(row: dict[str, Any]) -> str:
    """Whose order of versions counts. Those of a program without a package are plain numbers, which every order takes."""
    return versions.DEB if row["ecosystem"] == "product" else row["ecosystem"]


def _has(row: dict[str, Any], version: str) -> bool:
    order = lambda other: versions.compare(_order(row), version, other)  # noqa: E731
    return (not row.get("introduced") or order(row["introduced"]) >= 0) and (not row.get("fixed") or order(row["fixed"]) < 0)


def _from(row: dict[str, Any], here: list[dict[str, Any]]) -> bool:
    """Whether the new rows begin where the old one began, or earlier."""
    return any(_has(other, row["introduced"]) for other in here) if row.get("introduced") else any(not other.get("introduced") and (not other.get("fixed") or versions.compare(_order(row), other["fixed"], "0") > 0) for other in here)


def _proof_problem(raw: bytes | None, cve: str, check: bytes) -> str:
    """Why this is not the proof of this check, or "". It comes from the program that puts a check into the content (daily/place.py)."""
    try:
        proof = parse(raw) if raw else None
        if not isinstance(proof, dict):
            return "it comes without its proof. Only \"place\" puts a check into the content"
        if proof.get("id") != cve or proof["belongs"]["published_sha256"] != hashlib.sha256(check).hexdigest():
            return "its proof is about another check"
        open_ = [name for name, passed in proof["gate"].items() if passed != "yes"]
        return f"its proof says that {open_[0]} did not pass" if open_ else "" if proof["gate"] else "its proof has no line of the gate"
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return "its proof does not have its form"


def _reader(raw: bytes | None) -> bool:
    try:
        document = parse(raw) if raw else {}
    except ValueError:
        return True
    return isinstance(document, dict) and bool((document.get("provenance") or {}).get("reviewed_by"))


Change = tuple[str, str, "bytes | None", "bytes | None"]


def judge(changes: list[Change], now: dict[str, bytes | None] | None = None, *, branch: str = "", today: date | None = None) -> list[str]:
    """All problems of a pull request that no person stands behind. now has the files as
    they are today on the branch into which it goes: a person can have read one meanwhile.
    Only a branch weekly/ may change or take out a check that is there."""
    if not changes:
        return ["nothing was changed"]
    if len(changes) > MAX_FILES:
        return [f"{len(changes)} files, and one run makes at most {MAX_FILES}"]
    out = [f"{path}: {text}" for path, status, before, after in changes for text in file_problems(path, status, before, after)]
    out += [f"{path}: a person has read it meanwhile, and only a person changes it" for path, raw in (now or {}).items() if path != LEDGER and _reader(raw)]
    if out:
        return out
    book = next(((before or b"", after or b"") for path, _, before, after in changes if path == LEDGER), (b"", b""))
    lines = ledger.appended(*book)
    if today:
        out += [f"{LEDGER}: a new line has the day {line['day']}, and the days of a run are at most {OLDEST} back" for line in lines if not today - timedelta(days=OLDEST) <= date.fromisoformat(line["day"]) <= today + timedelta(days=1)][:3]
    out += _lane(branch, changes, book[0], lines)
    new = ledger.last(lines)
    # Each new check has its line in the ledger and its proof, and each line its check.
    gone, again = [], []
    given = {path: after for path, status, _, after in changes if status != "removed"}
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
        elif text := _proof_problem(given.get(f"content/added/proofs/{cve}.json"), cve, after or b""):
            out.append(f"{path}: {text}")
        elif status == "modified":
            again.append(cve)
            if less := _finds_less(before, after):
                out.append(f"{path}: it no longer finds {less[0]}. Take it out with its reason in the ledger, and it can be built again another day")
        if status != "added" and not branch.startswith("weekly/"):
            out.append(f"{path}: it was there already, and only the weekly run changes a check or takes one out")
    removed = {path for path, status, _, _ in changes if status == "removed"}
    out += [f"{path}: a proof goes only together with its check" for path in removed if (match := PROOF.fullmatch(path)) and f"content/added/detections/{match.group(1)}.json" not in removed]
    out += [f"{path}: a proof goes only together with its check" for path in given if (match := PROOF.fullmatch(path)) and f"content/added/detections/{match.group(1)}.json" not in given]
    earlier, made = _lately(book[0], today or date.max)
    if gone and len(set(gone) | earlier) > TAKEN_OUT:
        out.append(f"{len(gone)} checks are taken out ({', '.join(gone[:5])}), and {len(earlier)} were in the weeks before. Runs may take out {TAKEN_OUT} in {DAYS} days, and {OLDEST} more are counted because a line can be a week old. A person decides about more, on a branch with another name")
    if again and len(set(again) | made) > MADE_AGAIN:
        out.append(f"{len(again)} checks are made again ({', '.join(again[:5])}), and {len(made)} were in the weeks before. Runs may make {MADE_AGAIN} again in {DAYS} days, and {OLDEST} more are counted because a line can be a week old. A person decides about more, on a branch with another name")
    # Each new or changed test has its line too, and where the test stands alone the line names these bytes.
    named = {name for line in lines if line["state"] == "built" for name in line["check"].get("tests", [])}
    alone = {line["test"]["name"]: line["test"]["sha256"] for line in lines if line["state"] == "tested"}
    for path, _, _, after in changes:
        match = TEST.fullmatch(path)
        if match and not match.group(2) and match.group(1) not in named and alone.get(match.group(1)) != hashlib.sha256(after or b"").hexdigest():
            out.append(f"{path}: the ledger does not name this test")
    return out


def _lane(branch: str, changes: list[Change], before: bytes, lines: list[dict[str, Any]]) -> list[str]:
    """What is wrong with the lines as those of this lane, and whether a day has more new checks than a scanner takes."""
    lane = branch.casefold().startswith(LANES)
    strange = [line for line in lines if (line["run"] in ledger.LANES) is not lane]
    out = [f"{LEDGER}: the line about {strange[0]['id']} says that the run was {strange[0]['run']}, and this is the branch {branch or 'of no name'}. A line says which lane has written it"] if strange else []
    fresh = {match.group(1) for path, status, _, _ in changes if status == "added" and (match := CHECK.fullmatch(path))}
    days: dict[str, dict[str, str]] = {}  # day to flaw to run
    for line in [*ledger.parse(before), *(line for line in lines if line["id"] in fresh)]:
        if line["state"] == "built" and line["from"] not in ("changed", "wrong"):
            days.setdefault(line["day"], {})[line["id"]] = line["run"]
    for day in sorted({line["day"] for line in lines if line["id"] in fresh}):
        made = days.get(day, {})
        of_lanes = [name for name, run in made.items() if run in ledger.LANES]
        if len(made) > NEW:
            out.append(f"{len(made)} new checks on {day}. All runs together bring at most {NEW} a day, because a scanner that gets many more refuses all of them")
        if lane and len(of_lanes) > OF_LANES:
            out.append(f"{len(of_lanes)} new checks of lanes on {day}, and they bring at most {OF_LANES} a day. The other places belong to the daily agent")
    return out


def _lately(raw: bytes, today: date) -> tuple[set[str], set[str]]:
    """Flaws whose check a run has (taken out, made again) in the last days, from the lines that are in main."""
    there: set[str] = set()
    gone: set[str] = set()
    made: set[str] = set()
    for line in ledger.parse(raw):
        name, lately = line["id"], today == date.max or date.fromisoformat(line["day"]) >= today - timedelta(days=DAYS + OLDEST)
        if line["state"] == "built":
            if name in there and "again" not in line and lately:  # with a day it stays as it is, and is looked at once more
                made.add(name)
            there.add(name)
        elif name in there:
            there.discard(name)
            if lately:
                gone.add(name)
    return gone, made


# --- where the files come from ------------------------------------------------------------------


def from_git(base: str) -> tuple[list[Change], dict[str, bytes | None]]:
    """The commits of this checkout since it left base, and the same files as base has them now.
    What is in no commit would not be judged, so there must be nothing of that kind."""

    def git(*args: str) -> bytes:
        return subprocess.run(["git", *args], capture_output=True, check=True).stdout

    if loose := git("status", "--porcelain").decode().splitlines():
        raise SystemExit(f"onlyadds: {len(loose)} files were changed and are in no commit: {', '.join(line[3:] for line in loose[:5])}. A run writes into content/ and saves it, and leaves everything else as it was")
    start = git("merge-base", base, "HEAD").decode().strip()
    words = git("diff", "--name-status", "--no-renames", "-z", start, "HEAD").decode().split("\0")[:-1]
    names = {"A": "added", "M": "modified", "D": "removed"}

    def files(ref: str) -> Callable[[str], bytes | None]:
        """Reads a file of a commit. None for what is not there, and for a link or another repository, as from GitHub."""
        plain = {line.partition("\t")[2] for line in git("ls-tree", "-r", "-z", "--full-tree", ref).decode().split("\0") if line.startswith("100")}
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

    def person(self, number: int, pull: dict[str, Any], by: str, *, opened: bool = True) -> str:
        """Why a person stands behind what is in a pull request now, or "". by is whose act has started the check: the last push, mostly.
        opened: whether it is enough that the owner has opened it. For what a run may have opened with his account it is not."""
        owner, author = pull["base"]["repo"].get("owner") or {}, (pull.get("user") or {}).get("login", "")
        if opened and self.owns(author, owner) and self.owns(by, owner):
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


def _today() -> date:
    return date.today()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.onlyadds", description="Check that what comes without a person only adds checks")
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--base", help="compare this checkout with the place where it left this branch, for example origin/main")
    which.add_argument("--pull", type=int, help="number of a pull request on GitHub")
    parser.add_argument("--repo", default=None, help="with --pull: OWNER/REPO")
    parser.add_argument("--by", default="", help="with --pull: the account whose push or other act has started this check")
    args = parser.parse_args(argv)
    help_of_the_owner, always = "", []
    if args.base:
        changes, now = from_git(args.base)
        branch = subprocess.run(["git", "branch", "--show-current"], capture_output=True, text=True, check=True).stdout.strip()
    else:
        if not args.repo or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
            parser.error("--pull needs --repo OWNER/REPO")
        hub = GitHub(args.repo)
        pull = hub.need(f"pulls/{args.pull}")
        branch = pull["head"]["ref"]
        run, person = of_the_run(branch, pull["title"]), branch.casefold().startswith(FOR_A_PERSON)
        if not run and (why := hub.person(args.pull, pull, args.by, opened=not person)):
            print(f"onlyadds: {why}. Nothing to check here")
            return 0
        if (pull["head"]["repo"] or {}).get("full_name") != pull["base"]["repo"]["full_name"]:
            print("onlyadds: it comes from a fork, and nobody who owns the repository has approved it as it is now", file=sys.stderr)
            return 1
        if person:
            always = [f"a branch {branch.split('/')[0]}/ is for a person, whatever stands in it"]
        if not run:
            help_of_the_owner = "onlyadds: everything else needs a person who owns the repository. Approve it on its page, then start this check again"
            if branch.casefold().startswith(ROWS):
                help_of_the_owner = ("onlyadds: that is right. A run has changed version data, a list or the engine, and a wrong line there can say \"not affected\". Somebody who owns the repository looks at it and "
                                     "approves it on its page, then starts this check again. Or, when it was opened with that very account, brings it in from a branch with another name (docs/BACKLOG.md section 4)")  # fmt: skip
            if branch.casefold().startswith(READINGS):
                help_of_the_owner = ("onlyadds: that is right. Readers of a run have said what a flaw takes, or whether an older answer holds for a new build, and nobody else has looked. Somebody who owns the repository looks at it and "
                                     "approves it on its page, then starts this check again. Or, when it was opened with that very account, brings it in from a branch with another name (docs/BACKLOG.md section 4, and docs/AUTHORING.md section 9.1 about the kernel)")  # fmt: skip
        changes, now = from_github(hub, args.pull, pull)
        if strange := beside(branch, [path for path, *_ in changes]):
            print(f"onlyadds: LOOK AT THIS FIRST. {len(strange)} files are not what this lane is for: {', '.join(strange[:10])}", file=sys.stderr)
    wrong = judge(changes, now, branch=branch, today=_today()) or always
    for text in wrong:
        print(f"onlyadds: {text}", file=sys.stderr)
    if not wrong:
        print(f"onlyadds: {len(changes)} files, and all of them only add")
    elif help_of_the_owner:
        print(help_of_the_owner, file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
