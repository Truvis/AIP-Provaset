"""Who works on which flaw. A run says it before it begins, and two runs that start in the same minute do not take the same one.

    python -m provaforge.daily claims                            who has what, and until when
    python -m provaforge.daily claims --take CVE-A --run by-name   take a flaw that is on no list of a run
    python -m provaforge.daily claims --end                      the run of this branch is over: what it had is free again

The list of the day is claimed by "worklist --write" itself, so no run has to remember it.

**One list for all.** It is the file claims.jsonl on the branch "claims" of origin, and it is in no pull request. A
run reads it, writes its flaws behind it and pushes. Git takes a push only when nobody else has pushed in between. Then
the run reads again, and makes its list again without what the other one has taken. Claims in the branches of the runs
would not do: each run pushes into its own, and two that begin together both see nothing.

**A claim is "put off for seven days"** in the eyes of every other run, and nobody has to take it back:

- It is over when the ledger has a newer line about the flaw, in main or in the branch of a run.
- It is over after seven days (DAYS). So what a run that died had taken comes back by itself.
- The next run of the same kind does not wait that long. After twenty hours (OWN_HOURS) no run of yesterday is at work
  any more, and a flaw that is attacked today must not lie for a week because a session ended in the middle.

A check and an answer to "Does it apply here?" are two kinds of work. So who reads a package for readings/, or works on a
list for rows/, claims its name here as well, and that holds up no check.

What stands in the list is of others: a line that does not have its form, or comes from tomorrow, is not there.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import secrets
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .. import ledger
from ..util import PipelineError
from . import tree

FILE = "claims.jsonl"
DAYS, OWN_HOURS = 7, 20
MOST = 60  # claims of one run. More is no work of a session, and would keep everybody else from it
TRIES = 30
OTHER_WORK = ("readings", "rows")  # kinds of work that hold up no check
WORKS = (*ledger.RUNS, *OTHER_WORK)
NOTE = "# Who works on which flaw\n\nRuns write this list before they begin (pipeline/provaforge/daily/claims.py). It is no part of the content, and it goes into no other branch.\n"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]{1,79}")


class Unclaimed(PipelineError):
    """Nobody could be told. The flaws may be taken by somebody else."""


@dataclass(frozen=True)
class Claim:
    id: str  # a flaw, or the name of a package or a list
    run: str  # the kind of run
    source: str  # the word of the ledger: why it was taken
    branch: str
    by: str  # one session. Two of them can have the same branch
    at: str  # when, UTC
    last: str  # digest of the line of the ledger that counted for the flaw then

    @property
    def when(self) -> datetime:
        return datetime.strptime(self.at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

    @property
    def work(self) -> str:
        return self.run if self.run in OTHER_WORK else "check"

    def text(self) -> str:
        return f"{self.id}: {self.branch}, since {self.at}"


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _digest(line: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(line, sort_keys=True).encode()).hexdigest()[:16]


def me(at: Path | None = None) -> str:
    """This clone. Its name lies beside git's own files, so that no step that cleans up takes it away."""
    path = (at or tree.CLONE) / tree.git("rev-parse", "--git-path", "provaset-run", at=at).decode().strip()
    if not path.is_file():
        path.write_text(secrets.token_hex(6))
    return path.read_text().strip()


def parse(raw: bytes, now: datetime) -> list[Claim]:
    """The lines that have their form, at most so many of each session."""
    out: list[Claim] = []
    count: dict[tuple[str, str], int] = {}
    for text in raw.decode("utf-8", "replace").splitlines():
        try:
            one = Claim(**json.loads(text))
            fits = all(isinstance(value, str) and len(value) <= 120 and value.isprintable() for value in asdict(one).values()) and NAME.fullmatch(one.id) and one.run in WORKS and one.source in ledger.SOURCES and one.when <= now + timedelta(hours=1)
        except (ValueError, TypeError):
            continue
        key = one.branch, one.by
        if fits and count.get(key, 0) < MOST:
            count[key] = count.get(key, 0) + 1
            out.append(one)
    return out


def _over(claim: Claim, now: datetime, lines: dict[str, list[str]], run: str = "") -> bool:
    """run: who asks. For a run of the same kind it is over sooner."""
    written = lines.get(claim.id, [])
    # A line that the claim names and that nobody here knows is newer than what was fetched. Then it is not over.
    decided = claim.work == "check" and bool(written) and (not claim.last or claim.last in written and written[-1] != claim.last)
    return decided or now - claim.when > (timedelta(hours=OWN_HOURS) if claim.run == run else timedelta(days=DAYS))


def _written(known: list[dict[str, Any]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in known:
        out.setdefault(line["id"], []).append(_digest(line))
    return out


def _list(at: Path | None) -> bytes:
    return tree._blob(f"origin/{tree.CLAIMS}", FILE, at=at)


def open_(at: Path | None = None, *, run: str = "", now: datetime | None = None) -> list[Claim]:
    """The claims that hold for this run, as they were fetched last. run "": for everybody."""
    now = now or _now()
    lines = _written(tree.known(at))
    return [one for one in parse(_list(at), now) if not _over(one, now, lines, run)]


def lines(run: str, at: Path | None = None, now: datetime | None = None) -> list[dict[str, Any]]:
    """What others work on, as lines that the work list takes like those of the ledger: put off, with the lane."""
    mine, newest = me(at), {line["id"]: line["day"] for line in tree.known(at)}
    out = []
    for one in open_(at, run=run, now=now):
        if one.by != mine and one.work == "check":
            day = max(one.when.date().isoformat(), newest.get(one.id, ""))
            out.append({"id": one.id, "day": day, "run": one.run, "from": one.source, "state": "put_off", "claimed": True, "why": f"The run on {one.branch} works on it since {one.at}.", "again": (one.when + timedelta(days=DAYS)).date().isoformat()})
    return out


def _write(some: list[Claim], text: str, at: Path | None) -> tuple[bool, str]:
    """(whether the list is in the place of the one that was fetched, why it was refused). Not there and no reason: somebody was faster."""
    before = tree._said("rev-parse", "-q", "--verify", f"refs/remotes/origin/{tree.CLAIMS}", at=at)
    raw = b"".join(json.dumps(asdict(one), sort_keys=True).encode() + b"\n" for one in some)
    blobs = [(name, tree.git("hash-object", "-w", "--stdin", at=at, text=data).decode().strip()) for name, data in (("README.md", NOTE.encode()), (FILE, raw))]
    made = tree.git("mktree", at=at, text="".join(f"100644 blob {sha}\t{name}\n" for name, sha in blobs).encode()).decode().strip()
    commit = tree.git("commit-tree", made, *(["-p", before] if before else []), "-m", text, at=at).decode().strip()
    try:
        tree.git("push", "-q", "origin", f"{commit}:refs/heads/{tree.CLAIMS}", at=at)
    except (PipelineError, subprocess.TimeoutExpired) as exc:
        _fetch(at)
        now = tree._said("rev-parse", "-q", "--verify", f"refs/remotes/origin/{tree.CLAIMS}", at=at)
        return now == commit, "" if now != before else str(exc)  # it can have come, and only the answer was lost
    return True, ""


def _fetch(at: Path | None) -> None:
    try:
        tree.fetch(at)
    except (PipelineError, subprocess.TimeoutExpired) as exc:
        raise Unclaimed(f"the list of claims cannot be read: {exc}") from None


def _until_written(change: Callable[[], tuple[list[Claim], str, list[str]] | list[str]], at: Path | None, sleep: Callable[[float], None]) -> list[str]:
    """Reads, lets change say what the list is then, and writes, until nobody was faster. change gives (the list, a text, what is given back), or only the last one when nothing has to be written."""
    refused = ""
    for _ in range(TRIES):
        _fetch(at)
        step = change()
        if isinstance(step, list):
            return step
        there, why = _write(step[0], step[1], at)
        if there:
            return step[2]
        if why and refused:
            raise Unclaimed(f"the list of claims cannot be written: {why}")
        refused = why  # once more, because a push that meets another one at the same moment is refused before the other one is there
        sleep(random.uniform(0.1, 1.5))  # noqa: S311 - so that two do not meet again and again
    raise Unclaimed(f"others wrote the list of claims {TRIES} times at the same moment")


def take(some: list[tuple[str, str]], run: str, at: Path | None = None, *, now: datetime | None = None, sleep: Callable[[float], None] = time.sleep) -> list[str]:
    """Claims all of these (flaw, source), or none of them. Gives back what somebody else has: [] when everything belongs to this run now."""
    mine, branch = me(at), tree.branch(at) or "no branch"
    names = dict(some)
    if wrong := [name for name in names if not NAME.fullmatch(name)]:
        raise PipelineError(f"{wrong[0][:80]} is no name of a flaw, a package or a list")
    work = run if run in OTHER_WORK else "check"

    def change() -> tuple[list[Claim], str, list[str]] | list[str]:
        at_ = now or _now()
        written = _written(tree.known(at))
        there = [one for one in parse(_list(at), at_) if not _over(one, at_, written)]
        same = lambda one: one.id in names and one.work == work  # noqa: E731
        if taken := {one.id for one in there if same(one) and one.by != mine and not _over(one, at_, written, run)}:
            return sorted(taken)
        own = {one.id for one in there if one.by == mine and one.work == work}
        fresh = [Claim(name, run, source, branch, mine, at_.strftime("%Y-%m-%dT%H:%M:%SZ"), (written.get(name) or [""])[-1]) for name, source in names.items() if name not in own]
        if not fresh:
            return []
        if (many := sum(one.by == mine for one in there)) + len(fresh) > MOST:
            raise PipelineError(f"{branch} has {many} claims, and one run takes at most {MOST}")
        # What a run of yesterday had, and this one takes now, does not stand there twice.
        return [*(one for one in there if not same(one) or one.by == mine), *fresh], f"{branch}: {', '.join(one.id for one in fresh[:6])}", []

    return _until_written(change, at, sleep)


def end(at: Path | None = None, sleep: Callable[[float], None] = time.sleep) -> list[str]:
    """Takes back what the runs of this branch have claimed, also those of a session that is gone."""
    branch = tree.branch(at)

    def change() -> tuple[list[Claim], str, list[str]] | list[str]:
        there = parse(_list(at), _now())
        mine = [one.id for one in there if one.branch == branch]
        return ([one for one in there if one.branch != branch], f"{branch}: over", mine) if mine else []

    return _until_written(change, at, sleep)
