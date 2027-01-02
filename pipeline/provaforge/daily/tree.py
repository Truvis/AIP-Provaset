"""The clone in which a run works: what it may change there, how its work is saved, and what earlier runs left on branches.

Three things are kept apart:

- **The clone.** Agents with a shell work in it. Only content/added, content/tests and
  the ledger change there. Anything else that changed is named, and nothing goes on.
- **The clean tree** (work/gate): main as GitHub has it, with the scanner built from it, which
  the clone uses too. What decides (place, attacked, save, publish) runs from there and takes the
  clone as data. So an agent that "repairs" the gate in the clone, to get its check through,
  changes nothing.
- **Branches daily/ and weekly/ on GitHub.** A run that was cut off left one. Its lines
  of the ledger count for the next run, and the next run brings them into main.
- **Branches backlog/** are those of a lane beside the daily agent (docs/BACKLOG.md). Their lines
  count too, and only a run of this lane goes on with them: taken by the daily agent, the
  next push of a lane at work was refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from .. import ledger
from ..onlyadds import BRANCHES, CHECK, LANES, LEDGER, OLDEST, PROOF, TEST
from ..util import PipelineError

CODE = Path(__file__).resolve().parents[3]  # the tree from which this program runs
CLONE = Path(os.environ.get("PROVASET_CLONE") or CODE)  # the tree in which the run works
MAIN = "origin/main"
PLACES = ("content/added/detections", "content/added/proofs", "content/tests", LEDGER)
OF_RUNS = (*BRANCHES, *LANES)  # branches whose work goes into main by itself
CLAIMS = "claims"  # the branch with the list of claims.py


def git(*argv: str, at: Path | None = None, check: bool = True, timeout: int = 300, text: bytes | None = None) -> bytes:
    done = subprocess.run(["git", "-c", "core.quotePath=false", *argv], cwd=at or CLONE, input=text, capture_output=True, check=False, timeout=timeout)
    if check and done.returncode:
        raise PipelineError(f"git {' '.join(argv[:3])}: {(done.stderr or done.stdout).decode('utf-8', 'replace').strip()[-300:]}")
    return done.stdout if done.returncode == 0 else b""


def _said(*argv: str, at: Path | None = None) -> str:
    return git(*argv, at=at, check=False).decode("utf-8", "replace").strip()


def may_change(path: str) -> bool:
    return bool(CHECK.fullmatch(path) or PROOF.fullmatch(path) or TEST.fullmatch(path)) or path == LEDGER


def _left_main(at: Path | None = None, base: str = MAIN) -> str:
    """The commit at which this branch has left main. A session in the cloud has the last commits only, and an older branch may begin
    before them: then the rest is fetched once. Without an answer nobody could say what the branch has changed."""
    start = _said("merge-base", base, "HEAD", at=at)
    if not start and _said("rev-parse", "--is-shallow-repository", at=at) == "true":
        git("fetch", "-q", "--unshallow", "origin", at=at, check=False, timeout=900)
        start = _said("merge-base", base, "HEAD", at=at)
    if not start:
        raise PipelineError(f"this branch has nothing in common with {base}")
    return start


def outside(at: Path | None = None, base: str = MAIN) -> list[str]:
    """Files that are not as main has them and that no run may change: written and not saved, or in a commit of this branch."""
    loose = [line[3:].split(" -> ")[-1] for line in git("status", "--porcelain", "--untracked-files=all", at=at).decode("utf-8", "replace").splitlines()]
    committed = git("diff", "--name-only", "--no-renames", _left_main(at, base), "HEAD", at=at).decode("utf-8", "replace").splitlines()
    return sorted({path for path in [*loose, *committed] if not may_change(path)})


def only_content(at: Path | None = None) -> None:
    if wrong := outside(at):
        raise PipelineError(f"{len(wrong)} files outside of content/ were changed in this clone: {', '.join(wrong[:6])}. A run repairs neither the engine nor the gate. Look at who wrote them, "
                            "put them back with \"git checkout origin/main -- PATH\" (or delete them when they are new), build what was made meanwhile again, and name it in the digest")  # fmt: skip


def branch(at: Path | None = None) -> str:
    return _said("branch", "--show-current", at=at)


def _blob(ref: str, path: str = LEDGER, at: Path | None = None) -> bytes:
    return git("cat-file", "blob", f"{ref}:{path}", at=at, check=False)


# --- what the run has made ---------------------------------------------------------------------


def fetch(at: Path | None = None) -> None:
    """main, the branches of runs and the list of what they work on. Nothing else of origin is looked at."""
    git("fetch", "-q", "--prune", "origin", "+refs/heads/main:refs/remotes/origin/main", *(f"+refs/heads/{name}*:refs/remotes/origin/{name}*" for name in (*OF_RUNS, CLAIMS)), at=at)


def join(at: Path | None = None) -> bool:
    """Takes main in when it has moved on, because GitHub merges only what has everything of main. The lines of main come first in the
    ledger, those of this branch behind them. True when something was done."""
    here = at or CLONE
    start = _left_main(here)
    if start == _said("rev-parse", MAIN, at=here):
        return False
    if start == _said("rev-parse", "HEAD", at=here):
        git("merge", "-q", "--ff-only", MAIN, at=here)
        return True
    both = ledger.joined(_blob(start, at=here), _blob(MAIN, at=here), _blob("HEAD", at=here))
    git("merge", "--no-commit", "--no-ff", MAIN, at=here, check=False)
    (here / LEDGER).write_bytes(both)
    git("add", LEDGER, at=here)
    if left := _said("diff", "--name-only", "--diff-filter=U", at=here):
        git("merge", "--abort", at=here, check=False)
        raise PipelineError(f"main has changed the same files meanwhile: {', '.join(left.splitlines()[:5])}. What is in main stays: take yours out with \"git checkout {MAIN} -- PATH\", and write a line into the ledger")
    git("commit", "-q", "--no-edit", "-m", "Take main in, its lines of the ledger first", at=here)
    return True


def save(today: date, at: Path | None = None) -> str:
    """Commits what a run may write and pushes the branch, so that a session that ends now loses only what it is working on."""
    here, name = at or CLONE, branch(at)
    if not name.startswith(OF_RUNS):
        raise PipelineError(f"this is the branch {name or 'of no name'}, and a run works on daily/ or weekly/ with something behind it, and the lane for older flaws on backlog/: git switch -c daily/{today} {MAIN}")
    only_content(here)
    there = [path for path in PLACES if (here / path).exists() or git("ls-files", "--", path, at=here).strip()]
    git("add", "-A", "--", *there, at=here)
    made = sorted({m.group(1) for path in git("diff", "--cached", "--name-only", at=here).decode().splitlines() if (m := CHECK.fullmatch(path) or TEST.fullmatch(path))})
    if git("diff", "--cached", "--name-only", at=here).strip():
        git("commit", "-q", "-m", f"Checks of {today}: {', '.join(made[:6]) or 'the ledger'}", at=here)
    fetch(here)
    joined = join(here)
    if not int(_said("rev-list", "--count", f"{MAIN}..HEAD", at=here) or 0):
        return "there is nothing to save"
    git("push", "-q", "origin", f"HEAD:refs/heads/{name}", at=here)
    git("branch", "-q", f"--set-upstream-to=origin/{name}", at=here, check=False)
    return f"{name} is on GitHub" + (", with main taken in" if joined else "")


FOR_THE_OWNER = Path("work") / "for-the-owner.txt"  # why publish merged nothing, when only the owner can change that. The digest begins with it


def begin(today: date) -> None:
    """Remembers what main was when this session began. Once a day, so that a second look at the session does not forget the first."""
    path, sha = CLONE / "work" / "began", _said("rev-parse", MAIN)
    if sha and not (path.is_file() and path.read_text().endswith(f" {today}\n")):
        path.parent.mkdir(exist_ok=True)
        path.write_text(f"{sha} {today}\n")
        (CLONE / FOR_THE_OWNER).unlink(missing_ok=True)


def began() -> str:
    """main as it was when this session began. After the last step everything of the run is in main, and compared with that one the run has done nothing."""
    path = CLONE / "work" / "began"
    sha = path.read_text().split(" ")[0] if path.is_file() else ""
    return sha if re.fullmatch(r"[0-9a-f]{40}", sha) and _said("cat-file", "-t", sha) == "commit" else MAIN


def new_lines(at: Path | None = None, since: str = MAIN) -> list[dict[str, Any]]:
    """What the ledger of this clone has and main does not: the lines of this run, whatever day it is by now and whatever it is called."""
    there = set(_blob(since, at=at).splitlines())
    path = (at or CLONE) / LEDGER
    return ledger.parse(b"".join(line + b"\n" for line in (path.read_bytes() if path.is_file() else b"").splitlines() if line not in there))


# --- what earlier runs left -----------------------------------------------------------------------


@dataclass
class Left:
    """A branch of a run that is not in main."""

    branch: str
    lines: list[dict[str, Any]]  # of its ledger, that main does not have

    def newest(self) -> str:
        return max(line["day"] for line in self.lines)

    def waits_for_a_person(self, today: date) -> bool:
        """After a week only-adds refuses its lines, and a run that goes red on the same branch every day does nothing else."""
        return date.fromisoformat(min(line["day"] for line in self.lines)) < today - timedelta(days=OLDEST)

    @property
    def lane(self) -> str:
        """"" for the daily agent and the weekly look, else the name of the lane whose runs alone go on with this branch."""
        return lane_of(self.branch)


def lane_of(branch: str) -> str:
    return next((name.rstrip("/") for name in LANES if branch.startswith(name)), "")


def left(at: Path | None = None) -> list[Left]:
    """Branches of runs whose lines are not in main, those of every lane: what one has settled is settled for all.
    A branch stays on GitHub after its merge, so the lines tell, and not the branch."""
    there = set(_blob(MAIN, at=at).splitlines())
    out = []
    for name in _said("for-each-ref", "--format=%(refname:strip=3)", *(f"refs/remotes/origin/{prefix}" for prefix in OF_RUNS), at=at).splitlines():
        raw = b"".join(line + b"\n" for line in _blob(f"origin/{name}", at=at).splitlines() if line not in there)
        try:
            lines = ledger.parse(raw)
        except ledger.LedgerError:
            continue  # its own run hears about that, and another one cannot repair it
        if lines:
            out.append(Left(name, lines))
    return sorted(out, key=lambda one: one.newest())


def known(at: Path | None = None) -> list[dict[str, Any]]:
    """Every line of a ledger that this clone can see: of main, of the branches of runs, and of its own file, which has what is not pushed yet."""
    path = (at or CLONE) / LEDGER
    main = ledger.parse(_blob(MAIN, at=at))
    out = {json.dumps(line, sort_keys=True): line for line in [*main, *(line for one in left(at) for line in one.lines), *ledger.parse(path.read_bytes() if path.is_file() else b"")]}
    return sorted(out.values(), key=lambda line: line["day"])


def clean(build: bool = True, renew: bool = False) -> Path:
    """The clean tree: main as it was when the session began, and a scanner built from it. renew: main as it is now. In the middle of a
    run it stays at its commit, because the records of the lab name the scanner that made them."""
    where = CLONE / "work" / "gate"
    there = (where / ".git").exists()
    wanted = _said("rev-parse", MAIN) if renew or not there else _said("rev-parse", "HEAD", at=where)
    if not wanted or not _blob(wanted, "pipeline/provaforge/daily/tree.py"):
        raise PipelineError(f"{MAIN} does not have this program, so there is nothing to compare the clone with")
    if not there:
        where.parent.mkdir(exist_ok=True)
        git("worktree", "prune", at=CLONE)
        git("worktree", "add", "-q", "--force", "--detach", str(where), wanted, at=CLONE)
    elif _said("rev-parse", "HEAD", at=where) != wanted or _said("status", "--porcelain", at=where):
        git("checkout", "-q", "--force", "--detach", wanted, at=where)
        git("clean", "-fdq", at=where)
    # git does not look into bin/. So the mark names the commit and the bytes, and a scanner that somebody put there is made again.
    mark, binary = where / "bin" / ".of", where / "bin" / "provaset"
    told = lambda: f"{wanted} {hashlib.sha256(binary.read_bytes()).hexdigest() if binary.is_file() else 'nothing'}"  # noqa: E731
    if build and (not mark.is_file() or mark.read_text() != told()):
        for old in (*binary.parent.glob("evalmany-*"), *binary.parent.glob("provaset")):  # Go does not write over a file that is no program
            old.unlink()
        done = subprocess.run(["make", "build"], cwd=where, capture_output=True, text=True, check=False, timeout=900)
        if done.returncode:
            raise PipelineError(f"the scanner of the clean tree was not built: {(done.stdout + done.stderr)[-300:]}")
        mark.write_text(told())
    return where


def follow(build: bool = True) -> str:
    """After main was taken in. When it brought another engine, the clone has that one now, and the clean tree still the old one. The last gate
    would then refuse every check of this session as one of another engine. So the clean tree goes along, and its scanner comes into the clone."""
    where = CLONE / "work" / "gate"
    now = _said("merge-base", MAIN, "HEAD")
    if not (where / ".git").exists() or not now or now != _said("rev-parse", MAIN):
        return ""
    before = _said("rev-parse", "HEAD", at=where)
    if before == now or not _said("diff", "--name-only", before, now, "--", ".", ":!content", ":!docs"):
        return ""
    clean(build=build, renew=True)
    take_scanner()
    return "main has brought another engine. The clean tree and the scanner are made from it now. A flaw that the lab has built and that is not placed yet needs its step 5 again"


def take_scanner() -> bool:
    """The scanner of the clean tree for the clone, byte for byte: the records of the lab name the scanner by its digest, and the last gate reads them with the other one."""
    there, here = CLONE / "work" / "gate" / "bin" / "provaset", CLONE / "bin" / "provaset"
    if not there.is_file():
        return False
    here.parent.mkdir(exist_ok=True)
    shutil.copy2(there, here)
    return True


def name_of_origin(at: Path | None = None) -> str:
    from .github import name_of

    return name_of(re.sub(r"//[^@/]*@", "//", _said("config", "--get", "remote.origin.url", at=at)))
