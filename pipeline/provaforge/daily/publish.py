"""From the branch of a run into main, as one program that ends at the first thing that is not in order.

    python -m provaforge.daily publish --body work/body.md

1. saves what is there, and takes main in when it has moved on
2. asks the rule for pull requests and the scanner here, as GitHub will
3. pushes, and opens the pull request, or goes on with the one of this branch
4. waits until every wanted check is there by its name, has run on exactly this commit and is green
5. merges this commit and no other

It merges its own pull request and none besides: the one from the branch on which it
stands, in this repository, whose newest commit is the one that was looked at here. A
list of checks that is empty or too short is a failure and no pass.

Exit status 0: it is in main. 1: something is red or refused, and nothing was merged.
3: not finished yet. Start the same command again.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from datetime import date, datetime
from pathlib import Path
from typing import Callable

from .. import onlyadds
from . import tree
from .github import EVENT, FILE, FROM_MAIN, POLICY, WANTED, GitHub, Unanswered
from .issues import LABEL

MERGED, STOPPED, WAIT = 0, 1, 3
LAST_LINE = "No person has read these checks."
NO_RULE = "No rule holds main yet, so nothing is merged without a person: {}. The owner makes it once with \"python -m provaforge.daily rule --make\" (docs/RUNBOOK.md section 7.3). Until then the branch stays, and the next run reads it"
NOT_STARTED = (f'The check "{FROM_MAIN}" does not come: {{}}. So nothing is merged, and there is nothing to repair in content/. GitHub blocks its event {EVENT} in public repositories until a policy for Actions allows it. '
               'The owner makes that policy once with "python -m provaforge.daily rule --make", or by hand under Settings, Actions, Policies (docs/RUNBOOK.md section 7.3). Until then the branch stays, and the next run reads it')  # fmt: skip

# What "rule" says to the owner.
ALLOWS = (f"GitHub blocks the event {EVENT} in public repositories. The policy allows it for {FILE} alone. That is safe here: this workflow takes its program from main and starts nothing of the pull request, "
          "it has no secret, and its token can only read")  # fmt: skip
POLICY_BY_HAND = (f'By hand, on the page of the repository: Settings, on the left under Actions: Policies, a new policy. Name: {POLICY}. Enforcement status: Active. Target: the one workflow {FILE}. Restrict events: {EVENT} and nothing else. '
                  "Never leave the target at all workflows: the policy allows this one event alone, so every other workflow would stop")  # fmt: skip
SEE_IT = f'To see it, close any open pull request and open it again, or push to one. After some minutes its list of checks has "{FROM_MAIN}", green or red, and those of ci. Then start this command again'
NOT_BEFORE = "The rule for main is not made before that. It demands this check, and as long as the check does not come it would shut main for everybody, you too"
SHUT = (f'ATTENTION, main {{}} shut: its rule demands the check "{FROM_MAIN}", and without a policy GitHub never starts it. Then nobody can merge anything, you neither. '
        "If the check does not come in spite of a policy: Settings, Rules, Rulesets, put the rule of main to Disabled, and back to Active when the check was there")  # fmt: skip


def looked_at(clone: Path, scanner: Path, branch: str, today: date) -> list[str]:
    """What GitHub will ask, asked here: the rule for pull requests, the ledger, the tests with their proofs, and the scanner about each check."""
    content = clone / "content"
    before = os.getcwd()
    os.chdir(clone)
    try:
        out = onlyadds.judge(*onlyadds.from_git(tree.MAIN), branch=branch, today=today)
    finally:
        os.chdir(before)
    if out:
        return out
    environment = {**os.environ, "PYTHONPATH": str(tree.CODE / "pipeline")}
    with tempfile.TemporaryDirectory() as part:
        tests = [str(p) for p in sorted((content / "tests").glob("*.json")) if not p.name.endswith(".proof.json")]
        python = [sys.executable, "-m"]
        steps = [[*python, "provaforge.ledger", "--content", str(content), "check"], [*python, "provaforge.realtests", "check", "--content", str(content)], [*python, "provaforge.added", "build", "--content", str(content), "--part", part]]
        if tests:
            steps.append([str(scanner), "lint-test", *tests])
        for argv in steps:
            done = subprocess.run(argv, cwd=tree.CODE, env=environment, capture_output=True, text=True, check=False)
            if done.returncode:
                return [(done.stderr + done.stdout).strip()[-600:]]
        checks = [str(p) for p in sorted(Path(part).glob("detections/*.json"))]
        if checks:
            done = subprocess.run([str(scanner), "lint", "--only-add", *checks], capture_output=True, text=True, check=False)
            if done.returncode:
                return [f"the scanner refuses a check: {(done.stdout + done.stderr).strip()[-600:]}"]
    return []


def text_of(body: Path | None, clone: Path, today: date) -> str:
    """The text of the pull request. Without one of the run it comes from the ledger."""
    from .cli import digest

    said = body.read_text(encoding="utf-8").strip() if body and body.is_file() else digest(clone / "content", tree.new_lines(clone), today)
    return said if said.endswith(LAST_LINE) else f"{said}\n\n{LAST_LINE}"


def owner(clone: Path, text: str) -> str:
    """Keeps what only the owner can do, so that the digest begins with it and no session has to remember it."""
    path = clone / tree.FOR_THE_OWNER
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"{text}\n", encoding="utf-8")
    return text


def ended_before_it_began(hub: GitHub, sha: str) -> bool:
    """Whether GitHub has refused to start the check from the default branch at this commit. Without an answer it is waited for."""
    try:
        last = hub.newest_try(sha)
    except Unanswered:
        return False
    return last is not None and last.state == "blocked"


def publish(hub: GitHub, clone: Path, scanner: Path, today: date, *, body: Path | None = None, wanted: tuple[str, ...] = WANTED, patience: int = 540, pause: int = 20,
            say: Callable[[str], None] = print, sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> int:  # fmt: skip
    """patience: seconds after which it gives back 3, because a session does not let one command run for ever."""
    (clone / tree.FOR_THE_OWNER).unlink(missing_ok=True)
    say(tree.save(today, clone))
    branch = tree.branch(clone)
    sha = tree.git("rev-parse", "HEAD", at=clone).decode().strip()
    if not tree.new_lines(clone) and not tree.git("diff", "--name-only", f"{tree.MAIN}...HEAD", at=clone).strip():
        say("everything of this branch is in main")
        return MERGED
    if wrong := looked_at(clone, scanner, branch, today):
        for line in wrong[:20]:
            say(f"refused here: {line}")
        say("Take out what does not belong there, or put the flaw off, and start this again. No check is switched off, and nothing red is merged")
        return STOPPED
    pull = hub.open_pull(branch, f"{onlyadds.TITLE}{branch.split('/', 1)[1]}", text_of(body, clone, today))
    number = pull["number"]
    say(f"pull request {number}: {branch} at {sha[:12]}")
    if lacks := hub.rule_problems():
        say(owner(clone, NO_RULE.format("; ".join(lacks))))
        return STOPPED
    end, last = clock() + patience, ""
    while True:
        found = hub.checks(sha, wanted)
        late = clock() >= end
        never = ""
        if FROM_MAIN in found.missing and ended_before_it_began(hub, sha):
            never = "GitHub ended it before it began"
        elif late and found.missing == [FROM_MAIN] and not found.open:
            never = "every other check is finished, and this one was never there"
        if never:
            say(owner(clone, NOT_STARTED.format(never)))
        if found.red:
            say(f"not merged. {found.text()}. Read the log of the red one, repair what you wrote in content/, and start this again. After the second time leave the request open and say so in the digest")
            return STOPPED
        if never:
            return STOPPED
        if found.green:
            break
        if found.text() != last:
            say(last := found.text())
        if late:
            say("not merged yet: GitHub is not finished. Start the same command again")
            return WAIT
        sleep(pause)
    now = hub.pull_of(branch)
    if now is None or now["number"] != number or now["head"]["sha"] != sha or now.get("draft"):
        say("not merged: the pull request is not the one that was looked at any more. Start the same command again")
        return WAIT
    try:
        merged = hub.merge(number, sha)
    except Unanswered as exc:
        say(f"not merged. GitHub says: {exc}")
        # 405: it cannot be merged as it is, mostly because main has moved on. 409: the branch has moved on. Both are looked at again from the start.
        return WAIT if exc.status in (0, 405, 409, 502, 503) else STOPPED
    tree.fetch(clone)
    tree.join(clone)
    say(f"merged as {merged[:12]}. The branch stays on GitHub, where a session cannot remove one")
    return MERGED


def _policy(hub: GitHub, make: bool, shut: bool, say: Callable[[str], None]) -> datetime | None:
    """Since when GitHub lets the check from the default branch start, and None when it does not or when nobody knows."""
    refused, since = "", None
    try:
        blocks, since = hub.policy_problems()
    except Unanswered as exc:
        blocks, refused = [], str(exc)
    if not blocks and not refused:
        return since
    if shut:
        say(SHUT.format("may be" if refused else "is"))
    for line in blocks:
        say(f"missing: {line}")
    if refused:
        say(f"not known: whether a policy lets the check start. GitHub does not show this account the policies for Actions ({refused}). When you have made it by hand and seen the check, make the rule for main by hand too (docs/RUNBOOK.md section 7.3)")
    say(ALLOWS)
    if make and not refused:
        try:
            hub.make_policy()
            blocks, since = hub.policy_problems()
        except Unanswered as exc:
            blocks = [f"GitHub refuses it ({exc})"]
        if not blocks:
            say(f'made, and read again from GitHub: the policy "{POLICY}"')
            return since
        say(f"still missing: {'; '.join(blocks)}")
    say(POLICY_BY_HAND if make or refused else f"Start this again with --make. {POLICY_BY_HAND}")
    return None


def rule(hub: GitHub, make: bool, say: Callable[[str], None] = print) -> int:
    """For the owner: is main held, and hold it.

    With make it goes in the one order that cannot shut main: the policy without which one check never comes, then a pull request at which every
    wanted check was there after that, and last the rule that demands them. Between the first and the last the owner opens a pull request again, so
    it is two calls. Exit status 3: do that, and start it again."""
    shut, lacks = FROM_MAIN in hub.demanded(), hub.rule_problems()
    since = _policy(hub, make, shut, say)
    for line in lacks:
        say(f"missing: {line}")
    # A rule that is there is looked at for the one check that can stay away. A new one demands them all, so all of them have to come first.
    unseen = "" if since is None else hub.unseen(since, WANTED if lacks else (FROM_MAIN,))
    if unseen:
        say(f"The policy stands, and nobody has seen yet that every wanted check comes: {unseen}. {SEE_IT}")
        if shut:
            say(SHUT.format("may be"))
    if (since is None or unseen) and lacks:
        say(NOT_BEFORE)
    if since is None or unseen:
        return WAIT if unseen and (make or not lacks) else STOPPED
    if lacks and make:
        say(f"made: {hub.make_rule()}")
        try:
            hub.ask("labels", "POST", {"name": LABEL, "color": "b60205", "description": "A check says something that is not true on a machine"})
        except Unanswered:
            say(f"the label {LABEL} was not made. It is there already, or you make it on the page of the labels")
        lacks = hub.rule_problems()
        for line in lacks:
            say(f"missing: {line}")
    if not lacks:
        say("main is held: a pull request and every named check, for everybody. GitHub starts the one check that needs a policy")
    return STOPPED if lacks else MERGED
