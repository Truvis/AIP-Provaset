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
from datetime import date
from pathlib import Path
from typing import Callable

from .. import onlyadds
from ..util import PipelineError
from . import tree
from .github import EVENT, FILE, FROM_MAIN, POLICY, RULE, WANTED, GitHub, Unanswered
from .issues import LABEL

MERGED, STOPPED, WAIT = 0, 1, 3
LAST_LINE = "No person has read these checks."
TWO_CALLS = 'in two calls of "python -m provaforge.daily rule --make", with a pull request opened again between them (docs/RUNBOOK.md section 7.3)'
UNTIL_THEN = "Until then the branch stays, and the next run reads it"
NO_RULE = f"No rule holds main yet, so nothing is merged without a person: {{}}. The owner makes it {TWO_CALLS}. The first makes the policy without which GitHub blocks the check \"{FROM_MAIN}\", when it is not there yet. {UNTIL_THEN}"
NOTHING = "So nothing is merged, and there is nothing to repair in content/"
NOT_STARTED = f"GitHub does not start every check: {{}}. {NOTHING}. The owner puts it right {{}}. {UNTIL_THEN}"
BY_HAND = "under Settings, Actions, Policies (docs/RUNBOOK.md section 7.3)"
WITH_A_POLICY = f'The check "{FROM_MAIN}" does not come: {{}}, and this program knows no policy that is in its way. {NOTHING}. Settings, Actions, Policy insights says what was stopped, and under Actions the owner sees whether the workflow only-adds is switched on. {UNTIL_THEN}'
OPEN_AGAIN = (f'The check "{FROM_MAIN}" did not come to this commit, and what was in its way is gone. {NOTHING}, and the owner has nothing to do. Close pull request {{1}} and open it again, then start this command again: '
              "gh api --method PATCH repos/{0}/pulls/{1} -f state=closed, and the same with state=open")  # fmt: skip
NONE_OF_CI = "none of the checks of ci came to pull request {} in {} seconds. When that stays so, something stops ci, and Settings, Actions, Policy insights says what"

# What "rule" says to the owner.
ALLOWS = (f"GitHub blocks the event {EVENT} in public repositories. The policy allows it for {FILE} alone. That is safe here: this workflow takes its program from main and starts nothing of the pull request, "
          "it has no secret, and its token can only read")  # fmt: skip
POLICY_BY_HAND = (f'By hand, on the page of the repository: Settings, on the left under Actions: Policies. When "{POLICY}" is there and is not active, set it to Active and make no second one. Else a new policy. Name: {POLICY}. Enforcement status: Active. '
                  f"Target: the one workflow {FILE}. Restrict events: {EVENT} and nothing else. Never leave the target at all workflows: the policy allows this one event alone, so every other workflow would stop")  # fmt: skip
SEE_OTHERS = ("Nobody has tried yet whether a policy for one workflow leaves the others alone. Start the workflow image by hand once (Actions, image, Run workflow) and see that it begins. Settings, Actions, Policy insights lists what was stopped. "
              f'To take the policy back: Settings, Actions, Policies, "{POLICY}", Disabled. When the rule for main is there, put that one to Disabled first')  # fmt: skip
SEE_IT = (f'To see it, close a pull request that you have opened and pushed yourself, and open it again. Take none to which somebody else has pushed: when you open it again, that counts as your push. After some minutes its list of checks has "{FROM_MAIN}", '
          "green or red, and those of ci. Then start this command again")  # fmt: skip
NOT_BEFORE = "The rule for main is not made before that. It demands these checks, and as long as one does not come it would shut main for everybody, you too"
SHUT = ("ATTENTION, main {} shut: its rule demands checks that GitHub does not start. Then nobody can merge anything, you neither. "
        "To open it: Settings, Rules, Rulesets, put the rule of main to Disabled, and back to Active when the checks were there")  # fmt: skip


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


def never(hub: GitHub, sha: str, number: int, missing: list[str], waited: int) -> tuple[str, bool, int] | None:
    """What to say about checks that do not come, whether it is for the owner, and the exit status. None: there is no reason yet, so it is waited for.

    waited: seconds, and 0 as long as there is time left. A run that GitHub has ended before it began is not waited for."""
    try:
        here = hub.newest_try(sha) if FROM_MAIN in missing else None
    except Unanswered:
        here = None
    blocked = here is not None and here.state == "blocked"
    if not blocked and (here or not waited):
        return None
    gate = hub.gate(False)
    if gate.stops:
        return NOT_STARTED.format("; ".join(gate.stops), f"{TWO_CALLS}, or by hand {BY_HAND}" if gate.none else BY_HAND), True, STOPPED
    if FROM_MAIN not in missing:
        return NONE_OF_CI.format(number, waited), True, WAIT
    what = f"GitHub ended it before it began ({here.page})" if here else "every other check is finished, and this one was never there"
    newer = gate.came and gate.last and (here is None or gate.last.at > here.at)
    if newer or here and here.at <= gate.since:
        return OPEN_AGAIN.format(hub.repo, number), False, STOPPED
    if gate.refused:
        closed = f'"{FROM_MAIN}" did not come. {what}. This session may not read the policies for Actions. When the policy is there already, close pull request {number} and open it again'
        return NOT_STARTED.format(closed, f"{TWO_CALLS}, or by hand {BY_HAND}"), True, STOPPED
    return WITH_A_POLICY.format(what), True, STOPPED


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
    pull = hub.open_pull(branch, f"{onlyadds.TITLE}{'the backlog, ' if tree.lane_of(branch) else ''}{branch.split('/', 1)[1]}", text_of(body, clone, today))
    number = pull["number"]
    say(f"pull request {number}: {branch} at {sha[:12]}")
    if lacks := hub.rule_problems():
        say(owner(clone, NO_RULE.format("; ".join(lacks))))
        return STOPPED
    end, last = clock() + patience, ""
    while True:
        found = hub.checks(sha, wanted)
        late = clock() >= end
        alone = not found.open and found.missing in ([FROM_MAIN], [name for name in wanted if name != FROM_MAIN])
        stays_away = never(hub, sha, number, found.missing, patience if late and alone else 0) if FROM_MAIN in found.missing or late and alone and found.missing else None
        if stays_away:
            say(owner(clone, stays_away[0]) if stays_away[1] else stays_away[0])
        if found.red:
            say(f"not merged. {found.text()}")
            for line in found.logs():
                say(line)
            say("Read these logs, repair what you wrote in content/, and start this again. After the second time leave the request open and say so in the digest")
            return STOPPED
        if stays_away and stays_away[2] == STOPPED:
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


def _person() -> None:
    """These are settings of the owner. A run has his account and no terminal."""
    if tree.branch().startswith((*tree.OF_RUNS, *onlyadds.FOR_A_PERSON)):
        raise PipelineError("rule --make changes settings of the repository, and this is the branch of a run. It is for the owner alone. Nothing was changed")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise PipelineError("rule --make asks a person and needs a terminal, and there is none. Nothing was changed. The owner starts it himself. Without --make it only looks")


def rule(hub: GitHub, make: bool, say: Callable[[str], None] = print, ask: Callable[[str], str] = input, person: Callable[[], None] = _person) -> int:
    """For the owner: is main held, and hold it.

    With make it goes in the one order that cannot shut main: the policy without which one check never comes, then a pull request at which every
    wanted check came after the newest change of a policy, and last the rule that demands them. Between the first and the last the owner opens a
    pull request again, so it is two calls. Each asks before it changes something. Exit status 3: open the pull request again, and start it again."""
    if make:
        person()
    shut, lacks = FROM_MAIN in hub.demanded(), hub.rule_problems()
    gate = hub.gate(bool(lacks))
    # When the policies cannot be read and the check came to the newest pull request, there is nothing to frighten anybody with.
    if shut and (gate.stops or gate.refused and not gate.came):
        say(SHUT.format("is" if gate.sure and not gate.refused else "may be"))
    for line in [*gate.stops, *gate.some]:
        say(f"missing: {line}")
    for line in gate.notes:
        say(f"note: {line}")
    if gate.refused:
        say(f"not known: whether a policy is in the way. GitHub does not show this account the policies for Actions ({gate.refused}). When you have made ours by hand and seen the checks, make the rule for main by hand too (docs/RUNBOOK.md section 7.3)")
    if gate.none or gate.refused and not gate.came:
        say(ALLOWS)
        refused = ""
        if make and gate.none:
            if not _yes(ask, f'Make the policy "{POLICY}" in {hub.repo}?'):
                return _stopped(say)
            try:
                hub.make_policy()
                gate = hub.gate(bool(lacks))
            except Unanswered as exc:
                refused = f"GitHub refuses it ({exc})"
            still = [refused] if refused else gate.stops
            say(f"still missing: {'; '.join(still)}" if still else f'made, and read again from GitHub: the policy "{POLICY}"')
            if not gate.none:
                say(SEE_OTHERS)
        if gate.none or gate.refused:
            say(POLICY_BY_HAND if make else f"Start this again with --make. {POLICY_BY_HAND}")
    for line in lacks:
        say(f"missing: {line}")
    good = not (gate.stops or gate.some or gate.refused)
    if good and gate.unseen:
        say(f"Nobody has seen yet that every wanted check comes: {gate.unseen}. {SEE_IT}")
        if shut:
            say(SHUT.format("may be"))
    if not good or gate.unseen:
        if lacks:
            say(NOT_BEFORE)
        return WAIT if good and (make or not lacks) else STOPPED
    if lacks and make:
        if there := hub.rule_there():
            say(f'The rule "{RULE}" is there already and is {there}. Put it right, and back to Active, under Settings, Rules, Rulesets. No second one is made, because then two would hold main')
            return STOPPED
        if not _yes(ask, f'Every check came. Make the rule "{RULE}" for main in {hub.repo}? From then on nobody gets anything into main without them, you neither.'):
            return _stopped(say)
        say(f"made: {hub.make_rule()}")
        try:
            hub.ask("labels", "POST", {"name": LABEL, "color": "b60205", "description": "A check says something that is not true on a machine"})
        except Unanswered:
            say(f"the label {LABEL} was not made. It is there already, or you make it on the page of the labels")
        lacks = hub.rule_problems()
        for line in lacks:
            say(f"missing: {line}")
    if not lacks:
        say("main is held: a pull request and every named check, for everybody. GitHub starts the one that takes its rule from main")
    return STOPPED if lacks else MERGED


def _yes(ask: Callable[[str], str], question: str) -> bool:
    try:
        return ask(f"{question}\nType yes. Anything else stops: ").strip().lower() == "yes"
    except EOFError:
        return False


def _stopped(say: Callable[[str], None]) -> int:
    say("Stopped. Nothing was changed")
    return STOPPED
