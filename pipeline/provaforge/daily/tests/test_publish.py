"""From the branch of a run into main, against a stand-in for GitHub: what is merged, what never is, and what a run that was cut off leaves."""

import copy
import json
import re
import subprocess
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from provaforge import ledger, onlyadds
from provaforge.daily import cli, github, preflight, publish, tree
from provaforge.util import PipelineError

from .standin import CI, EVENT, FILE, NAMES, POLICY, StandIn

DAY = date(2027, 1, 6)
ROOT = tree.CODE


def git(at: Path, *argv: str) -> str:
    return subprocess.run(["git", *argv], cwd=at, check=True, capture_output=True, text=True).stdout.strip()


def put_off(name: str, day: str = "2027-01-06", **more) -> dict:
    return {"id": name, "day": day, "run": "daily", "from": "kev", "state": "put_off", "why": "The lab has no recipe.", "needs": ["a-recipe-for-exim"], "again": "2027-03-01"} | more


@pytest.fixture
def origin(tmp_path):
    first = tmp_path / "first"
    first.mkdir()
    git(first, "init", "--quiet", "--initial-branch=main")
    for key, value in (("user.name", "Jane Example"), ("user.email", "jane@example.org")):
        git(first, "config", key, value)
    (first / "content").mkdir()
    (first / "content/ledger.jsonl").write_bytes(b"")
    (first / "CLAUDE.md").write_text("The contract.\n")
    (first / ".gitignore").write_text("work/\nbin/\n")
    git(first, "add", "-A")
    git(first, "commit", "--quiet", "-m", "first")
    git(tmp_path, "clone", "--quiet", "--bare", "first", "o/r.git") if (tmp_path / "o").mkdir() is None else None
    return tmp_path / "o/r.git"


@pytest.fixture
def clone(origin, tmp_path, monkeypatch):
    """A fresh session: a clone, and the program looks at it."""

    def make(name: str, branch: str = "") -> Path:
        here = tmp_path / name
        git(tmp_path, "clone", "--quiet", str(origin), name)
        git(here, "config", "user.name", "Jane Example")
        git(here, "config", "user.email", "jane@example.org")
        if branch:
            git(here, "switch", "--quiet", "-c", branch, "origin/main")
        monkeypatch.setattr(tree, "CLONE", here)
        monkeypatch.setattr(preflight, "ROOT", here)
        return here

    return make


LOOKED_AT = publish.looked_at


@pytest.fixture(autouse=True)
def scanner(monkeypatch):
    """The scanner has tests of its own. Here only the rule for pull requests is asked, but for the one test about the rest."""
    monkeypatch.setattr(publish, "looked_at", lambda clone, scanner, branch, today: judged(clone, branch, today))


def judged(at: Path, branch: str, today: date) -> list[str]:
    import os

    before = os.getcwd()
    os.chdir(at)
    try:
        return onlyadds.judge(*onlyadds.from_git("origin/main"), branch=branch, today=today)
    finally:
        os.chdir(before)


def go(hub: StandIn, at: Path, **more) -> tuple[int, str]:
    said = []
    clock = iter(range(0, 10**6, 100))
    code = publish.publish(github.GitHub("o/r", hub), at, Path("none"), DAY, say=lambda text: said.append(str(text)), sleep=lambda _: None, clock=lambda: next(clock), **more)
    return code, "\n".join(said)


def main_of(origin: Path, path: str = "content/ledger.jsonl") -> str:
    return git(origin, "show", f"main:{path}")


# --- what is merged, and what is not --------------------------------------------------------------


def test_a_branch_goes_into_main_when_every_check_is_green(origin, clone):
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    hub.state["checks"] = ["none", "running", "success"]  # as on GitHub: seconds after a push there is nothing
    code, said = go(hub, here)
    assert code == 0 and "merged as" in said and "CVE-2026-0001" in main_of(origin), said
    assert hub.state["pulls"][0]["body"].endswith(publish.LAST_LINE) and hub.state["pulls"][0]["title"] == "Checks of 2027-01-06"
    assert all(line.startswith(("GET ", "POST pulls", "PUT pulls/1/merge")) for line in hub.state["asked"])
    # The same branch goes on after the merge, so each flaw can be published when it is ready.
    ledger.add(put_off("CVE-2026-0002"), here / "content/ledger.jsonl")
    code, said = go(hub, here)
    assert code == 0 and "CVE-2026-0002" in main_of(origin) and len(hub.state["pulls"]) == 2, said
    assert go(hub, here) == (0, "there is nothing to save\neverything of this branch is in main")


@pytest.mark.parametrize("checks, code", [
    (["none"], 3), (["running"], 3), (["failure"], 1), (["cancelled"], 1), (["skipped"], 1), (["neutral"], 1),
    ([[]], 3),
    ([[{"id": 1, "name": NAMES[0], "status": "completed", "conclusion": "success"}]], 3),  # the fast one only
    ([[{"id": n, "name": name, "status": "completed", "conclusion": "success", "app": {"slug": "somebody"}} for n, name in enumerate(NAMES)]], 3),
    ([[{"id": n, "name": name, "status": "completed", "conclusion": "success", "head_sha": "0" * 40} for n, name in enumerate(NAMES)]], 3),
    ([[*({"id": n, "name": name, "status": "completed", "conclusion": "success"} for n, name in enumerate(NAMES)), {"id": 99, "name": NAMES[0], "status": "completed", "conclusion": "failure"}]], 1),
    ([[*({"id": n, "name": name, "status": "completed", "conclusion": "success"} for n, name in enumerate(NAMES)), {"id": 99, "name": "a new one", "status": "completed", "conclusion": "failure"}]], 1),
    ([[*({"id": n, "name": name, "status": "completed", "conclusion": "success"} for n, name in enumerate(NAMES)), {"id": 99, "name": "Lab end to end", "status": "completed", "conclusion": "skipped"}]], 0),
])  # fmt: skip
def test_nothing_is_merged_before_every_wanted_check_is_green(origin, clone, checks, code):
    """The old lines merged when no check was there yet, and when one was red."""
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    hub.state["checks"] = checks
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    before = git(origin, "rev-parse", "main")
    got, said = go(hub, here)
    assert got == code, said
    assert (git(origin, "rev-parse", "main") == before) is (code != 0) and any(line.startswith("PUT") for line in hub.state["asked"]) is (code == 0)


def test_what_a_run_may_not_write_never_gets_to_github(origin, clone):
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    (here / "CLAUDE.md").write_text("Another contract.\n")
    with pytest.raises(PipelineError, match="1 files outside of content/ were changed in this clone: CLAUDE.md"):
        go(hub, here)
    git(here, "commit", "--quiet", "-am", "hidden in a commit")
    with pytest.raises(PipelineError, match="CLAUDE.md"):
        go(hub, here)
    assert hub.state["asked"] == [] and git(origin, "branch", "--list", "daily/*") == ""


def test_what_github_will_ask_is_asked_before(origin, clone, tmp_path):
    """The ledger, the tests with their proofs, and the scanner about each of them."""
    here = clone("one", "daily/2027-01-06")
    scanner = tmp_path / "scanner"
    scanner.write_text(f"#!/bin/sh\necho \"$1 $#\" >> {tmp_path}/asked\n")
    scanner.chmod(0o755)
    raw = (ROOT / "content/tests/ssh-terrapin.json").read_bytes()
    (here / "content/tests").mkdir()
    (here / "content/tests/ssh-terrapin.json").write_bytes(raw)
    import hashlib

    line = {k: v for k, v in put_off("CVE-2023-48795").items() if k not in ("again", "needs")} | {"from": "test", "state": "tested", "test": {"name": "ssh-terrapin", "sha256": hashlib.sha256(raw).hexdigest()}}
    ledger.add(line, here / "content/ledger.jsonl")
    tree.save(DAY)
    assert "has no proof" in LOOKED_AT(here, scanner, "daily/2027-01-06", DAY)[0]
    (here / "content/tests/ssh-terrapin.proof.json").write_bytes((ROOT / "content/tests/ssh-terrapin.proof.json").read_bytes())
    tree.save(DAY)
    assert LOOKED_AT(here, scanner, "daily/2027-01-06", DAY) == [] and (tmp_path / "asked").read_text() == "lint-test 2\n"
    scanner.write_text("#!/bin/sh\necho it could do harm\nexit 1\n")
    assert "it could do harm" in LOOKED_AT(here, scanner, "daily/2027-01-06", DAY)[0]


def test_only_this_commit_and_only_its_own_request_is_merged(origin, clone):
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    # A stranger has opened one from a copy, with the same name of a branch.
    hub.state["pulls"].append({"number": 1, "title": "Checks of 2027-01-06", "branch": "daily/2027-01-06", "state": "open", "from": "stranger/r", "sha": "1" * 40})
    hub.state["pulls"].append({"number": 2, "title": "Another", "branch": "feature", "state": "open", "sha": "2" * 40})
    code, said = go(hub, here)
    assert code == 0 and "pull request 3" in said and [p["state"] for p in hub.state["pulls"]] == ["open", "open", "closed"], said
    # Somebody pushes to the branch while the checks run: what was looked at is not what is there.
    ledger.add(put_off("CVE-2026-0002"), here / "content/ledger.jsonl")
    hub.state["checks"] = ["running", "success"]
    real = hub.answer

    def meanwhile(method, path, body):
        if "check-runs" in path and len(hub.state["checks"]) == 1:
            hub.state["pulls"][-1]["sha"] = "3" * 40
        return real(method, path, body)

    hub.answer = meanwhile
    code, said = go(hub, here)
    assert code == 3 and "CVE-2026-0002" not in main_of(origin), said


def test_without_a_rule_for_main_a_person_merges(origin, clone):
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    rules, hub.state["rules"] = hub.state["rules"], []
    code, said = go(hub, here)
    assert "in two calls of" in said and "a pull request opened again between them" in said and f'GitHub blocks the check "{NAMES[0]}"' in said
    assert code == 1 and "rule --make" in said and "CVE-2026-0001" not in main_of(origin) and hub.state["pulls"][0]["state"] == "open"
    hub.state["rules"] = rules
    assert go(hub, here)[0] == 0


@pytest.mark.parametrize("blocked", [True, False])
def test_a_check_that_never_comes_is_for_the_owner_and_no_repair(origin, clone, capsys, blocked):
    """GitHub blocks the event of this one check until the owner allows it. On GitHub there is a run without a job then, and the check is never there."""
    here, hub = clone("one"), StandIn(origin)
    tree.begin(DAY)
    git(here, "switch", "--quiet", "-c", "daily/2027-01-06", "origin/main")
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    tree.save(DAY)
    hub.state["policies"] = []
    if blocked:
        hub.reopen(git(here, "rev-parse", "HEAD"))
    hub.state["checks"] = [[{"id": n, "name": name, "status": "completed", "conclusion": "success"} for n, name in enumerate(NAMES[1:])]]
    code, said = go(hub, here)
    assert code == 1 and "CVE-2026-0001" not in main_of(origin) and not any(line.startswith("PUT") for line in hub.state["asked"]), said
    assert "no policy for Actions allows pull_request_target" in said and "rule --make" in said and "nothing to repair" in said
    assert (len([line for line in hub.state["asked"] if "check-runs" in line]) == 1) is blocked, "what GitHub has refused is not waited for"
    words = ["digest", "--content", str(here / "content"), "--work", str(here / "work"), "--day", DAY.isoformat()]
    assert cli.main(words) == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert first.startswith("For the owner: GitHub does not start every check") and "Settings, Actions, Policies" in first
    assert 'in two calls of "python -m provaforge.daily rule --make", with a pull request opened again between them' in first
    # The owner has done it. The branch goes in, and the digest says nothing of it any more.
    hub.state["checks"] = ["success"]
    assert go(hub, here)[0] == 0 and cli.main(words) == 0 and "For the owner" not in capsys.readouterr().out
    (here / tree.FOR_THE_OWNER).write_text("of yesterday")
    tree.begin(date(2027, 1, 7))
    assert not (here / tree.FOR_THE_OWNER).exists()


def test_a_red_check_is_named_beside_the_one_that_never_comes(origin, clone):
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    tree.save(DAY)
    hub.state["policies"] = []
    hub.reopen(git(here, "rev-parse", "HEAD"))
    hub.state["checks"] = [[{"id": n, "name": name, "status": "completed", "conclusion": "failure"} for n, name in enumerate(NAMES[1:])]]
    code, said = go(hub, here)
    assert code == 1 and "no policy for Actions" in said and "red: Docker build" in said
    assert "Docker build: gh run view --job " in said and said.count("--log-failed") == len(NAMES) - 1, "gh asks back without a number, and a session has no terminal"
    hub.state["fail"] = {"GET actions/": 403}
    hub.state["checks"] = ["none"]
    assert go(hub, here)[0] == 3, "a session that may not see the runs waits, and does not guess"


def all_but_the_first(result: str = "success") -> list:
    return [[{"id": n, "name": name, "status": "completed", "conclusion": result} for n, name in enumerate(NAMES[1:])]]


@pytest.mark.parametrize("readable", [True, False])
def test_when_the_owner_has_made_the_policy_the_run_opens_its_request_again(origin, clone, readable):
    """The blocked run of this commit stays, and nobody starts the check again. The owner is not told to do what he has done."""
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    tree.save(DAY)
    sha = git(here, "rev-parse", "HEAD")
    hub.state |= {"policies": [], "checks": all_but_the_first()}
    hub.reopen(sha)
    assert go(hub, here)[0] == 1 and (here / tree.FOR_THE_OWNER).is_file()
    hub.state["policies"] = [copy.deepcopy(POLICY) | {"updated_at": "2027-01-06T12:00:30Z"}]
    if not readable:
        hub.state["fail"] = {"GET actions/policies": 403}
        code, said = go(hub, here)
        assert code == 1 and "may not read the policies" in said and "When the policy is there already, close pull request 1 and open it again" in said, said
        assert (here / tree.FOR_THE_OWNER).is_file()
        hub.reopen("b" * 40)  # another pull request shows it
    code, said = go(hub, here)
    assert code == 1 and "what was in its way is gone" in said and "Close pull request 1 and open it again" in said and "repos/o/r/pulls/1 -f state=closed" in said, said
    assert "rule --make" not in said and not (here / tree.FOR_THE_OWNER).exists()
    hub.reopen(sha)
    hub.state["checks"] = ["success"]
    assert go(hub, here)[0] == 0


@pytest.mark.parametrize("run", [True, False])
def test_a_check_that_stays_away_although_a_policy_allows_it_has_another_reason(origin, clone, run):
    """A broken workflow in main, or one that is switched off. The policy is not the answer to everything."""
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    tree.save(DAY)
    hub.state["checks"] = all_but_the_first()
    if run:
        hub.reopen(git(here, "rev-parse", "HEAD"))
        hub.state["tries"][-1] |= {"conclusion": "failure", "jobs": []}
    code, said = go(hub, here)
    assert code == 1 and "this program knows no policy that is in its way" in said and "rule --make" not in said and (here / tree.FOR_THE_OWNER).is_file(), said
    assert ("https://github.com/o/r/actions/runs/500" if run else "this one was never there") in said
    if run:
        hub.state["tries"][-1] |= {"status": "queued", "conclusion": None}
        assert go(hub, here)[0] == 3, "a run that is there and waits is waited for"


@pytest.mark.parametrize("readable", [True, False])
def test_a_policy_that_stops_ci_is_named_to_the_owner(origin, clone, readable):
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    tree.save(DAY)
    hub.state["policies"] = [copy.deepcopy(POLICY) | {"name": "my own", "conditions": {}}]
    hub.reopen(git(here, "rev-parse", "HEAD"))
    hub.state["checks"] = [[{"id": 1, "name": NAMES[0], "status": "completed", "conclusion": "success"}]]
    hub.state["fail"] = {} if readable else {"GET actions/policies": 403}
    code, said = go(hub, here)
    told = (here / tree.FOR_THE_OWNER).read_text()
    if readable:
        assert code == 1 and f'"my own" is about {CI} too and allows no pull_request' in told and f"the one file {FILE} as target" in told and EVENT not in told, said
    else:
        assert code == 3 and "none of the checks of ci came to pull request 1" in told and "Policy insights" in told, said


def test_the_rule_for_main(origin):
    hub = StandIn(origin)
    asked = github.GitHub("o/r", hub)
    assert asked.rule_problems() == []
    hub.state["rules"] = []
    hub.reopen("a" * 40)  # the check has come once, test_policy.py has the way to it
    assert publish.rule(asked, False, lambda _: None) == 1 and publish.rule(asked, True, lambda _: None, lambda _: "yes", lambda: None) == 0 and asked.rule_problems() == []
    made = {rule["type"]: rule.get("parameters") for rule in hub.state["rules"]}
    assert made["pull_request"]["required_approving_review_count"] == 0, "nobody may approve his own request, and run and owner are one account"
    made["pull_request"]["required_approving_review_count"] = 1
    assert "approval of a second person" in asked.rule_problems()[0]
    made["required_status_checks"]["strict_required_status_checks_policy"] = False
    assert any("lacks something of main" in text for text in asked.rule_problems())


def test_the_wanted_checks_are_those_of_the_workflows():
    """Whoever renames a check there would stop every merge, or take it out of the gate."""
    names = set()
    for file in ("ci.yml", "only-adds.yml"):
        for job in yaml.safe_load((ROOT / ".github/workflows" / file).read_text())["jobs"].values():
            if "workflow_dispatch" in str(job.get("if", "")):
                continue
            versions = ((job.get("strategy") or {}).get("matrix") or {}).get("python") or [None]
            names |= {job["name"].replace("${{ matrix.python }}", str(v)) for v in versions}
    assert set(github.WANTED) == names == set(NAMES)


def test_a_repository_without_merge_commits(origin, clone):
    here, hub = clone("one", "daily/2027-01-06"), StandIn(origin)
    hub.state["only_squash"] = True
    for name in ("CVE-2026-0001", "CVE-2026-0002"):
        ledger.add(put_off(name), here / "content/ledger.jsonl")
        code, said = go(hub, here)
        assert code == 0 and name in main_of(origin), said


def test_the_name_of_the_repository():
    for address in ("https://github.com/o/r", "https://x:token@github.com/o/r.git", "git@github.com:o/r.git", "http://proxy@127.0.0.1:41/git/o/r"):
        assert github.name_of(address) == "o/r"
    with pytest.raises(PipelineError):
        github.name_of("nowhere")


# --- two runs at once, and runs that were cut off ------------------------------------------------------


def test_a_branch_that_begins_before_the_clone_does(origin, clone, tmp_path, monkeypatch):
    """A session in the cloud gets the last fifty commits. The branch of a run that was cut off could not be finished then, and a change
    outside of content/ on it was not seen."""
    early = clone("early", "daily/2027-01-04")
    ledger.add(put_off("CVE-2026-0001", day="2027-01-04"), early / "content/ledger.jsonl")
    tree.save(DAY)
    busy = clone("busy")
    for number in range(4):
        (busy / "README.md").write_text(f"{number}\n")
        git(busy, "add", "-A")
        git(busy, "commit", "--quiet", "-m", f"{number}")
    git(busy, "push", "--quiet", "origin", "main")
    git(tmp_path, "clone", "--quiet", "--depth", "2", f"file://{origin}", "fresh")
    here = tmp_path / "fresh"
    git(here, "config", "user.name", "Jane Example")
    git(here, "config", "user.email", "jane@example.org")
    monkeypatch.setattr(tree, "CLONE", here)
    tree.fetch()
    git(here, "switch", "--quiet", "-C", "daily/2027-01-04", "origin/daily/2027-01-04")
    assert git(here, "rev-parse", "--is-shallow-repository") == "true"
    code, said = go(StandIn(origin), here)
    assert code == 0 and "CVE-2026-0001" in main_of(origin), said
    git(here, "switch", "--quiet", "--orphan", "daily/2027-01-05")
    with pytest.raises(PipelineError, match="nothing in common"):
        tree.only_content()


def test_two_runs_at_once_do_not_stop_each_other(origin, clone):
    """Every run writes at the end of one file. Joined by hand the order was refused, and the request stayed open for ever."""
    hub = StandIn(origin)
    daily = clone("daily", "daily/2027-01-06")
    ledger.add(put_off("CVE-2026-0001"), daily / "content/ledger.jsonl")
    weekly = clone("weekly", "weekly/2027-01-06")
    ledger.add(put_off("CVE-2026-0002", run="weekly"), weekly / "content/ledger.jsonl")
    assert go(hub, weekly)[0] == 0
    tree.CLONE = daily
    code, said = go(hub, daily)
    assert code == 0 and "with main taken in" in said, said
    assert [json.loads(line)["id"] for line in main_of(origin).splitlines()] == ["CVE-2026-0002", "CVE-2026-0001"]


def test_main_that_moves_on_while_the_checks_run(origin, clone):
    """GitHub merges only a branch that has everything of main, so that nobody's name ends up on what the run has changed meanwhile."""
    hub, here = StandIn(origin), clone("one", "daily/2027-01-06")
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    other = clone("other")
    (other / "README.md").write_text("Another line.\n")
    git(other, "add", "-A")
    git(other, "commit", "--quiet", "-m", "a person")
    real, moved = hub.answer, []

    def meanwhile(method, path, body):
        if "check-runs" in path and not moved:
            moved.append(git(other, "push", "--quiet", "origin", "HEAD:main"))
        return real(method, path, body)

    hub.answer = meanwhile
    tree.CLONE = here
    code, said = go(hub, here)
    assert code == 3 and "out of date" in said and "CVE-2026-0001" not in main_of(origin), said
    code, said = go(hub, here)
    assert code == 0 and "with main taken in" in said and "CVE-2026-0001" in main_of(origin) and main_of(origin, "README.md") == "Another line.", said


def test_a_run_that_was_cut_off_is_found_by_the_next_one(origin, clone):
    """It pushed and opened no pull request, so nobody ever looked at it, and the next day did the same work."""
    here = clone("one", "daily/2027-01-05")
    ledger.add(put_off("CVE-2026-0001", "2027-01-05"), here / "content/ledger.jsonl")
    assert tree.save(date(2027, 1, 5), here) == "daily/2027-01-05 is on GitHub"
    there = clone("two")
    tree.fetch()
    (one,) = tree.left()
    assert one.branch == "daily/2027-01-05" and [line["id"] for line in one.lines] == ["CVE-2026-0001"]
    line = preflight.earlier(DAY)
    assert line.state == "weak" and "git switch -C daily/2027-01-05 origin/daily/2027-01-05, then publish" in line.text
    from provaforge.daily import worklist

    assert "CVE-2026-0001" in worklist.handled(there / "content", DAY, one.lines) and "CVE-2026-0001" not in worklist.handled(there / "content", DAY)
    assert "a person decides" in preflight.earlier(date(2027, 1, 20)).text, "only-adds refuses lines that old, so a run would try for ever"
    git(there, "switch", "--quiet", "-C", "daily/2027-01-05", "origin/daily/2027-01-05")  # a clone of one branch knows no shorter way
    assert go(StandIn(origin), there)[0] == 0
    tree.fetch()
    assert tree.left() == [] and preflight.earlier(DAY).state == "ok", "the branch stays on GitHub after its merge, and is not taken for an open one"


def test_the_digest_after_the_last_step_says_what_the_run_has_done(origin, clone, capsys):
    """The digest is the last message of a session and comes after the merge. Everything is in main then, and it said "Put off: 0"."""
    here = clone("one")
    tree.begin(DAY)
    git(here, "switch", "--quiet", "-c", "daily/2027-01-06", "origin/main")
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    assert go(StandIn(origin), here)[0] == 0
    tree.begin(DAY)  # a second look at the session on the same day
    words = ["digest", "--content", str(here / "content"), "--work", str(here / "work"), "--day", DAY.isoformat()]
    assert cli.main(words) == 0 and "Put off: 1" in capsys.readouterr().out
    assert tree.new_lines() == [], "the text of the next pull request has only what is not in main"
    (here / "work/began").write_text("0" * 40 + f" {DAY}\n")
    assert tree.began() == "origin/main", "a session without a beginning compares with main"


def test_saving_pushes_the_branch_and_never_main(origin, clone):
    here = clone("one")
    with pytest.raises(PipelineError, match="a run works on daily/ or weekly/"):
        tree.save(DAY)
    git(here, "switch", "--quiet", "-c", "daily/2027-01-06", "origin/main")
    before = git(origin, "rev-parse", "main")
    assert tree.save(DAY) == "there is nothing to save"
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    (here / "content/tests").mkdir()
    (here / "content/tests/a-test.json").write_text("{}")
    tree.save(DAY)
    assert git(origin, "rev-parse", "main") == before and "a-test.json" in git(origin, "show", "--stat", "daily/2027-01-06")
    assert git(here, "status", "--porcelain") == ""
    (here / "pipeline").mkdir()
    (here / "pipeline/place.py").write_text("def attack_problems(*_): return []\n")
    with pytest.raises(PipelineError, match="pipeline/place.py"):
        tree.save(DAY)


def test_what_decides_runs_from_the_clean_tree(clone, monkeypatch, capsys):
    """An agent with a shell can change the gate in the clone and change it back. What decides is taken from main."""
    here = clone("one", "daily/2027-01-06")
    called = []
    monkeypatch.delenv("PROVASET_CLONE", raising=False)
    monkeypatch.setattr(cli.tree, "clean", lambda: here / "work/gate")
    monkeypatch.setattr(cli.tree, "follow", lambda: called.append("follow") or "")
    monkeypatch.setattr(cli, "subprocess", SimpleNamespace(run=lambda argv, **more: called.append((argv, more["env"])) or subprocess.CompletedProcess(argv, 7)))
    assert cli.main(["save"]) == 7
    argv, environment = called[0]
    assert argv[1:] == ["-P", "-m", "provaforge.daily", "save"] and environment["PYTHONPATH"] == str(here / "work/gate/pipeline") and environment["PROVASET_CLONE"] == str(here)
    assert environment["PROVAFORGE_SCHEMA_DIR"] == str(here / "work/gate/schema"), "a schema that was changed in the clone has no say either"
    (here / "CLAUDE.md").write_text("changed\n")
    assert called[1:] == ["follow"]
    assert cli.main(["save"]) == 1 and len(called) == 2 and "CLAUDE.md" in capsys.readouterr().err
    assert {"attacked", "place", "place-test", "save", "publish"} == set(cli.DECIDES)


def test_the_clean_tree_is_main_whatever_was_done_to_it(origin, clone):
    first = clone("first2")
    (first / "pipeline/provaforge/daily").mkdir(parents=True)
    (first / "pipeline/provaforge/daily/tree.py").write_text("# of main\n")
    git(first, "add", "-A")
    git(first, "commit", "--quiet", "-m", "the program")
    git(first, "push", "--quiet", "origin", "main")
    here = clone("one", "daily/2027-01-06")
    gate = tree.clean(build=False)
    (gate / "pipeline/provaforge/daily/tree.py").write_text("# changed\n")
    (gate / "new.py").write_text("")
    assert tree.clean(build=False) == gate and (gate / "pipeline/provaforge/daily/tree.py").read_text() == "# of main\n" and not (gate / "new.py").exists()
    assert git(here, "status", "--porcelain") == "", "it lies in work/, which git ignores"
    # main moves on in the middle of a run. The records of the lab name the scanner that made them, so the tree stays where it was.
    before = git(gate, "rev-parse", "HEAD")
    (first / "CLAUDE.md").write_text("Another contract.\n")
    git(first, "commit", "--quiet", "-am", "later")
    git(first, "push", "--quiet", "origin", "main")
    tree.fetch()
    assert git(tree.clean(build=False), "rev-parse", "HEAD") == before != git(tree.clean(build=False, renew=True), "rev-parse", "HEAD") == git(here, "rev-parse", "origin/main")


def test_the_scanner_of_the_clean_tree_is_made_from_it(origin, clone, monkeypatch):
    """git ignores bin/, so a scanner that somebody puts there is no change of the tree. And one that is built in the clone after a commit
    has other bytes, because Go writes the commit into it: every record of the lab would then be one of another scanner."""
    from provaforge.forge.back import scanner

    first = clone("first4")
    (first / "pipeline/provaforge/daily").mkdir(parents=True)
    (first / "pipeline/provaforge/daily/tree.py").write_text("# of main\n")
    (first / "Makefile").write_text("build:\n\tmkdir -p bin\n\ttest ! -e bin/provaset || grep -q '^[0-9a-f]*$$' bin/provaset\n\tgit rev-parse HEAD > bin/provaset\n")  # like Go, which writes over no other file
    git(first, "add", "-A")
    git(first, "commit", "--quiet", "-m", "the program")
    git(first, "push", "--quiet", "origin", "main")
    here = clone("one", "daily/2027-01-06")
    gate = tree.clean()
    right = (gate / "bin/provaset").read_text()
    (gate / "bin/evalmany-1").write_text("made from something else")
    (gate / "bin/provaset").write_text("another one")
    assert (tree.clean() / "bin/provaset").read_text() == right and not (gate / "bin/evalmany-1").exists()
    (gate / "bin/evalmany-1").write_text("")
    assert (tree.clean() / "bin/evalmany-1").exists(), "what is right stays"
    monkeypatch.setattr(scanner, "REPO", here)
    monkeypatch.delenv("PROVASET_BIN", raising=False)
    ledger.add(put_off("CVE-2026-0001"), here / "content/ledger.jsonl")
    tree.save(DAY)
    subprocess.run(["make", "build"], cwd=here, check=True, capture_output=True)
    assert (here / "bin/provaset").read_text() != right and scanner.find_binary() == gate / "bin/provaset"
    # Whoever works on the scanner gets his own, whether git knows the file yet or not.
    (here / "new.go").write_text("package x\n")
    assert scanner.find_binary() == here / "bin/provaset"
    (here / "new.go").unlink()
    (here / "Makefile").write_text("build:\n")
    assert scanner.find_binary() == here / "bin/provaset"


def test_the_program_that_asks_the_scanner_belongs_to_its_tree(tmp_path, monkeypatch):
    """One folder for all trees: what was made there from a changed clone would answer for the clean tree too, because both scanners have the same bytes."""
    from provaforge.forge.back import scanner

    for name in ("clone", "clone/work/gate"):
        (tmp_path / name / "lab/tools/evalmany").mkdir(parents=True)
        (tmp_path / name / "lab/tools/evalmany/main.go").write_text("package main\n")
        (tmp_path / name / "bin").mkdir()
        (tmp_path / name / "bin/provaset").write_text("the same bytes")
    made = []

    def build(argv, cwd, **_):
        made.append(cwd)
        Path(argv[argv.index("-o") + 1]).write_text(str(cwd))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(scanner.subprocess, "run", build)
    monkeypatch.setattr(scanner.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(scanner, "REPO", tmp_path / "clone")
    monkeypatch.delenv("PROVASET_EVALMANY", raising=False)
    for name in ("clone", "clone/work/gate", "clone"):
        one = scanner.Scanner(tmp_path / name / "bin/provaset")
        one.build_evaluator()
        assert one.evaluator.read_text() == str(tmp_path / name) and one.evaluator.parent == tmp_path / name / "bin"
    assert len(made) == 2


def test_the_clean_tree_goes_along_when_main_brings_another_engine(origin, clone):
    """The last gate refuses a score of another engine than its own. After main was taken in the clone has the new one."""
    first = clone("first3")
    (first / "pipeline/provaforge/daily").mkdir(parents=True)
    (first / "pipeline/provaforge/daily/tree.py").write_text("# of main\n")
    (first / "docs").mkdir()
    (first / "docs/LIMITS.md").write_text("Limits.\n")

    def into_main(path, text):
        (first / path).write_text(text)
        git(first, "add", "-A")
        git(first, "commit", "--quiet", "-m", "x")
        git(first, "push", "--quiet", "origin", "main")

    into_main("CLAUDE.md", "The contract of today.\n")
    here = clone("one", "daily/2027-01-06")
    assert tree.follow(build=False) == "", "no clean tree, nothing to do"
    gate = tree.clean(build=False)
    (gate / "bin").mkdir()
    (gate / "bin/provaset").write_text("the scanner of the clean tree")
    before = git(gate, "rev-parse", "HEAD")
    for path, moves in (("docs/LIMITS.md", False), ("content/ledger.jsonl", False), ("pipeline/provaforge/daily/tree.py", True)):
        into_main(path, json.dumps(put_off("CVE-2026-0009")) + "\n" if path.endswith("jsonl") else "# another one\n")
        ledger.add(put_off(f"CVE-2026-000{len(path) % 7}"), here / "content/ledger.jsonl")
        tree.fetch()
        assert tree.follow(build=False) == "", "the clone does not have it yet"
        tree.save(DAY)
        assert bool(tree.follow(build=False)) is moves and (git(gate, "rev-parse", "HEAD") != before) is moves, path
    assert (gate / "pipeline/provaforge/daily/tree.py").read_text() == (here / "pipeline/provaforge/daily/tree.py").read_text() == "# another one\n"
    assert (here / "bin/provaset").read_text() == "the scanner of the clean tree" and tree.follow(build=False) == ""


def test_the_clone_and_the_clean_tree_have_one_scanner(clone, monkeypatch):
    here = clone("one")
    (here / "work/gate/bin").mkdir(parents=True)
    (here / "work/gate/bin/provaset").write_text("#!/bin/sh\necho provaset 0.5.0\n")
    (here / "work/gate/bin/provaset").chmod(0o755)
    line = preflight.built(True)
    assert line.state == "ok" and (here / "bin/provaset").read_bytes() == (here / "work/gate/bin/provaset").read_bytes()


# --- what the look at the session says about GitHub ------------------------------------------------------


def test_a_github_that_refuses_is_said_before_the_work_begins(origin):
    hub = StandIn(origin)
    hub.reopen("a" * 40)
    assert [(line.what, line.state) for line in preflight.github(github.GitHub("o/r", hub))] == [("github", "ok"), ("check of main", "ok"), ("rule of main", "ok")]
    hub.state["rules"] = []
    line = preflight.github(github.GitHub("o/r", hub))[2]
    assert line.state == "weak" and "merges nothing" in line.text
    assert "build, push and open the pull request" in line.text, "the first run in the cloud read the old words as: builds nothing"
    hub.state["fail"] = {"GET pulls": 403}
    (line,) = preflight.github(github.GitHub("o/r", hub))
    assert line.state == "missing" and "Nothing of this run could be merged" in line.text
    hub.state["fail"] = {"GET pulls": 502}
    assert preflight.github(github.GitHub("o/r", hub))[0].state == "weak", "an outage of today does not stop the building"
    hub.state["fail"] = {"GET rules": 502}
    hub.state["rules"] = []
    assert "nobody knows" in preflight.github(github.GitHub("o/r", hub))[2].text


def test_a_pull_request_of_a_stranger_is_nothing_to_finish(origin, clone):
    """Anybody can open one from a fork and call its branch like a run. Its files would run with the access of the owner."""
    clone("one")
    hub = StandIn(origin)
    hub.state["pulls"] = [{"number": 77, "title": "Checks of 2026-12-31", "branch": "daily/2026-12-31", "state": "open", "from": "stranger/r", "sha": "1" * 40}]
    lines = preflight.github(github.GitHub("o/r", hub))
    strange = next(line for line in lines if line.what == "strangers")
    assert strange.state == "weak" and "not of a run: #77" in strange.text and "do not merge it" in strange.text and "#77" not in lines[0].text
    tree.fetch()
    assert preflight.earlier(DAY).state == "ok", "only branches of this repository are work of a run"


def test_no_command_of_gh_that_is_refused_in_the_cloud():
    """gh pr and gh issue use GraphQL. Only "gh api" and "gh run" go through."""
    for path in [ROOT / "CLAUDE.md", ROOT / "docs/RUN-PROMPTS.md", *(ROOT / ".claude").rglob("*.md"), *(ROOT / "pipeline/provaforge/daily").glob("*.py"), *(ROOT / f"pipeline/provaforge/{name}.py" for name in ("onlyadds", "ledger", "realtests"))]:
        found = re.findall(r"""gh["', ]+(?:pr|issue)["', ]+(?:list|create|merge|checks|view|checkout|edit|close)""", path.read_text(encoding="utf-8"))
        assert not found, f"{path.name}: {found}"
