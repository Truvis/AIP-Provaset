"""The policy without which GitHub never starts the check that takes its rule from main, and the order in which the owner makes it and the rule.

The stand-in answers after the pages of GitHub, and with the run that GitHub itself has shown (a startup_failure without a job). No policy was
ever made on GitHub from here, so these tests say nothing about GitHub, and the program asks a real pull request before it makes the rule."""

import copy
import re
from pathlib import Path

import pytest
import yaml

from provaforge.daily import cli, github, preflight, publish, tree
from provaforge.util import PipelineError

from .standin import CI, EVENT, FILE, NAMES, POLICY, RULES, StandIn

SHA = "a" * 40
OTHER = {"id": 7, "name": "of somebody", "target": "actions", "source_type": "Repository", "source": "o/r", "enforcement": "active", "updated_at": "2026-12-01T00:00:00Z"}


def policy(files: list[str] | None = None, events: tuple[str, ...] = (EVENT,), **more) -> dict:
    rules = [{"type": "restrict_action_events", "parameters": {"allowed_events": list(events)}}]
    return copy.deepcopy(OTHER) | {"conditions": {"workflow_path": {"include": files, "exclude": []}} if files else {}, "rules": rules} | more


@pytest.fixture
def hub(tmp_path):
    """A repository of today: public, no policy, no rule, and the run that GitHub has ended before it began."""
    out = StandIn(tmp_path)
    out.state |= {"policies": [], "rules": []}
    out.reopen(SHA)
    return out


def actors(files: list[str] | None, **more) -> dict:
    return policy(files, **more) | {"rules": [{"type": "restrict_actions_actors", "parameters": {"allowed_actors": [{"id": 5, "type": "RepositoryRole"}]}}]}


def rule(hub: StandIn, make: bool = True, answer: str = "yes") -> tuple[int, str]:
    said: list[str] = []
    code = publish.rule(github.GitHub("o/r", hub), make, said.append, ask=lambda question: said.append(question) or answer, person=lambda: None)
    return code, "\n".join(said)


def wrote(hub: StandIn) -> list[str]:
    return [line for line in hub.state["asked"] if not line.startswith("GET ")]


def test_main_gets_its_rule_only_after_the_check_was_there(hub):
    """A rule that demands a check that never comes shuts main for everybody. So it is two calls, with a pull request between them."""
    code, said = rule(hub)
    assert code == 3 and "no pull request has started it since the policies are as they are" in said and hub.state["rules"] == [], said
    (made,) = hub.state["policies"]
    assert (made["enforcement"], made["conditions"], made["rules"]) == ("active", POLICY["conditions"], POLICY["rules"])
    assert wrote(hub) == ["POST actions/policies", "PUT actions/policies/1"], "made asleep, read again, and woken"
    for words in ("starts nothing of the pull request", "no secret", "can only read", "that you have opened and pushed yourself", "start this command again", "not made before that",
                  "Start the workflow image by hand once", "Policy insights lists what was stopped", "To take the policy back"):  # fmt: skip
        assert words in said
    # Once more without a pull request: nothing is made a second time, and the rule still waits.
    before = len(wrote(hub))
    assert rule(hub)[0] == 3 and len(wrote(hub)) == before and hub.state["rules"] == []
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 0 and "main is held" in said and NAMES[0] in str(hub.state["rules"]), said
    assert wrote(hub)[before:] == ["POST rulesets", "POST labels"]
    assert rule(hub)[0] == 0 and len(wrote(hub)) == before + 2 and len(hub.state["policies"]) == 1
    assert rule(hub, make=False)[0] == 0


def test_every_check_has_to_come_and_not_only_this_one(hub):
    hub.state["policies"] = [policy([FILE])]
    hub.reopen(SHA)
    hub.state["ci"][-1]["jobs"] = [job for job in hub.state["ci"][-1]["jobs"] if job["name"] != "Docker build"]
    code, said = rule(hub)
    assert code == 3 and "did not come to the newest pull request since the policies are as they are: Docker build. To see it" in said and hub.state["rules"] == [], said
    hub.state["rules"] = RULES
    code, said = rule(hub)
    assert code == 0 and "ATTENTION" not in said, "a pull request with a conflict has no checks of ci, and that is no reason to frighten anybody later"
    assert "note: " in said and "Docker build. A pull request with a conflict has none" in said


@pytest.mark.parametrize("files, name", [(None, "my own"), ([".github/workflows/*.yml"], "my own"), (["*.yml"], "my own"), (None, github.POLICY)])
def test_a_policy_that_stops_ci_makes_no_rule_and_is_named(hub, files, name):
    """Made by hand with the wrong target, it lets the one check through and stops all the others. Their green checks of this very commit are from before."""
    assert hub.state["ci"][-1]["conclusion"] == "success"
    hub.state["policies"] = [policy(files, name=name, updated_at="2027-01-06T12:00:30Z")]
    hub.reopen(SHA)
    assert (hub.state["tries"][-1]["conclusion"], hub.state["ci"][-1]["conclusion"]) == ("success", "startup_failure")
    code, said = rule(hub)
    assert code != 0 and hub.state["rules"] == [] and wrote(hub) == [], said
    if files == ["*.yml"]:  # nobody knows how GitHub reads this one, so only the pull request shows it
        assert "did not come to the newest pull request since the policies are as they are: Go build" in said and "ATTENTION" not in said
        return
    assert f'missing: the policy "{name}" is about {CI} too and allows no pull_request' in said and f"Give the policy the one file {FILE} as target" in said
    # And when the rule stands already, nobody gets anything into main any more.
    hub.state["rules"] = RULES
    for make in (True, False):
        code, said = rule(hub, make)
        assert code == 1 and said.startswith("ATTENTION, main is shut") and CI in said and "main is held" not in said and wrote(hub) == [], said
    assert github.GitHub("o/r", hub).starts()[0] is False


def test_somebody_elses_policy_about_ci(hub):
    there = policy([CI], ("push",), name="ci of somebody", updated_at="2027-01-06T12:00:30Z")
    hub.state["policies"] = [copy.deepcopy(POLICY), there]
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 1 and hub.state["rules"] == [] and f'"ci of somebody" is about {CI} and does not allow pull_request' in said and "Make the policy" not in said, said
    hub.state["rules"] = RULES
    hub.state["tries"].pop()
    assert rule(hub)[1].startswith("ATTENTION, main may be shut"), "no pull request has shown it yet"


def test_ci_that_was_started_by_hand_at_the_same_commit_proves_nothing(hub):
    """Its checks have the same names. The question is what comes to a pull request."""
    hub.state["policies"] = [copy.deepcopy(POLICY)]
    hub.reopen(SHA)
    hub.state["ci"][-1]["event"] = "workflow_dispatch"
    hub.state["ci"][0]["created_at"] = "2027-01-01T00:00:00Z"
    code, said = rule(hub)
    assert code == 3 and hub.state["rules"] == [] and "did not come to the newest pull request" in said, said


@pytest.mark.parametrize("files", [[FILE], [CI], None])
def test_a_policy_that_lets_only_some_accounts_start_a_check(hub, files):
    """The owner opens the pull request, so the check comes. The run with an account of its own, and everybody else, would never get it."""
    hub.state["policies"] = [copy.deepcopy(POLICY), actors(files)]
    hub.reopen(SHA)
    assert hub.state["tries"][-1]["conclusion"] == "success"
    code, said = rule(hub)
    assert code == 1 and hub.state["rules"] == [] and "lets only some accounts start" in said and "for everybody." not in said, said
    hub.state["rules"] = RULES
    code, said = rule(hub, make=False)
    assert code == 1 and "shuts main for them" in said and "main is held" not in said and not said.startswith("ATTENTION"), said
    comes, text = github.GitHub("o/r", hub).starts()
    assert comes and "but the policy" in text
    hub.state["policies"][1] = actors([".github/workflows/image.yml"])
    assert rule(hub)[0] == 0


def test_what_has_come_counts_more_than_what_is_read(hub):
    """A private repository needs no policy, and GitHub may read a path in another way than this program. "Main is shut" is no guess."""
    hub.state |= {"private": True, "rules": RULES}
    code, said = rule(hub)
    assert code == 3 and "ATTENTION, main is shut" not in said and wrote(hub) == [], said
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 0 and "ATTENTION" not in said and "note: the repository is private" in said and "main is held" in said and wrote(hub) == [], said
    assert github.GitHub("o/r", hub).starts()[0] is True
    hub.state["private"] = False
    for path in ("**/only-adds.yml", "only-adds.yml", "o/r/.github/workflows/only-adds.yml"):
        hub.state["policies"] = [copy.deepcopy(POLICY) | {"conditions": {"workflow_path": {"include": [path], "exclude": []}}}]
        code, said = rule(hub)
        assert code == 0 and "ATTENTION" not in said and "main is held" in said, said
        assert (f"is there and is not for {FILE}" in said) is (path != "**/only-adds.yml")
    # A policy that was taken away leaves no trace but the run from before. That one says nothing.
    hub.state["policies"] = []
    code, said = rule(hub, make=False)
    assert code == 1 and said.startswith("ATTENTION, main may be shut") and "no policy for Actions allows" in said


def test_every_change_of_a_policy_wants_a_new_pull_request(hub):
    """Also of one that seems to be about something else. GitHub may read its path in another way."""
    hub.state["policies"] = [copy.deepcopy(POLICY)]
    hub.reopen(SHA)
    hub.state["policies"].append(policy(["*.yml"], ("push",), updated_at="2027-01-06T12:01:30Z"))
    code, said = rule(hub)
    assert code == 3 and hub.state["rules"] == [] and "since the policies are as they are" in said, said


def test_a_run_from_before_github_blocked_the_event_proves_nothing(hub):
    hub.state["policies"] = [{k: v for k, v in POLICY.items() if k != "updated_at"}]
    hub.reopen(SHA)
    hub.state["tries"] = [hub.state["tries"][-1] | {"created_at": "2026-11-20T12:00:00Z"}]
    assert rule(hub)[0] == 3 and hub.state["rules"] == []


def test_a_second_policy_by_hand_beside_ours_that_sleeps(hub):
    hub.state["policies"] = [copy.deepcopy(POLICY) | {"enforcement": "disabled"}, copy.deepcopy(POLICY) | {"id": 2}]
    hub.state["fail"] = {"PUT actions/policies": 403}
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 0 and "note: a second policy" in said and "PUT actions/policies/1" not in wrote(hub), said
    hub.state["policies"].pop()
    assert "is there and is not active, set it to Active and make no second one" in rule(hub)[1]


def test_a_rule_that_was_put_to_disabled_is_not_made_twice(hub):
    """The way out of a shut main. GitHub shows no sleeping rule among those of the branch, and two would hold main after that."""
    hub.state["policies"] = [copy.deepcopy(POLICY)]
    hub.reopen(SHA)
    hub.state["rulesets"] = [{"id": 1, "name": "of somebody", "enforcement": "active"}, {"id": 2, "name": github.RULE, "enforcement": "disabled"}]
    code, said = rule(hub)
    assert code == 1 and wrote(hub) == [] and "is there already and is disabled" in said and "back to Active" in said, said
    hub.state["fail"] = {"GET rulesets": 502}
    with pytest.raises(github.Unanswered):
        rule(hub)
    assert wrote(hub) == [], "what nobody knows makes no second rule"


def test_only_a_person_changes_the_settings(hub, monkeypatch):
    """A run has the account of the owner. It gets no policy and no rule out of this program."""
    def make(**more):
        return publish.rule(github.GitHub("o/r", hub), True, lambda _: None, **more)

    monkeypatch.setattr(publish.tree, "branch", lambda *_: "main")
    with pytest.raises(PipelineError, match="needs a terminal"):
        make(ask=lambda _: "yes")
    monkeypatch.setattr(publish.sys, "stdin", type("T", (), {"isatty": lambda _: True})())
    monkeypatch.setattr(publish.sys, "stdout", type("T", (), {"isatty": lambda _: True, "write": lambda *_: 0, "flush": lambda _: None})())
    for name in ("daily/2027-01-06", "weekly/2027-01-06"):
        monkeypatch.setattr(publish.tree, "branch", lambda *_, name=name: name)
        with pytest.raises(PipelineError, match="branch of a run"):
            make(ask=lambda _: "yes")
    assert hub.state["asked"] == []
    monkeypatch.setattr(publish.tree, "branch", lambda *_: "main")
    assert make(ask=lambda _: "yes") == 3 and len(wrote(hub)) == 2
    hub.reopen(SHA)

    def nobody(_):
        raise EOFError

    for ask in (nobody, lambda _: "", lambda _: "y"):
        assert make(ask=ask) == 1 and hub.state["rules"] == [] and len(wrote(hub)) == 2
    hub.state["policies"] = []
    assert rule(hub, answer="no")[0] == 1 and hub.state["policies"] == [] and len(wrote(hub)) == 2


def test_the_command_has_no_way_around_the_question(hub, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_hub", lambda args: github.GitHub("o/r", hub))
    monkeypatch.setattr(publish.tree, "branch", lambda *_: "main")
    assert cli.main(["rule", "--make"]) == 1 and "needs a terminal" in capsys.readouterr().err and hub.state["asked"] == []
    assert cli.main(["rule"]) == 1 and wrote(hub) == []


def test_a_run_from_before_the_policy_proves_nothing(hub):
    hub.state["policies"] = [policy([FILE], updated_at="2027-01-06T12:01:00Z")]
    hub.reopen(SHA)  # in the same second
    assert hub.state["tries"][-1]["conclusion"] == "success" and rule(hub)[0] == 3 and hub.state["rules"] == []


@pytest.mark.parametrize("status, conclusion, jobs, words", [
    ("completed", "startup_failure", [], "before it began (https://github.com/o/r/actions/runs/501)"),  # the policy has another form than GitHub wants
    ("completed", "cancelled", [], "not finished"), ("queued", None, [], "not finished"),
    ("in_progress", None, [{"name": NAMES[0], "status": "in_progress", "conclusion": None}], "not finished"),
])  # fmt: skip
def test_only_a_check_that_has_really_run_counts(hub, status, conclusion, jobs, words):
    hub.state["policies"] = [copy.deepcopy(POLICY)]
    hub.reopen(SHA)
    hub.state["tries"][-1] |= {"status": status, "conclusion": conclusion, "jobs": jobs}
    code, said = rule(hub)
    assert code == 3 and words in said and hub.state["rules"] == [], said


@pytest.mark.parametrize("fail", [{"GET actions/policies": 403}, {"GET actions/policies": 404}, {"POST actions/policies": 403}, {"POST actions/policies": 422}, {"PUT actions/policies": 403}])
def test_when_github_refuses_the_policy_there_is_no_rule(hub, fail):
    hub.state["fail"] = fail
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 1 and hub.state["rules"] == [] and "POST rulesets" not in wrote(hub), said
    for words in ("Settings, on the left under Actions: Policies", FILE, EVENT, "Never leave the target at all workflows", "shut main for everybody", "make no second one"):
        assert words in said
    assert ("not known" in said) is ("GET actions/policies" in fail) and "HTTP" not in said.split("By hand")[1]
    assert "To take the policy back" not in said


def test_without_make_it_names_what_is_missing_of_both_and_writes_nothing(hub):
    code, said = rule(hub, make=False)
    assert code == 1 and wrote(hub) == []
    assert "missing: no policy for Actions allows pull_request_target" in said and "missing: main can be written without a pull request" in said and "--make" in said


def test_a_rule_without_the_policy_is_said_loudly(hub):
    hub.state["rules"] = RULES
    code, said = rule(hub, make=False)
    assert code == 1 and said.startswith("ATTENTION, main is shut") and "put the rule of main to Disabled" in said and wrote(hub) == []
    code, said = rule(hub)
    assert code == 3 and said.startswith("ATTENTION, main is shut") and "may be shut" in said and len(hub.state["policies"]) == 1, said
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 0 and said.startswith("main is held") and "POST rulesets" not in wrote(hub)
    hub.state["fail"] = {"GET actions/policies": 403}
    code, said = rule(hub)
    assert code == 1 and said.startswith("not known: ") and "ATTENTION" not in said, "the check came to the newest pull request"
    hub.state["tries"] = []
    assert rule(hub)[1].startswith("ATTENTION, main may be shut"), "what nobody knows is not said as a fact"


@pytest.mark.parametrize("there, words", [
    (policy([FILE], ("pull_request",)), "does not allow pull_request_target"),
    (policy(None, ("pull_request", "push")), "does not allow pull_request_target"),
    (policy([".github/workflows/*.yml"], ("push",)), "does not allow pull_request_target"),
    (policy([FILE], ("push",), source_type="Organization"), "does not allow pull_request_target"),
    (copy.deepcopy(POLICY) | {"rules": policy(events=("pull_request",))["rules"]}, "does not allow pull_request_target"),
    (copy.deepcopy(POLICY) | {"conditions": {"workflow_path": {"include": [".github/workflows/ci.yml"], "exclude": []}}}, "is there and is not for"),
    (copy.deepcopy(POLICY) | {"conditions": {}}, f"is about {CI} too and allows no pull_request"),
])  # fmt: skip
def test_a_policy_that_is_in_the_way_is_named_and_left_as_it_is(hub, there, words):
    """A run has to pass every policy about its file. What somebody else wrote is his, and so is what he made of ours."""
    hub.state["policies"] = [copy.deepcopy(there)]
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 1 and words in said and hub.state["policies"][0] == there and hub.state["rules"] == [], said


@pytest.mark.parametrize("there", [
    policy([CI], ("pull_request", "push")), policy([".github/workflows/co*.yml"], ("push",)), policy(["*.yml"], ("push",)), policy(None, ("push",), enforcement="disabled"),
    policy(None) | {"rules": [{"type": "require_lockfile"}]},
    policy(None, ("push",)) | {"conditions": {"workflow_path": {"include": [], "exclude": [FILE, CI]}}},
])  # fmt: skip
def test_a_policy_about_something_else_stays_and_ours_is_made(hub, there):
    hub.state["policies"] = [copy.deepcopy(there)]
    code, said = rule(hub)
    assert code == 3 and hub.state["policies"][0] == there and [p["name"] for p in hub.state["policies"][1:]] == [github.POLICY], said


def test_what_the_owner_has_made_by_hand_is_enough(hub):
    hub.state["policies"] = [policy([FILE], (EVENT, "push"), name="my own")]
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 0 and len(hub.state["policies"]) == 1 and "note: " not in said
    # One that allows the event for every workflow holds main too, and is named: then only our own check keeps the event out of other workflows.
    hub.state |= {"policies": [policy(None, (EVENT, "push", "pull_request", "schedule", "workflow_dispatch"), name="my own")], "rules": []}
    hub.reopen(SHA)
    hub.state["rulesets"] = []
    code, said = rule(hub)
    assert code == 0 and f'note: the policy "my own" allows {EVENT} for other workflows too' in said and "main is held" in said, said


def test_our_policy_that_still_sleeps_is_woken(hub):
    """The first call was cut off between its two steps."""
    hub.state["policies"] = [copy.deepcopy(POLICY) | {"enforcement": "disabled"}]
    assert rule(hub)[0] == 3 and wrote(hub) == ["PUT actions/policies/1"] and hub.state["policies"][0]["enforcement"] == "active"


def test_a_policy_that_lost_its_file_is_never_woken(hub):
    """For every workflow it would stop ci and the signing, because it allows one event alone."""
    hub.keeps_files = False
    code, said = rule(hub)
    assert code == 1 and [p["enforcement"] for p in hub.state["policies"]] == ["disabled"] and "is not for" in said and hub.state["rules"] == [], said


def test_a_policy_of_an_organization_that_is_closed_to_us(hub):
    hub.state["policies"] = [policy(None, ("push",), source_type="Organization"), copy.deepcopy(POLICY)]
    hub.state["fail"] = {"GET actions/policies/7": 404}
    assert github.GitHub("o/r", hub).gate().stops == []
    assert rule(hub)[0] == 3, "what it does is not known, so the check itself has to show it"


@pytest.mark.parametrize("fail, policies, opened, state, words", [
    ({}, [POLICY], True, "ok", "starts it"),
    ({}, [POLICY], False, "weak", "not known"),
    ({}, [], False, "weak", "GitHub does not start"),
    ({"GET actions/policies": 403}, [POLICY], True, "ok", "starts it"),
    ({"GET actions/policies": 403}, [], True, "weak", "not known"),
    ({"GET actions/policies": 403}, [], None, "weak", "not known"),
    ({"GET actions/policies": 403, "GET actions/workflows": 502}, [], None, "weak", "not known"),
])  # fmt: skip
def test_the_look_at_the_session_keeps_not_known_and_missing_apart(tmp_path, fail, policies, opened, state, words):
    """A session in the cloud is refused when it reads the policies. That is no policy that is missing, and the newest run of the check may say it."""
    hub = StandIn(tmp_path)
    hub.state |= {"policies": copy.deepcopy(policies), "fail": fail}
    hub.reopen(SHA) if opened else None
    (line,) = [one for one in preflight.github(github.GitHub("o/r", hub)) if one.what == "check of main"]
    assert line.state == state and words in line.text and "missing" not in line.text, line.text
    assert ("may not read" in line.text) is bool(fail and state == "weak" and "not known" in words), line.text


def test_the_names_are_those_of_the_workflow():
    """The policy is for this file and this event, and what the owner reads about it is true."""
    text = (tree.CODE / FILE).read_text(encoding="utf-8")
    there = yaml.safe_load(text)
    assert list(there[True]) == [github.EVENT] == [EVENT] and github.FILE == FILE and [job["name"] for job in there["jobs"].values()] == [github.FROM_MAIN]
    assert "secrets." not in text and {v for scopes in (there["permissions"], *(job.get("permissions", {}) for job in there["jobs"].values())) for v in scopes.values()} == {"read"}
    book = (tree.CODE / "docs/RUNBOOK.md").read_text(encoding="utf-8")
    assert f"`{github.POLICY}`" in book and re.search(r"Settings, Actions, Policies", book)
    assert Path(FILE).name in publish.ALLOWS
