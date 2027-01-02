"""The policy without which GitHub never starts the check that takes its rule from main, and the order in which the owner makes it and the rule.

The stand-in answers after the pages of GitHub, and with the run that GitHub itself has shown (a startup_failure without a job). No policy was
ever made on GitHub from here, so these tests say nothing about GitHub, and the program asks a real pull request before it makes the rule."""

import copy
import re
from pathlib import Path

import pytest
import yaml

from provaforge.daily import github, preflight, publish, tree

from .standin import EVENT, FILE, NAMES, POLICY, RULES, StandIn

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


def rule(hub: StandIn, make: bool = True) -> tuple[int, str]:
    said: list[str] = []
    code = publish.rule(github.GitHub("o/r", hub), make, said.append)
    return code, "\n".join(said)


def wrote(hub: StandIn) -> list[str]:
    return [line for line in hub.state["asked"] if not line.startswith("GET ")]


def test_main_gets_its_rule_only_after_the_check_was_there(hub):
    """A rule that demands a check that never comes shuts main for everybody. So it is two calls, with a pull request between them."""
    code, said = rule(hub)
    assert code == 3 and "no pull request has started it since the policy stands" in said and hub.state["rules"] == [], said
    (made,) = hub.state["policies"]
    assert (made["enforcement"], made["conditions"], made["rules"]) == ("active", POLICY["conditions"], POLICY["rules"])
    assert wrote(hub) == ["POST actions/policies", "PUT actions/policies/1"], "made asleep, read again, and woken"
    for words in ("starts nothing of the pull request", "no secret", "can only read", "close any open pull request and open it again", "start this command again", "not made before that"):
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
    hub.state["checks"] = [[{"id": n, "name": name, "status": "completed", "conclusion": "success"} for n, name in enumerate(NAMES) if name != "Docker build"]]
    code, said = rule(hub)
    assert code == 3 and "not there yet: Docker build" in said and hub.state["rules"] == [], said
    hub.state["rules"] = RULES
    assert rule(hub)[0] == 0, "a pull request with a conflict has no checks of ci, and that is no reason to frighten anybody later"


def test_a_run_from_before_the_policy_proves_nothing(hub):
    hub.state["policies"] = [policy([FILE], updated_at="2027-01-06T12:01:00Z")]
    hub.reopen(SHA)  # in the same second
    assert hub.state["tries"][-1]["conclusion"] == "success" and rule(hub)[0] == 3 and hub.state["rules"] == []


@pytest.mark.parametrize("status, conclusion, jobs, words", [
    ("completed", "startup_failure", [], "before it began, although the policy stands"),  # the policy has another form than GitHub wants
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
    for words in ("Settings, on the left under Actions: Policies", FILE, EVENT, "Never leave the target at all workflows", "shut main for everybody"):
        assert words in said
    assert ("not known" in said) is ("GET actions/policies" in fail) and "HTTP" not in said.split("By hand")[1]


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
    assert rule(hub)[1].startswith("ATTENTION, main may be shut"), "what nobody knows is not said as a fact"


@pytest.mark.parametrize("there, words", [
    (policy([FILE], ("pull_request",)), "does not allow pull_request_target"),
    (policy(None, ("pull_request", "push")), "does not allow pull_request_target"),
    (policy([".github/workflows/*.yml"], ("push",)), "does not allow pull_request_target"),
    (policy([FILE], ("push",), source_type="Organization"), "does not allow pull_request_target"),
    (copy.deepcopy(POLICY) | {"rules": policy(events=("pull_request",))["rules"]}, "is there and is not for"),
    (copy.deepcopy(POLICY) | {"rules": policy(events=(EVENT, "push"))["rules"]}, "is there and is not for"),
    (copy.deepcopy(POLICY) | {"conditions": {"workflow_path": {"include": [".github/workflows/ci.yml"], "exclude": []}}}, "is there and is not for"),
    (copy.deepcopy(POLICY) | {"conditions": {}}, "is there and is not for"),
])  # fmt: skip
def test_a_policy_that_is_in_the_way_is_named_and_left_as_it_is(hub, there, words):
    """A run has to pass every policy about its file. What somebody else wrote is his, and so is what he made of ours."""
    hub.state["policies"] = [copy.deepcopy(there)]
    hub.reopen(SHA)
    code, said = rule(hub)
    assert code == 1 and words in said and hub.state["policies"][0] == there and hub.state["rules"] == [], said


@pytest.mark.parametrize("there", [
    policy([".github/workflows/ci.yml"], ("pull_request", "push")), policy([".github/workflows/c*.yml"], ("push",)), policy(["*.yml"], ("push",)), policy(None, ("push",), enforcement="disabled"),
    policy(None) | {"rules": [{"type": "require_lockfile"}]},
    policy(None, ("push",)) | {"conditions": {"workflow_path": {"include": [], "exclude": [FILE]}}},
])  # fmt: skip
def test_a_policy_about_something_else_stays_and_ours_is_made(hub, there):
    hub.state["policies"] = [copy.deepcopy(there)]
    code, said = rule(hub)
    assert code == 3 and hub.state["policies"][0] == there and [p["name"] for p in hub.state["policies"][1:]] == [github.POLICY], said


def test_what_the_owner_has_made_by_hand_is_enough(hub):
    hub.state["policies"] = [policy([FILE], (EVENT, "push"), name="my own")]
    hub.reopen(SHA)
    assert rule(hub)[0] == 0 and len(hub.state["policies"]) == 1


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
    assert github.GitHub("o/r", hub).policy_problems()[0] == []
    assert rule(hub)[0] == 3, "what it does is not known, so the check itself has to show it"


@pytest.mark.parametrize("fail, policies, opened, state, words", [
    ({}, [POLICY], True, "ok", "starts it"),
    ({}, [POLICY], False, "weak", "not known"),
    ({}, [], False, "weak", "GitHub does not start"),
    ({"GET actions/policies": 403}, [POLICY], True, "ok", "starts it"),
    ({"GET actions/policies": 403}, [], True, "weak", "GitHub does not start"),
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
