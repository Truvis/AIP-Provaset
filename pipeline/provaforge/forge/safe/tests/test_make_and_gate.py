"""From ways to a test, from machines to a decision."""

import copy
import random

import pytest

from provaforge import schemas
from provaforge.forge import contracts, library
from provaforge.forge.public import claims
from provaforge.forge.public.tests.test_claims import ALL, document
from provaforge.forge.public.tests.world import CVE, NOW, OLD_RESEARCH, REPAIRED_VENDOR, STRICT_VENDOR, reading, sign
from provaforge.forge.safe import gate, make

VERSIONS = "Versions 4.0 before 4.92 are affected."


def made(*signs):
    return make.make(document(reading(signs=list(signs))), made_at=NOW)


def test_the_test_of_an_offer():
    out = made(sign(1, STRICT_VENDOR), sign(3, OLD_RESEARCH, "ciphers", "has", ("old-cipher",), together="b"), sign(3, OLD_RESEARCH, together="b"),
               sign(1, REPAIRED_VENDOR, "kex", "has", shows="repaired", together="c"))
    test = out["test"]
    assert test["service"] == "ssh" and test["questions"] == [{"id": "q1", "kind": "ssh-offer"}]
    assert [a.get("decides") for a in test["flawed"]["any"]] == ["vendor", None]
    assert test["repaired"]["any"][0]["decides"] == "vendor"
    assert {e["url"] for e in test["flawed"]["evidence"]} == {ALL[0], ALL[2]}
    assert test["cannot_tell"][0] == make.BEHAVIOUR and out["why"] is None
    assert [s["id"] for s in out["states"]] == [s["id"] for s in library.state_templates("safe-test")]


def test_a_condition_that_nobody_sees_from_outside_is_named():
    from provaforge.forge.public.tests.world import claim

    entries = [claim("condition", 3, OLD_RESEARCH, "x", statement="The file system has to ignore the case of names."), claim("condition", 4, "It asks whether old-cipher is offered.", "y", statement="Only a stranger says so.")]
    out = make.make(document(reading(entries, [sign(1, STRICT_VENDOR)])), made_at=NOW)
    assert "Whether this holds too: The file system has to ignore the case of names." in out["test"]["cannot_tell"] and "stranger" not in str(out["test"])


def test_ranges_become_one_clause():
    text = "Versions 4.0 before 4.92 are affected."
    a = sign(1, text, "version", "in_range", (), question="greeting smtp", from_version="4.0", before_version="4.92", weight="fits")
    out = made(a, a | {"from_version": "4", "together": "b"})
    ranges = out["test"]["flawed"]["any"][0]["all"][0]["ranges"]
    assert len(out["test"]["flawed"]["any"]) == 1 and ranges == [{"introduced": "4.0", "fixed": "4.92"}, {"introduced": "4", "fixed": "4.92"}]
    assert out["test"]["cannot_tell"][0] == make.ANNOUNCED and "never \"exposed\"" in out["needs_person"][0]


@pytest.mark.parametrize("version, bound", [("9.0.0.M1", "9.0.0"), ("11.0.0-M1", "11.0.0"), ("1.2-rc3", "1.2"), ("9.2p1", "9.2p1"), (None, None), ("", None)])
def test_first_versions_that_the_scanner_can_compare(version, bound):
    assert claims._bound(version) == bound


@pytest.mark.parametrize("signs, word", [
    ([], "no_sign"),
    ([sign(1, STRICT_VENDOR, crosses="crashes")], "only_crossing"),
    ([sign(3, OLD_RESEARCH, "ciphers", "has", ("old-cipher",), weight="precondition")], "only_feature"),
    ([sign(1, STRICT_VENDOR, None, None, (), question="none")], "no_question"),
    ([sign(1, REPAIRED_VENDOR, "kex", "has", shows="repaired")], "no_sign"),
])
def test_why_there_is_none(signs, word):
    out = made(*signs)
    assert out["test"] is None and out["why_none"] == word and out["why"] == make.WHY_NONE[word] and out["states"] == []


def test_what_is_never_done_is_said():
    out = made(sign(1, STRICT_VENDOR), sign(3, OLD_RESEARCH, None, None, (), question="none", together="z", crosses="runs_command"))
    assert out["test"] and "it runs a command" in out["never"][0]["why"]


def test_the_example_of_the_shape_is_a_test():
    test = library.shape("safe-test")["example"]["test"]
    assert schemas.schema_errors("https://provaset.example/schema/detection.schema.json#/$defs/safe_test", test) == []


def test_the_list_of_questions_fits_the_schema_and_the_reading():
    """One list in three places: the scanner writes it, the detection is held against it, and a reader chooses from it."""
    listed = library.questions()
    detection = schemas.schema_errors  # noqa: F841  the schema is read below
    import json

    folder = schemas.find_schema_dir()
    defs = json.loads((folder / "detection.schema.json").read_text())["$defs"]
    reading_ = json.loads((folder / "forge/public-reading.schema.json").read_text())["properties"]["signs"]["items"]["properties"]
    kinds = {q["kind"] for q in listed["questions"]}
    assert kinds == set(defs["safe_question"]["properties"]["kind"]["enum"])
    assert {q["name"] for q in listed["questions"] if "name" in q} == set(defs["safe_question"]["properties"]["name"]["enum"])
    fields = {f for q in listed["questions"] for f in q["fields"]}
    assert fields == set(defs["safe_clause"]["properties"]["field"]["enum"]) == set(reading_["field"]["anyOf"][0]["enum"])
    names = {f"{q['kind']} {q.get('name', '')}".strip() for q in listed["questions"]}
    assert names | {"none"} == set(reading_["question"]["enum"]) and names == set(make.SERVICE)
    assert set(listed["tls"]["versions"]) == set(defs["safe_question"]["properties"]["tls"]["properties"]["version"]["enum"])
    assert set(listed["tls"]["ciphers"]) == set(defs["safe_question"]["properties"]["tls"]["properties"]["ciphers"]["enum"])
    assert {"page", *listed["version_headers"]} == set(defs["safe_question"]["properties"]["http"]["properties"]["version_from"]["enum"])


# --- the gate ---------------------------------------------------------------------


def run(state, outcome, verdict=None, **more):
    return {"state": state, "machine": f"{state}-{outcome}", "what": "a machine", "truth": [{"command": "x", "said": "y"}], "true_as_built": True, "outcome": outcome, "reason": "r", "verdict": verdict,
            "answers": [], "changes": [], "log_lines": 1, "log": [], "seconds": 0.1} | more


GOOD = [run("flawed", "seen", "exposed"), run("repaired-and-else-the-same", "service_repaired"), run("flawed-build-switched-off", "not_seen"), run("another-program", "no_answer"),
        run("tells-less", "no_answer"), run("repaired-without-a-new-version", "seen", "potential")]


def decided(runs, lint=(), reasons=None):
    out = gate.decide(made(sign(1, STRICT_VENDOR)), copy.deepcopy(runs), list(lint), reasons or {}, made_at=NOW, scanner="test")
    return out["decision"], out["refused_by"], {r["machine"]: r["result"] for r in out["runs"]}


def test_a_good_one_waits_for_a_person():
    decision, refused, results = decided(GOOD)
    assert decision == "accept_for_review" and refused == [] and results["repaired-without-a-new-version-seen"] == "limit"
    proof = gate.decide(made(sign(1, STRICT_VENDOR)), GOOD, [], {}, made_at=NOW, scanner="x")
    assert proof["reviewed_by"] == [] and contracts.errors("safeproof", proof | {"reviewed_by": ["engine"]})


def replaced(state, new):
    return [new if r["state"] == state else r for r in GOOD]


@pytest.mark.parametrize("runs, line", [
    (replaced("flawed", run("flawed", "service_repaired")), "it_never_calms"),
    (replaced("tells-less", run("tells-less", "service_repaired")), "it_never_calms"),
    (replaced("flawed", run("flawed", "not_seen")), "it_misses_nothing_it_should_see"),
    (replaced("repaired-and-else-the-same", run("repaired-and-else-the-same", "seen", "potential")), "nothing_else_is_seen"),
    (replaced("another-program", run("another-program", "seen", "potential")), "nothing_else_is_seen"),
    (replaced("repaired-without-a-new-version", run("repaired-without-a-new-version", "seen", "exposed")), "nothing_else_is_seen"),
    (replaced("flawed", run("flawed", "seen", "exposed", changes=["a process ended: sshd"])), "it_leaves_no_trace"),
    (replaced("flawed", run("flawed", "seen", "exposed", true_as_built=False)), "a_flawed_service_is_seen"),
    (GOOD[1:], "a_flawed_service_is_seen"),
    ([GOOD[0], *GOOD[2:]], "the_repaired_one_is_not"),
    (replaced("repaired-and-else-the-same", run("repaired-and-else-the-same", "no_answer")), "the_repaired_one_is_not"),  # it was asked and said nothing
    (GOOD[:-1], "every_state_is_shown_or_explained"),
])
def test_what_refuses_a_test(runs, line):
    decision, refused, _ = decided(runs)
    assert decision == "refuse" and line in refused


def test_a_reason_stands_for_a_machine_and_the_lint_counts():
    assert decided(GOOD[:-1], reasons={"repaired-without-a-new-version": "nobody has it"})[0] == "accept_for_review"
    assert decided(GOOD, lint=["a rule is broken"])[1] == ["the_scanner_takes_it"]


def test_a_calm_flaw_or_a_trace_is_never_outweighed():
    chance = random.Random(1)
    for _ in range(500):
        runs = [run(chance.choice(GOOD)["state"], chance.choice(["seen", "not_seen", "service_repaired", "no_answer"]), None) for _ in range(chance.randint(1, 9))]
        for r in runs:
            r["verdict"] = chance.choice(["exposed", "potential"]) if r["outcome"] == "seen" else None
            r["changes"] = ["a file changed: /etc/passwd"] if chance.random() < 0.1 else []
        decision, _, _ = decided(runs, reasons={r["state"]: "x" for r in GOOD})
        calm = any(r["state"] in ("flawed", "tells-less") and r["outcome"] == "service_repaired" for r in runs)
        alarm = any(r["state"] in ("repaired-and-else-the-same", "another-program") and r["outcome"] == "seen" for r in runs)
        if calm or alarm or any(r["changes"] for r in runs):
            assert decision == "refuse"
