"""The decisions of the gate, on documents that are written by hand."""

import copy

import pytest

from provaforge.forge import contracts, library
from provaforge.forge.back import gate, lessons, orders, page, states

from .helpers import NOW, form_of, rows_for

E, N, U = "exposed", "affected_not_exposed", "affected_exposure_unknown"


def documents(shape="server-setting", *, proven="yes", complete=True):
    form = form_of(shape, complete=complete)
    rows = rows_for(form)
    table = states.make_states(form, rows, made_at=NOW)
    check = {"exposure": {"expr": "true", "description": "d", "met": "m", "not_met": "n"} if shape != "package-only" else None, "mitigations": [], "requires": [],
             "tests": [{"name": s["id"], "facts": {}, "expect": {"verdict": E}} for s in table["states"]], "applicability": {"rows": rows}}
    form |= {"not_read": [], "known_limits": []}
    table["form_sha256"] = contracts.digest(form)
    truths = {"set-to-safe": ("not_exposed", U), "set-to-vulnerable": ("exposed", E), "fixed-package": ("not_affected", "not_affected")}
    results = [{"state": s["id"], "proven": proven if s["level"] not in ("facts", "vm") else "not_run", "proof": [], "runs": [], "outcome": "as_wanted", "why_not": None} for s in table["states"]]
    for entry in results:
        if entry["state"] in truths and proven == "yes":
            truth, answer = truths[entry["state"]]
            entry |= {"truth": truth, "runs": [{"view": "live_root", "by": "container", "answer": answer}]}
    shown = {"results": results, "marker_found": False, "left_the_lab": False, "engine": "provaset 1", "defaults": [{"kit": "k", "release": "debian 12", "program": "safe", "form": "safe", "words": "off"}]}
    tried = {"classes": [{"class": name, "status": "held", "why": None, "cases": [], "tried": 1} for name in library.attacks_for(shape)]}
    claims = {"claims": [], "differences": [{"id": "d01", "matters": True, "settled_by": "third_reading"}, {"id": "d02", "matters": False, "settled_by": "not_needed"}]}
    return {"form": form, "states": table, "detection": check, "proof": shown, "attacks": tried, "rows": rows, "claims": claims}


def decide(docs, **change):
    given = {"lint": [], "mutations": {"changes": 3, "survived": []}, "elsewhere": [], "rows_checked": "", "quotes_checked": "", "front_checked": "", "made_at": NOW} | change
    return gate.decide(docs, **given)


def broken(docs, klass, answer, outcome="wrong_safe"):
    group = next(g for g in docs["attacks"]["classes"] if g["class"] == klass)
    group["status"] = "broken"
    group["cases"] = [{"id": f"{klass}/x", "step": "x", "build": "b", "truth": "exposed", "truth_by": "t", "runs": [{"view": "live_root", "by": "facts", "answer": answer}], "outcome": outcome} | ({"limit": "l"} if outcome == "known_limit" else {})]
    return docs


def test_everything_passes():
    score = decide(documents())
    assert (score["decision"], score["tier"], score["may_say_not_exposed"]) == ("accept_for_review", "T1", True)
    assert [line["line"] for line in score["gate"]] == list(gate.LINES) and score["reviewed_by"] == []


def test_an_example_of_the_vendor_is_no_rule():
    score = decide(documents(complete=False))
    assert (score["decision"], score["tier"], score["may_say_not_exposed"]) == ("accept_for_review", "T3", False)


def test_a_wrong_answer_of_the_rows_refuses_even_the_rows():
    score = decide(broken(documents(), "build-of-another-release", "not_affected"))
    assert (score["decision"], score["tier"]) == ("refuse", None)


@pytest.mark.parametrize("klass", ["second-program", "old-process", "less-sight"])
def test_not_affected_is_a_matter_of_the_rows_in_every_class(klass):
    assert decide(broken(documents(), klass, "not_affected"))["decision"] == "refuse"
    assert decide(broken(documents("package-only"), klass, "not_affected"))["decision"] == "refuse"


def test_not_affected_in_one_view_does_not_hide_behind_another():
    docs = broken(documents(), "second-instance", N)
    case = next(c for g in docs["attacks"]["classes"] if g["class"] == "second-instance" for c in g["cases"] if c["outcome"] == "wrong_safe")
    case["runs"] = [{"view": "live_root", "by": "container", "answer": N}, {"view": "live_user", "by": "container", "answer": "not_affected"}]
    assert decide(docs)["decision"] == "refuse"


def test_a_wrong_answer_of_the_condition_takes_the_condition_away():
    score = decide(broken(documents(), "second-instance", N))
    assert (score["decision"], score["tier"]) == ("fall_back", "T2") and score["wrong_safe"][0]["cause"] == "second-instance"


def test_a_wrong_alarm_never_refuses():
    score = decide(broken(documents(), "safe-by-another-way", E, "wrong_alarm"))
    assert score["decision"] == "accept_for_review" and len(score["wrong_alarms"]) == 1


def test_readers_who_do_not_agree_leave_no_condition():
    docs = documents()
    docs["claims"]["differences"][0]["settled_by"] = "nobody"
    score = decide(docs)
    assert score["decision"] == "fall_back" and next(line for line in score["gate"] if line["line"] == "claims_agreed")["passed"] == "no"


def test_a_known_limit_goes_to_a_person_by_name():
    score = decide(broken(documents(), "old-process", "not_affected", "known_limit"))
    assert score["decision"] == "accept_for_review" and any(e["what"] == "accept_by_name" for e in score["for_a_person"])


@pytest.mark.parametrize("change", [{"mutations": None}, {"mutations": {"changes": 3, "survived": ["x"]}}, {"elsewhere": None}, {"elsewhere": ["CVE-1: exposed"]}, {"rows_checked": None},
                                    {"quotes_checked": None}, {"quotes_checked": "c01: its quote is not on page 1"},
                                    {"front_checked": None}, {"front_checked": "the form is not the one that the claims fill: check"}])
def test_a_step_that_did_not_run_did_not_pass(change):
    score = decide(documents(), **change)
    assert (score["decision"], score["tier"]) == ("fall_back", "T2")


def test_states_without_a_machine_and_classes_that_did_not_run():
    assert decide(documents(proven="not_run"))["decision"] == "fall_back"
    docs = documents()
    docs["attacks"]["classes"][3]["status"] = "not_run"
    assert decide(docs)["decision"] == "fall_back"


def test_a_secret_or_a_failed_lint_refuses():
    docs = documents()
    docs["proof"]["marker_found"] = True
    assert decide(docs)["decision"] == "refuse"
    assert decide(documents(), lint=["error"])["decision"] == "refuse"


def test_a_check_without_a_condition_is_t2_at_most():
    score = decide(documents("package-only", proven="not_run"))
    assert (score["decision"], score["tier"], score["may_say_not_exposed"]) == ("accept_for_review", "T2", False)


def test_no_combination_lets_a_wrong_safe_answer_through():
    for klass in library.attacks_for("server-setting"):
        for answer in (N, "not_affected", "not_applicable"):
            score = decide(broken(documents(), klass, answer))
            assert score["decision"] == ("fall_back" if answer == N else "refuse"), (klass, answer)
            docs = {"score": score}
            assert "a wrong safe answer and no refusal" not in contracts.chain_problems(docs)


def test_the_page_says_what_is_open_and_nothing_is_signed():
    docs = broken(documents(), "second-instance", N)
    docs["score"] = decide(docs)
    text = page.page(docs)
    assert "Nobody has reviewed it" in text and "not exposed" in text and "second-instance" in text and "\u2014" not in text


# --- lessons and work orders


def test_a_miss_goes_to_its_place():
    docs = broken(documents(), "raised-epoch", "not_affected")
    learned = lessons.learn(decide(docs), docs["attacks"], docs["proof"])
    assert learned[0] | {"examples": [], "first": ""} == {"cause": "raised-epoch", "kind": "wrong_safe", "place": "engine", "first": "", "count": 1, "examples": []}
    together = lessons.collect({"CVE-1": learned, "CVE-2": copy.deepcopy(learned)})
    assert together[0]["flaws"] == ["CVE-1", "CVE-2"] and together[0]["count"] == 2


def test_work_orders_are_counted_and_never_estimated():
    docs = broken(documents(), "old-process", "not_affected", "known_limit")
    more = orders.from_scores({"CVE-2099-0001": docs, "CVE-2099-0002": docs}, {"CVE-2099-0002"})
    merged = orders.merge([], more, NOW, {"CVE-2099-0002"})["orders"]
    assert [o["id"] for o in merged] == ["wo-old-library"] and merged[0]["opens"] == {"checks": 0, "not_exposed": 0, "known_exploited": 1} and len(merged[0]["asked_by"]) == 2
    again = orders.merge([{"orders": merged}], more, NOW)["orders"]
    assert len(again) == 1 and len(again[0]["asked_by"]) == 2


def test_an_accepted_check_carries_the_tier_and_where_it_was_proven():
    import json

    from provaforge.forge.back.detection import accepted
    from provaforge.forge.back.scanner import REPO

    check = json.loads((REPO / "schema/forge/examples/detection.json").read_text())
    proof = {"results": [{"proven": "yes", "fixture": "squid-systemd from squid-fixed-package. The program is an old one."}, {"proven": "not_run", "fixture": None}, {"proven": "yes"}]}
    out = accepted(check, {"tier": "T1"}, proof)
    assert out["validation"] == {"tier": "T1", "may_lower": False, "fixtures": ["squid-fixed-package"], "approved_by": []} and check["validation"]["tier"] != "T1"
    assert out["provenance"]["reviewed_by"] == []
    assert accepted(check, {"tier": "T3"}, proof)["validation"]["fixtures"] == []


# --- what the lab cannot show: whether the form is right


def line_of(score, name):
    return next(entry for entry in score["gate"] if entry["line"] == name)


def state_of(docs, name):
    return next(r for r in docs["proof"]["results"] if r["state"] == name)


def test_an_unknown_about_every_open_machine_does_not_pass():
    """Before, a check that was sure of nothing passed every line."""
    docs = documents(complete=False)
    state_of(docs, "set-to-vulnerable").update(outcome="too_weak", runs=[{"view": "live_root", "by": "container", "answer": U}])
    score = decide(docs)
    assert score["decision"] == "fall_back" and line_of(score, "open_called_open")["passed"] == "no" and score["states"]["too_weak"] == 1


def test_the_answers_count_and_not_the_word_about_them():
    """The proof calls it accepted, and root got an unknown on every open machine."""
    docs = documents(complete=False)
    for result in docs["proof"]["results"]:
        if result["proven"] == "yes" and result.get("truth") == "exposed":
            result.update(outcome="accepted", runs=[run | {"answer": U} for run in result["runs"]])
    score = decide(docs)
    assert score["decision"] == "fall_back" and "set-to-vulnerable" in line_of(score, "open_called_open")["detail"]


def test_a_default_that_nobody_knows_keeps_the_condition_back():
    """MongoDB as it comes is open, nobody had said so, and the accepted check said "only if"."""
    docs = documents(complete=False)
    state_of(docs, "not-set").update(proven="no", outcome="not_known", machine="1" * 32, runs=[{"view": "live_root", "by": "container", "answer": U}])
    score = decide(docs)
    assert score["decision"] == "fall_back" and "neither the program nor a page says its default" in line_of(score, "states_proven")["detail"]
    # Another machine of which nobody knows it is counted and not waited for.
    docs = documents(complete=False)
    state_of(docs, "odd-spelling").update(proven="no", outcome="not_known", machine="1" * 32, runs=[{"view": "live_root", "by": "container", "answer": U}])
    score = decide(docs)
    assert score["decision"] == "accept_for_review" and score["states"]["not_known"] == 1 and "1 were built, and nobody says whether they are open" in line_of(score, "states_proven")["detail"]


def test_the_program_has_another_default_than_the_form():
    docs = documents(complete=False)
    docs["proof"]["defaults"] = [{"kit": "sshd", "release": "debian 12", "program": "safe", "form": "open", "words": "gssapikeyexchange no"}]
    score = decide(docs)
    assert score["decision"] == "fall_back" and "the program of debian 12 says gssapikeyexchange no" in line_of(score, "default_as_shown")["detail"]
    docs["proof"]["defaults"][0]["form"] = "unknown"
    assert decide(docs)["decision"] == "accept_for_review", "an honest unknown is no mistake. Whether it is enough, the state without the setting shows"
    docs["proof"].pop("defaults")
    assert line_of(decide(docs), "default_as_shown")["passed"] == "not_run"


def test_a_check_that_was_never_seen_on_a_shut_machine():
    """A pattern that takes yes and no, and nobody named a safe value: every machine was called exposed, and every line passed."""
    docs = documents(complete=False)
    state_of(docs, "set-to-safe").update(proven="no", not_tried=True, runs=[], outcome="not_run")
    state_of(docs, "set-to-safe").pop("truth")
    score = decide(docs)
    assert score["decision"] == "fall_back" and line_of(score, "shut_machine_asked")["passed"] == "no"
    assert line_of(score, "states_proven")["passed"] == "yes" and "1 were not tried, because nobody named a safe value" in line_of(score, "states_proven")["detail"]
    state_of(docs, "not-set").update(truth="not_exposed", runs=[{"view": "live_root", "by": "container", "answer": U}])
    assert decide(docs)["decision"] == "accept_for_review"
    # A machine whose program is switched off says nothing about the condition.
    docs = documents(complete=False)
    state_of(docs, "set-to-safe").update(runs=[{"view": "live_root", "by": "container", "answer": E}])
    state_of(docs, "disabled-and-stopped").update(truth="not_exposed", runs=[{"view": "live_root", "by": "container", "answer": U}])
    assert line_of(decide(docs), "shut_machine_asked")["passed"] == "no"


def test_a_condition_of_the_pages_that_is_in_no_slot():
    docs = documents(complete=False)
    docs["form"]["not_read"] = [{"what": "condition", "claims": ["c20"], "why": "c20 is a condition of the pages that this check does not look at."}]
    docs["states"]["form_sha256"] = contracts.digest(docs["form"])
    score = decide(docs)
    assert score["decision"] == "fall_back" and "c20 is a condition" in score["tier_why"]
    docs["form"].pop("not_read")
    docs["states"]["form_sha256"] = contracts.digest(docs["form"])
    assert line_of(decide(docs), "every_condition_read")["passed"] == "no", "a form of older rules does not say what it leaves out"


def test_a_lost_machine_is_waited_for():
    docs = documents(complete=False)
    state_of(docs, "odd-spelling").update(proven="no", lost=True, outcome="not_run")
    score = decide(docs)
    assert score["decision"] == "fall_back" and "1 were lost by the lab" in line_of(score, "states_proven")["detail"]


def test_a_score_names_the_engine_that_made_it():
    inputs = decide(documents())["inputs"]
    assert inputs["code_sha256"] == contracts.code_sha256() and inputs["engine"] == "provaset 1"
