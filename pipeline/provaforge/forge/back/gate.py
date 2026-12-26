"""The gate (F8): it reads the documents of one flaw, computes the tier and never asks a model.

Three rules stand above the table in docs/DETECTION_ENGINE.md section 7:

- What was not run did not pass. A line without a result is "not_run", and a
  check with such a line for its condition falls back to its version rows.
- A wrong "not affected", or silence, comes from the rows and refuses the check,
  whatever class found it. A wrong "not exposed" takes the condition away.
- reviewed_by stays empty.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from .. import contracts, library
from .states import may_say_not_exposed

LINES = ("rows_match_feeds", "flawed_package_named", "claims_agreed", "quotes_found_again", "states_before_expression", "lint", "test_for_every_state", "states_proven",
         "no_wrong_safe_answer", "attacks_run", "mutations_noticed", "no_finding_elsewhere", "no_secret", "nothing_left_the_lab")
COUNTS = ("as_wanted", "accepted", "wrong_safe", "known_limit", "wrong_alarm", "not_run")
IN_A_CONTAINER = ("facts", "tree", "container", "systemd")
# Lines without which the version rows alone cannot be shown either.
ROWS_NEED = ("rows_match_feeds", "lint", "no_secret")


def _count(outcomes: list[str]) -> dict[str, int]:
    found = Counter(outcomes)
    return {"total": len(outcomes)} | {name: found[name] for name in COUNTS}


def _line(name: str, passed: str | bool, detail: str) -> dict[str, str]:
    word = passed if isinstance(passed, str) else "yes" if passed else "no"
    return {"line": name, "passed": word, "detail": detail[:300]}


def _worst(runs: list[dict[str, Any]], otherwise: str) -> str:
    """The safe word that weighs most among the views. "Not affected" from one view must not hide behind "not exposed" from another."""
    safe = [r["answer"] for r in runs if r["answer"] in contracts_safe()]
    return next((a for a in safe if a != "affected_not_exposed"), safe[0] if safe else otherwise)


def decide(documents: dict[str, Any], *, lint: list[str], mutations: dict[str, Any] | None, elsewhere: list[str] | None, rows_checked: str | None = None, quotes_checked: str | None = None,
           made_at: str, lab_seconds: float = 0.0, cost: dict[str, Any] | None = None, questions: list[str] | None = None) -> dict[str, Any]:
    """score.json. documents: form, states, detection, proof, attacks, rows, and claims when there are any."""
    form, states, detection = documents["form"], documents["states"], documents["detection"]
    proof, attacks, claims = documents["proof"], documents["attacks"], documents.get("claims")
    limits = {s["id"] for s in states["states"] if s["limit"]}
    levels = {s["id"]: s["level"] for s in states["states"]}
    condition = detection["exposure"] is not None

    # what went wrong
    wrong_safe, wrong_alarms = [], []
    for result in proof["results"]:
        for run in result["runs"][:1] if result["outcome"] in ("wrong_safe", "wrong_alarm") else []:
            bad = _worst(result["runs"], run["answer"])
            (wrong_safe if result["outcome"] == "wrong_safe" else wrong_alarms).append({"where": "state", "name": result["state"], "answer": bad if result["outcome"] == "wrong_safe" else "exposed", "cause": None})
    for group in attacks["classes"]:
        for case in group["cases"]:
            if case["outcome"] in ("wrong_safe", "wrong_alarm"):
                bad = _worst(case["runs"], case["runs"][0]["answer"])
                (wrong_safe if case["outcome"] == "wrong_safe" else wrong_alarms).append({"where": "attack", "name": case["id"], "answer": bad if case["outcome"] == "wrong_safe" else "exposed", "cause": group["class"]})

    # the lines
    impossible = {r["state"] for r in proof["results"] if r.get("cannot_exist")}
    unproven = [{"state": r["state"], "needs": levels[r["state"]]} for r in proof["results"] if r["proven"] != "yes" and levels[r["state"]] != "facts" and r["state"] not in limits | impossible]
    in_reach = [u for u in unproven if u["needs"] in IN_A_CONTAINER]
    never_run = [g["class"] for g in attacks["classes"] if g["status"] == "not_run"]
    tested = {t["name"] for t in detection["tests"]}
    untested = [s["id"] for s in states["states"] if s["id"] not in tested and not s["limit"] and "outside" not in s["answers"]]
    differences = [d for d in (claims or {}).get("differences", []) if d["matters"] and d["settled_by"] == "nobody"]
    carriers = [c["package"] for slot in form["slots"] if slot["slot"] == "carriers" for c in slot["value"]]
    named = {b for row in documents["rows"] for b in (row.get("binaries") or [row["package"]])}
    whole = sorted({row["package"] for row in documents["rows"] if row["package_kind"] == "source" and not row.get("binaries")})
    survived = (mutations or {}).get("survived", [])
    lines = [
        _line("rows_match_feeds", "not_run" if rows_checked is None else rows_checked == "", rows_checked or ("The feeds were not asked again in this run." if rows_checked is None else "Every row is that of its feed.")),
        _line("flawed_package_named", bool(set(carriers) & named or whole) or not carriers,
              f"The rows take every package of the source {', '.join(whole)}." if whole and not set(carriers) & named else "The rows name " + ", ".join(sorted(named))[:200]),
        _line("claims_agreed", "not_run" if claims is None else not differences, "No claims stand behind this form." if claims is None else f"{len(differences)} differences are open."),
        _line("quotes_found_again", "not_run" if claims is None or quotes_checked is None else quotes_checked == "",
              "No claims stand behind this form." if claims is None else "Nobody looked for the quotes again." if quotes_checked is None else quotes_checked or "Every quote was found again on its page."),
        _line("states_before_expression", states["expression_exists"] is False and states["form_sha256"] == contracts.digest(form), "The hash of the states names the form, and no expression existed."),
        _line("lint", not lint, lint[0] if lint else "No error."),
        _line("test_for_every_state", not untested, f"{len(states['states']) - len(untested)} of {len(states['states'])} states have a test or are a named limit." + (f" Missing: {', '.join(untested[:6])}" if untested else "")),
        _line("states_proven", "yes" if not in_reach else "not_run" if not any(r["proven"] == "yes" for r in proof["results"]) else "no",
              f"{sum(r['proven'] == 'yes' for r in proof['results'])} of {len(proof['results'])} states were built and proven. {len(in_reach)} more could be." + (f" {len(impossible)} cannot exist with this program." if impossible else "")),
        _line("no_wrong_safe_answer", not wrong_safe, "None." if not wrong_safe else f"{len(wrong_safe)}: " + ", ".join(w["name"] for w in wrong_safe[:4])),
        _line("attacks_run", not never_run, "Every class that concerns the shape ran." if not never_run else f"{len(never_run)} classes did not run: {', '.join(never_run[:6])}"),
        _line("mutations_noticed", "yes" if not condition else "not_run" if mutations is None else not survived,
              "There is no condition to change." if not condition else "Not run." if mutations is None else f"{mutations['changes'] - len(survived)} of {mutations['changes']} changes are noticed."),
        _line("no_finding_elsewhere", "not_run" if elsewhere is None else not elsewhere, "Not run." if elsewhere is None else "Silent on the machines of other flaws." if not elsewhere else elsewhere[0]),
        _line("no_secret", not proof["marker_found"], "No planted secret is in an answer." if not proof["marker_found"] else "A planted secret is in an answer."),
        _line("nothing_left_the_lab", proof["left_the_lab"] is False, "Containers ran without a network, or nothing ran."),
    ]
    decision, tier, why = verdict(form, lines, wrong_safe, unproven, condition=condition)
    may = may_say_not_exposed(form) and condition

    people = [{"what": "accept_by_name", "text": f"{r['state']}: {next((x['answer'] for x in r['runs'] if x['answer'] in contracts_safe()), 'limit')} on a machine that is open."[:300]} for r in proof["results"] if r["outcome"] == "known_limit"]
    people += [{"what": "accept_by_name", "text": f"{c['id']}: {c.get('limit', '')}"[:300]} for g in attacks["classes"] for c in g["cases"] if c["outcome"] == "known_limit"]
    people += [{"what": "open_question", "text": text[:300]} for text in [*(questions or []), *form["needs_person"]]]
    people += [{"what": "free_expression", "text": "The condition was written by hand."}] if form["shape"]["id"] == "custom" else []
    people += [{"what": "pattern", "text": f"Does the pattern take every form that opens the flaw? {m['pattern']}"[:300]} for slot in form["slots"] if slot["slot"] in ("rules", "first", "second") for r in slot["value"] for m in r["match"]]

    inputs = {f"{name}_sha256": contracts.digest(documents[name]) for name in ("form", "states", "proof", "attacks", "rows")}
    inputs |= {"claims_sha256": contracts.digest(claims) if claims else form["claims_sha256"], "detection_sha256": contracts.digest(detection)}
    out = {
        "schema_version": "1.0", "cve": form["cve"], "made_at": made_at, "shape": form["shape"]["id"], "inputs": inputs, "decision": decision, "tier": tier, "tier_why": why[:300],
        "may_say_not_exposed": may and decision == "accept_for_review", "gate": lines, "states": _count([r["outcome"] for r in proof["results"]]),
        "attacks": _count([c["outcome"] for g in attacks["classes"] for c in g["cases"]] + ["not_run"] * len(never_run)), "wrong_safe": wrong_safe[:1000], "wrong_alarms": wrong_alarms[:1000],
        "unproven": unproven, "for_a_person": people[:64], "work_orders": sorted({slot["work_order"] for slot in form["open"] if slot["work_order"]})[:32],
        "cost": {"requests": 0, "input_tokens": 0, "cached_tokens": 0, "output_tokens": 0, "model_seconds": 0, "lab_seconds": round(lab_seconds, 1)} | (cost or {}), "reviewed_by": [],
    }
    return contracts.require("score", out)


FROM_THE_FRONT = ("rows_match_feeds", "claims_agreed", "quotes_found_again")


def verdict(form: dict[str, Any], lines: list[dict[str, str]], wrong_safe: list[dict[str, Any]], unproven: list[dict[str, str]], *, condition: bool, front: bool = True) -> tuple[str, str | None, str]:
    """(decision, tier, why) from the lines of the gate.

    front=False leaves out the three lines that only a front half can pass. The
    benchmark asks that way about the forms of the known set, which have no
    claims. A check is never released on such an answer.
    """
    passed = {line["line"]: line["passed"] for line in lines}
    # "Not affected" and silence come from the rows, so dropping the condition does not repair them.
    in_rows = [w for w in wrong_safe if w["answer"] != "affected_not_exposed"]
    if in_rows:
        return "refuse", None, f"The rows call an affected build clean ({in_rows[0]['name']}), so not even they can be used."
    broken = next((name for name in ROWS_NEED if passed[name] == "no"), None)
    if broken:
        return "refuse", None, f"The line {broken} does not pass."
    if form["shape"]["id"] == library.FALLBACK:
        open_ = "" if passed["attacks_run"] == "yes" else " " + next(line["detail"] for line in lines if line["line"] == "attacks_run")
        return "accept_for_review", "T2", "The version decides, and no version was found that the rows call clean wrongly." + open_
    if wrong_safe:
        return "fall_back", "T2", f"The condition calls an open machine safe ({wrong_safe[0]['name']}). The version rows stay."
    first = next((name for name in LINES if name not in FROM_THE_FRONT and passed[name] != "yes"), None)
    if first:
        return "fall_back", "T2", f"The line {first} did not pass, so the condition is not used and the version rows stay."
    if front and any(passed[name] != "yes" for name in FROM_THE_FRONT):
        return "fall_back", "T2", "Nobody compared the claims or the rows with their sources in this run, so the condition is not used."
    limited = [u for u in unproven if u["needs"] not in IN_A_CONTAINER]
    may = may_say_not_exposed(form) and condition
    if library.shape(form["shape"]["id"])["highest_tier"] == "T1" and may and not limited:
        return "accept_for_review", "T1", "Every line passes, every state is proven and the shape allows T1."
    return "accept_for_review", "T3", "Every line passes. " + (f"{len(limited)} states need a machine that the lab does not have." if limited else "The shape or the vendor's words do not allow not exposed." if not may
                                                              else "The shape allows no more than T3.")


def contracts_safe() -> tuple[str, ...]:
    from .proof import SAFE

    return SAFE
