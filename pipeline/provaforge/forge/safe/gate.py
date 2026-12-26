"""The gate for a harmless test. It reads safetest.json and what the lab saw, and never asks a model.

What refuses a test, and nothing outweighs one of them:

    calms          a flawed service that is called repaired
    not a test     a repaired service, or another program, on which the flaw is seen
    traces         anything on the machine that is not the same afterwards, but lines in its own log
    not shown      no flawed service on which it was seen, or no repaired one that answered and on which it was not

A wrong alarm in a state that the shape names as a limit is written down and does not refuse.
"""

from __future__ import annotations

from typing import Any

from .. import contracts, library
from ..front.compare import _line


def judge(state: dict[str, Any], run: dict[str, Any]) -> tuple[str, str]:
    """(result, why) for one machine: right, limit, wrong_alarm, calms, trace, not_reached."""
    if not run["true_as_built"]:
        return "not_reached", "The machine is not what the state says, so it proves nothing."
    if run["changes"]:
        return "trace", f"The machine is another one after the test: {'; '.join(run['changes'][:3])}"
    outcome, verdict = run["outcome"], run["verdict"]
    if outcome == "service_repaired" and state["never_repaired"]:
        return "calms", "A flawed service was called repaired."
    if outcome == "seen":
        if state["never_seen"]:
            return "wrong_alarm", "The flaw was seen where it is not."
        if verdict == "exposed" and state["never_exposed"]:
            return "wrong_alarm", "It says exposed where that is not true."
        if state["truth"] != "flawed":
            return "limit", "A wrong alarm that the shape names as a limit."
        return "right", "The flaw was seen."
    if state["truth"] == "flawed" and "quiet" not in state["may_say"]:
        return "missed", "The flaw is there and was not seen."
    return "right", {"service_repaired": "The service gave the answer that only a repaired one gives."}.get(outcome, "Nothing was seen, and nothing is claimed.")


def decide(safetest: dict[str, Any], runs: list[dict[str, Any]], lint: list[str], reasons: dict[str, str], *, made_at: str, scanner: str) -> dict[str, Any]:
    """safeproof.json with the decision."""
    known = {s["id"]: s for s in safetest["states"]}
    results = []
    for run in runs:
        result, why = judge(known[run["state"]], run)
        results.append({**run, "result": result, "why": why})
    of = lambda *names: [r for r in results if r["result"] in names]  # noqa: E731
    shown = {r["state"] for r in of("right", "limit")}
    missing = [s["id"] for s in safetest["states"] if s["id"] not in {r["state"] for r in results} and s["id"] not in reasons]
    lines = [
        ("the_scanner_takes_it", not lint, "; ".join(lint[:3]) or "The lint of the scanner has nothing against it."),
        ("a_flawed_service_is_seen", any(r["state"] == "flawed" and r["outcome"] == "seen" for r in of("right")), _names([r for r in results if r["state"] == "flawed"])),
        # It has to have answered. A repaired service that said nothing shows as little as one that was not there.
        ("the_repaired_one_is_not", "repaired-and-else-the-same" in shown and all(r["outcome"] in ("not_seen", "service_repaired") for r in results if r["state"] == "repaired-and-else-the-same"),
         _names([r for r in results if r["state"] == "repaired-and-else-the-same"])),
        ("nothing_else_is_seen", not of("wrong_alarm"), _names(of("wrong_alarm")) if of("wrong_alarm") else "No machine without the flaw was called flawed, but for named limits."),
        ("it_never_calms", not of("calms"), _names(of("calms")) if of("calms") else "No flawed service was called repaired."),
        ("it_misses_nothing_it_should_see", not of("missed"), _names(of("missed")) if of("missed") else "Every flawed service that shows itself was seen."),
        ("it_leaves_no_trace", not of("trace"), _names(of("trace")) if of("trace") else "Each machine was the same afterwards, but for lines in its log."),
        ("every_state_is_shown_or_explained", not missing and not of("not_reached"), f"Not built: {', '.join(missing) or 'none'}. Not what they should be: {_names(of('not_reached'))}"),
    ]
    refused = [name for name, passed, _ in lines if not passed]
    return contracts.require("safeproof", {
        "schema_version": "1.0", "cve": safetest["cve"], "made_at": made_at, "safetest_sha256": contracts.digest(safetest), "scanner": scanner[:128],
        "runs": results, "not_built": [{"state": name, "why": why[:300]} for name, why in sorted(reasons.items())],
        "attacks": attacks(results),
        "gate": [{"line": name, "passed": passed, "detail": _line(detail)} for name, passed, detail in lines],
        "decision": "refuse" if refused else "accept_for_review", "refused_by": refused, "reviewed_by": [],
    })


def _names(runs: list[dict[str, Any]]) -> str:
    return "; ".join(f"{r['machine']}: {r['outcome']}" for r in runs) or "none"


# Which machines try which class of counterexample (attacks.yaml, group outside).
TRIES = {
    "repair-without-a-new-version": lambda r: r["state"] == "repaired-without-a-new-version",
    "feature-taken-for-the-flaw": lambda r: r["state"] in ("repaired-and-else-the-same", "flawed-build-switched-off"),
    "another-program-answers-alike": lambda r: r["state"] == "another-program",
    "silence-taken-for-safety": lambda r: r["state"] == "tells-less",
    "test-leaves-a-trace": lambda r: True,
}


def attacks(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for name in library.attacks_for("safe-test"):
        if name not in TRIES:
            continue
        cases = [r for r in results if TRIES[name](r)]
        bad = [r for r in cases if r["result"] in (("trace",) if name == "test-leaves-a-trace" else ("wrong_alarm", "calms", "missed"))]
        limit = [r["machine"] for r in cases if r["result"] == "limit"] if name != "test-leaves-a-trace" else []
        out.append({"class": name, "status": "not_run" if not cases else "broken" if bad else "held", "cases": len(cases), "limits": limit})
    return out
