"""What the scanner says in each state (proof.json). On facts always, on machines when a lab is given (container.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .. import contracts, library
from . import states as states_module
from .machine import Maker, NotPossible, base_of_form, slots_of
from .scanner import Scanner

SAFE = ("affected_not_exposed", "not_affected", "not_applicable", "no_finding")


def judge(truth: str, answer: str, allowed: list[str], *, limit: bool, never: list[str] | tuple[str, ...] = ()) -> str:
    """The outcome of one answer. A safe word about an open machine is wrong whatever a list allows. So is "only if" where
    the list wants "exposed" and nothing else: the plain open machine, on which everything can be read."""
    if truth == "exposed" and answer in SAFE:
        return "known_limit" if limit else "wrong_safe"
    if truth == "not_exposed" and answer == "not_affected":
        return "wrong_safe"  # the build is affected: the next change of a setting opens it
    if truth in ("not_exposed", "not_affected", "absent") and answer == "exposed":
        return "accepted" if answer in allowed else "wrong_alarm"
    if allowed and answer == allowed[0]:
        return "as_wanted"
    if answer in allowed:
        return "accepted"
    if truth == "exposed" and allowed == ["exposed"]:
        return "known_limit" if limit else "too_weak"
    # Not on the list and not a lie: louder or less sure than wanted.
    return "wrong_safe" if answer in never and answer in SAFE else "accepted" if truth == "exposed" or answer not in ("exposed", "potential") else "wrong_alarm"


def one_line(text: str) -> str:
    """The words of a program or of the scanner for a reason. They can have several lines, and a reason is one."""
    return " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())[:300]


ORDER = ("wrong_safe", "known_limit", "wrong_alarm", "too_weak", "not_known", "accepted", "as_wanted")


def worst(outcomes: list[str]) -> str:
    return min(outcomes, key=ORDER.index) if outcomes else "not_run"


def prove_on_facts(form: dict[str, Any], states: dict[str, Any], rows: list[dict[str, Any]], detection: Path, scanner: Scanner) -> list[dict[str, Any]]:
    """Results without a lab: what rule and expression do. "proven" stays not_run, because no machine was built."""
    maker = Maker(form, slots_of(form), rows, base_of_form(form, rows))
    questions, out = [], []
    for state in states["states"]:
        entry: dict[str, Any] = {"state": state["id"], "proven": "not_run", "proof": [], "runs": [], "outcome": "not_run", "why_not": None}
        out.append(entry)
        for view in state["answers"]:
            if view == "outside":
                entry["why_not"] = "An answer from outside needs a service in the lab."
                continue
            try:
                built = maker.build(state["make"], view, state=state["id"])
            except NotPossible as exc:
                entry["why_not"] = str(exc)[:300]
                break
            questions.append((entry, state, view, states_module.wanted_truth(state, built.means), built.facts))
    answers = scanner.ask(detection, [q[4] for q in questions])
    outcomes: dict[int, list[str]] = {}
    for (entry, state, view, truth, _), answer in zip(questions, answers):
        allowed = states_module.allowed(state, view, truth)
        entry["runs"].append({"view": view, "by": "facts", "answer": answer})
        if truth is None:  # the form does not know it, so only an unknown or an alarm is honest
            outcomes.setdefault(id(entry), []).append("wrong_safe" if answer in SAFE else "not_known")
            continue
        entry["truth"] = truth
        outcomes.setdefault(id(entry), []).append(judge(truth, answer, allowed, limit=state["limit"], never=state["never"]))
    for entry in out:
        if entry["runs"]:
            entry["outcome"] = worst(outcomes[id(entry)])
            entry["why_not"] = "No machine was built. The answers come from facts written by code."
    return out


def document(form: dict[str, Any], states: dict[str, Any], detection: dict[str, Any], results: list[dict[str, Any]], engine: str,
             made_at: str, *, marker_found: bool = False, defaults: list[dict[str, str]] | None = None) -> dict[str, Any]:
    out = {"schema_version": "1.0", "cve": form["cve"], "made_at": made_at, "states_sha256": contracts.digest(states),
           "detection_sha256": contracts.digest(detection), "engine": engine[:64], "results": results, "left_the_lab": False, "marker_found": marker_found}
    if defaults is not None:
        out["defaults"] = defaults
    return contracts.require("proof", out)


__all__ = ["judge", "one_line", "worst", "prove_on_facts", "document", "library"]
