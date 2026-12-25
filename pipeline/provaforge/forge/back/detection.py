"""From a form and rows to a check of the scanner. The expression comes from templates.py and from nowhere else."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from ...util import PipelineError, write_json
from .. import library, templates
from . import states as states_module
from .machine import VIEWS, Maker, NotPossible, base_of_form, rows_of_form, slots_of
from .scanner import Scanner

MAX_TESTS = 64
VERSION = "forge-1.0"

# States that every condition needs a test for come first, because a check holds 64.
FIRST = ("set-to-vulnerable", "set-to-safe", "not-set", "fixed-package", "second-instance-vulnerable", "disabled-and-stopped", "sibling-package-only")


class DetectionError(PipelineError):
    """No check can be made from this form."""


def _links(claims: dict[str, Any] | None, form: dict[str, Any], rows: list[dict[str, Any]]) -> tuple[list[dict], list[dict]]:
    """(evidence, references): the quotes behind the slots, and the pages."""
    evidence, pages = [], []
    if claims:
        by_url = {p["url"]: p for p in claims.get("pages", []) if "url" in p}
        used = {c for slot in form["slots"] for c in slot["claims"]} | set(form["complete_statement"]["claims"])
        for claim in claims["claims"]:
            url = claim.get("url") or claim.get("page")
            if claim["id"] in used and claim.get("quote") and url:
                item = {"quote": claim["quote"], "url": url}
                if item not in evidence:
                    evidence.append(item)
        pages = [{"url": url, "kind": "vendor"} for url in by_url]
    for row in rows:
        link = {"url": row["source"]["url"], "kind": "advisory"}
        if link["url"] not in {p["url"] for p in pages} and len(pages) < 32:
            pages.append(link)
    return evidence[:16], pages[:32]


def base_detection(form: dict[str, Any], rows: list[dict[str, Any]], claims: dict[str, Any] | None, meta: dict[str, Any] | None) -> dict[str, Any]:
    """Everything but condition and tests. meta: title, summary, severity, taxonomy, kev from the evidence of the flaw."""
    meta = meta or {}
    _, references = _links(claims, form, rows)
    return {
        "schema_version": "1.0", "id": form["cve"], "aliases": [], "title": meta.get("title") or f"{form['cve']} in {rows[0]['package']}",
        "summary": meta.get("summary") or "Made by the detection engine from a form. A person has not read it.",
        "severity": meta.get("severity") or {"label": "unknown"}, "kev": bool(meta.get("kev", False)),
        **({"taxonomy": meta["taxonomy"]} if meta.get("taxonomy") else {}), "references": references,
        "applicability": {"rows": copy.deepcopy(rows_of_form(form, rows))}, "requires": [], "exposure": None, "mitigations": [],
        "validation": {"tier": "T2", "may_lower": False, "fixtures": [], "approved_by": []},
        "provenance": {"authored_by": "pipeline", "pipeline_version": VERSION, "model": None, "reviewed_by": [], "sources": []},
        "tests": [],
    }


def fall_back(detection: dict[str, Any], form: dict[str, Any] | None = None) -> dict[str, Any]:
    """The same check without its condition: the version rows, which are still useful (F8).

    It keeps asking what runs when the form names a program, so that a process
    from before the update is noticed. Tests that need the condition go.
    """
    out = copy.deepcopy(detection)
    out["exposure"], out["mitigations"] = None, []
    program = slots_of(form).get("program") if form else next((r["name"] for r in detection["requires"] if r["fact"] == "instances"), None)
    out["requires"] = [{"fact": "instances", "name": program}] if program else []
    out["validation"] |= {"tier": "T2", "may_lower": False}
    kept = []
    for test in out["tests"]:
        verdict = test["expect"]["verdict"]
        if verdict in ("affected_exposure_unknown", "affected_not_exposed"):
            test["expect"] = {"verdict": "exposed"}
        kept.append({k: v for k, v in test.items()})
    out["tests"] = kept
    return out


def make_detection(form: dict[str, Any], states: dict[str, Any], rows: list[dict[str, Any]], *, claims: dict[str, Any] | None = None,
                   meta: dict[str, Any] | None = None, flat: bool = False, scanner: Scanner | None = None) -> dict[str, Any]:
    """The check with an embedded test for every state that facts can hold. states comes first, so its hash cannot know the expression."""
    if states["expression_exists"]:
        raise DetectionError("the table of states was made after the expression")
    slots = slots_of(form)
    rendered = templates.render(form["shape"]["id"], slots, complete_statement=form["complete_statement"]["value"], flat=flat)
    if rendered.may_say_not_exposed != states["may_say_not_exposed"]:
        raise DetectionError("the states and the expression disagree about who may say not exposed")
    out = base_detection(form, rows, claims, meta)
    out["requires"] = rendered.requires
    if rendered.expr is not None:
        evidence, _ = _links(claims, form, rows)
        out["exposure"] = {
            "expr": rendered.expr, "description": rendered.texts["description"] or "The condition of the form.",
            **({"met": rendered.texts["met"]} if rendered.texts.get("met") else {}),
            **({"not_met": rendered.texts["not_met"]} if rendered.texts.get("not_met") else {}),
            "origin": form["origin"], "evidence": evidence or [{"quote": "No quote stands behind this form.", "url": rows[0]["source"]["url"]}],
        }
        out["validation"]["tier"] = "T3"
    out["tests"] = embedded_tests(form, slots, states, rows)
    return out


def embedded_tests(form: dict[str, Any], slots: dict[str, Any], states: dict[str, Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One test for each state, with the answer that the table wants for a live scan as root.

    The wanted answer comes from the table and never from the scanner. A state
    whose first answer the scanner does not give is a failed test, and then the
    check is refused or a person changes the table.
    """
    maker = Maker(form, slots, rows, base_of_form(form, rows))
    out = []
    ordered = sorted(states["states"], key=lambda s: FIRST.index(s["id"]) if s["id"] in FIRST else len(FIRST))
    for state in ordered:
        if state["limit"] or "live_root" not in state["answers"]:
            continue
        try:
            built = maker.build(state["make"], "live_root", state=state["id"])
        except NotPossible:
            continue
        truth = states_module.wanted_truth(state, built.means)
        wanted = states_module.allowed(state, "live_root", truth)
        out.append({"name": state["id"], "facts": built.facts, "expect": {"verdict": wanted[0]}, "_allowed": wanted})
    out = out[: MAX_TESTS - len(MORE)]
    for name, state_id, view in MORE:
        state = next((s for s in states["states"] if s["id"] == state_id and view in s["answers"]), None)
        if state is None or not detection_has_condition(form):
            continue
        try:
            built = maker.build(state["make"], view, state=state_id)
        except NotPossible:
            continue
        wanted = states_module.allowed(state, view, states_module.wanted_truth(state, built.means))
        unknown = [a for a in wanted if a == "affected_exposure_unknown"]
        if unknown:
            out.append({"name": name, "facts": built.facts, "expect": {"verdict": unknown[0]}, "_allowed": wanted})
    return out


# The lint wants a test for "exposure unknown". These two states give one in every shape that reads something.
MORE = (("file-closed-without-root", "file-closed", "live_user"), ("processes-hidden-without-root", "processes-hidden", "live_user"))


def detection_has_condition(form: dict[str, Any]) -> bool:
    return library.shape(form["shape"]["id"])["expression"] is not None


def settle_tests(detection: dict[str, Any], scanner: Scanner, path: Path) -> list[str]:
    """Writes the check and moves an expectation to another answer that the table allows.

    Returns the states whose answer the table does not allow. They stay as
    failing tests, so the lint refuses the check.
    """
    plain = copy.deepcopy(detection)
    for test in plain["tests"]:
        test.pop("_allowed", None)
    write_json(path, plain)
    answers = scanner.ask(path, [t["facts"] for t in plain["tests"]])
    bad = []
    for test, given, answer in zip(plain["tests"], detection["tests"], answers):
        if answer in given.get("_allowed", [given["expect"]["verdict"]]):
            test["expect"] = {"verdict": answer}
        else:
            bad.append(f"{test['name']}: wanted {given['expect']['verdict']}, got {answer}")
    write_json(path, plain)
    detection["tests"] = plain["tests"]
    return bad


def digest_of(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


__all__ = ["DetectionError", "VIEWS", "base_detection", "fall_back", "make_detection", "settle_tests", "library"]
