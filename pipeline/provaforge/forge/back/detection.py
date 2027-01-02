"""From a form and rows to a check of the scanner. The expression comes from templates.py and from nowhere else."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from ...util import PipelineError, write_json
from .. import library, lines, templates
from . import states as states_module
from .machine import VIEWS, Maker, NotPossible, base_of_form, bases_of_form, bases_of_makers, rows_of_form, slots_of
from .scanner import Scanner

MAX_TESTS = 64
VERSION = "forge-1.0"

TOGETHER = "These settings hold together: "  # how shapes/setting-combination.yaml begins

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
    out["requires"] = with_products([{"fact": "instances", "name": program}] if program else [], out["applicability"]["rows"])
    out["validation"] |= {"tier": "T2", "may_lower": False}
    kept = []
    for test in out["tests"]:
        verdict = test["expect"]["verdict"]
        if verdict in ("affected_exposure_unknown", "affected_not_exposed"):
            test["expect"] = {"verdict": "exposed"}
        kept.append({k: v for k, v in test.items()})
    out["tests"] = kept
    return out


def accepted(detection: dict[str, Any], score: dict[str, Any], proof: dict[str, Any]) -> dict[str, Any]:
    """The check with the tier of the gate and the images on which it was proven, for the person who reviews. Nothing that
    lowers a finding is set, and nobody is named."""
    out = copy.deepcopy(detection)
    images = {r["fixture"].split(" from ", 1)[1].split(".", 1)[0] for r in proof["results"] if r["proven"] == "yes" and " from " in (r.get("fixture") or "")}
    out["validation"] = {"tier": score["tier"], "may_lower": False, "fixtures": sorted(images) if score["tier"] == "T1" else [], "approved_by": []}
    return out


def with_products(requires: list[dict[str, Any]], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A row for the project itself needs the version of the program."""
    out = list(requires)
    for row in rows:
        request = {"fact": "product", "name": row["package"]}
        if row["ecosystem"] == "product" and request not in out:
            out.append(request)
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
    out["requires"] = with_products(rendered.requires, rows)
    if rendered.expr is not None:
        evidence, _ = _links(claims, form, rows)
        said = rendered.texts["description"] or "The condition of the form."
        if any(entry["what"] == "joined" for entry in form.get("not_read", [])):
            # Nobody said that they hold together. The check wants all of them, because that is true in both cases.
            said = said.replace(TOGETHER, "The pages name these settings and do not say whether one of them is enough. All of them are here: ")
        out["exposure"] = {
            "expr": rendered.expr, "description": said,
            **({"met": rendered.texts["met"]} if rendered.texts.get("met") else {}),
            **({"not_met": rendered.texts["not_met"]} if rendered.texts.get("not_met") else {}),
            "origin": form["origin"], "evidence": evidence or [{"quote": "No quote stands behind this form.", "url": rows[0]["source"]["url"]}],
        }
        out["validation"]["tier"] = "T3"
    out["tests"] = embedded_tests(form, slots, states, rows)
    return out


def costs_too_much(detection: dict[str, Any], scanner: Scanner, path: Path) -> bool:
    """Whether the scanner refuses the expression for its cost. Asked before any test, because a check that is refused answers none."""
    if detection["exposure"] is None:
        return False
    write_json(path, detection | {"tests": [{k: v for k, v in test.items() if k != "_allowed"} for test in detection["tests"]]})
    return any("cost" in line for line in scanner.lint(path))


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


def pool(form: dict[str, Any], states: dict[str, Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Machines from which steps.strengthen may choose tests: every state in every view, and settings with values that
    nobody named. What the check may say about them comes from the form (material.py), not from the expression."""
    out: list[dict[str, Any]] = []
    for base in bases_of_form(form, rows):
        out += _pool_of(Maker(form, slots_of(form), rows, base), states)
    for base in bases_of_makers(form, rows):
        out += [p | {"name": f"{base.row['package']} {base.row['introduced']}: {p['name']}"[:200]} for p in _pool_of(Maker(form, slots_of(form), rows, base), {"states": []})]
    names = set()
    return [p for p in out if not (p["name"] in names or names.add(p["name"]))]  # type: ignore[func-returns-value]


def _pool_of(maker: Maker, states: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    prefix = "" if maker.base.manager == "dpkg" else f"{maker.base.distro} {maker.base.release}: "

    def put(name: str, built: Any, allowed: list[str]) -> None:
        name = prefix + name
        out.append({"name": name, "facts": built.facts, "allowed": allowed})

    for state in states["states"]:
        for view in ("live_root", "live_user", "offline"):
            if state["limit"] or view not in state["answers"]:
                continue
            try:
                built = maker.build(state["make"], view, state=state["id"])
            except NotPossible:
                continue
            put(f"{state['id']}, {view.replace('_', ' ')}", built, states_module.allowed(state, view, states_module.wanted_truth(state, built.means)))
    if maker.material is None:
        return out
    by_meaning = {"open": ["exposed", "affected_exposure_unknown"], "safe": ["affected_not_exposed", "affected_exposure_unknown"], "unknown": ["affected_exposure_unknown", "exposed"]}
    versions = {maker.base.affected}
    epoch = maker.base.affected.partition(":")[0] + ":" if ":" in maker.base.affected else ""
    for part in [p for clause in maker.material.clauses for p in clause]:
        for band in part.get("default", []):
            versions |= {f"{epoch}{edge}{end}" for edge in (band["from"], band["before"]) if edge for end in ("", "~0")}
    for band in [*maker.material.always, *(maker.material.known_from or [])]:
        versions |= {f"{epoch}{edge}{end}" for edge in (band["from"], band["before"]) if edge for end in ("", "~0")}
    try:
        opened = maker.material.settings(maker.material.open_lines())
    except Exception:  # noqa: BLE001 - without open lines there is nothing to vary
        return out
    variants: list[tuple[str, dict[str, Any]]] = [("all parts open", opened)]
    for key in maker.material.keys:
        spelled = {v for clause in maker.material.clauses for p in clause if p["key"] == key and "values" in p for v in [*p["values"], *p["safe_values"], *[b["value"] or "" for b in p["default"]]] if v != "*"}
        for value in [None, "", "forge-other", *templates.ON_WORDS[:4], *templates.OFF_WORDS[:4], *sorted(spelled)]:
            places = [] if value is None else [{"value": value, "args": value.split(), "block": 1, "blocks": [1]}]
            variants.append((f"{key} is {'missing' if value is None else value or 'empty'}", opened | {key: places}))
        for example in maker.material.examples:
            if example["key"] == key:
                line = {"value": " ".join(example["args"]), "args": example["args"], "block": 1, "blocks": [1]}
                variants.append((f"{key} {line['value']}"[:100], {k: [] for k in maker.material.keys} | {key: [line]}))
        variants.append((f"only {key}", {k: (v if k == key else []) for k, v in opened.items()}))
        variants.append((f"{key} in another block", opened | {key: [p | {"block": 7, "blocks": [7]} for p in opened[key]]}))
        for where in ("server", "directory") if any("context" in part for clause in maker.material.clauses for part in clause if part["key"] == key) else ():  # a line that counts in one place only
            variants.append((f"{key} in the place {where}", opened | {key: [p | {"context": lines.a_place(maker.material.program, where)} for p in opened[key]]}))
    variants += _alternatives(maker.material)
    for version in sorted(versions):
        for name, settings in variants:
            for view in ("live_root", "offline"):
                try:
                    built = maker.build({}, view, version=version, settings=settings)
                except NotPossible:
                    continue
                put(f"{name}, version {version}, {view.replace('_', ' ')}"[:200], built, by_meaning[built.means])
    return out


def _alternatives(m: Any) -> list[tuple[str, dict[str, Any]]]:
    """Machines on which one of several alternatives stands alone: open, closed or not there, while the others are closed or not there."""
    from .material import MaterialError, safe_value

    def lines(part: dict[str, Any], word: str) -> list[Any]:
        if word == "open":
            return [m.open_part(part)]
        return [(part["key"], safe_value(part, m.words), None)] if word == "closed" and "match" not in part else []

    out = []
    for number, clause in enumerate(m.clauses):
        if len(clause) < 2:
            continue
        rest = [line for n, line in enumerate(m.open_lines()) if n != number]
        for chosen, part in enumerate(clause):
            for word in ("open", "closed", "missing"):
                for others in ("closed", "missing"):
                    try:
                        some = [line for n, other in enumerate(clause) for line in lines(other, word if n == chosen else others)]
                    except MaterialError:
                        continue
                    out.append((f"{part['key']} (way {chosen + 1}) {word}, the other ways {others}", m.settings([*rest, *some])))
    return out


def digest_of(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


__all__ = ["DetectionError", "VIEWS", "base_detection", "fall_back", "make_detection", "settle_tests", "library"]
