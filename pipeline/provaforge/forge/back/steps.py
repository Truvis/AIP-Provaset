"""Standard steps next to states and attacks: mutations, and the scan of machines that have nothing to do with the flaw.

The published versions are the first part of attacks/rows.py.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import tempfile
from pathlib import Path
from typing import Any

from ...util import write_json
from .. import templates
from .machine import slots_of
from .proof import SAFE
from .scanner import REPO, Scanner, ScannerError
from .states import may_say_not_exposed


def _mutate() -> Any:
    spec = importlib.util.spec_from_file_location("provaset_mutate", REPO / "lab/tools/mutate.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def form_changes(form: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """One change at a time in what the form fills into the expression: (what changed, slots).

    The expression of a shape is written once and tested with its shape. What
    differs from flaw to flaw is the form, so that is what gets changed: a name,
    a value, an operator, a version, a part that is missing.

    A check that may never say "not exposed" answers a safe value and an unknown
    one alike. Taking a safe value away from its form changes nothing then, and
    is left out.
    """
    slots = slots_of(form)
    may = may_say_not_exposed(form)
    out: list[tuple[str, dict[str, Any]]] = []

    def put(text: str, path: tuple[Any, ...], value: Any) -> None:
        new = copy.deepcopy(slots)
        node: Any = new
        for step in path[:-1]:
            node = node[step]
        if value is DROP:
            del node[path[-1]]
        else:
            node[path[-1]] = value
        out.append((text, new))

    def walk(node: Any, path: tuple[Any, ...]) -> None:
        name = "/".join(str(p) for p in path)
        if isinstance(node, dict) and "op" in node:
            put(f"{name}: another key", (*path, "key"), node["key"] + "x")
            other = {"is_on": "is_off", "is_off": "is_on", "is_set": "is_not_set", "is_not_set": "is_set", "is_not_empty": "is_set", "equals": "not_equals", "not_equals": "equals",
                     "contains": "contains_not", "contains_not": "contains", "matches": None}[node["op"]]
            if other:
                put(f"{name}: {node['op']} to {other}", (*path, "op"), other)
            for kind in ("values", "safe_values") if may else ("values",):
                for n, value in enumerate(node[kind]):
                    if len(node[kind]) > 1 or kind == "safe_values":
                        put(f"{name}: without the {kind[:-1].replace('_', ' ')} {value}", (*path, kind, n), DROP)
                    elif node["op"] != "matches":
                        put(f"{name}: another {kind[:-1]} than {value}", (*path, kind, n), value + "x")
            for n, band in enumerate(node["default"]):
                if may or band["value"] is None or templates.value_means(node, band["value"]) != "false":
                    put(f"{name}: default {band['value']} not known", (*path, "default", n, "value"), None)
                opens = lambda i: 0 <= i < len(node["default"]) and node["default"][i]["value"] is not None and templates.value_means(node, node["default"][i]["value"]) == "true"  # noqa: B023, E731 - used in this turn only
                for edge, beside in (("from", n - 1), ("before", n + 1)):
                    # Between two bands that do not open the flaw nothing changes for a check that never says "not exposed".
                    if band[edge] and (may or opens(n) or opens(beside)):
                        put(f"{name}: default {edge} {band[edge]} moved", (*path, "default", n, edge), band[edge] + ".1")
        elif isinstance(node, dict) and "match" in node:
            put(f"{name}: another directive", (*path, "key"), node["key"] + "x")
            for n in range(len(node["match"])):
                put(f"{name}: without pattern {n}", (*path, "match", n), DROP)
            if "context" in node:
                put(f"{name}: wherever the line stands", (*path, "context"), DROP)
        elif isinstance(node, dict):
            for key, value in node.items():
                walk(value, (*path, key))
        elif isinstance(node, list):
            if path and path[-1] in ("clauses", "any_of", "with", "rules", "first", "second", "modules", "open_values") and len(node) > 1:
                for n in range(len(node)):
                    put(f"{name}: without part {n}", (*path, n), DROP)
            for n, value in enumerate(node):
                walk(value, (*path, n))

    walk({k: v for k, v in slots.items() if k not in ("carriers", "examples", "other_parts")}, ())
    for kind in ("always", "known_from"):
        for n, band in enumerate(slots.get(kind) or []):
            for edge in ("from", "before"):
                if band[edge]:
                    put(f"{kind}/{n}: {edge} {band[edge]} moved", (kind, n, edge), band[edge] + ".1")
    if "section" in slots and len(slots["section"]["with"]) > 1:
        put("section: all to any", ("section", "all"), not slots["section"]["all"])
    if "relation" in slots:
        put("relation: another one", ("relation",), "same_block" if slots["relation"] != "same_block" else "anywhere")
    return out


DROP = object()


TOO_LONG = "characters, the limit is"  # a copy that the scanner cannot read for its length was not tried


def _packages(facts: list[dict[str, Any]]) -> set[str]:
    return {name for document in facts for name in document.get("pkg") or {}}


def changed_checks(form: dict[str, Any], document: dict[str, Any], machines: list[dict[str, Any]] = ()) -> list[tuple[str, dict[str, Any]]]:  # type: ignore[assignment]
    """The check with each change of its form. A form that does not render or gives the same expression is no change.
    machines: the facts that the copies are asked about. What a default means is written once for each package, so the
    packages that none of these machines has are left out. That changes no answer, and a long check can be tried at all."""
    out, seen = [], {document["exposure"]["expr"]}
    there = _packages(list(machines))

    def fewer(slots: dict[str, Any]) -> dict[str, Any]:
        some = [c for c in slots.get("carriers") or [] if c["package"] in there]
        return slots | {"carriers": some} if some else slots

    for flat in (False, True):  # the same check over the same packages, so that a change that changes nothing is found
        try:
            seen.add(templates.render(form["shape"]["id"], fewer(slots_of(form)), complete_statement=form["complete_statement"]["value"], flat=flat).expr)  # type: ignore[arg-type]
        except templates.TemplateError:
            continue
    for text, slots in form_changes(form):
        slots = fewer(slots)
        for flat in (False, True):
            try:
                rendered = templates.render(form["shape"]["id"], slots, complete_statement=form["complete_statement"]["value"], flat=flat)
            except (templates.TemplateError, KeyError, IndexError, TypeError):
                continue
            if rendered.expr and rendered.expr not in seen:
                seen.add(rendered.expr)
                new = copy.deepcopy(document)
                new["exposure"]["expr"], new["requires"] = rendered.expr, [*rendered.requires, *[r for r in document["requires"] if r["fact"] == "product"]]
                out.append((text, new))
            break
    return out


def mutations(detection: Path, scanner: Scanner, form: dict[str, Any] | None = None) -> dict[str, Any]:
    """Changes one thing at a time and expects that an embedded test notices.

    With a form the form is changed, else the text of the condition (the way of
    lab/tools/mutate.py, for a condition that a person wrote). A copy that the
    scanner refuses counts as noticed, unless it is only too long for it.
    """
    document = json.loads(detection.read_text(encoding="utf-8"))
    wanted = [t["expect"]["verdict"] for t in document["tests"]]
    facts = [t["facts"] for t in document["tests"]]
    copies = changed_checks(form, document, facts) if form else [(f"{where}: {text}", new) for where, text, new in _mutate().changed_copies(document)]
    survived, refused = [], 0
    with tempfile.TemporaryDirectory(prefix="provaset-forge-mutate-") as tmp:
        path = Path(tmp) / detection.name
        for text, changed in copies:
            path.write_text(json.dumps(changed), encoding="utf-8")
            try:
                noticed = scanner.ask(path, facts) != wanted
            except ScannerError as exc:
                noticed, refused = TOO_LONG not in str(exc), refused + 1
            if not noticed:
                survived.append(text[:300])
    return {"changes": len(copies), "refused": refused, "survived": survived}


def strengthen(detection: Path, scanner: Scanner, form: dict[str, Any], pool: list[dict[str, Any]], room: int = 64) -> int:
    """Adds embedded tests until every change is noticed that some machine of the pool can show.

    pool: {name, facts, allowed}. A machine becomes a test only when the answer
    of the unchanged check is one that the table allows for it, so the scanner
    never decides what is right. Returns the number of tests that were added.
    """
    document = json.loads(detection.read_text(encoding="utf-8"))
    names = {t["name"] for t in document["tests"]}
    pool = [p for p in pool if p["name"] not in names]
    normal = scanner.ask(detection, [p["facts"] for p in pool])
    usable = [(p, answer) for p, answer in zip(pool, normal) if answer in p["allowed"]]
    wanted = [t["expect"]["verdict"] for t in document["tests"]]
    facts = [t["facts"] for t in document["tests"]]
    added: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="provaset-forge-mutate-") as tmp:
        path = Path(tmp) / detection.name
        for _, changed in changed_checks(form, document, [*facts, *(p["facts"] for p in pool)]):
            path.write_text(json.dumps(changed), encoding="utf-8")
            try:
                if scanner.ask(path, facts + [t["facts"] for t in added]) != wanted + [t["expect"]["verdict"] for t in added]:
                    continue
                answers = scanner.ask(path, [p["facts"] for p, _ in usable])
            except ScannerError:
                continue
            for (entry, normal_answer), answer in zip(usable, answers):
                if answer != normal_answer and len(document["tests"]) + len(added) < room:
                    added.append({"name": entry["name"], "facts": entry["facts"], "expect": {"verdict": normal_answer}})
                    break
    if added:
        document["tests"] += added
        write_json(detection, document)
    return len(added)


def elsewhere(detection: Path, scanner: Scanner, documents: list[tuple[str, dict[str, Any]]]) -> list[str]:
    """Machines of other flaws on which this check must stay silent: (name, facts). Returns those where it does not."""
    answers = scanner.ask(detection, [facts for _, facts in documents])
    return [f"{name}: {answer}" for (name, _), answer in zip(documents, answers) if answer not in SAFE]


def strangers(own: set[str], folder: Path | None = None, limit: int = 40) -> list[tuple[str, dict[str, Any]]]:
    """Facts from the embedded tests of other checks whose packages this check does not name: one machine for each check."""
    out = []
    for path in sorted((folder or REPO / "content/detections").glob("*.json"))[:limit * 4]:
        document = json.loads(path.read_text(encoding="utf-8"))
        for test in document["tests"]:
            packages = test["facts"].get("pkg") or {}
            names = set(packages) | {p.get("source") for p in packages.values()}
            if packages and not names & own:
                out.append((path.stem, {"product": {}} | copy.deepcopy(test["facts"])))
                break
        if len(out) >= limit:
            break
    return out
