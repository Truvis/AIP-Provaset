"""The library against checks that exist (F7): whoever wrote them, the same attacks as for a new one.

    python -m provaforge.forge attack --lists <cache> --lab --out attacked.json

A check needs a form for that, because the form says which settings open the
flaw. The known set has one for each of its flaws, and a flaw of the front half
has its own in the work directory. A check without a form is named and not
attacked. The file is written after every check, and one that is there for the
same check, scanner and code is not run again.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from ...util import canonical_json, info, read_json, rfc3339, sha256_hex, utc_now, write_json
from .. import contracts
from ..back import engine, kits, library, packages, states, steps
from ..back.attacks.rows import Published
from ..back.machine import NotPossible
from ..back.prove_states import on_machines
from ..back.scanner import Scanner
from . import known
from .run import code_sha256


def form_of(cve: str, work: Path | None) -> dict[str, Any] | None:
    if work and (work / cve / "forge" / "form.json").is_file():
        return read_json(work / cve / "forge" / "form.json")
    return known.form(cve) if cve in known.flaws() else None


def one(path: Path, form: dict[str, Any], scanner: Scanner, lab: Any, lists: Published, own: bool) -> dict[str, Any]:
    """Everything that code can hold against one check. own: the form is that of the known set."""
    cve, document, made_at = form["cve"], read_json(path), rfc3339(utc_now())
    rows, carriers = document["applicability"]["rows"], engine._carriers(form)
    know = known.knowledge(cve) if own else engine.knowledge_of(None, form)
    machines, proven = [], []
    if lab is not None:
        mine = [k for k in (known.kits(cve) if own else kits.for_form(form)) if lab.has(k) and lab.suits(k, rows, carriers)]
        machines = [library.run_kit(lab, k, path, packages.versions(k, rows, carriers) | (known.versions(cve) if own else {})) for k in mine]
        if mine:
            table = states.make_states(form, rows, made_at=made_at)
            blank = [{"state": s["id"], "proven": "not_run", "proof": [], "runs": [], "outcome": "not_run", "why_not": None} for s in table["states"]]
            proven = on_machines(lab, mine, table, blank, path, rows, carriers)
    tried = library.attack(path, form, rows, scanner, know=know, lists=lists, made_at=made_at, machines=machines, states=proven)
    condition = document["exposure"] is not None
    packages = {n for row in rows for n in [row["package"], *(row.get("binaries") or [])]}
    cases = [(g["class"], c) for g in tried["classes"] for c in g["cases"]] + [("state", {"id": r["state"], "build": r["state"], "runs": r["runs"], "outcome": r["outcome"]}) for r in proven if r["proven"] == "yes"]

    def those(outcome: str) -> list[dict[str, Any]]:
        return [{"class": klass, "id": c["id"], "build": c["build"][:300], "answers": {r["view"]: r["answer"] for r in c["runs"]}} for klass, c in cases if c["outcome"] == outcome]

    return {
        "tier": document["validation"]["tier"], "machines": sum(r.reached for m in machines for _, r in m["results"]) + sum(r["proven"] == "yes" for r in proven), "tried": sum(g["tried"] for g in tried["classes"]),
        "outcomes": dict(Counter(c["outcome"] for _, c in cases)), "not_run": [g["class"] for g in tried["classes"] if g["status"] == "not_run"],
        "wrong_safe": those("wrong_safe"), "wrong_alarms": those("wrong_alarm"), "known_limits": those("known_limit"),
        "marker": any(r.marker for m in machines for _, r in m["results"]), "mutations": steps.mutations(path, scanner) if condition else None, "elsewhere": steps.elsewhere(path, scanner, steps.strangers(packages))}


def run(paths: list[Path], scanner: Scanner, lab: Any, lists: Published, out: Path, work: Path | None = None) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {"schema_version": "1.0", "checks": {}}
    result |= {"made_at": rfc3339(utc_now()), "engine": scanner.version(), "lab": lab is not None, "without_a_form": []}
    for path in paths:
        cve = path.stem
        form = form_of(cve, work)
        if form is None:
            result["without_a_form"].append(cve)
            continue
        key = sha256_hex(canonical_json([read_json(path), form, scanner.version(), lab is not None, lists.cache is not None, code_sha256()]))
        if result["checks"].get(cve, {}).get("key") != key:
            try:
                result["checks"][cve] = {"key": key} | one(path, form, scanner, lab, lists, own=cve in known.flaws() and form == known.form(cve))
            except (NotPossible, contracts.ContractError) as exc:
                result["checks"][cve] = {"key": key, "error": str(exc)[:300], "wrong_safe": [], "wrong_alarms": [], "known_limits": []}
            write_json(out, result)
        entry = result["checks"][cve]
        info(f"{cve}: " + (entry.get("error") or f"{entry['machines']} machines, {entry['tried']} cases, {len(entry['wrong_safe'])} wrong safe, {len(entry['wrong_alarms'])} wrong alarms, {len(entry['known_limits'])} known limits"))
    write_json(out, result)
    return result


def page(result: dict[str, Any]) -> str:
    lines = [f"{result['made_at']}, {result['engine']}. " + ("With a lab." if result["lab"] else "Without a lab: versions and facts only."), "",
             "| Check | Tier | Machines | Cases | Wrong safe | Wrong alarms | Known limits | Mutations missed | Classes not run |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for cve, e in result["checks"].items():
        if "error" in e:
            lines.append(f"| {cve} | | | | | | | | {e['error']} |")
            continue
        missed = f"{len(e['mutations']['survived'])} of {e['mutations']['changes']}" if e["mutations"] else "no condition"
        lines.append(f"| {cve} | {e['tier']} | {e['machines']} | {e['tried']} | {len(e['wrong_safe'])} | {len(e['wrong_alarms'])} | {len(e['known_limits'])} | {missed} | {', '.join(e['not_run'])} |")
    lines += [f"\n{cve} has no form and was not attacked." for cve in result["without_a_form"]]
    return "\n".join(lines) + "\n"
