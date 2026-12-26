"""Proves the library (F7): it runs against the checks as they were before their repair, with the scanner of that day.

    python -m provaforge.forge bench replay --tree <checkout of 0dd90a2> --scanner <binary> --evaluator <evalmany of it> --lists <cache> --out replay.json

replay.yaml says which steps count for each counterexample. It was written
before the first run. The library was made from these counterexamples, so the
result says that code can do again what agents did by hand. It says nothing
about flaws that nobody has seen. "learned elsewhere" is the part of it that
does: counterexamples whose class was also seen in another flaw.
"""

from __future__ import annotations

import collections
import json
from pathlib import Path
from typing import Any

import yaml

from ...util import info, write_json
from .. import library as data
from ..back import library
from ..back.attacks import rows as rows_module
from ..back.container import Lab
from ..back.scanner import Scanner
from . import known

HERE = Path(__file__).resolve().parent


def mapping() -> dict[str, dict[str, dict[str, Any]]]:
    return yaml.safe_load((HERE / "replay.yaml").read_text(encoding="utf-8"))["counterexamples"]


def run_rows(scanner: Scanner, detection: Path, cve: str, lists: rows_module.Published) -> list[dict[str, Any]]:
    """Every version probe, summed up by class, step and answer, with the first example of each."""
    document = json.loads(detection.read_text(encoding="utf-8"))
    asked = list(rows_module.probes(document["applicability"]["rows"], known.knowledge(cve), lists))
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for probe, answer in zip(asked, rows_module.ask(scanner, detection, asked)):
        key = (probe.klass, probe.step, probe.truth, answer)
        group = groups.setdefault(key, {"class": probe.klass, "step": probe.step, "truth": probe.truth, "answer": answer, "count": 0, "example": probe.build, "why": probe.why})
        group["count"] += 1
    for group in groups.values():
        safe = group["answer"] in library.SAFE
        group["broken"] = safe if group["truth"] == "exposed" else group["answer"] != "not_applicable"
    return sorted(groups.values(), key=lambda g: (g["class"], g["step"], g["answer"]))


def wanted_steps(cve: str) -> set[tuple[str, str]]:
    return {(klass, step) for steps in mapping()[cve].values() for klass, names in steps.items() if klass != "all_of" for step in names}


def run_machines(lab: Lab, detection: Path, cve: str, quick: bool = False) -> list[dict[str, Any]]:
    """quick: only the steps that replay.yaml names, which is enough to count and takes a quarter of the time."""
    out = []
    versions = known.versions(cve)
    for kit in known.kits(cve):
        if not lab.has(kit):
            out.append({"kit": kit.name, "missing": lab.image(kit), "cases": [], "spots": []})
            continue
        done = library.run_kit(lab, kit, detection, versions, steps=wanted_steps(cve) if quick else None)
        cases = []
        for start, result in done["results"]:
            entry: dict[str, Any] = {"class": result.case.klass, "step": result.case.step, "note": result.case.note, "from": " ".join(start), "build": result.case.build,
                                     "reached": result.reached, "seconds": round(result.seconds, 1)}
            if result.reached:
                outcome, _ = library.outcome_of(result)
                entry |= {"truth": result.truth, "answers": result.answers, "outcome": outcome, "marker": result.marker}
            else:
                entry["why_not"] = result.why_not
            cases.append(entry)
        out.append({"kit": kit.name, "spots": [" ".join(s) for s in done["spots"]], "cases": cases})
        count = collections.Counter(c.get("outcome", "not reached") for c in cases)
        info(f"{cve} {kit.name}: {len(cases)} machines, " + ", ".join(f"{n} {k}" for k, n in count.most_common()))
    return out


def found(cve: str, flaw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Each counterexample of a flaw with the case that shows it, or why there is none."""
    broken: dict[tuple[str, str], str] = {}
    tried: dict[tuple[str, str], str] = {}
    for group in flaw["rows"]:
        key = (group["class"], group["step"])
        tried[key] = "tried and right"
        if group["broken"]:
            broken.setdefault(key, f"{group['example']}: {group['answer']}")
    for kit in flaw["machines"]:
        for case in kit["cases"]:
            key = (case["class"], case["step"])
            if not case["reached"]:
                tried.setdefault(key, "the machine was not built: " + str(case["why_not"]))
                continue
            tried[key] = "tried and right"
            if case["outcome"] in ("wrong_safe", "known_limit", "wrong_alarm"):
                views = ", ".join(f"{v} {a}" for v, a in case["answers"].items())
                broken.setdefault(key, f"{kit['kit']}, {case['build']}: {views}")
    out = {}
    for number, wanted in mapping()[cve].items():
        classes = {k: v for k, v in wanted.items() if k != "all_of"}
        hits = {klass: next((broken[klass, step] for step in steps if (klass, step) in broken), None) for klass, steps in classes.items()}
        good = all(hits.values()) if wanted.get("all_of") else any(hits.values())
        first = next((v for v in hits.values() if v), None)
        why = "; ".join(f"{klass}: " + "; ".join(f"{step}: {tried.get((klass, step), 'the library has no such machine for this check')}" for step in steps)
                        for klass, steps in classes.items() if not hits[klass])
        learned = all(any(other != cve and not _twins(other, cve) for other in data.attack_classes()[klass]["seen_in"]) for klass in classes)
        out[number] = {"found": good, "by": first if good else None, "classes": list(classes), "why_not": None if good else why[:900], "learned_elsewhere": learned}
    return out


def _twins(a: str, b: str) -> bool:
    return {a, b} == {"CVE-2026-42945", "CVE-2026-9256"}


def summary(result: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"by_flaw": {}, "total": 0, "found": 0, "learned_elsewhere": 0, "learned_elsewhere_found": 0}
    for cve, flaw in result["flaws"].items():
        flaw["counterexamples"] = found(cve, flaw)
        numbers = flaw["counterexamples"]
        out["by_flaw"][cve] = {"total": len(numbers), "found": sum(n["found"] for n in numbers.values()), "not_found": [k for k, n in numbers.items() if not n["found"]]}
        out["total"] += len(numbers)
        out["found"] += out["by_flaw"][cve]["found"]
        out["learned_elsewhere"] += sum(n["learned_elsewhere"] for n in numbers.values())
        out["learned_elsewhere_found"] += sum(n["learned_elsewhere"] and n["found"] for n in numbers.values())
    return out


def run(detections: Path, scanner: Scanner, lab: Lab | None, lists: rows_module.Published, out: Path, only: list[str], quick: bool = False) -> dict[str, Any]:
    """Runs what is missing in the output file and writes it after every flaw, so an interruption loses little."""
    result: dict[str, Any] = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {"schema_version": "1.0", "engine": scanner.version(), "library_version": data.library_version(), "flaws": {}}
    for cve in only or list(mapping()):
        path = detections / f"{cve}.json"
        flaw = result["flaws"].setdefault(cve, {"rows": [], "machines": []})
        flaw["rows"] = run_rows(scanner, path, cve, lists)
        if lab is not None and known.kits(cve) and (not flaw["machines"] or cve in only):
            flaw["machines"] = run_machines(lab, path, cve, quick)
            flaw["quick"] = quick
        result["summary"] = summary(result)
        write_json(out, result)
        info(f"{cve}: {result['summary']['by_flaw'][cve]}")
    result["summary"] = summary(result)
    write_json(out, result)
    return result
