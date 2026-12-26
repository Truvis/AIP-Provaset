"""Shapes, states, attack classes, programs and known flaws, read from their data files and checked."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ..util import PipelineError, canonical_json, sha256_hex

HERE = Path(__file__).resolve().parent

# The ten questions of F5, and "rows" for states that are about a version only.
QUESTIONS = ("switched_on", "switched_off", "default", "absent", "set_twice", "overridden", "unreadable",
             "two_instances", "stopped", "old_process")

VERDICTS = {
    "E": "exposed",
    "N": "affected_not_exposed",
    "U": "affected_exposure_unknown",
    "F": "not_affected",
    "V": "version_unknown",
    "A": "not_applicable",
    "P": "potential",
    "none": "no_finding",
}

# Shapes that read a setting. An attack class with shapes "with_setting" runs against these.
WITH_SETTING = ("server-setting", "file-setting", "setting-combination", "fix-by-setting", "rule-text",
                "related-directives", "server-role")

FALLBACK = "package-only"


class LibraryError(PipelineError):
    """A data file of the engine contradicts itself or another one."""


def _read(name: str) -> dict[str, Any]:
    return yaml.safe_load((HERE / name).read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def shapes() -> dict[str, dict[str, Any]]:
    """Every shape by id, in the order in which the catalogue lists them: plain ones first, custom last."""
    found = {}
    for path in sorted((HERE / "shapes").glob("*.yaml")):
        shape = yaml.safe_load(path.read_text(encoding="utf-8"))
        if shape["id"] != path.stem:
            raise LibraryError(f"{path.name} holds the shape {shape['id']!r}")
        found[shape["id"]] = shape
    order = [FALLBACK, "service-used", "listening-service", "server-setting", "file-setting", "setting-combination",
             "fix-by-setting", "rule-text", "related-directives", "server-role", "program-module", "kernel-module",
             "kernel-setting", "outside-answer", "safe-test", "windows-build-and-setting", "device-version-and-setting", "custom"]
    if set(order) != set(found):
        raise LibraryError(f"shapes without a place in the order: {sorted(set(order) ^ set(found))}")
    return {name: found[name] for name in order}


def shape(shape_id: str) -> dict[str, Any]:
    try:
        return shapes()[shape_id]
    except KeyError:
        raise LibraryError(f"no shape is called {shape_id!r}") from None


def shape_sha256(shape_id: str) -> str:
    return sha256_hex(canonical_json(shape(shape_id)))


@lru_cache(maxsize=1)
def state_sets() -> dict[str, list[dict[str, Any]]]:
    return _read("states.yaml")["sets"]


@lru_cache(maxsize=1)
def attack_classes() -> dict[str, dict[str, Any]]:
    return {entry["id"]: entry for entry in _read("attacks.yaml")["classes"]}


def library_version() -> int:
    """Version of the library of attacks. A result of another version is not compared with this one."""
    return int(_read("attacks.yaml")["version"])


@lru_cache(maxsize=1)
def counterexamples() -> dict[str, list[str]]:
    return _read("attacks.yaml")["counterexamples"]


@lru_cache(maxsize=1)
def programs() -> dict[str, dict[str, Any]]:
    return {entry["name"]: entry for entry in _read("programs.yaml")["programs"]}


def known_flaws() -> dict[str, Any]:
    """For counting and the benchmark. Never call this on the way to a packet."""
    return _read("known_flaws.yaml")


def state_templates(shape_id: str) -> list[dict[str, Any]]:
    """The states of a shape: those of its sets, then its own."""
    entry = shape(shape_id)
    out = []
    for name in entry["states"]["sets"]:
        out += state_sets()[name]
    return out + entry["states"]["extra"]


def allowed_answers(shape_id: str, template: dict[str, Any], view: str, *, may_say_not_exposed: bool) -> list[str]:
    """The verdicts of one state in one view, the wanted one first.

    A shape or a form that may not say "not exposed" says "exposure unknown"
    in its place. Where the program's own test decides (truth by_test) these
    are the answers for "the test shows the safe value"; for the other result
    the answer is "exposed" or an unknown.
    """
    out = []
    for code in template["answers"].get(view, []):
        if code == "N" and not may_say_not_exposed and template["truth"] != "absent":
            code = "U"
        verdict = VERDICTS[code]
        if verdict not in out:
            out.append(verdict)
    return out


def attacks_for(shape_id: str) -> list[str]:
    """The attack classes that run against a shape."""
    out = []
    for name, entry in attack_classes().items():
        wanted = entry["shapes"]
        if wanted == "all" or (wanted == "with_setting" and shape_id in WITH_SETTING) or (
                isinstance(wanted, list) and shape_id in wanted):
            out.append(name)
    return out


def reader_catalogue() -> str:
    """The catalogue as a reader sees it: names and when to choose them, nothing about flaws, tiers or attacks."""
    lines = ["The shapes. Choose one by its id."]
    for name, entry in shapes().items():
        if entry["reader_view"] and entry["status"] != "planned":
            lines.append(f"- {name}: {' '.join(entry['reader_view'].split())}")
    return "\n".join(lines) + "\n"


@lru_cache(maxsize=1)
def questions() -> dict[str, Any]:
    """The closed list of harmless questions. The scanner writes the file (internal/safetest), and nobody changes it here."""
    return json.loads((HERE / "questions.json").read_text(encoding="utf-8"))


def question_catalogue() -> str:
    """The list as a reader of public research sees it."""
    lines = ["The questions that a scanner can ask, each with the fields of its answer. No other question can be asked."]
    for entry in questions()["questions"]:
        name = f"{entry['kind']} {entry['name']}".strip() if entry.get("name") else entry["kind"]
        fields = ", ".join(f"{field} ({'what the service does' if kind == 'behaviour' else 'what it says of itself'})" for field, kind in sorted(entry["fields"].items()))
        lines.append(f"- {name}: sends: {entry['sends']} Fields: {fields}.")
    lines.append(f"In http-request the only pages are {', '.join(p['path'] for p in questions()['pages'])}, and allow is the list of methods in the header Allow. In tls-offer, accepted is yes or no.")
    return "\n".join(lines) + "\n"


def counts() -> dict[str, dict[str, int]]:
    """How many of the known flaws each shape covers.

    today       the shape of the present decision
    wanted      the shape that would say the most, whatever is missing for it
    blocked     how many of "wanted" wait for something the scanner cannot read
    """
    out = {name: {"samples": 0, "batch-1": 0, "batch-2": 0, "today": 0, "wanted": 0, "blocked": 0} for name in shapes()}
    for flaw in known_flaws()["flaws"]:
        out[flaw["shape"]][flaw["set"]] += 1
        out[flaw["shape"]]["today"] += 1
        wanted = flaw.get("wanted", flaw["shape"])
        out[wanted]["wanted"] += 1
        out[wanted]["blocked"] += bool(flaw.get("gap"))
    return out


def gap_counts() -> dict[str, dict[str, list[str]]]:
    """What each missing fact or rule would open, the most useful first (F13).

    check         flaws that would get a better check than today
    not_exposed   flaws whose present check could say "not exposed" as well
    """
    data = known_flaws()
    out: dict[str, dict[str, list[str]]] = {name: {"check": [], "not_exposed": []} for name in data["gaps"]}
    for flaw in data["flaws"]:
        for gap in flaw.get("gap", []):
            out[gap]["check"].append(flaw["cve"])
        for gap in flaw.get("later", []):
            out[gap]["not_exposed"].append(flaw["cve"])
    return dict(sorted(out.items(), key=lambda item: (-len(item[1]["check"]), -len(item[1]["not_exposed"]), item[0])))


def problems() -> list[str]:
    """Contradictions between the data files. Empty when all is well."""
    out = []
    known_shapes = set(shapes())
    for name, entry in shapes().items():
        for set_name in entry["states"]["sets"]:
            if set_name not in state_sets():
                out.append(f"{name}: no set of states is called {set_name!r}")
                return out
        templates = state_templates(name)
        ids = [t["id"] for t in templates]
        for double in sorted({i for i in ids if ids.count(i) > 1}):
            out.append(f"{name}: the state {double!r} is there twice")
        if entry["status"] != "planned":
            covered = {t["covers"] for t in templates} | set(entry["states"]["without"])
            for question in QUESTIONS:
                if question not in covered:
                    out.append(f"{name}: no state and no reason for {question!r}")
            for question in set(entry["states"]["without"]) - set(QUESTIONS):
                out.append(f"{name}: a reason for {question!r}, which is no question")
        for template in templates:
            for view, codes in template["answers"].items():
                named = {VERDICTS[code] for code in codes}
                if named & set(template["never"]):
                    out.append(f"{name}/{template['id']}: {view} allows an answer that is on its never list")
            if template["truth"] == "exposed" and not template.get("limit") and "affected_not_exposed" not in template["never"] \
                    and any("N" in codes for codes in template["answers"].values()):
                out.append(f"{name}/{template['id']}: an exposed state allows affected_not_exposed")
    seen: dict[str, set[str]] = {}
    for name, entry in attack_classes().items():
        wanted = entry["shapes"]
        if isinstance(wanted, list) and set(wanted) - known_shapes:
            out.append(f"{name}: unknown shapes {sorted(set(wanted) - known_shapes)}")
        for cve, numbers in entry["seen_in"].items():
            seen.setdefault(cve, set()).update(numbers)
    for cve, numbers in counterexamples().items():
        for number in numbers:
            if number not in seen.get(cve, set()):
                out.append(f"the counterexample {cve} {number} is in no class")
    for cve, numbers in seen.items():
        for number in numbers - set(counterexamples().get(cve, [])):
            out.append(f"a class names {cve} {number}, which is no counterexample")
    data = known_flaws()
    for flaw in data["flaws"]:
        for key in ("shape", "wanted"):
            if key in flaw and flaw[key] not in known_shapes:
                out.append(f"{flaw['cve']}: no shape is called {flaw[key]!r}")
        for gap in flaw.get("gap", []) + flaw.get("later", []):
            if gap not in data["gaps"]:
                out.append(f"{flaw['cve']}: no gap is called {gap!r}")
        if "wanted" in flaw and flaw["wanted"] == flaw["shape"]:
            out.append(f"{flaw['cve']}: wanted repeats shape")
    return out
