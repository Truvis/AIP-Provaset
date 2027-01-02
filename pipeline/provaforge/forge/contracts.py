"""The documents that pass between the steps of the engine: schemas, hashes and the checks no schema can hold.

Every step reads files that this module accepts and writes files that it
accepts. A document that fails here never reaches the next step.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from ..extract import quote_problem
from ..schemas import find_schema_dir
from ..util import PipelineError, canonical_json, normalize_ws, sha256_hex
from . import library, templates

BASE_URL = "https://provaset.example/schema/forge/"

# The documents of the chain in the order in which they are made, with the
# field of the next one that holds the hash of the one before.
DOCUMENTS = ("claims", "form", "states", "proof", "attacks", "score", "workorders", "benchmark", "reading", "answer", "shape", "inputs", "queue")

# How many different claims of one reading are used. Both readings together have to fit into claims.json, which holds 200, and a claim takes
# about 550 characters, so 100 of them are half of what an answer of the API may have. rules/reader.md tells the number to a reader.
MAX_CLAIMS = 100
MAX_GIVEN = 4 * MAX_CLAIMS  # of these as many can be written down, the same one for several pages among them. Above that nobody reads on

# Keywords that the provider's structured output knows. Limits such as
# maxLength are not among them, so code checks those.
PROVIDER_KEYWORDS = {"type", "properties", "required", "additionalProperties", "items", "enum", "const", "anyOf",
                     "allOf", "$ref", "$defs", "description", "format"}


class ContractError(PipelineError):
    """A document does not hold what the contract says."""


# --- schemas ----------------------------------------------------------------------


@lru_cache(maxsize=4)
def _registry(schema_dir: str) -> Registry:
    resources = []
    for path in sorted([*Path(schema_dir).glob("*.schema.json"), *(Path(schema_dir) / "forge").glob("*.schema.json")]):
        document = json.loads(path.read_text(encoding="utf-8"))
        resources.append((document["$id"], Resource.from_contents(document)))
    return Registry().with_resources(resources)


def schema(name: str) -> dict[str, Any]:
    if name not in DOCUMENTS and name != "common":
        raise ContractError(f"no document of the engine is called {name!r}")
    return json.loads((find_schema_dir() / "forge" / f"{name}.schema.json").read_text(encoding="utf-8"))


def _errors_at(ref: str, document: Any) -> list[str]:
    validator = Draft202012Validator({"$ref": ref}, registry=_registry(str(find_schema_dir())))
    out = []
    for error in sorted(validator.iter_errors(document), key=lambda e: [str(p) for p in e.absolute_path]):
        out.append("/" + "/".join(str(p) for p in error.absolute_path) + ": " + error.message[:300])
    return out


def errors(name: str, document: Any) -> list[str]:
    """What the schema of this document says against it. Empty when it is valid."""
    if name not in DOCUMENTS:
        raise ContractError(f"no document of the engine is called {name!r}")
    return _errors_at(f"{BASE_URL}{name}.schema.json", document)


def require(name: str, document: Any) -> Any:
    found = errors(name, document)
    if found:
        raise ContractError(f"{name}: " + "; ".join(found[:5]))
    return document


def digest(document: Any) -> str:
    """The hash that the next document names: over the content, not over the bytes of the file."""
    return sha256_hex(canonical_json(document))


def provider_schema(name: str) -> dict[str, Any]:
    """The output schema of a request, without the parts that are only for us."""
    document = {key: value for key, value in schema(name).items() if key not in ("$schema", "$id", "title", "description")}
    unknown = provider_problems(document)
    if unknown:
        raise ContractError(f"{name}: " + "; ".join(unknown))
    return document


def provider_problems(document: dict[str, Any]) -> list[str]:
    """Places where a schema would be refused or silently ignored by the provider."""
    out: list[str] = []

    def walk(node: Any, path: str) -> None:
        if not isinstance(node, dict):
            return
        for key in node:
            if key not in PROVIDER_KEYWORDS:
                out.append(f"{path or '/'}: the keyword {key!r} is not known to structured output")
        if node.get("type") == "object":
            if node.get("additionalProperties") is not False:
                out.append(f"{path or '/'}: an object needs additionalProperties: false")
            if set(node.get("required", [])) != set(node.get("properties", {})):
                out.append(f"{path or '/'}: every property has to be required, with null where it can be missing")
        for key in ("properties", "$defs"):
            for name, inner in node.get(key, {}).items():
                walk(inner, f"{path}/{key}/{name}")
        walk(node.get("items"), f"{path}/items")
        for key in ("anyOf", "allOf"):
            for number, inner in enumerate(node.get(key, [])):
                walk(inner, f"{path}/{key}/{number}")

    walk(document, "")
    return out


# --- readings ---------------------------------------------------------------------


def claim_problem(claim: dict[str, Any], documents: list[dict[str, Any]]) -> str | None:
    """Why a claim of a reader is thrown away, or None. documents in the order of the evidence: page 1 is the first.

    The model writes a number, never an address, so a claim cannot name a page
    that was not in the packet. A name or a version that stands in no document
    is an invention, whatever the reader says about it.
    """
    number = claim["document"]
    if not 1 <= number <= len(documents):
        return f"document {number} was not in the packet"
    document = documents[number - 1]
    reason = quote_problem(claim["quote"], document["url"], [document])
    if reason:
        return reason
    everything = normalize_ws(" ".join(d["text"] for d in documents)).lower()
    setting = claim["setting"]
    if setting:
        # The scanner calls an attribute of server.xml Connector@address. A page writes address, and the connector somewhere else.
        name = setting.rsplit("/", 1)[-1].rsplit("@", 1)[-1].strip().lower()
        if name not in everything:
            return f"the setting {setting!r} stands in no document"
    for field in ("from_version", "before_version", "through_version"):
        version = claim[field]
        if version and version.lower() not in everything:
            return f"the version {version!r} stands in no document"
    if claim["kind"] in ("precondition", "default", "mitigation", "safe_when") and claim["test"] and not setting \
            and not (claim["module"] or claim["role"] or claim["service"] or claim["program"]):
        return "a test without the thing that is tested"
    return None


def reading_problems(reading: dict[str, Any]) -> list[str]:
    """Limits that the output schema of the provider cannot hold."""
    out = errors("reading", reading)
    if not out and len(reading["claims"]) > MAX_GIVEN:
        out.append(f"{len(reading['claims'])} claims, and nobody can look at more than {MAX_GIVEN}")
    return out


# --- forms ------------------------------------------------------------------------


def slot_values(form: dict[str, Any]) -> dict[str, Any]:
    return {entry["slot"]: entry["value"] for entry in form["slots"]}


def form_problems(form: dict[str, Any], claims: dict[str, Any] | None = None) -> list[str]:
    """Everything that keeps a form from becoming a check. An empty list means that it renders."""
    out = errors("form", form)
    if out:
        return out
    entry = library.shape(form["shape"]["id"])
    if form["shape"]["version"] != entry["version"] or form["shape"]["sha256"] != library.shape_sha256(entry["id"]):
        out.append("the form was filled for another version of the shape")
    declared = {slot["slot"]: slot for slot in entry["form"]}
    names = [slot["slot"] for slot in form["slots"]]
    for name in sorted({n for n in names if names.count(n) > 1}):
        out.append(f"the slot {name!r} is filled twice")
    given = slot_values(form)
    for name, value in given.items():
        if name not in declared:
            out.append(f"the shape has no slot {name!r}")
            continue
        out += [f"{name}{problem}" for problem in _errors_at(f"{BASE_URL}form.schema.json#/$defs/{declared[name]['type']}", value)]
    for name, slot in declared.items():
        if slot["required"] and name not in given:
            out.append(f"the slot {name!r} is empty")
    for group in {slot["one_of"] for slot in entry["form"] if "one_of" in slot}:
        filled = [name for name, slot in declared.items() if slot.get("one_of") == group and name in given]
        if len(filled) != 1:
            out.append(f"exactly one slot of {group!r} has to be filled, not {len(filled)}")
    if claims is not None:
        if form["claims_sha256"] != digest(claims):
            out.append("the form was filled from other claims")
        by_id = {claim["id"]: claim for claim in claims["claims"]}
        used = {name for slot in form["slots"] for name in slot["claims"]} | set(form["complete_statement"]["claims"])
        for name in sorted(used):
            if name not in by_id:
                out.append(f"the claim {name} does not exist")
            elif by_id[name]["state"] in ("open", "one_reader"):
                out.append(f"the claim {name} is {by_id[name]['state']} and fills a slot")
        if form["complete_statement"]["value"] and not any(
                by_id.get(name, {}).get("completeness") == "complete" for name in form["complete_statement"]["claims"]):
            out.append("complete_statement is true and no claim behind it is complete")
        if form["origin"] == "quoted" and any(by_id[name]["basis"] == "model" for name in used if name in by_id):
            out.append("origin is quoted and a claim behind a slot is not")
    for name, slot in declared.items():
        if name in given and slot["type"] == "rules" and "examples" in given:
            out += _example_problems(given[name], given["examples"])
    if not out:
        try:
            templates.render(entry["id"], given, complete_statement=form["complete_statement"]["value"])
        except templates.TemplateError as exc:
            out.append(str(exc))
    return out


def example_form(shape_id: str) -> dict[str, Any]:
    """A valid form of a shape, made from the example in its file. For tests of the back half: it describes no real flaw."""
    entry = library.shape(shape_id)
    if not entry["example"]:
        raise ContractError(f"the shape {shape_id!r} has no example")
    return require("form", {
        "schema_version": "1.0", "cve": "CVE-2099-0001", "made_at": "2026-12-25T00:00:00Z",
        "shape": {"id": shape_id, "version": entry["version"], "sha256": library.shape_sha256(shape_id)},
        "claims_sha256": "0" * 64, "complete_statement": {"value": False, "claims": []}, "origin": "model",
        "slots": [{"slot": name, "value": value, "claims": [], "by": "code"} for name, value in entry["example"].items()],
        "open": [], "fallback": library.FALLBACK, "in_addition": [], "needs_person": [], "not_read": [], "known_limits": [],
    })


def _example_problems(rules: list[dict[str, Any]], examples: list[dict[str, Any]]) -> list[str]:
    """The patterns against the example lines that the documents give. Both kinds of line have to be there."""
    import re

    out = []
    if {example["open"] for example in examples} != {True, False}:
        out.append("the examples need a line that opens the flaw and one that does not")
    for example in examples:
        found = False
        for rule in rules:
            if rule["key"] != example["key"]:
                continue
            found |= all(
                re.search(match["pattern"].replace("[:space:]", r"\s"),
                          " ".join(example["args"]) if match["argument"] is None
                          else (example["args"] + [""] * 16)[match["argument"]])
                for match in rule["match"])
        if found != example["open"]:
            out.append(f"the pattern says {'open' if found else 'not open'} for the line {example['key']} {' '.join(example['args'])}"[:200])
    return out


# --- states -----------------------------------------------------------------------


def states_problems(states: dict[str, Any], form: dict[str, Any] | None = None) -> list[str]:
    out = errors("states", states)
    if out:
        return out
    ids = [state["id"] for state in states["states"]]
    for double in sorted({i for i in ids if ids.count(i) > 1}):
        out.append(f"the state {double!r} is there twice")
    covered = {state["covers"] for state in states["states"]} | {entry["covers"] for entry in states["not_covered"]}
    for question in library.QUESTIONS:
        if question not in covered:
            out.append(f"no state and no reason for {question!r}")
    for state in states["states"]:
        for view, answers in state["answers"].items():
            if set(answers) & set(state["never"]):
                out.append(f"{state['id']}: {view} allows an answer that is on its never list")
            if "affected_not_exposed" in answers and not states["may_say_not_exposed"] and state["truth"]["is"] != "absent":
                out.append(f"{state['id']}: {view} allows affected_not_exposed, which this form may not say")
        if state["truth"]["is"] in ("exposed", "by_test") and "not_affected" not in state["never"] and not state["limit"]:
            out.append(f"{state['id']}: an affected state has to refuse not_affected")
        if state["truth"]["is"] == "exposed" and state["level"] != "facts" and state["proof"]["version"] is None:
            out.append(f"{state['id']}: no command proves the version")
    if form is not None and states["form_sha256"] != digest(form):
        out.append("the states were made from another form")
    return out


# --- the chain --------------------------------------------------------------------

LINKS = (
    ("form", "claims_sha256", "claims"),
    ("states", "form_sha256", "form"),
    ("proof", "states_sha256", "states"),
    ("attacks", "form_sha256", "form"),
)


def chain_problems(documents: dict[str, Any]) -> list[str]:
    """Whether the documents of one flaw belong together. Missing ones are not looked at."""
    out = []
    cves = {document["cve"] for document in documents.values() if isinstance(document, dict) and "cve" in document}
    if len(cves) > 1:
        out.append(f"documents of several flaws: {sorted(cves)}")
    for name, field, source in LINKS:
        if name in documents and source in documents and documents[name][field] != digest(documents[source]):
            out.append(f"{name} names another {source}")
    score = documents.get("score")
    if score:
        for name in ("claims", "form", "states", "proof", "attacks"):
            if name in documents and score["inputs"][f"{name}_sha256"] != digest(documents[name]):
                out.append(f"the score was computed from another {name}")
        for name in ("proof", "attacks"):
            if name in documents and documents[name]["detection_sha256"] != score["inputs"]["detection_sha256"]:
                out.append(f"{name} was made with another check than the score")
        if score["wrong_safe"] and score["decision"] in ("accept", "accept_for_review"):
            out.append("a wrong safe answer and no refusal")
    if "states" in documents and "proof" in documents:
        wanted = {state["id"] for state in documents["states"]["states"]}
        got = {result["state"] for result in documents["proof"]["results"]}
        if wanted != got:
            out.append(f"states without a result or results without a state: {sorted(wanted ^ got)[:5]}")
    return out


# --- the engine itself ------------------------------------------------------------


ENGINE = ("pipeline/provaforge", "schema", "lab")  # what makes, judges and places a check, in the tree of this file


@lru_cache(maxsize=1)
def code_sha256() -> str:
    """The hash over everything that can change a result: the code of the pipeline, shapes, recipes and schemas. Tests and results of
    the benchmark change nothing. A score names it, so a score of another engine is told from one of this."""
    return code_of(Path(__file__).resolve().parents[1], find_schema_dir())


def code_of(code: Path, schemas: Path) -> str:
    """The hash of one tree. Where the tree lies is no part of it: the clone makes a score, and the clean tree below it reads that."""
    found = []
    for folder, kinds in ((code, ("**/*.py", "**/*.yaml", "**/*.md")), (schemas, ("*.schema.json", "forge/*.schema.json"))):
        files = {p.relative_to(folder) for kind in kinds for p in folder.glob(kind)}
        found += [(path.as_posix(), (folder / path).read_bytes()) for path in sorted(files) if not {"tests", "scores", "__pycache__"} & set(path.parts)]
    return sha256_hex(b"".join(f"{name}\0{len(raw)}\0".encode() + raw for name, raw in found))


# --- where the files are ----------------------------------------------------------


@dataclass(frozen=True)
class ForgeDir:
    """<work>/<CVE id>/forge/ and who writes what in it. The other half only reads."""

    root: Path

    # front half
    @property
    def packets(self) -> Path:
        return self.root / "packets"

    @property
    def readings(self) -> Path:
        return self.root / "readings"

    @property
    def inputs(self) -> Path:
        return self.root / "inputs.json"

    @property
    def rows(self) -> Path:
        """rows.json of the flaw with the second ranges for builds of other releases. Both halves read this one."""
        return self.root / "rows.json"

    @property
    def decisions(self) -> Path:
        """What a person decided about open differences: [{difference, result, about, at}]."""
        return self.root / "decisions.json"

    @property
    def claims(self) -> Path:
        return self.root / "claims.json"

    @property
    def form(self) -> Path:
        return self.root / "form.json"

    @property
    def orders(self) -> Path:
        return self.root / "workorders.json"

    # back half
    @property
    def states(self) -> Path:
        return self.root / "states.json"

    @property
    def detection_dir(self) -> Path:
        return self.root / "detection"

    @property
    def proof(self) -> Path:
        return self.root / "proof.json"

    @property
    def attacks(self) -> Path:
        return self.root / "attacks.json"

    @property
    def score(self) -> Path:
        return self.root / "score.json"

    @property
    def page(self) -> Path:
        return self.root / "review.md"
