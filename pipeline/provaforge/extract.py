"""Stage 4, extract: Claude drafts the configuration logic, code decides whether to keep it.

Two independent runs of the same request are made. Each draft is validated
by deterministic checks, and the two are compared field by field. A draft is
accepted only when both runs pass every check and agree. Anything else is
recorded and blocks assembly until a person decides.

The checks do not trust the model or the evidence it read:

- the draft must fit the output model (unknown keys and fact names fail);
- every requires entry must pass the scanner's fact_request schema, which
  holds the closed catalogue, the path allowlist and the deny list;
- every expression may use only catalogue variables and helpers, may not
  compare versions, and may read only facts listed in requires;
- every evidence quote must appear verbatim, after whitespace is collapsed,
  in the evidence document whose URL it names;
- every scenario must be made of valid facts for requested facts only.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pydantic

from . import schemas
from .catalogue import (
    Catalogue,
    clean_request,
    draft_request_errors,
    expression_problems,
    load_catalogue,
    normalize_expr,
    request_id,
)
from .config import MAX_QUOTE_CHARS, MIN_QUOTE_CHARS
from .extraction import VERDICTS, output_model
from .model import ModelBackend, ModelResult
from .prompt import PROMPT_VERSION, build_request, select_documents
from .research import OMISSION_MARK, Evidence, load_evidence
from .util import PipelineError, canonical_json, normalize_ws, read_json, write_json
from .workdir import WorkDir

STATUS_AGREED = "agreed"
STATUS_DISAGREEMENT = "disagreement"
STATUS_FAILED = "failed"
STATUS_ACCEPTED = "accepted_manually"

RUN_LABELS = ("a", "b")
_MITIGATION_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


# --- quotes ---------------------------------------------------------------------


def quote_problem(quote: str, url: str, documents: list[dict[str, str]]) -> str | None:
    """None when the quote is a verbatim passage of the document at url, else the reason.

    Whitespace is the only thing normalised: every run of whitespace counts
    as one space on both sides. Case, punctuation and quote marks must match.
    """
    wanted = normalize_ws(quote)
    if len(wanted) < MIN_QUOTE_CHARS:
        return f"quote is shorter than {MIN_QUOTE_CHARS} characters"
    if len(quote) > MAX_QUOTE_CHARS:
        return f"quote is longer than {MAX_QUOTE_CHARS} characters"
    matching = [d for d in documents if d["url"] == url]
    if not matching:
        return f"quote names {url!r}, which is not a document of the evidence bundle"
    # A page that was cut to excerpts is several passages. The marker between
    # them is not text of the source.
    if not any(wanted in normalize_ws(part) for d in matching for part in d["text"].split(OMISSION_MARK)):
        return "quote does not appear verbatim in the document it names"
    return None


# --- one draft --------------------------------------------------------------------


def _unknown_request(path: str) -> str | None:
    """The request id a canonical unknown path belongs to, or None when it is not a requestable fact."""
    if path in ("listeners", "sshd", "nginx", "nginx.version", "nginx.modules"):
        return path.split(".")[0]
    if path.startswith("unit."):
        for suffix in (".enabled", ".active"):
            if path.endswith(suffix):
                return "unit:" + path[len("unit.") : -len(suffix)]
        return None
    for fact in ("kv", "file", "sysctl", "proc"):
        if path.startswith(fact + "."):
            return f"{fact}:{path[len(fact) + 1 :]}"
    return None


def _scenario_facts(raw: dict[str, Any], unknown: list[str], requires_ids: set[str]) -> tuple[dict[str, Any], list[str], list[str]]:
    """Turn the list-shaped scenario facts into the scanner's facts shape.

    Returns (facts, unknown paths, problems).
    """
    problems: list[str] = []
    facts: dict[str, Any] = {}
    unknown_out = list(dict.fromkeys(unknown))

    def need(req: str, what: str) -> bool:
        if req not in requires_ids:
            problems.append(f"{what} is not in requires")
            return False
        return True

    units: dict[str, Any] = {}
    for unit in raw["unit"]:
        if not need(f"unit:{unit['name']}", f"unit {unit['name']!r}"):
            continue
        entry: dict[str, bool] = {}
        for field_name in ("enabled", "active"):
            path = f"unit.{unit['name']}.{field_name}"
            if unit[field_name] is None:
                if path not in unknown_out:
                    unknown_out.append(path)
            elif path in unknown_out:
                problems.append(f"{path} is listed as unknown and also given a value")
            else:
                entry[field_name] = unit[field_name]
        units[unit["name"]] = entry
    if units:
        facts["unit"] = units

    def single(name: str, value: Any) -> bool:
        if value is None:
            return False
        if not need(name, name):
            return False
        if name in unknown_out:
            problems.append(f"{name} is listed as unknown and also given a value")
            return False
        return True

    if single("listeners", raw["listeners"]):
        facts["listeners"] = [
            {k: v for k, v in listener.items() if v is not None} for listener in raw["listeners"]
        ]
    if single("sshd", raw["sshd"]):
        facts["sshd"] = {pair["key"].lower(): pair["value"] for pair in raw["sshd"]}
    if single("nginx", raw["nginx"]):
        facts["nginx"] = {"modules": list(raw["nginx"]["modules"]), "directives": list(raw["nginx"]["directives"])}

    def keyed(fact: str, items: list[dict[str, Any]], key_field: str, build) -> None:
        out: dict[str, Any] = {}
        for item in items:
            key = item[key_field]
            if not need(f"{fact}:{key}", f"{fact} {key!r}"):
                continue
            if f"{fact}.{key}" in unknown_out:
                problems.append(f"{fact}.{key} is listed as unknown and also given a value")
                continue
            out[key] = build(item)
        if out:
            facts[fact] = out

    keyed("kv", raw["kv"], "path", lambda item: {e["key"].lower(): list(e["tokens"]) for e in item["entries"]})
    keyed(
        "file",
        raw["file"],
        "path",
        lambda item: {k: v for k, v in (("exists", item["exists"]), ("mode", item["mode"]), ("size", item["size"])) if v is not None},
    )
    keyed("sysctl", raw["sysctl"], "key", lambda item: item["value"])
    keyed("proc", raw["proc"], "name", lambda item: {"running": item["running"]})

    for path in unknown_out:
        if not schemas.is_valid(schemas.UNKNOWN_PATH_REF, path):
            problems.append(f"unknown path {path!r} is not a canonical unknown path")
            continue
        owner = _unknown_request(path)
        if owner is None or owner not in requires_ids:
            problems.append(f"unknown path {path!r} does not belong to a fact in requires")

    for message in schemas.schema_errors(schemas.FACTS_REF, facts):
        problems.append(f"facts do not fit the facts schema: {message}")
    return facts, unknown_out, problems


def validate_draft(
    output: Any, documents: list[dict[str, str]], catalogue: Catalogue
) -> tuple[dict[str, Any] | None, list[str]]:
    """Check one model draft. Returns (cleaned draft, problems). The draft is usable only when problems is empty."""
    problems: list[str] = []
    try:
        parsed = output_model(catalogue).model_validate(output)
    except pydantic.ValidationError as exc:
        for error in exc.errors()[:20]:
            where = ".".join(str(part) for part in error["loc"])
            problems.append(f"output does not fit the output model: {where}: {error['msg']}")
        return None, problems
    draft = parsed.model_dump()

    # requires: the scanner's own schema decides what is in the catalogue.
    requires: list[dict[str, Any]] = []
    requires_ids: set[str] = set()
    formats: dict[str, str] = {}
    for index, entry in enumerate(draft["requires"]):
        request = clean_request(entry)
        errors = catalogue.request_errors(request)
        if errors:
            problems.append(f"requires[{index}] {request!r} is outside the fact catalogue: {errors[0]}")
            continue
        errors = draft_request_errors(request)
        if errors:
            problems.append(f"requires[{index}] {request!r} is not allowed in a draft: {errors[0]}")
            continue
        rid = request_id(request)
        if request["fact"] == "kv":
            if formats.setdefault(request["path"], request["format"]) != request["format"]:
                problems.append(f"requires[{index}]: two formats for {request['path']}")
                continue
        if rid not in requires_ids:
            requires_ids.add(rid)
            requires.append(request)

    conditions: list[tuple[str, dict[str, Any]]] = []
    if draft["exposure"] is not None:
        conditions.append(("exposure", draft["exposure"]))
    seen_ids: set[str] = set()
    for index, mitigation in enumerate(draft["mitigations"]):
        where = f"mitigations[{index}]"
        if not _MITIGATION_ID_RE.match(mitigation["id"]):
            problems.append(f"{where}: id {mitigation['id']!r} is not a short lower-case id")
        elif mitigation["id"] in seen_ids:
            problems.append(f"{where}: id {mitigation['id']!r} is used twice")
        seen_ids.add(mitigation["id"])
        conditions.append((where, mitigation))
    if draft["mitigations"] and draft["exposure"] is None:
        problems.append("mitigations without an exposure expression")
    if len(draft["mitigations"]) > 16:
        problems.append("more than 16 mitigations")

    for where, condition in conditions:
        expr_problems, _refs = expression_problems(condition["expr"], requires_ids)
        problems += [f"{where}.expr: {p}" for p in expr_problems]
        description = condition["description"].strip()
        if not description or len(description) > 500:
            problems.append(f"{where}.description must be 1 to 500 characters")
        if not 1 <= len(condition["evidence"]) <= 16:
            problems.append(f"{where}.evidence needs 1 to 16 quotes")
        for number, item in enumerate(condition["evidence"]):
            reason = quote_problem(item["quote"], item["url"], documents)
            if reason:
                problems.append(f"{where}.evidence[{number}]: {reason}")

    has_logic = bool(conditions)
    scenarios: list[dict[str, Any]] = []
    if has_logic:
        names: set[str] = set()
        for index, scenario in enumerate(draft["scenarios"]):
            where = f"scenarios[{index}]"
            name = scenario["name"].strip()
            if not name or len(name) > 100 or name in names:
                problems.append(f"{where}: name must be unique and 1 to 100 characters")
            names.add(name)
            facts, unknown, scenario_problems = _scenario_facts(scenario["facts"], scenario["unknown"], requires_ids)
            problems += [f"{where}: {p}" for p in scenario_problems]
            scenarios.append({"name": name, "expect": scenario["expect"], "facts": facts, "unknown": unknown})
        covered = {s["expect"] for s in scenarios}
        for verdict in VERDICTS:
            if verdict not in covered:
                problems.append(f"no scenario expects {verdict}")
        if len(scenarios) > 24:
            problems.append("more than 24 scenarios")
    else:
        # No logic drafted: nothing to request and nothing to test.
        requires = []

    clean = {
        "requires": requires,
        "exposure": draft["exposure"],
        "mitigations": draft["mitigations"],
        "scenarios": scenarios,
        "notes": draft["notes"].strip()[:1000],
    }
    return (clean if not problems else None), problems


# --- agreement ------------------------------------------------------------------


def _field(name: str, a: Any, b: Any, blocking: bool = True) -> dict[str, Any]:
    if a == b:
        status = "agree"
    else:
        status = "disagree" if blocking else "differs"
    return {"field": name, "status": status, "a": a, "b": b}


def _requests(draft: dict[str, Any]) -> list[str]:
    return sorted(canonical_json(clean_request(r)).decode("utf-8") for r in draft["requires"])


def compare_drafts(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """Field-by-field comparison of two cleaned drafts.

    Fields that decide what the scanner does must match: whether there is an
    exposure, the expressions (compared in normal form), their origins and
    the requested facts. Wording, the choice of quotes and the test scenarios
    may differ; those differences are recorded and do not block.
    """

    def expr(condition: dict[str, Any] | None) -> str | None:
        return normalize_expr(condition["expr"]) if condition else None

    def mitigations(draft: dict[str, Any]) -> dict[str, str]:
        return {normalize_expr(m["expr"]): m["origin"] for m in draft["mitigations"]}

    def quotes(draft: dict[str, Any]) -> list[str]:
        items = list(draft["mitigations"]) + ([draft["exposure"]] if draft["exposure"] else [])
        return sorted({normalize_ws(e["quote"]) for item in items for e in item["evidence"]})

    fields = [
        _field("exposure.present", a["exposure"] is not None, b["exposure"] is not None),
        _field("exposure.expr", expr(a["exposure"]), expr(b["exposure"])),
        _field("exposure.origin", (a["exposure"] or {}).get("origin"), (b["exposure"] or {}).get("origin")),
        # The whole request, not its id: the kv format decides how a file is read.
        _field("requires", _requests(a), _requests(b)),
        _field("mitigations.expr", sorted(mitigations(a)), sorted(mitigations(b))),
        _field("mitigations.origin", mitigations(a), mitigations(b)),
        _field(
            "exposure.description",
            (a["exposure"] or {}).get("description"),
            (b["exposure"] or {}).get("description"),
            blocking=False,
        ),
        _field("evidence.quotes", quotes(a), quotes(b), blocking=False),
        _field(
            "scenarios.verdicts",
            sorted(s["expect"] for s in a["scenarios"]),
            sorted(s["expect"] for s in b["scenarios"]),
            blocking=False,
        ),
    ]
    return {"agree": all(f["status"] != "disagree" for f in fields), "fields": fields}


# --- the stage ------------------------------------------------------------------


def extract(
    work: Path,
    cve_id: str,
    *,
    backend: ModelBackend,
    model: str,
    effort: str,
    max_tokens: int,
    catalogue: Catalogue | None = None,
) -> dict[str, Any]:
    """Run the two drafts for one CVE and write <work>/<id>/extract/.

    Returns the status document. extraction.json is written only when both
    runs are valid and agree.
    """
    catalogue = catalogue or load_catalogue()
    layout = WorkDir(Path(work)).cve(cve_id)
    evidence = load_evidence(work, cve_id)
    # Quotes are checked against what the model was given. A quote from a
    # document that was left out cannot have been read there.
    available = evidence.documents()
    documents, left_out = select_documents(available)
    if not documents:
        raise PipelineError(f"{cve_id}: the evidence bundle has no text to read")
    layout.extract.mkdir(parents=True, exist_ok=True)
    for stale in (layout.extraction, layout.agreement, layout.extract_status):
        if stale.exists():
            stale.unlink()

    runs: dict[str, dict[str, Any]] = {}
    reasons: list[str] = []
    for sample, label in enumerate(RUN_LABELS):
        request = build_request(
            cve_id, available, catalogue, model=model, effort=effort, max_tokens=max_tokens, sample=sample
        )
        result: ModelResult = backend.complete(request)
        clean, problems = (None, [f"model call did not produce a draft: {result.status}: {result.detail}"])
        if result.ok:
            clean, problems = validate_draft(result.output, documents, catalogue)
        run = {
            "cve": cve_id,
            "run": label,
            "request_key": request.key(),
            "prompt_version": PROMPT_VERSION,
            "evidence_sha256": evidence.documents_sha256(),
            "result": result.to_dict(),
            "problems": problems,
            "clean": clean,
        }
        write_json(layout.run_file(label), run)
        runs[label] = run
        reasons += [f"run {label}: {p}" for p in problems]

    status_doc: dict[str, Any] = {
        "cve": cve_id,
        "prompt_version": PROMPT_VERSION,
        "backend": backend.name,
        "requested_model": model,
        "status": STATUS_FAILED,
        "reasons": reasons,
        "evidence": {
            "sha256": evidence.documents_sha256(),
            "sent": [d["url"] for d in documents],
            "excerpts": [d["url"] for d in documents if d["total_chars"] > len(d["text"])],
            "left_out": [d["url"] for d in left_out],
        },
    }
    if not reasons:
        agreement = compare_drafts(runs["a"]["clean"], runs["b"]["clean"])
        write_json(layout.agreement, agreement)
        if agreement["agree"]:
            status_doc["status"] = STATUS_AGREED
            _write_extraction(layout, runs, "a", backend.name)
        else:
            status_doc["status"] = STATUS_DISAGREEMENT
            status_doc["reasons"] = [
                f"the two runs disagree on {f['field']}" for f in agreement["fields"] if f["status"] == "disagree"
            ]
    write_json(layout.extract_status, status_doc)
    return status_doc


def _write_extraction(layout, runs: dict[str, dict[str, Any]], chosen: str, backend_name: str) -> None:
    result = runs[chosen]["result"]
    write_json(
        layout.extraction,
        {
            "cve": layout.cve_id,
            "prompt_version": runs[chosen]["prompt_version"],
            "backend": backend_name,
            "model": result.get("model", ""),
            "fallback_used": bool(result.get("fallback_used")),
            "accepted_run": chosen,
            "evidence_sha256": runs[chosen].get("evidence_sha256", ""),
            "request_keys": [runs[label]["request_key"] for label in RUN_LABELS if label in runs],
            "output": runs[chosen]["clean"],
        },
    )


def check_accepted(cve_id: str, run: dict[str, Any], evidence: Evidence) -> dict[str, Any]:
    """The draft of a recorded run, checked again against the evidence as it is now.

    The files of the work directory can change between two stages: research
    may have been run again, or a file may have been edited. A quote that is
    no longer in the evidence, or an expression that no check has seen, must
    not reach a detection. Returns the cleaned draft.
    """
    if run.get("evidence_sha256") != evidence.documents_sha256():
        raise PipelineError(f"{cve_id}: the evidence changed after the draft was made; run provaforge extract again")
    documents, _ = select_documents(evidence.documents())
    clean, problems = validate_draft((run.get("result") or {}).get("output"), documents, load_catalogue())
    if clean is None:
        raise PipelineError(f"{cve_id}: the recorded draft no longer passes its checks: " + "; ".join(problems[:3]))
    if clean != run.get("clean"):
        raise PipelineError(f"{cve_id}: the recorded draft was changed after it was checked; run provaforge extract again")
    return clean


def accept_run(work: Path, cve_id: str, label: str, reviewer: str) -> dict[str, Any]:
    """A person resolves a disagreement by choosing one of the two recorded drafts.

    The chosen draft must itself have passed every check. The choice and the
    reviewer's name are written to status.json.
    """
    if label not in RUN_LABELS:
        raise PipelineError("accept needs run a or b")
    if not reviewer.strip():
        raise PipelineError("accept needs the name of the reviewer")
    layout = WorkDir(Path(work)).cve(cve_id)
    runs = {}
    for run_label in RUN_LABELS:
        path = layout.run_file(run_label)
        if path.is_file():
            runs[run_label] = read_json(path)
    if label not in runs:
        raise PipelineError(f"{layout.run_file(label)} does not exist; run provaforge extract first")
    if runs[label]["problems"] or runs[label]["clean"] is None:
        raise PipelineError(f"run {label} failed its checks and cannot be accepted: {runs[label]['problems'][:3]}")
    check_accepted(cve_id, runs[label], load_evidence(work, cve_id))
    status_doc = read_json(layout.extract_status) if layout.extract_status.is_file() else {"cve": cve_id}
    status_doc.update(status=STATUS_ACCEPTED, accepted_run=label, accepted_by=reviewer.strip())
    _write_extraction(layout, runs, label, str(status_doc.get("backend", "")))
    write_json(layout.extract_status, status_doc)
    return status_doc
