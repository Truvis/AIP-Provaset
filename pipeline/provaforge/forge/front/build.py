"""From a filled form to a check that the scanner has read, in one go.

The table of states and the condition with its tests come from the two makers of
the back half (states.make_states, detection.make_detection). Here the check
gets what only the evidence knows: title, severity, the quotes with their
addresses, every page and feed it rests on, and a test for each row. This is
the one place where the front half calls the back half (contract, section 8).

Two files come out of it. <CVE>.json is the check of the form.
<CVE>.version-only.json has the same rows without the condition: what the gate
falls back to.
"""

from __future__ import annotations

import copy
from datetime import datetime
from pathlib import Path
from typing import Any

from ... import assemble, schemas
from ...research import Evidence, load_evidence
from ...scope import Scope
from ...util import PipelineError, normalize_ws, read_json, rfc3339, truncate, utc_now, write_json
from .. import contracts, library
from . import fill, review
from .chain import forge_dir, keep
from .other_builds import is_second

VERSION = f"forge-{fill.RULES}"
MAX_TESTS = 64  # the limit of the detection schema
FAMILY = {"deb": "debian", "rpm": "rhel", "apk": "alpine"}


class BuildError(PipelineError):
    """A form does not become a check that the scanner takes."""


def dress(detection: dict[str, Any], evidence: Evidence, claims: dict[str, Any], form: dict[str, Any], scope: Scope | None = None) -> dict[str, Any]:
    """The check with what the evidence says about the flaw. Condition, rows and tests stay as they are."""
    out, summary = copy.deepcopy(detection), evidence.summary
    out["title"] = assemble.build_title(evidence.cve, summary)
    out["summary"] = truncate(normalize_ws(summary.get("description") or ""), 2000) or f"{evidence.cve}: the CVE record has no description."
    out["severity"] = assemble.build_severity(summary.get("cvss"))
    out["kev"] = bool(summary.get("kev"))
    out["references"] = assemble.build_references(evidence.cve, evidence, scope or Scope())
    quotes = quoted(claims, form)
    if out["exposure"]:
        out["exposure"]["evidence"] = quotes
        out["exposure"]["origin"] = form["origin"]
    models = sorted({r["model"] for r in claims["readings"] if r["status"] == "ok"})
    known = {s["url"] for s in evidence.sources()}
    manuals = [{k: p[k] for k in ("url", "sha256", "fetched_at")} for p in claims["evidence"]["pages"] if p["url"] not in known]
    out["provenance"] |= {
        "authored_by": "pipeline", "pipeline_version": f"{VERSION} reader/{claims['readings'][0]['rules_version']}"[:64],
        "model": ", ".join(models)[:128] or None, "reviewed_by": [], "sources": [*evidence.sources(), *manuals][:128],
    }
    return out


def quoted(claims: dict[str, Any], form: dict[str, Any]) -> list[dict[str, str]]:
    """The quotes behind the slots that the condition reads, each once, with the address of its page."""
    pages = {p["page"]: p["url"] for p in claims["evidence"]["pages"]}
    by_id = {c["id"]: c for c in claims["claims"]}
    out: list[dict[str, str]] = []
    for name in [*(n for slot in form["slots"] for n in slot["claims"]), *form["complete_statement"]["claims"]]:
        for source in by_id[name]["sources"]:
            entry = {"quote": source["quote"], "url": pages[source["page"]]}
            if entry not in out:
                out.append(entry)
    return out[:16]


# --- a test for each row ----------------------------------------------------------


def row_tests(detection: dict[str, Any], room: int) -> list[dict[str, Any]]:
    """Right below each bound and at it, on a machine whose settings open the flaw. Second ranges come first, at their lower end.

    A row without a test can hold any number, and nobody notices. When there is
    no room for all of them, the lower side of every bound goes first: a bound
    that is too low hides a flaw.
    """
    from ..back.machine import MADE_AT, kernel_package, package, right_below, source_of

    pattern = next((t["facts"] for t in detection["tests"] if t["expect"]["verdict"] == "exposed"), None)
    if pattern is None and detection["exposure"] is None:
        pattern = {"target": {"id": "forge", "transport": "ssh", "collected_at": MADE_AT}, "unknown": []}  # only the version decides
    if pattern is None:
        return []
    first, second = [], []
    manager = fill.MANAGER

    def add(to: list[dict[str, Any]], row: dict[str, Any], name: str, version: str, verdict: str) -> None:
        facts = copy.deepcopy(pattern)
        facts["os"] = {"id": row["distro"], "version_id": row["release"], "family": FAMILY[row["ecosystem"]]}
        names = row.get("binaries") or [row["package"]]
        entry = package(version, manager[row["ecosystem"]], source_of(row, names[0]))
        if row.get("module"):
            entry["module"] = row["module"]
        if row["package_kind"] == "binary":
            entry["source"] = next((r["package"] for r in detection["applicability"]["rows"] if r["distro"] == row["distro"] and r["package_kind"] == "source" and r["ecosystem"] == row["ecosystem"]), entry["source"])
        facts["pkg"] = {names[0]: entry}
        facts.pop("kernel", None)
        if row["package_kind"] == "source" and library.is_kernel(row["ecosystem"], row["package"]):
            facts["pkg"], facts["kernel"] = kernel_package(row, version)
        facts["product"] = {}
        to.append({"name": truncate(f"{row['id']}: {name} {version}", 120), "facts": facts, "expect": {"verdict": verdict}})

    for row in sorted(detection["applicability"]["rows"], key=lambda r: not is_second(r)):
        if row["ecosystem"] == "product":
            continue
        if row["introduced"]:
            add(first, row, "the first build", row["introduced"], "exposed")
        elif row["status"] == "fixed":
            add(first, row, "right below the fix,", right_below(row["ecosystem"], row["fixed"]), "exposed")
        if row["status"] == "fixed" and not row["introduced"]:
            add(second, row, "the fix,", row["fixed"], "not_affected")
    return [*first, *second][: max(0, room)]


# --- all of it --------------------------------------------------------------------


def build(work: Path, cve: str, scanner: Any, *, scope: Scope | None = None, now: datetime | None = None) -> Path:
    """States, the check and its fallback, tried with the scanner. Returns the path of the check, or raises BuildError with what the scanner says against it."""
    from ..back import detection as maker
    from ..back import states as states_maker

    folder, stamp = forge_dir(work, cve), rfc3339(now or utc_now())
    if not folder.form.is_file() or not folder.rows.is_file():
        raise BuildError(f"{cve}: there is no form yet; run read first")
    form, claims, rows = read_json(folder.form), read_json(folder.claims), read_json(folder.rows)["rows"]
    problems = contracts.form_problems(form, claims) + contracts.chain_problems({"claims": claims, "form": form})
    if problems:
        raise BuildError(f"{cve}: the form cannot be used: " + "; ".join(problems[:3]))
    evidence = load_evidence(work, cve)
    states = keep(folder.states, states_maker.make_states(form, rows, made_at=stamp))

    path, plain = folder.detection_dir / f"{cve}.json", folder.detection_dir / f"{cve}.version-only.json"
    detection = dress(maker.make_detection(form, states, rows, claims=claims), evidence, claims, form, scope)
    if maker.costs_too_much(detection, scanner, path):
        detection = dress(maker.make_detection(form, states, rows, claims=claims, flat=True), evidence, claims, form, scope)
    detection["requires"] = with_products(detection["requires"], rows)
    detection["tests"] += [t | {"_allowed": [t["expect"]["verdict"]]} for t in row_tests(detection, MAX_TESTS - len(detection["tests"]))]
    bad = maker.settle_tests(detection, scanner, path) + scanner.lint(path) + schemas.schema_errors(schemas.DETECTION_REF, read_json(path))
    fallback = maker.fall_back(read_json(path), form)
    fallback["requires"] = with_products(fallback["requires"], rows)
    if not fallback["tests"]:
        # No state of the condition can be written down, for example because nobody named a safe value. The rows can still be shown.
        fallback["tests"] = row_tests(fallback, MAX_TESTS)
    write_json(plain, fallback)
    bad_rows = scanner.lint(plain)
    inputs = read_json(folder.inputs)
    write_json(folder.inputs, inputs | {"scanner": scanner.version()[:128]})
    review.write(work, cve)
    if bad_rows:
        raise BuildError(f"{cve}: the scanner refuses the rows: " + "; ".join(bad_rows[:4]))
    if bad:
        raise BuildError(f"{cve}: the scanner refuses the check, only the rows can be used: " + "; ".join(bad[:4]))
    return path


def with_products(requires: list[dict[str, Any]], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A row for the project itself needs the version of the program."""
    out = list(requires)
    for row in rows:
        request = {"fact": "product", "name": row["package"]}
        if row["ecosystem"] == "product" and request not in out:
            out.append(request)
    return out
