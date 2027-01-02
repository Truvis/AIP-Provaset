"""Stage 5, assemble: one detection document from rows, evidence and the accepted draft.

The result is tier T3 when it has exposure logic and T2 when it has only
version rows. It is validated against the detection schema and then handed
to the scanner's own "provaset lint" and "provaset test" through the binary named
by PROVASET_BIN. A detection that fails any of these is written with the suffix
.rejected.json and is never picked up by publish.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

from . import __version__, config, schemas, versions
from .extract import STATUS_ACCEPTED, STATUS_AGREED, check_accepted
from .onlyadds import AGENT
from .prompt import PROMPT_VERSION
from .research import KIND_ADVISORY, KIND_DEBIAN, KIND_OSV, KIND_REDHAT, KIND_REDHAT_VEX, KIND_REPAIR, Evidence, load_evidence
from .scope import Scope
from .util import PipelineError, child_env, host_of, loud_warning, pretty_json, read_json, sha256_hex, truncate, write_bytes_atomic, write_json
from .workdir import WorkDir

_URL_RE = re.compile(r"^https?://[^\s]+$")
_VECTOR_RE = re.compile(r"^CVSS:[0-9]+\.[0-9]+/")
_MANAGER = {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}
_UNFIXED_SAMPLE = {"deb": "1.0-1", "rpm": "1.0-1", "apk": "1.0-r0", "product": "1.0"}
MAX_REFERENCES = 32
MAX_OTHER_REFERENCES = 8
PROVASET_TIMEOUT_SECONDS = 120


# --- pieces of the document -----------------------------------------------------


def severity_label(score: float | None) -> str:
    """CVSS qualitative band for a base score."""
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def build_severity(cvss: dict[str, Any] | None) -> dict[str, Any]:
    if not cvss or not isinstance(cvss.get("score"), (int, float)):
        return {"label": "unknown", "cvss_v3": None, "vector": None}
    score = float(cvss["score"])
    vector = cvss.get("vector")
    return {
        "label": severity_label(score),
        "cvss_v3": score if str(cvss.get("version", "")).startswith("3") else None,
        "vector": vector if isinstance(vector, str) and _VECTOR_RE.match(vector) and len(vector) <= 256 else None,
    }


def build_title(cve_id: str, summary: dict[str, Any]) -> str:
    title = (summary.get("title") or "").strip()
    if not title:
        description = (summary.get("description") or "").strip()
        match = re.match(r"^(.+?[.!?])(\s|$)", description)
        title = match.group(1) if match else description
    return truncate(" ".join(title.split()), 200) or cve_id


def build_references(cve_id: str, evidence: Evidence, scope: Scope) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(url: str, kind: str) -> None:
        if url in seen or len(out) >= MAX_REFERENCES:
            return
        if not _URL_RE.match(url) or len(url) > 2048:
            return
        seen.add(url)
        out.append({"url": url, "kind": kind})

    add(config.CVE_ORG_URL.format(id=cve_id), "cve")
    if evidence.items(KIND_DEBIAN):
        add(config.DEBIAN_TRACKER_CVE_URL.format(id=cve_id), "tracker")
    if evidence.items(KIND_REDHAT) or evidence.items(KIND_REDHAT_VEX):
        add(f"https://access.redhat.com/security/cve/{cve_id}", "tracker")
    if evidence.items(KIND_OSV):
        add(f"https://ubuntu.com/security/{cve_id}", "tracker")
    for item in evidence.items(KIND_ADVISORY):
        add(item["url"], "advisory")
    for item in evidence.items(KIND_REPAIR):
        add(item["url"], "patch")
    # Of the many other URLs a CVE record carries, keep only those on vendor
    # and distribution hosts the pipeline knows. Mailing list threads, news
    # articles and exploit archives are left out.
    vendor_hosts = {host for host, _ in config.DEFAULT_ADVISORY_RULES} | set(scope.advisory_hosts)
    others = 0
    for url in evidence.summary.get("references", []):
        if others >= MAX_OTHER_REFERENCES:
            break
        if host_of(url) in vendor_hosts and url not in seen:
            add(url, "other")
            others += 1
    return out


def _condition(draft: dict[str, Any]) -> dict[str, Any]:
    return {
        "expr": draft["expr"],
        "description": draft["description"].strip(),
        "origin": draft["origin"],
        "evidence": [{"quote": e["quote"], "url": e["url"]} for e in draft["evidence"]],
    }


# --- embedded tests ---------------------------------------------------------------


def version_below(ecosystem: str, fixed: str, introduced: str | None) -> str:
    """A version that is affected for a row: at or above introduced, below fixed.

    Without a stated start of range the result sits just below the fixed
    version, so the embedded test also exercises the comparator at the
    boundary: a tilde suffix sorts before the bare version in dpkg and rpm,
    an apk revision above 0 is lowered by one, any other apk version gets the
    pre-release suffix _alpha, and a plain version has its last number lowered
    by one. (Lowering a number of an apk version is wrong: a component that
    starts with 0 is compared as text, and 8.201.7 is above 8.201.08.)
    """
    if introduced:
        return introduced
    if ecosystem in ("deb", "rpm"):
        return fixed + "~0"
    if ecosystem == "apk":
        match = re.match(r"^(.*)-r([0-9]+)$", fixed)
        if match and int(match.group(2)) > 0:
            return f"{match.group(1)}-r{int(match.group(2)) - 1}"
        return versions.below(versions.APK, fixed)
    return _lower_last_number(fixed) or "0"


def _lower_last_number(version: str) -> str | None:
    """Lower the last run of digits by one, or None when it is zero or absent."""
    match = re.match(r"^(.*?)([0-9]+)([^0-9]*)$", version)
    if not match or int(match.group(2)) == 0:
        return None
    return f"{match.group(1)}{int(match.group(2)) - 1}{match.group(3)}"


def _test_binary(row: dict[str, Any], scope: Scope, hints: dict[str, Any]) -> str:
    package = row["package"]
    if row["package_kind"] != "source":
        return package
    preferred = scope.binaries_for(package)
    if preferred:
        return preferred[0]
    known = hints.get("binaries", {}).get(package) or []
    if package in known or not known:
        return package
    return sorted(known)[0]


def _version_facts(row: dict[str, Any], version: str, scope: Scope, hints: dict[str, Any]) -> dict[str, Any]:
    """The os, pkg and product facts that make one row apply with one installed version.

    A product row is tested on a host where no package ships the product. A
    package row is tested with every product known to be absent, because the
    scanner does not call a host unaffected while a product is unknown.
    """
    if row["ecosystem"] == "product":
        return {"os": {"id": "linux"}, "pkg": {}, "product": {row["package"]: {"version": version}}}
    entry: dict[str, Any] = {"version": version}
    if row["package_kind"] == "source":
        entry["source"] = row["package"]
    if row.get("module"):
        entry["module"] = row["module"]
    entry["manager"] = _MANAGER[row["ecosystem"]]
    return {
        "os": {"id": row["distro"], "version_id": row["release"]},
        "pkg": {_test_binary(row, scope, hints): entry},
        **({"product": {}} if hints.get("product_rows") else {}),
    }


def _merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in extra.items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = {**out[key], **value}
        else:
            out[key] = value
    return out


def build_tests(
    rows: list[dict[str, Any]], draft: dict[str, Any] | None, scope: Scope, hints: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Embedded tests for a detection. Returns (tests, warnings).

    Version facts come from the rows, never from a model. For the first fixed
    row of each ecosystem there is one test just below the fixed version and
    one at it. The draft's scenarios are added on the first of those rows.
    """
    warnings: list[str] = []
    hints = {**hints, "product_rows": any(row["ecosystem"] == "product" for row in rows)}
    scenarios = (draft or {}).get("scenarios") or []
    exposed_scenario = next((s for s in scenarios if s["expect"] == "exposed"), None)
    base_facts = exposed_scenario["facts"] if exposed_scenario else {}
    base_unknown = exposed_scenario["unknown"] if exposed_scenario else []

    anchors: list[dict[str, Any]] = []
    for row in rows:
        if row["status"] == "fixed" and row["ecosystem"] not in {a["ecosystem"] for a in anchors}:
            anchors.append(row)

    tests: list[dict[str, Any]] = []

    def add(name: str, facts: dict[str, Any], unknown: list[str], verdict: str) -> None:
        tests.append({"name": truncate(name, 120), "facts": facts, "unknown": list(unknown), "expect": {"verdict": verdict}})

    for row in anchors:
        affected = version_below(row["ecosystem"], row["fixed"], row["introduced"])
        add(
            f"{row['id']}: affected version {affected}",
            _merge(_version_facts(row, affected, scope, hints), base_facts),
            base_unknown,
            "exposed",
        )
        add(
            f"{row['id']}: fixed version {row['fixed']}",
            _merge(_version_facts(row, row["fixed"], scope, hints), base_facts),
            base_unknown,
            "not_affected",
        )

    if not anchors:
        unfixed = next((r for r in rows if r["status"] == "unfixed"), None)
        spared = next((r for r in rows if r["status"] == "not_affected"), None)
        if unfixed is not None:
            version = unfixed["introduced"] or _UNFIXED_SAMPLE[unfixed["ecosystem"]]
            add(f"{unfixed['id']}: no fix released", _merge(_version_facts(unfixed, version, scope, hints), base_facts), base_unknown, "exposed")
        else:
            warnings.append("no row is affected, so no test can expect exposed")
        if spared is not None:
            version = _UNFIXED_SAMPLE[spared["ecosystem"]]
            add(f"{spared['id']}: release not affected", _merge(_version_facts(spared, version, scope, hints), base_facts), base_unknown, "not_affected")
        else:
            warnings.append("no row has a fixed version or is not affected, so no test can expect not_affected")

    primary = anchors[0] if anchors else next((r for r in rows if r["status"] == "unfixed"), None)
    if scenarios and primary is not None:
        if primary["status"] == "fixed":
            version = version_below(primary["ecosystem"], primary["fixed"], primary["introduced"])
        else:
            version = primary["introduced"] or _UNFIXED_SAMPLE[primary["ecosystem"]]
        for scenario in scenarios:
            add(
                f"{primary['id']}: {scenario['name']}",
                _merge(_version_facts(primary, version, scope, hints), scenario["facts"]),
                scenario["unknown"],
                scenario["expect"],
            )
    return tests, warnings


# --- the document -----------------------------------------------------------------


def build_detection(
    evidence: Evidence,
    rows_doc: dict[str, Any],
    extraction: dict[str, Any] | None,
    scope: Scope,
) -> tuple[dict[str, Any], list[str]]:
    """The detection document, in the key order of the SPEC example. Returns (document, warnings)."""
    cve_id = evidence.cve
    summary = evidence.summary
    rows = rows_doc["rows"]
    draft = extraction["output"] if extraction else None
    has_logic = bool(draft and (draft["exposure"] or draft["mitigations"]))

    requires = list(draft["requires"]) if has_logic else []
    requested = {(r["fact"], r.get("name")) for r in requires}
    for row in rows:
        if row["ecosystem"] == "product" and ("product", row["package"]) not in requested:
            requires.append({"fact": "product", "name": row["package"]})
            requested.add(("product", row["package"]))

    tests, warnings = build_tests(rows, draft if has_logic else None, scope, rows_doc.get("hints", {}))
    description = " ".join((summary.get("description") or "").split())
    pipeline_version = f"provaforge/{__version__}"
    if extraction:
        pipeline_version += f" prompt/{extraction.get('prompt_version', PROMPT_VERSION)}"

    document: dict[str, Any] = {
        "schema_version": "1.0",
        "id": cve_id,
        "aliases": [],
        "title": build_title(cve_id, summary),
        "summary": truncate(description, 2000) or f"{cve_id}: the CVE record has no description.",
        "severity": build_severity(summary.get("cvss")),
        "kev": bool(summary.get("kev")),
        "references": build_references(cve_id, evidence, scope),
        "applicability": {"rows": rows},
        "requires": requires,
        "exposure": _condition(draft["exposure"]) if has_logic and draft["exposure"] else None,
        "mitigations": [{"id": m["id"], **_condition(m)} for m in draft["mitigations"]] if has_logic else [],
        "probes": [],
        "validation": {"tier": "T3" if has_logic else "T2", "may_lower": False, "fixtures": [], "approved_by": []},
        "provenance": {
            "authored_by": "pipeline",
            "pipeline_version": pipeline_version[:64],
            "model": AGENT if extraction else None,  # its name stays in the work folder
            "reviewed_by": [],
            "sources": evidence.sources()[:128],
        },
        "tests": tests,
    }
    return document, warnings


def local_problems(document: dict[str, Any]) -> list[str]:
    """Rules of the scanner's lint that can be checked without the scanner."""
    problems: list[str] = []
    for label, items in (("row", document["applicability"]["rows"]), ("mitigation", document["mitigations"])):
        ids = [item["id"] for item in items]
        for duplicate in sorted({i for i in ids if ids.count(i) > 1}):
            problems.append(f"{label} id {duplicate!r} is used more than once")
    verdicts = {t["expect"]["verdict"] for t in document["tests"]}
    wanted = ["exposed", "not_affected"]
    if document["exposure"] or document["mitigations"]:
        wanted += ["affected_not_exposed", "affected_exposure_unknown"]
    for verdict in wanted:
        if verdict not in verdicts:
            problems.append(f"no embedded test expects {verdict}")
    names = [t["name"] for t in document["tests"]]
    if len(names) != len(set(names)):
        problems.append("two embedded tests share a name")
    return problems


# --- provaset ------------------------------------------------------------------------


def find_provaset(explicit: str | None = None) -> str | None:
    """Path of the scanner binary from the argument or PROVASET_BIN, or None when neither is given.

    A path that is given and is not a program is an error. Treating a typing
    mistake as "no scanner" would switch the lint and the tests off.
    """
    candidate = explicit or os.environ.get(config.ENV_PROVASET_BIN, "").strip()
    if not candidate:
        return None
    path = Path(candidate)
    if not (path.is_file() and os.access(path, os.X_OK)):
        origin = "--provaset-bin" if explicit else config.ENV_PROVASET_BIN
        raise PipelineError(f"{origin} names {candidate}, which is not an executable file")
    # Path drops the "./" of "./provaset", and a bare name is looked up in PATH.
    return os.path.abspath(path)


def run_provaset(binary: str, detection: Path) -> dict[str, Any]:
    """Run "provaset lint" and "provaset test" on one detection file."""
    report: dict[str, Any] = {"bin": binary, "status": "passed"}
    for command in ("lint", "test"):
        try:
            done = subprocess.run(
                [binary, command, str(detection)],
                capture_output=True,
                text=True,
                timeout=PROVASET_TIMEOUT_SECONDS,
                check=False,
                env=child_env(),
            )
            entry = {"exit_code": done.returncode, "output": (done.stdout + done.stderr)[-4000:]}
        except (OSError, subprocess.TimeoutExpired) as exc:
            entry = {"exit_code": -1, "output": f"{type(exc).__name__}: {exc}"}
        report[command] = entry
        if entry["exit_code"] != 0:
            report["status"] = "failed"
    return report


# --- the stage ----------------------------------------------------------------------


def require_feeds(evidence: Evidence, allow_missing: bool) -> None:
    """Raise when a structured feed failed for this CVE, unless the operator accepts that."""
    failed = evidence.failed_feeds()
    if failed and not allow_missing:
        raise PipelineError(
            f"{evidence.cve}: {len(failed)} structured feeds could not be read, so rows or the KEV flag may be wrong: "
            + "; ".join(failed[:3]) + ". Run provaforge research again, or pass --allow-missing-feeds."
        )


def assemble(
    work: Path,
    cve_id: str,
    *,
    scope: Scope,
    rows_only: bool = False,
    provaset_bin: str | None = None,
    require_provaset: bool = False,
    allow_missing_feeds: bool = False,
) -> dict[str, Any]:
    """Write <work>/<id>/detection/<id>.json and assemble.json. Returns the report.

    Raises PipelineError when the detection cannot be assembled or fails a
    check. With rows_only the draft is ignored and a T2 detection is built
    from the version rows alone. A structured feed that failed stops the
    stage, because "no row" and "not in KEV" would then be guesses.
    allow_missing_feeds turns that into a warning. The report lists what the
    feeds and pages did not give, for the reviewer.
    """
    layout = WorkDir(Path(work)).cve(cve_id)
    evidence = load_evidence(work, cve_id)
    binary = find_provaset(provaset_bin)
    require_feeds(evidence, allow_missing_feeds)
    if not layout.rows.is_file():
        raise PipelineError(f"{layout.rows} does not exist; run provaforge rows first")
    rows_doc = read_json(layout.rows)
    if not rows_doc.get("rows"):
        raise PipelineError(f"{cve_id}: the structured feeds gave no applicability rows, nothing to assemble")

    extraction = None
    if not rows_only:
        status = read_json(layout.extract_status) if layout.extract_status.is_file() else None
        if status is None:
            raise PipelineError(f"{cve_id}: no extraction found; run provaforge extract, or assemble with --rows-only")
        if status.get("status") not in (STATUS_AGREED, STATUS_ACCEPTED) or not layout.extraction.is_file():
            reasons = "; ".join(status.get("reasons", [])[:3])
            raise PipelineError(
                f"{cve_id}: extraction status is {status.get('status')!r} ({reasons}). Assembly is blocked until a "
                "person resolves it with provaforge extract --accept, or use --rows-only for a T2 detection."
            )
        extraction = read_json(layout.extraction)
        run_file = layout.run_file(str(extraction.get("accepted_run", "")))
        if not run_file.is_file():
            raise PipelineError(f"{cve_id}: {run_file} does not exist; run provaforge extract again")
        # The draft is taken from the recorded run and checked again, not
        # believed from the file that says it was accepted.
        clean = check_accepted(cve_id, read_json(run_file), evidence)
        if clean != extraction.get("output"):
            raise PipelineError(f"{cve_id}: {layout.extraction} does not hold the draft that was checked; run provaforge extract again")

    document, warnings = build_detection(evidence, rows_doc, extraction, scope)
    warnings = [f"feed failed, its data is missing: {f}" for f in evidence.failed_feeds()] + warnings
    warnings += evidence.gaps()
    if extraction:
        left_out = (read_json(layout.extract_status).get("evidence") or {}).get("left_out") or []
        warnings += [f"{url} did not fit into the prompt, the model did not read it" for url in left_out]
    data = pretty_json(document)
    rejected = layout.detection_dir / f"{cve_id}.rejected.json"
    for stale in (layout.detection, rejected, layout.assemble_report):
        if stale.exists():
            stale.unlink()

    report: dict[str, Any] = {
        "cve": cve_id,
        "status": "failed",
        "tier": document["validation"]["tier"],
        "rows": len(document["applicability"]["rows"]),
        "tests": len(document["tests"]),
        "bytes": len(data),
        "sha256": sha256_hex(data),
        "warnings": warnings,
        "skipped": rows_doc.get("skipped", []),
        "problems": [],
        "provaset": {"status": "not_run"},
    }

    problems = [f"schema: {m}" for m in schemas.schema_errors(schemas.DETECTION_REF, document)]
    if len(data) > config.MAX_DETECTION_BYTES:
        problems.append(f"the file is {len(data)} bytes, over the cap of {config.MAX_DETECTION_BYTES}")
    if not problems:
        problems = local_problems(document)

    def fail(messages: list[str]) -> None:
        report["problems"] = messages
        write_bytes_atomic(rejected, data)
        write_json(layout.assemble_report, report)
        raise PipelineError(f"{cve_id}: assembled detection rejected: " + "; ".join(messages[:5]))

    if problems:
        fail(problems)

    write_bytes_atomic(layout.detection, data)
    if binary is None:
        if require_provaset:
            layout.detection.unlink()
            fail([f"--require-provaset is set and no scanner binary is named ({config.ENV_PROVASET_BIN} is unset)"])
        loud_warning(
            f"{cve_id}: provaset lint and provaset test were SKIPPED because no scanner binary was found. "
            f"Set {config.ENV_PROVASET_BIN} to the provaset binary. The detection has only passed schema validation."
        )
        report["provaset"] = {"status": "skipped", "reason": f"{config.ENV_PROVASET_BIN} is unset"}
    else:
        report["provaset"] = run_provaset(binary, layout.detection)
        if report["provaset"]["status"] != "passed":
            layout.detection.unlink()
            failed = [c for c in ("lint", "test") if report["provaset"].get(c, {}).get("exit_code") != 0]
            tail = " | ".join(report["provaset"][c]["output"].strip()[-300:] for c in failed)
            fail([f"provaset {' and '.join(failed)} failed: {tail}"])

    report["status"] = "ok"
    write_json(layout.assemble_report, report)
    return report
