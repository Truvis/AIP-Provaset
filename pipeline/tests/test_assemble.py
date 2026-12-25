"""The assemble stage: detection JSON, schema validation, embedded tests and the vscan hand-off."""

from __future__ import annotations

import json

import pytest
from conftest import CVES, REPO_ROOT, fake_vscan, run_stages
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from vforge.assemble import (
    assemble,
    build_detection,
    build_severity,
    build_tests,
    build_title,
    local_problems,
    severity_label,
    version_below,
)
from vforge.prompt import PROMPT_VERSION
from vforge.research import load_evidence
from vforge.scope import Scope
from vforge.util import PipelineError, read_json, sha256_hex

SPEC_KEY_ORDER = [
    "schema_version", "id", "aliases", "title", "summary", "severity", "kev", "references", "applicability",
    "requires", "exposure", "mitigations", "probes", "validation", "provenance", "tests",
]


def independent_schema_errors(document):
    """Validate with a registry built here, so the test does not lean on the code under test."""
    schemas = [json.loads(p.read_text()) for p in (REPO_ROOT / "schema").glob("*.schema.json")]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
    validator = Draft202012Validator({"$ref": "https://vscan.example/schema/detection.schema.json"}, registry=registry)
    return [e.message for e in validator.iter_errors(document)]


@pytest.mark.parametrize("cve_id", CVES)
def test_assembled_detection_is_schema_valid(work, scope, cve_id, capsys):
    report = run_stages(work, scope, cve_id, upto="assemble")["assemble"]
    path = work / cve_id / "detection" / f"{cve_id}.json"
    raw = path.read_bytes()
    document = json.loads(raw)
    assert independent_schema_errors(document) == []
    assert list(document) == SPEC_KEY_ORDER
    assert document["id"] == cve_id and path.name == f"{cve_id}.json"
    assert report["status"] == "ok" and report["sha256"] == sha256_hex(raw) and report["bytes"] == len(raw) < 256 * 1024
    assert report["tier"] == document["validation"]["tier"] == "T3"
    assert document["validation"] == {"tier": "T3", "may_lower": False, "fixtures": [], "approved_by": []}
    assert document["probes"] == [] and document["kev"] is False
    assert document["exposure"]["evidence"] and document["exposure"]["origin"] in ("quoted", "model")
    assert local_problems(document) == []
    # No scanner binary in this environment: the skip is loud and it is on the record.
    assert report["vscan"]["status"] == "skipped"
    assert "SKIPPED" in capsys.readouterr().err
    assert read_json(work / cve_id / "detection" / "assemble.json") == report


def test_provenance_names_model_prompt_and_source_hashes(work, scope):
    run_stages(work, scope, "CVE-2024-6387", upto="assemble")
    document = read_json(work / "CVE-2024-6387" / "detection" / "CVE-2024-6387.json")
    provenance = document["provenance"]
    assert provenance["authored_by"] == "pipeline" and provenance["reviewed_by"] == []
    assert provenance["pipeline_version"] == f"vforge/0.1.0 prompt/{PROMPT_VERSION}"
    assert "authored-fixture" in provenance["model"]
    bundle = {i["url"]: i for i in read_json(work / "CVE-2024-6387" / "evidence" / "bundle.json")["items"] if "sha256" in i}
    assert len(provenance["sources"]) >= 8
    for source in provenance["sources"]:
        assert source["sha256"] == bundle[source["url"]]["sha256"]
        assert source["fetched_at"] == bundle[source["url"]]["fetched_at"]
    quoted = {e["url"] for e in document["exposure"]["evidence"]} | {e["url"] for m in document["mitigations"] for e in m["evidence"]}
    assert quoted <= {s["url"] for s in provenance["sources"]}


def test_openssh_detection_content(work, scope):
    run_stages(work, scope, "CVE-2024-6387", upto="assemble")
    document = read_json(work / "CVE-2024-6387" / "detection" / "CVE-2024-6387.json")
    assert document["severity"] == {"label": "high", "cvss_v3": 8.1, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}
    assert document["title"].startswith("Openssh: regresshion")
    assert len(document["applicability"]["rows"]) == 15
    assert document["mitigations"][0]["id"] == "m1" and document["mitigations"][0]["expr"] == 'sshd["logingracetime"] == "0"'
    kinds = [r["kind"] for r in document["references"]]
    assert kinds[0] == "cve" and "tracker" in kinds and "advisory" in kinds
    hosts = {r["url"].split("/")[2] for r in document["references"]}
    assert not any(h.endswith(("qualys.com", "tenable.com", "exploit-db.com", "openwall.com")) for h in hosts)
    verdicts = [t["expect"]["verdict"] for t in document["tests"]]
    for wanted in ("exposed", "not_affected", "affected_not_exposed", "affected_exposure_unknown"):
        assert wanted in verdicts
    first = document["tests"][0]
    assert first["name"] == "debian-12: affected version 1:9.2p1-2+deb12u3~0"
    assert first["facts"]["os"] == {"id": "debian", "version_id": "12"}
    assert first["facts"]["pkg"] == {"openssh-server": {"version": "1:9.2p1-2+deb12u3~0", "source": "openssh", "manager": "dpkg"}}
    assert first["facts"]["sshd"] == {"logingracetime": "120"}
    fixed = document["tests"][1]
    assert fixed["expect"] == {"verdict": "not_affected"}
    assert fixed["facts"]["pkg"]["openssh-server"]["version"] == "1:9.2p1-2+deb12u3"
    names = [t["name"] for t in document["tests"]]
    assert "rhel-9.0: fixed version 0:8.7p1-12.el9_0.1" in names and "alpine-3.20: affected version 9.7_p1-r3" in names
    offline = next(t for t in document["tests"] if t["expect"]["verdict"] == "affected_exposure_unknown")
    assert "proc.sshd" in offline["unknown"] and "proc" not in offline["facts"]


def test_rows_only_gives_a_t2_detection_without_a_model(work, scope):
    run_stages(work, scope, "CVE-2024-47176", upto="rows")
    report = assemble(work, "CVE-2024-47176", scope=scope, rows_only=True)
    document = read_json(work / "CVE-2024-47176" / "detection" / "CVE-2024-47176.json")
    assert report["tier"] == document["validation"]["tier"] == "T2"
    assert document["exposure"] is None and document["mitigations"] == [] and document["requires"] == []
    assert document["provenance"]["model"] is None and document["provenance"]["pipeline_version"] == "vforge/0.1.0"
    assert independent_schema_errors(document) == []
    assert sorted({t["expect"]["verdict"] for t in document["tests"]}) == ["exposed", "not_affected"]
    assert all(set(t["facts"]) == {"os", "pkg"} for t in document["tests"])


def test_extraction_is_required_unless_rows_only(work, scope):
    run_stages(work, scope, "CVE-2021-23017", upto="rows")
    with pytest.raises(PipelineError, match="no extraction found"):
        assemble(work, "CVE-2021-23017", scope=scope)


def test_no_rows_means_nothing_to_assemble(work, scope):
    run_stages(work, scope, "CVE-2021-23017", upto="rows")
    rows_file = work / "CVE-2021-23017" / "rows.json"
    rows_file.write_text(json.dumps({"cve": "CVE-2021-23017", "rows": [], "skipped": [], "hints": {}}))
    with pytest.raises(PipelineError, match="no applicability rows"):
        assemble(work, "CVE-2021-23017", scope=scope, rows_only=True)


# --- vscan hand-off ------------------------------------------------------------------


def test_require_vscan_fails_when_the_binary_is_absent(work, scope):
    run_stages(work, scope, "CVE-2021-23017", upto="extract")
    with pytest.raises(PipelineError, match="--require-vscan"):
        assemble(work, "CVE-2021-23017", scope=scope, require_vscan=True)
    directory = work / "CVE-2021-23017" / "detection"
    assert not (directory / "CVE-2021-23017.json").exists()
    assert (directory / "CVE-2021-23017.rejected.json").exists()
    assert read_json(directory / "assemble.json")["status"] == "failed"
    with pytest.raises(PipelineError, match="--require-vscan"):
        assemble(work, "CVE-2021-23017", scope=scope, require_vscan=True, vscan_bin=str(work / "missing-binary"))


def test_vscan_lint_and_test_are_run_through_vscan_bin(work, scope, tmp_path, monkeypatch, capsys):
    run_stages(work, scope, "CVE-2021-23017", upto="extract")
    binary = fake_vscan(tmp_path / "bin")
    monkeypatch.setenv("VSCAN_BIN", str(binary))
    report = assemble(work, "CVE-2021-23017", scope=scope, require_vscan=True)
    assert report["status"] == "ok" and report["vscan"]["status"] == "passed"
    assert report["vscan"]["lint"]["exit_code"] == 0 and report["vscan"]["test"]["exit_code"] == 0
    detection = work / "CVE-2021-23017" / "detection" / "CVE-2021-23017.json"
    assert (tmp_path / "bin" / "calls.log").read_text().splitlines() == [f"lint {detection}", f"test {detection}"]
    assert "SKIPPED" not in capsys.readouterr().err


@pytest.mark.parametrize("lint_exit, test_exit, failed", [(1, 0, "lint"), (0, 1, "test"), (3, 3, "lint and test")])
def test_a_detection_that_fails_vscan_is_rejected(work, scope, tmp_path, lint_exit, test_exit, failed):
    run_stages(work, scope, "CVE-2021-23017", upto="extract")
    binary = fake_vscan(tmp_path / "bin", lint_exit=lint_exit, test_exit=test_exit)
    with pytest.raises(PipelineError, match=f"vscan {failed} failed"):
        assemble(work, "CVE-2021-23017", scope=scope, vscan_bin=str(binary))
    directory = work / "CVE-2021-23017" / "detection"
    assert not (directory / "CVE-2021-23017.json").exists() and (directory / "CVE-2021-23017.rejected.json").exists()
    report = read_json(directory / "assemble.json")
    assert report["status"] == "failed" and report["vscan"]["status"] == "failed"


@pytest.mark.parametrize("cve_id", CVES)
def test_real_scanner_accepts_the_assembled_detection(work, scope, cve_id, real_vscan):
    run_stages(work, scope, cve_id, upto="extract")
    report = assemble(work, cve_id, scope=scope, vscan_bin=real_vscan, require_vscan=True)
    assert report["vscan"]["status"] == "passed", report["vscan"]


def test_real_scanner_rejects_a_broken_detection(work, scope, real_vscan):
    """The accepting test means something only when the same program can say no."""
    run_stages(work, scope, "CVE-2021-23017", upto="extract")
    path = work / "CVE-2021-23017" / "extract" / "extraction.json"
    extraction = read_json(path)
    extraction["output"]["exposure"]["expr"] = 'nginx_has("resolver"'
    path.write_text(json.dumps(extraction))
    with pytest.raises(PipelineError, match="vscan lint"):
        assemble(work, "CVE-2021-23017", scope=scope, vscan_bin=real_vscan)
    assert not (work / "CVE-2021-23017" / "detection" / "CVE-2021-23017.json").exists()


# --- pieces ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ecosystem, fixed, introduced, expected",
    [
        ("deb", "1:9.2p1-2+deb12u3", None, "1:9.2p1-2+deb12u3~0"),
        ("rpm", "0:8.7p1-38.el9_4.1", None, "0:8.7p1-38.el9_4.1~0"),
        ("apk", "9.7_p1-r4", None, "9.7_p1-r3"),
        ("apk", "1.20.1-r0", None, "1.20.0-r0"),
        ("apk", "9.8_p1-r0", None, "9.8_p0-r0"),
        ("apk", "2.0-r0", None, "0-r0"),
        ("product", "1.20.1", None, "1.20.0"),
        ("product", "1.21.0", None, "0"),
        ("product", "1.20.1", "0.6.18", "0.6.18"),
        ("deb", "2.0-1", "1.5-1", "1.5-1"),
    ],
)
def test_version_below(ecosystem, fixed, introduced, expected):
    assert version_below(ecosystem, fixed, introduced) == expected


def test_severity_and_title():
    assert [severity_label(s) for s in (None, 0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == [
        "unknown", "info", "low", "low", "medium", "medium", "high", "high", "critical", "critical"
    ]
    assert build_severity(None) == {"label": "unknown", "cvss_v3": None, "vector": None}
    assert build_severity({"version": "4.0", "score": 9.3, "vector": "CVSS:4.0/AV:N"}) == {
        "label": "critical", "cvss_v3": None, "vector": "CVSS:4.0/AV:N"
    }
    assert build_severity({"version": "3.1", "score": 5.3, "vector": "AV:N/AC:L"})["vector"] is None
    assert build_title("CVE-1", {"title": "  A   title ", "description": "x"}) == "A title"
    assert build_title("CVE-1", {"title": "", "description": "First sentence. Second sentence."}) == "First sentence."
    assert build_title("CVE-1", {"title": "", "description": ""}) == "CVE-1"
    assert len(build_title("CVE-1", {"title": "word " * 100})) <= 200


def _row(row_id, ecosystem, status, fixed=None, introduced=None, distro="debian", release="12", package="pkg"):
    product = ecosystem == "product"
    return {
        "id": row_id, "ecosystem": ecosystem, "distro": None if product else distro, "release": None if product else release,
        "package": package, "package_kind": None if product else "source", "introduced": introduced, "fixed": fixed,
        "status": status, "source": {"name": "test-feed", "url": "https://example.org/feed", "licence": "unstated"},
    }


def test_tests_for_rows_without_a_fix():
    rows = [_row("debian-12", "deb", "unfixed"), _row("debian-13", "deb", "not_affected", release="13")]
    tests, warnings = build_tests(rows, None, Scope(), {})
    assert [(t["name"], t["expect"]["verdict"]) for t in tests] == [
        ("debian-12: no fix released", "exposed"),
        ("debian-13: release not affected", "not_affected"),
    ]
    assert warnings == []
    tests, warnings = build_tests([_row("debian-12", "deb", "unfixed")], None, Scope(), {})
    assert [t["expect"]["verdict"] for t in tests] == ["exposed"]
    assert warnings == ["no row has a fixed version or is not affected, so no test can expect not_affected"]


def test_product_rows_add_a_product_request_and_product_facts(work, scope):
    run_stages(work, scope, "CVE-2021-23017", upto="extract")
    evidence = load_evidence(work, "CVE-2021-23017")
    extraction = read_json(work / "CVE-2021-23017" / "extract" / "extraction.json")
    rows_doc = {"rows": [_row("nginx-upstream", "product", "fixed", fixed="1.20.1", introduced="0.6.18", package="nginx")], "hints": {}}
    document, _ = build_detection(evidence, rows_doc, extraction, scope)
    assert {"fact": "product", "name": "nginx"} in document["requires"] and {"fact": "nginx"} in document["requires"]
    assert document["tests"][0]["facts"]["product"] == {"nginx": {"version": "0.6.18"}}
    assert document["tests"][1]["facts"]["product"] == {"nginx": {"version": "1.20.1"}}
    assert "pkg" not in document["tests"][0]["facts"]
    assert independent_schema_errors(document) == []


def test_local_problems_catch_duplicates_and_missing_tests(work, scope):
    run_stages(work, scope, "CVE-2021-23017", upto="assemble")
    document = read_json(work / "CVE-2021-23017" / "detection" / "CVE-2021-23017.json")
    document["applicability"]["rows"][1]["id"] = document["applicability"]["rows"][0]["id"]
    document["tests"] = [t for t in document["tests"] if t["expect"]["verdict"] != "affected_exposure_unknown"]
    problems = local_problems(document)
    assert "row id 'debian-12' is used more than once" in problems
    assert "no embedded test expects affected_exposure_unknown" in problems
