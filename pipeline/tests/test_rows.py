"""Row generation for the three fixture CVEs, from the captured feeds only."""

from __future__ import annotations

import json

import pytest
from conftest import CVES, run_stages

from provaforge import schemas
from provaforge.rows import ROW_REF, assign_ids, build_rows, rows
from provaforge.scope import load_scope, parse_scope

EXPECTED = {
    "CVE-2024-6387": [
        ("debian-12", "deb", "debian", "12", "openssh", "1:9.2p1-2+deb12u3", "fixed", "debian-security-tracker"),
        ("debian-13", "deb", "debian", "13", "openssh", "1:9.7p1-7", "fixed", "debian-security-tracker"),
        ("debian-14", "deb", "debian", "14", "openssh", "1:9.7p1-7", "fixed", "debian-security-tracker"),
        ("ubuntu-22.04", "deb", "ubuntu", "22.04", "openssh", "1:8.9p1-3ubuntu0.10", "fixed", "osv-ubuntu"),
        ("ubuntu-24.04", "deb", "ubuntu", "24.04", "openssh", "1:9.6p1-3ubuntu13.3", "fixed", "osv-ubuntu"),
        ("rhel-6", "rpm", "rhel", "6", "openssh", None, "not_affected", "redhat-security-data"),
        ("rhel-7", "rpm", "rhel", "7", "openssh", None, "not_affected", "redhat-security-data"),
        ("rhel-8", "rpm", "rhel", "8", "openssh", None, "not_affected", "redhat-security-data"),
        ("rhel-9.0", "rpm", "rhel", "9.0", "openssh", "0:8.7p1-12.el9_0.1", "fixed", "redhat-security-data"),
        ("rhel-9.2", "rpm", "rhel", "9.2", "openssh", "0:8.7p1-30.el9_2.4", "fixed", "redhat-security-data"),
        ("rhel-9", "rpm", "rhel", "9", "openssh", "0:8.7p1-38.el9_4.1", "fixed", "redhat-security-data"),
        ("rhel-10", "rpm", "rhel", "10", "openssh", None, "not_affected", "redhat-security-data"),
        ("alpine-3.20", "apk", "alpine", "3.20", "openssh", "9.7_p1-r4", "fixed", "alpine-secdb"),
        ("alpine-3.21", "apk", "alpine", "3.21", "openssh", "9.8_p1-r0", "fixed", "alpine-secdb"),
        ("alpine-3.22", "apk", "alpine", "3.22", "openssh", "9.8_p1-r0", "fixed", "alpine-secdb"),
    ],
    "CVE-2024-47176": [
        ("debian-12", "deb", "debian", "12", "cups-filters", "1.28.17-3+deb12u1", "fixed", "debian-security-tracker"),
        ("debian-13", "deb", "debian", "13", "cups-filters", "1.28.17-5", "fixed", "debian-security-tracker"),
        ("debian-14", "deb", "debian", "14", "cups-filters", "1.28.17-5", "fixed", "debian-security-tracker"),
        ("ubuntu-16.04", "deb", "ubuntu", "16.04", "cups-filters", "1.8.3-2ubuntu3.5+esm2", "fixed", "osv-ubuntu"),
        ("ubuntu-18.04", "deb", "ubuntu", "18.04", "cups-filters", "1.20.2-0ubuntu3.3+esm1", "fixed", "osv-ubuntu"),
        ("ubuntu-20.04", "deb", "ubuntu", "20.04", "cups-filters", "1.27.4-1ubuntu0.4", "fixed", "osv-ubuntu"),
        ("ubuntu-22.04", "deb", "ubuntu", "22.04", "cups-filters", "1.28.15-0ubuntu1.4", "fixed", "osv-ubuntu"),
        ("ubuntu-24.04", "deb", "ubuntu", "24.04", "cups-browsed", "2.0.0-0ubuntu10.2", "fixed", "osv-ubuntu"),
        ("rhel-7.7", "rpm", "rhel", "7.7", "cups-filters", "0:1.0.35-26.el7_7.3", "fixed", "redhat-security-data"),
        ("rhel-7", "rpm", "rhel", "7", "cups-filters", "0:1.0.35-29.el7_9.3", "fixed", "redhat-security-data"),
        ("rhel-8.2", "rpm", "rhel", "8.2", "cups-filters", "0:1.20.0-19.el8_2.2", "fixed", "redhat-security-data"),
        ("rhel-8.4", "rpm", "rhel", "8.4", "cups-filters", "0:1.20.0-24.el8_4.2", "fixed", "redhat-security-data"),
        ("rhel-8.6", "rpm", "rhel", "8.6", "cups-filters", "0:1.20.0-27.el8_6.3", "fixed", "redhat-security-data"),
        ("rhel-8.8", "rpm", "rhel", "8.8", "cups-filters", "0:1.20.0-29.el8_8.3", "fixed", "redhat-security-data"),
        ("rhel-8", "rpm", "rhel", "8", "cups-filters", "0:1.20.0-35.el8_10", "fixed", "redhat-security-data"),
        ("rhel-9.0", "rpm", "rhel", "9.0", "cups-filters", "0:1.28.7-10.el9_0.2", "fixed", "redhat-security-data"),
        ("rhel-9.2", "rpm", "rhel", "9.2", "cups-filters", "0:1.28.7-11.el9_2.2", "fixed", "redhat-security-data"),
        ("rhel-9", "rpm", "rhel", "9", "cups-filters", "0:1.28.7-17.el9_4", "fixed", "redhat-security-data"),
        ("rhel-10", "rpm", "rhel", "10", "cups-browsed", None, "not_affected", "redhat-security-data"),
    ],
    "CVE-2021-23017": [
        ("debian-12", "deb", "debian", "12", "nginx", "1.18.0-6.1", "fixed", "debian-security-tracker"),
        ("debian-13", "deb", "debian", "13", "nginx", "1.18.0-6.1", "fixed", "debian-security-tracker"),
        ("debian-14", "deb", "debian", "14", "nginx", "1.18.0-6.1", "fixed", "debian-security-tracker"),
        ("ubuntu-14.04", "deb", "ubuntu", "14.04", "nginx", "1.4.6-1ubuntu3.9+esm2", "fixed", "osv-ubuntu"),
        ("ubuntu-16.04", "deb", "ubuntu", "16.04", "nginx", "1.10.3-0ubuntu0.16.04.5+esm1", "fixed", "osv-ubuntu"),
        ("ubuntu-18.04", "deb", "ubuntu", "18.04", "nginx", "1.14.0-0ubuntu1.9", "fixed", "osv-ubuntu"),
        ("ubuntu-20.04", "deb", "ubuntu", "20.04", "nginx", "1.18.0-0ubuntu1.2", "fixed", "osv-ubuntu"),
        ("rhel-9", "rpm", "rhel", "9", "nginx", None, "not_affected", "redhat-security-data"),
        ("alpine-3.20", "apk", "alpine", "3.20", "nginx", "1.20.1-r0", "fixed", "alpine-secdb"),
        ("alpine-3.21", "apk", "alpine", "3.21", "nginx", "1.20.1-r0", "fixed", "alpine-secdb"),
        ("alpine-3.22", "apk", "alpine", "3.22", "nginx", "1.20.1-r0", "fixed", "alpine-secdb"),
    ],
}


@pytest.mark.parametrize("cve_id", CVES)
def test_rows_for_fixture_cve(work, scope, cve_id):
    result = run_stages(work, scope, cve_id, upto="rows")["rows"]
    got = [
        (r["id"], r["ecosystem"], r["distro"], r["release"], r["package"], r["fixed"], r["status"], r["source"]["name"])
        for r in result["rows"]
    ]
    assert got == EXPECTED[cve_id]
    for row in result["rows"]:
        assert schemas.schema_errors(ROW_REF, row) == []
        assert row["package_kind"] == "source" and row["introduced"] is None
        assert row["source"]["url"].startswith("https://") and row["source"]["licence"]
    assert json.loads((work / cve_id / "rows.json").read_text()) == result


def test_rows_are_deterministic_and_use_no_model(work, scope, monkeypatch):
    import provaforge.model.anthropic_backend as backend_module

    def boom(*args, **kwargs):
        raise AssertionError("the rows stage must not construct a model client")

    monkeypatch.setattr(backend_module.anthropic, "Anthropic", boom)
    first = run_stages(work, scope, "CVE-2024-6387", upto="rows")["rows"]
    second = run_stages(work / "again", scope, "CVE-2024-6387", upto="rows")["rows"]
    assert first == second


def test_minor_release_rows_come_before_their_major_release(work, scope):
    ids = [r["id"] for r in run_stages(work, scope, "CVE-2024-47176", upto="rows")["rows"]["rows"]]
    assert ids.index("rhel-8.2") < ids.index("rhel-8") and ids.index("rhel-9.2") < ids.index("rhel-9")
    assert ids.index("rhel-7.7") < ids.index("rhel-7")


def test_skipped_feed_items_are_recorded_with_a_reason(work, scope):
    result = run_stages(work, scope, "CVE-2021-23017", upto="rows")["rows"]
    sources = {s["source"] for s in result["skipped"]}
    assert "redhat-security-data" in sources
    assert all(s["reason"] for s in result["skipped"])
    openssh = run_stages(work / "o", scope, "CVE-2024-6387", upto="rows")["rows"]
    assert any(s["source"] == "cve-record" and "lessThanOrEqual" in s["reason"] for s in openssh["skipped"])


def test_where_debian_still_speaks_the_tracker_of_the_older_releases_does_not():
    said = {"apache2": {"releases": {"bullseye": {"status": "resolved", "fixed_version": "2.4.51-1~deb11u1", "urgency": "not yet assigned"}, "buster": {"status": "open", "urgency": "not yet assigned"}}}}

    class Two:
        cve = "CVE-2021-40438"

        def items(self, kind, status="ok"):
            return [{"kind": kind, "url": "https://example.org/"}] if kind in ("debian_tracker", "debian_elts") else []

        def data(self, item):
            if item["kind"] == "debian_tracker":
                return {"apache2": {"releases": {"bullseye": {"status": "resolved", "fixed_version": "2.4.50-1~deb11u1", "urgency": "not yet assigned"}}}}
            return said

    got = build_rows(Two(), load_scope(None))["rows"]
    assert [(r["id"], r["fixed"], r["status"], r["source"]["name"]) for r in got] == [("debian-10", None, "unfixed", "debian-elts"), ("debian-11", "2.4.50-1~deb11u1", "fixed", "debian-security-tracker")]


def test_a_tracker_that_was_not_read_is_named():
    """Else three releases would have no row, and nobody would know why the lab has no machine."""
    class Failed:
        cve = "CVE-2021-40438"

        def items(self, kind, status="ok"):
            return [{"kind": kind, "url": "https://example.org/", "error": "it answers 503"}] if (kind, status) == ("debian_elts", "failed") else []

    got = build_rows(Failed(), load_scope(None))
    assert got["rows"] == [] and [(s["source"], "Debian 9, 10 and 11 have no rows: it answers 503" in s["reason"]) for s in got["skipped"]] == [("debian-elts", True)]


def test_row_ids_stay_unique_when_two_packages_share_a_release():
    rows = [
        {"ecosystem": "deb", "distro": "debian", "release": "12", "package": "cups-filters", "id": ""},
        {"ecosystem": "deb", "distro": "debian", "release": "12", "package": "cups-browsed", "id": ""},
        {"ecosystem": "deb", "distro": "debian", "release": "13", "package": "cups-filters", "id": ""},
        {"ecosystem": "product", "distro": None, "release": None, "package": "nginx", "id": ""},
    ]
    assign_ids(rows)
    assert [r["id"] for r in rows] == ["debian-12-cups-filters", "debian-12-cups-browsed", "debian-13", "nginx-upstream"]


# --- one CVE, many packages ---------------------------------------------------------------------


def write_bundle(work, cve_id, items):
    """An evidence directory as research writes it, with the given feed documents."""
    directory = work / cve_id / "evidence"
    directory.mkdir(parents=True)
    listed = []
    for number, (kind, url, data) in enumerate(items, 1):
        (directory / f"e{number:02d}.json").write_text(json.dumps(data))
        listed.append({"id": f"e{number:02d}", "kind": kind, "url": url, "final_url": url, "status": "ok", "fetched_at": "2026-12-25T00:00:00Z",
                       "sha256": "0" * 64, "bytes": 1, "content_type": "application/json", "data_file": f"e{number:02d}.json"})
    (directory / "bundle.json").write_text(json.dumps({"cve": cve_id, "created_at": "2026-12-25T00:00:00Z", "items": listed, "summary": {}}))


# Trimmed from the feeds for CVE-2023-44487 (HTTP/2 rapid reset), which name 47 source packages in Debian alone.
RAPID_RESET = [
    ("cve_record", "https://cveawg.mitre.org/api/cve/CVE-2023-44487",
     {"cveMetadata": {"cveId": "CVE-2023-44487", "state": "PUBLISHED"}, "containers": {"cna": {"affected": [{"product": "n/a"}]}}}),
    ("debian_tracker", "https://security-tracker.debian.org/tracker/data/json", {
        name: {"releases": {"bookworm": {"status": "resolved", "fixed_version": fixed, "urgency": "not yet assigned", "repositories": {"bookworm": fixed}}}}
        for name, fixed in {"nginx": "1.22.1-9+deb12u11", "haproxy": "1.8.13-1", "nghttp2": "1.52.0-1+deb12u1"}.items()}),
    ("redhat", "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-44487.json", {"affected_release": [
        {"product_name": "Red Hat Enterprise Linux 9", "package": "nghttp2-0:1.43.0-5.el9_2.1"},
        {"product_name": "Red Hat Enterprise Linux 9", "package": "nginx-1:1.20.1-14.el9_2.1"},
        {"product_name": "Red Hat Enterprise Linux 9", "package": "nginx:1.22-9020020231011100034.9"},
        {"product_name": "Red Hat Enterprise Linux 8", "package": "nodejs:18-8080020231011100034.8"},
    ]}),
]


def test_a_cve_in_many_packages_gives_rows_for_the_scope_only(work, scope):
    write_bundle(work, "CVE-2023-44487", RAPID_RESET)
    result = rows(work, "CVE-2023-44487", scope=scope)
    assert {r["package"] for r in result["rows"]} == {"nginx"}
    assert [(r["id"], r["fixed"]) for r in result["rows"]] == [("debian-12", "1.22.1-9+deb12u11"), ("rhel-9", "1:1.20.1-14.el9_2.1")]
    reasons = {s["item"]: s["reason"] for s in result["skipped"]}
    assert "not in scope: 1 rows left out" in reasons["haproxy"] and "not in scope" in reasons["nghttp2"]
    assert any("module stream" in s["reason"] and "nginx:1.22" in s["item"] for s in result["skipped"])


def test_an_id_given_by_hand_keeps_every_row(work):
    """Nothing in scope: the person asked for this CVE, so nothing is left out."""
    write_bundle(work, "CVE-2023-44487", RAPID_RESET)
    other = parse_scope({"packages": [{"name": "sudo", "match": ["sudo"]}]})
    result = rows(work, "CVE-2023-44487", scope=other)
    assert {r["package"] for r in result["rows"]} == {"nginx", "haproxy", "nghttp2"}


def test_the_scanner_decides_each_package_of_a_multi_package_detection(work, real_provaset):
    """Embedded tests of a detection with rows for three packages on one release, run by the scanner's engine."""
    from provaforge.assemble import assemble

    write_bundle(work, "CVE-2023-44487", RAPID_RESET)
    other = parse_scope({"packages": [{"name": "sudo", "match": ["sudo"]}]})
    rows(work, "CVE-2023-44487", scope=other)
    report = assemble(work, "CVE-2023-44487", scope=other, rows_only=True, allow_missing_feeds=True, provaset_bin=real_provaset, require_provaset=True)
    assert report["provaset"]["status"] == "passed", report["provaset"]


def test_a_module_build_has_no_row_and_is_named(work, scope):
    """RHEL 9 ships nginx 1.24 as a module next to the mainline package. Its build number says nothing about the mainline row."""
    write_bundle(work, "CVE-2024-7347", [
        ("cve_record", "https://cveawg.mitre.org/api/cve/CVE-2024-7347", {
            "cveMetadata": {"cveId": "CVE-2024-7347", "state": "PUBLISHED"}, "containers": {"cna": {"affected": [
                {"vendor": "F5", "product": "NGINX Open Source", "versions": [
                    {"version": "1.5.13", "lessThan": "1.27.1", "status": "affected", "changes": [{"at": "1.26.2", "status": "unaffected"}]}]}]}}}),
        ("redhat", "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-7347.json", {"affected_release": [
            {"product_name": "Red Hat Enterprise Linux 9", "package": "nginx-2:1.20.1-22.el9_6.2"},
            {"product_name": "Red Hat Enterprise Linux 9", "package": "nginx:1.24-9050020250115110853.9"},
            {"product_name": "Red Hat Enterprise Linux 9", "package": "nginx:1.26-9060020250115110853.9"},
        ]}),
    ])
    result = rows(work, "CVE-2024-7347", scope=load_scope(None))
    assert [(r["id"], r["introduced"], r["fixed"]) for r in result["rows"]] == [
        ("rhel-9", None, "2:1.20.1-22.el9_6.2"), ("nginx-upstream", "1.5.13", "1.26.2")]
    streams = [s["item"] for s in result["skipped"] if "module stream" in s["reason"]]
    assert len(streams) == 2 and any("1.24" in s for s in streams) and any("1.26" in s for s in streams)


def test_the_vex_document_gives_module_streams_and_minor_releases(work, scope):
    """With Red Hat's VEX document a single detection has a row per stream. The API names the streams without a version."""
    from conftest import FixtureFetcher
    from feedsite import FEEDS

    from provaforge import config

    url = config.REDHAT_VEX_URL.format(year="2021", name="cve-2021-23017")
    fetcher = FixtureFetcher(extra={url: {"body": (FEEDS / "redhat" / "cve-2021-23017.json").read_bytes()}})
    result = run_stages(work, scope, "CVE-2021-23017", upto="rows", fetcher=fetcher)["rows"]
    redhat = [(r["id"], r["release"], r.get("module"), r["status"], r["fixed"]) for r in result["rows"] if r["distro"] == "rhel"]
    assert redhat == [
        ("rhel-8.1-1.16", "8.1", "nginx:1.16", "fixed", "1:1.16.1-1.module+el8.1.0+11153+6c3a40a9.1"),
        ("rhel-8.2-1.16", "8.2", "nginx:1.16", "fixed", "1:1.16.1-1.module+el8.2.0+11154+636e4c3b.1"),
        ("rhel-8-nginx-1.14", "8", "nginx:1.14", "unfixed", None),
        ("rhel-8-nginx-1.16", "8", "nginx:1.16", "fixed", "1:1.16.1-2.module+el8.4.0+11155+68135136.1"),
        ("rhel-8-nginx-1.18", "8", "nginx:1.18", "fixed", "1:1.18.0-3.module+el8.4.0+11152+f736ed63.1"),
        ("rhel-8-nginx-1.20", "8", "nginx:1.20", "fixed", "1:1.20.1-1.module+el8.5.0+13723+ab304644"),
        ("rhel-9", "9", None, "not_affected", None),
    ]
    assert all(schemas.schema_errors(ROW_REF, row) == [] for row in result["rows"])
    assert not any("module stream" in s["reason"] for s in result["skipped"])


@pytest.mark.parametrize("body", [b"[]", b'{"document": {"tracking": {"id": "CVE-2020-0001"}}}', b"not json"])
def test_an_unusable_vex_document_leaves_the_rows_of_the_api(work, scope, body):
    from conftest import FixtureFetcher

    from provaforge import config

    url = config.REDHAT_VEX_URL.format(year="2024", name="cve-2024-6387")
    result = run_stages(work, scope, "CVE-2024-6387", upto="rows", fetcher=FixtureFetcher(extra={url: {"body": body}}))["rows"]
    assert [r["id"] for r in result["rows"]] == [r[0] for r in EXPECTED["CVE-2024-6387"]]
    assert any("have no module streams" in s["reason"] for s in result["skipped"])


def test_the_scanner_takes_a_detection_with_module_rows(work, scope, real_provaset):
    from conftest import FixtureFetcher
    from feedsite import FEEDS

    from provaforge import config
    from provaforge.assemble import assemble

    url = config.REDHAT_VEX_URL.format(year="2021", name="cve-2021-23017")
    run_stages(work, scope, "CVE-2021-23017", upto="rows", fetcher=FixtureFetcher(extra={url: {"body": (FEEDS / "redhat" / "cve-2021-23017.json").read_bytes()}}))
    report = assemble(work, "CVE-2021-23017", scope=scope, rows_only=True, provaset_bin=real_provaset, require_provaset=True)
    assert report["provaset"]["status"] == "passed", report["provaset"]
