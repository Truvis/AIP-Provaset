"""Row generation for the three fixture CVEs, from the captured feeds only."""

from __future__ import annotations

import json

import pytest
from conftest import CVES, run_stages

from vforge import schemas
from vforge.rows import ROW_REF, assign_ids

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
    import vforge.model.anthropic_backend as backend_module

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


def test_row_ids_stay_unique_when_two_packages_share_a_release():
    rows = [
        {"ecosystem": "deb", "distro": "debian", "release": "12", "package": "cups-filters", "id": ""},
        {"ecosystem": "deb", "distro": "debian", "release": "12", "package": "cups-browsed", "id": ""},
        {"ecosystem": "deb", "distro": "debian", "release": "13", "package": "cups-filters", "id": ""},
        {"ecosystem": "product", "distro": None, "release": None, "package": "nginx", "id": ""},
    ]
    assign_ids(rows)
    assert [r["id"] for r in rows] == ["debian-12-cups-filters", "debian-12-cups-browsed", "debian-13", "nginx-upstream"]
