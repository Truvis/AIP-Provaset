"""Feed parsers, run on the trimmed real fixtures and on small synthetic cases."""

from __future__ import annotations

import copy

from conftest import CVES, fixture_json

from vforge import config
from vforge.feeds import alpine, debian, deltalog, kev, osv, redhat
from vforge.feeds import cve as cve_feed


def _cve(cve_id):
    return fixture_json(config.CVE_RECORD_URL.format(id=cve_id))


def _key(rows):
    return [(r["distro"], r["release"], r["package"], r["fixed"], r["status"]) for r in rows]


# --- CVE records ---------------------------------------------------------------


def test_cve_record_fields_of_a_real_record():
    record = cve_feed.parse_cve_record(_cve("CVE-2024-6387"))
    assert record.id == "CVE-2024-6387"
    assert record.state == "PUBLISHED"
    assert record.assigner == "redhat"
    assert record.title.startswith("Openssh: regresshion")
    assert record.description.startswith("A security regression (CVE-2006-5051)")
    assert record.cvss == {
        "version": "3.1", "score": 8.1, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "high", "source": "cna",
    }
    assert "https://www.openssh.com/txt/release-9.8" in record.references
    assert len(record.references) == len(set(record.references))
    text = cve_feed.record_text(record)
    assert "Workarounds:" in text and "LoginGraceTime 0" in text


def test_cve_record_without_metrics_or_title():
    record = cve_feed.parse_cve_record(_cve("CVE-2021-23017"))
    assert record.title == ""
    assert record.cvss is None
    assert "nginx web server, nginx plus" in cve_feed.affected_terms(record)


def test_references_on_excluded_hosts_are_dropped():
    document = copy.deepcopy(_cve("CVE-2021-23017"))
    document["containers"]["cna"]["references"] += [
        {"url": "https://www.tenable.com/plugins/nessus/1"},
        {"url": "https://blog.qualys.com/some-post"},
        {"url": "ftp://example.org/file"},
        {"url": "https://nginx.org/en/security_advisories.html"},
    ]
    record = cve_feed.parse_cve_record(document)
    assert record.dropped_references == 2
    assert not any("tenable" in u or "qualys" in u or u.startswith("ftp") for u in record.references)
    assert "https://nginx.org/en/security_advisories.html" in record.references


def test_product_rows_need_an_exclusive_upper_bound():
    record = cve_feed.parse_cve_record(_cve("CVE-2024-6387"))
    rows, skipped = cve_feed.product_rows(record, {"openssh": ["openssh"]}, "https://example.org/r")
    assert rows == []
    assert any("lessThanOrEqual" in s["reason"] for s in skipped)

    document = {
        "cveMetadata": {"cveId": "CVE-2099-0001", "state": "PUBLISHED"},
        "containers": {"cna": {"affected": [
            {"product": "nginx", "versions": [{"version": "0.6.18", "lessThan": "1.20.1", "status": "affected"}]},
            {"product": "Other", "versions": [{"version": "1", "lessThan": "2", "status": "affected"}]},
        ]}},
    }
    rows, skipped = cve_feed.product_rows(cve_feed.parse_cve_record(document), {"nginx": ["nginx"]}, "https://example.org/r")
    assert [(r["ecosystem"], r["package"], r["introduced"], r["fixed"], r["status"]) for r in rows] == [
        ("product", "nginx", "0.6.18", "1.20.1", "fixed")
    ]
    assert rows[0]["distro"] is None and rows[0]["release"] is None and rows[0]["package_kind"] is None
    assert skipped == []


def test_product_rows_refuse_free_text_and_multiple_ranges():
    record = cve_feed.parse_cve_record(_cve("CVE-2021-23017"))
    rows, skipped = cve_feed.product_rows(record, {"nginx": ["nginx web server, nginx plus"]}, "https://example.org/r")
    assert rows == [] and len(skipped) == 1

    document = {
        "cveMetadata": {"cveId": "CVE-2099-0002", "state": "PUBLISHED"},
        "containers": {"cna": {"affected": [{"product": "nginx", "versions": [
            {"version": "1.20.0", "lessThan": "1.20.2", "status": "affected"},
            {"version": "1.21.0", "lessThan": "1.21.4", "status": "affected"},
        ]}]}},
    }
    rows, skipped = cve_feed.product_rows(cve_feed.parse_cve_record(document), {"nginx": ["nginx"]}, "https://example.org/r")
    assert rows == []
    assert "2 version ranges" in skipped[0]["reason"]


# --- Debian ----------------------------------------------------------------------


def test_debian_rows_from_the_trimmed_tracker():
    tracker = fixture_json(config.DEBIAN_TRACKER_DATA_URL)
    assert sorted(tracker) == ["cups-filters", "nginx", "openssh"]
    entries = debian.extract_cve(tracker, "CVE-2024-6387")
    assert list(entries) == ["openssh"]
    rows, skipped = debian.rows_from("CVE-2024-6387", entries)
    assert _key(rows) == [
        ("debian", "12", "openssh", "1:9.2p1-2+deb12u3", "fixed"),
        ("debian", "13", "openssh", "1:9.7p1-7", "fixed"),
        ("debian", "14", "openssh", "1:9.7p1-7", "fixed"),
    ]
    assert skipped == []
    assert all(r["package_kind"] == "source" and r["ecosystem"] == "deb" for r in rows)
    assert rows[0]["source"] == {
        "name": "debian-security-tracker",
        "url": "https://security-tracker.debian.org/tracker/CVE-2024-6387",
        "licence": "unstated",
    }
    assert debian.extract_cve(tracker, "CVE-2000-0001") == {}


def test_debian_statuses():
    entries = {"pkg": {"releases": {
        "bookworm": {"status": "open"},
        "trixie": {"status": "resolved", "fixed_version": "0"},
        "forky": {"status": "undetermined"},
        "sid": {"status": "resolved", "fixed_version": "9"},
        "zebra": {"status": "resolved", "fixed_version": "1.0-1"},
        "bullseye": {"status": "resolved", "fixed_version": "bad version!"},
    }}}
    rows, skipped = debian.rows_from("CVE-2099-0001", entries)
    assert _key(rows) == [("debian", "12", "pkg", None, "unfixed"), ("debian", "13", "pkg", None, "not_affected")]
    reasons = {s["item"]: s["reason"] for s in skipped}
    assert set(reasons) == {"pkg/forky", "pkg/zebra", "pkg/bullseye"}
    assert "undetermined" in reasons["pkg/forky"]


def test_debian_trim_keeps_only_the_named_cves():
    tracker = {"a": {"CVE-1": {"x": 1}, "CVE-2": {"x": 2}}, "b": {"CVE-3": {}}}
    assert debian.trim(tracker, ["CVE-2"]) == {"a": {"CVE-2": {"x": 2}}}


# --- Red Hat ---------------------------------------------------------------------


def test_redhat_parse_package():
    assert redhat.parse_package("openssh-0:8.7p1-38.el9_4.1") == ("openssh", "0:8.7p1-38.el9_4.1")
    assert redhat.parse_package("cups-filters-0:1.20.0-35.el8_10") == ("cups-filters", "0:1.20.0-35.el8_10")
    assert redhat.parse_package("nginx:1.20-8050020211221125012.c5368500") is None
    assert redhat.parse_package("openshift/ose-rhel-coreos-9:413.92.202407091321-0") is None


def test_redhat_rows_for_openssh():
    url = config.REDHAT_CVE_URL.format(id="CVE-2024-6387")
    rows, skipped = redhat.rows_from("CVE-2024-6387", fixture_json(url), url)
    by_release = {r["release"]: (r["fixed"], r["status"]) for r in rows}
    assert by_release == {
        "9": ("0:8.7p1-38.el9_4.1", "fixed"),
        "9.0": ("0:8.7p1-12.el9_0.1", "fixed"),
        "9.2": ("0:8.7p1-30.el9_2.4", "fixed"),
        "6": (None, "not_affected"),
        "7": (None, "not_affected"),
        "8": (None, "not_affected"),
        "10": (None, "not_affected"),
    }
    assert all(r["distro"] == "rhel" and r["package"] == "openssh" and r["package_kind"] == "source" for r in rows)
    assert all(r["source"]["name"] == "redhat-security-data" and "CC-BY-4.0" in r["source"]["licence"] for r in rows)
    assert skipped == []


def test_redhat_module_streams_are_skipped_not_guessed():
    url = config.REDHAT_CVE_URL.format(id="CVE-2021-23017")
    rows, skipped = redhat.rows_from("CVE-2021-23017", fixture_json(url), url)
    assert _key(rows) == [("rhel", "9", "nginx", None, "not_affected")]
    assert len(skipped) == 6
    assert all("module stream" in s["reason"] for s in skipped)


def test_redhat_conflicting_fixed_versions_give_no_row():
    document = {"affected_release": [
        {"product_name": "Red Hat Enterprise Linux 9", "package": "foo-0:1.0-1.el9"},
        {"product_name": "Red Hat Enterprise Linux 9", "package": "foo-0:1.0-2.el9"},
        {"product_name": "Red Hat Enterprise Linux 8", "package": "foo-0:0.9-5.el8"},
        {"product_name": "Red Hat Enterprise Linux 8", "package": "foo-0:0.9-5.el8"},
        {"product_name": "Red Hat Enterprise Linux 7 Extended Lifecycle Support", "package": "foo-0:0.5-1.el7"},
        {"product_name": "Red Hat OpenShift Container Platform 4", "package": "foo-0:9-9.el9"},
    ], "package_state": [
        {"product_name": "Red Hat Enterprise Linux 9", "fix_state": "Affected", "package_name": "foo"},
        {"product_name": "Red Hat Enterprise Linux 6", "fix_state": "Out of support scope", "package_name": "foo"},
        {"product_name": "Red Hat Enterprise Linux 10", "fix_state": "Under investigation", "package_name": "foo"},
    ]}
    rows, skipped = redhat.rows_from("CVE-2099-0001", document, "https://example.org/rh")
    assert sorted(_key(rows)) == sorted([
        ("rhel", "8", "foo", "0:0.9-5.el8", "fixed"),
        ("rhel", "7", "foo", "0:0.5-1.el7", "fixed"),
        ("rhel", "6", "foo", None, "unfixed"),
    ])
    reasons = " | ".join(s["reason"] for s in skipped)
    assert "conflicting fixed versions" in reasons and "Under investigation" in reasons


def test_redhat_text_and_references():
    document = fixture_json(config.REDHAT_CVE_URL.format(id="CVE-2024-6387"))
    text = redhat.text_for_model(document)
    assert text.startswith("Statement: Red Hat rates the severity")
    assert "Mitigation: The below process can protect" in text
    assert text.count("Details: ") == 1  # the API repeats the same paragraph twice
    assert "https://www.openssh.com/txt/release-9.8" in redhat.references(document)
    assert redhat.cvss(document)["score"] == 8.1


# --- Alpine ----------------------------------------------------------------------


def test_alpine_fixes_from_the_trimmed_secdb():
    url = config.ALPINE_SECDB_URL.format(release="3.20", repo="main")
    document = fixture_json(url)
    assert alpine.release_of(document) == "3.20"
    assert alpine.find_fixes(document, "CVE-2024-6387") == [{"package": "openssh", "fixed": "9.7_p1-r4"}]
    rows, skipped = alpine.rows_from("CVE-2021-23017", [{"url": url, "document": document}])
    assert _key(rows) == [("alpine", "3.20", "nginx", "1.20.1-r0", "fixed")]
    assert rows[0]["ecosystem"] == "apk" and rows[0]["source"]["url"] == url
    assert skipped == []
    community = fixture_json(config.ALPINE_SECDB_URL.format(release="3.20", repo="community"))
    assert alpine.find_fixes(community, "CVE-2024-6387") == []


def test_alpine_zero_means_not_affected_and_ids_can_share_a_string():
    document = {"distroversion": "v3.19", "packages": [
        {"pkg": {"name": "a", "secfixes": {"0": ["CVE-2099-0001"], "1.2-r0": ["CVE-2099-0002 XSA-1"]}}},
        {"pkg": {"name": "b", "secfixes": {"2.0-r1": ["XSA-9 CVE-2099-0001"]}}},
    ]}
    rows, _ = alpine.rows_from("CVE-2099-0001", [{"url": "https://secdb.alpinelinux.org/v3.19/main.json", "document": document}])
    assert _key(rows) == [("alpine", "3.19", "a", None, "not_affected"), ("alpine", "3.19", "b", "2.0-r1", "fixed")]
    trimmed = alpine.trim(document, ["CVE-2099-0002"])
    assert trimmed["packages"] == [{"pkg": {"name": "a", "secfixes": {"1.2-r0": ["CVE-2099-0002 XSA-1"]}}}]


# --- OSV for Ubuntu ----------------------------------------------------------------


def test_osv_ecosystem_names():
    assert osv.parse_ecosystem("Ubuntu:22.04:LTS") == ("22.04", "standard")
    assert osv.parse_ecosystem("Ubuntu:24.10") == ("24.10", "standard")
    assert osv.parse_ecosystem("Ubuntu:Pro:16.04:LTS") == ("16.04", "pro")
    assert osv.parse_ecosystem("Ubuntu:Pro:FIPS:20.04:LTS") is None
    assert osv.parse_ecosystem("Debian:12") is None


def test_osv_rows_for_openssh():
    url = config.OSV_UBUNTU_URL.format(id="CVE-2024-6387")
    rows, skipped, binaries = osv.rows_from("CVE-2024-6387", fixture_json(url), url)
    assert _key(rows) == [
        ("ubuntu", "22.04", "openssh", "1:8.9p1-3ubuntu0.10", "fixed"),
        ("ubuntu", "24.04", "openssh", "1:9.6p1-3ubuntu13.3", "fixed"),
    ]
    assert rows[0]["source"]["name"] == "osv-ubuntu" and "CC-BY-SA-4.0" in rows[0]["source"]["licence"]
    assert "openssh-server" in binaries["openssh"]
    assert skipped == []


def test_osv_uses_pro_entries_only_where_the_standard_archive_has_none():
    url = config.OSV_UBUNTU_URL.format(id="CVE-2024-47176")
    rows, _, binaries = osv.rows_from("CVE-2024-47176", fixture_json(url), url)
    assert _key(rows) == [
        ("ubuntu", "16.04", "cups-filters", "1.8.3-2ubuntu3.5+esm2", "fixed"),
        ("ubuntu", "18.04", "cups-filters", "1.20.2-0ubuntu3.3+esm1", "fixed"),
        ("ubuntu", "20.04", "cups-filters", "1.27.4-1ubuntu0.4", "fixed"),
        ("ubuntu", "22.04", "cups-filters", "1.28.15-0ubuntu1.4", "fixed"),
        ("ubuntu", "24.04", "cups-browsed", "2.0.0-0ubuntu10.2", "fixed"),
    ]
    assert "cups-browsed" in binaries["cups-filters"]


def test_osv_ranges_that_cannot_be_rows():
    def affected(ecosystem, events, name="pkg"):
        return {"package": {"ecosystem": ecosystem, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}

    document = {"affected": [
        affected("Ubuntu:22.04:LTS", [{"introduced": "0"}]),
        affected("Ubuntu:24.04:LTS", [{"introduced": "0"}, {"last_affected": "1.0-1"}]),
        affected("Ubuntu:20.04:LTS", [{"introduced": "1.0-1"}, {"fixed": "1.0-3"}]),
        affected("Ubuntu:Pro:FIPS:20.04:LTS", [{"introduced": "0"}, {"fixed": "9"}]),
    ]}
    rows, skipped, _ = osv.rows_from("CVE-2099-0001", document, "https://example.org/osv")
    assert [(r["release"], r["introduced"], r["fixed"], r["status"]) for r in rows] == [
        ("20.04", "1.0-1", "1.0-3", "fixed"),
        ("22.04", None, None, "unfixed"),
    ]
    reasons = " | ".join(s["reason"] for s in skipped)
    assert "last_affected" in reasons and "not a standard or Pro release stream" in reasons


# --- KEV and delta log --------------------------------------------------------------


def test_kev_catalogue():
    document = fixture_json(config.KEV_URL)
    entries = kev.entries(document)
    assert len(entries) == 3 and document["count"] == 3
    assert all(kev.find(document, cve_id) is None for cve_id in CVES)
    first = entries[0]
    assert kev.find(document, first["cveID"]) == first
    assert kev.terms(first) == [first["vendorProject"].lower(), first["product"].lower()]


def test_delta_log_changes():
    document = fixture_json(config.DELTA_LOG_URL)
    assert len(document) == 2
    changes = deltalog.changes(document)
    assert changes and all(c["id"].startswith("CVE-") and c["change"] in ("new", "updated") for c in changes)
    assert len({c["id"] for c in changes}) == len(changes)
    newest = document[0]["fetchTime"]
    assert deltalog.changes(document, since=newest) == []
    older = [c for c in deltalog.changes(document, since=document[1]["fetchTime"])]
    assert all(c["fetch_time"] == newest for c in older)
    assert deltalog.changes({"not": "a list"}) == []
