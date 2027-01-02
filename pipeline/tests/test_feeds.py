"""Feed parsers, run on the trimmed real fixtures and on small synthetic cases."""

from __future__ import annotations

import copy

import pytest
from conftest import CVES, fixture_json

from provaforge import config
from provaforge.feeds import alpine, debian, deltalog, kev, osv, redhat
from provaforge.feeds import cve as cve_feed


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


def _record(*affected):
    document = {"cveMetadata": {"cveId": "CVE-2099-0002", "state": "PUBLISHED"}, "containers": {"cna": {"affected": list(affected)}}}
    return cve_feed.parse_cve_record(document)


def _ranges(rows):
    return [(r["introduced"], r["fixed"]) for r in rows]


def test_product_rows_take_no_build_of_a_distribution():
    versions = [("1:10.0p1-5ubuntu5", "1:10.0p1-5ubuntu5.1"), ("0", "9.2p1-2+deb12u9"), ("9.0p1", "10.3p1")]
    document = {"cveMetadata": {"cveId": "CVE-2026-0001"}, "containers": {"cna": {"affected": [{"product": "openssh", "versions": [
        {"status": "affected", "version": start, "lessThan": end, "versionType": "dpkg"} for start, end in versions]}]}}}
    rows, skipped = cve_feed.product_rows(cve_feed.parse_cve_record(document), {"openssh": ["openssh"]}, "https://example.org/r")
    assert [(r["introduced"], r["fixed"]) for r in rows] == [("9.0p1", "10.3p1")]
    assert sum("build of a distribution" in s["reason"] for s in skipped) == 2


def test_product_rows_refuse_free_text():
    record = cve_feed.parse_cve_record(_cve("CVE-2021-23017"))
    rows, skipped = cve_feed.product_rows(record, {"nginx": ["nginx web server, nginx plus"]}, "https://example.org/r")
    assert rows == [] and len(skipped) == 1


def test_several_ranges_of_one_product_are_several_rows():
    record = _record({"product": "nginx", "versions": [
        {"version": "1.20.0", "lessThan": "1.20.2", "status": "affected"},
        {"version": "1.21.0", "lessThan": "1.21.4", "status": "affected"},
        {"version": "1.21.0", "lessThan": "1.21.4", "status": "affected"},
    ]})
    rows, skipped = cve_feed.product_rows(record, {"nginx": ["nginx"]}, "https://example.org/r")
    assert _ranges(rows) == [("1.20.0", "1.20.2"), ("1.21.0", "1.21.4")] and skipped == []


@pytest.mark.parametrize("version, expected, reason", [
    # The fix on the stable branch is inside the range that ends with the fix on mainline.
    ({"version": "1.5.13", "lessThan": "1.27.1", "changes": [{"at": "1.26.2", "status": "unaffected"}]}, [("1.5.13", "1.26.2")], ""),
    ({"version": "0", "lessThan": "1.27.1", "changes": [{"at": "1.26.2", "status": "unaffected"}, {"at": "1.27.0", "status": "affected"}]},
     [(None, "1.26.2"), ("1.27.0", "1.27.1")], ""),
    ({"version": "1.0", "lessThan": "*", "changes": [{"at": "1.2", "status": "unaffected"}]}, [("1.0", "1.2")], ""),
    ({"version": "1.0", "lessThan": "*", "changes": [{"at": "1.2", "status": "unaffected"}, {"at": "1.4", "status": "affected"}]}, [], "no exclusive upper bound"),
    ({"version": "1.0", "lessThan": "2.0", "changes": [{"at": "1.2", "status": "unknown"}]}, [], "no usable status"),
    ({"version": "1.0", "lessThan": "2.0", "changes": "1.2"}, [], "not a list"),
])
def test_changes_inside_a_range_are_followed(version, expected, reason):
    record = _record({"product": "nginx", "versions": [{"status": "affected", **version}]})
    rows, skipped = cve_feed.product_rows(record, {"nginx": ["nginx"]}, "https://example.org/r")
    assert _ranges(rows) == expected
    assert (skipped == []) if not reason else reason in skipped[0]["reason"]


def test_the_current_nginx_product_name_is_known_and_a_near_miss_is_listed():
    from provaforge.scope import load_scope

    record = _record(
        {"vendor": "F5", "product": "NGINX Open Source", "versions": [{"version": "1.25.3", "lessThan": "1.25.4", "status": "affected"}]},
        {"vendor": "F5", "product": "NGINX Plus", "versions": [{"version": "R30", "lessThan": "R31 P1", "status": "affected"}]},
    )
    rows, skipped = cve_feed.product_rows(record, load_scope(None).product_matches(), "https://example.org/r")
    assert [(r["package"], r["introduced"], r["fixed"]) for r in rows] == [("nginx", "1.25.3", "1.25.4")]
    assert [s["item"] for s in skipped] == ["NGINX Plus"] and "looks like nginx" in skipped[0]["reason"]


def test_a_malformed_reference_url_is_dropped():
    urls = ["https://[x/", "https://nginx.org:99999/en/security_advisories.html", "https://nginx.org/ok", "not a url", "https://"]
    assert cve_feed.clean_urls(urls) == (["https://nginx.org/ok"], 0)


# --- Debian ----------------------------------------------------------------------


def test_rows_of_the_releases_that_debian_has_dropped():
    """What the tracker of Extended LTS says on 2 January 2027. "Never had it" gives no row: 2.4.49-1~deb11u1 was made for Debian 11 and has CVE-2021-41773."""
    tracker = fixture_json(config.ELTS_TRACKER_DATA_URL)
    rows, skipped = debian.rows_of_older("CVE-2021-40438", debian.extract_cve(tracker, "CVE-2021-40438"))
    assert _key(rows) == [
        ("debian", "9", "apache2", "2.4.25-3+deb9u11", "fixed"), ("debian", "10", "apache2", "2.4.38-3+deb10u6", "fixed"), ("debian", "11", "apache2", "2.4.51-1~deb11u1", "fixed"),
    ]
    assert rows[0]["source"] == {"name": "debian-elts", "url": "https://deb.freexian.com/extended-lts/tracker/CVE-2021-40438", "licence": debian.OLDER_LICENCE} and not skipped
    rows, skipped = debian.rows_of_older("CVE-2021-41773", debian.extract_cve(tracker, "CVE-2021-41773"))
    assert rows == [] and [s["item"] for s in skipped] == ["apache2/stretch", "apache2/buster", "apache2/bullseye"]
    assert all("never had the flaw" in s["reason"] for s in skipped)
    # These releases have up to four lines of the kernel, so the version data speaks about them alone.
    rows, skipped = debian.rows_of_older("CVE-2026-31431", debian.extract_cve(tracker, "CVE-2026-31431"))
    assert rows == [] and len(skipped) == 3 and all("a kernel of an older release" in s["reason"] for s in skipped)
    # A package that nobody supports: nobody has looked, and that is no "open".
    ended = {"demo": {"releases": {"buster": {"status": "open", "urgency": "end-of-life"}, "bullseye": {"status": "open", "urgency": "not yet assigned"}}}}
    rows, skipped = debian.rows_of_older("CVE-2026-1", ended)
    assert _key(rows) == [("debian", "11", "demo", None, "unfixed")] and [s["item"] for s in skipped] == ["demo/buster"] and "nobody has looked" in skipped[0]["reason"]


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


def test_an_unimportant_debian_entry_gives_no_finding_and_a_word_to_the_reviewer():
    """CVE-2026-123158 is about OpenSSH on musl. The tracker keeps it open for Debian and calls it unimportant."""
    from feedsite import load

    tracker = load("debian-tracker.json")
    rows, skipped = debian.rows_from("CVE-2026-123158", debian.extract_cve(tracker, "CVE-2026-123158"))
    assert {r["status"] for r in rows} == {"not_affected"} and [r["release"] for r in rows] == ["12", "13", "14"]
    assert len(skipped) == 3 and all("calls it unimportant" in s["reason"] for s in skipped)
    # "Never affected" needs no such word.
    rows, skipped = debian.rows_from("CVE-2012-0833", debian.extract_cve(tracker, "CVE-2012-0833"))
    assert {r["status"] for r in rows} == {"not_affected"} and skipped == []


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


def test_redhat_two_fixed_builds_for_one_release_give_the_higher_one():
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
        ("rhel", "9", "foo", "0:1.0-2.el9", "fixed"),
        ("rhel", "8", "foo", "0:0.9-5.el8", "fixed"),
        ("rhel", "7", "foo", "0:0.5-1.el7", "fixed"),
        ("rhel", "6", "foo", None, "unfixed"),
    ])
    reasons = " | ".join(s["reason"] for s in skipped)
    assert "the row holds the highest fixed version 0:1.0-2.el9; 0:1.0-1.el9 is a fix as well" in reasons
    assert "Under investigation" in reasons


def test_redhat_nghttp2_of_cve_2023_44487():
    """Two mainline builds as the API lists them. Without a row, RHEL 9 had no answer at all."""
    document = {"affected_release": [
        {"product_name": "Red Hat Enterprise Linux 9", "package": "nghttp2-0:1.43.0-5.el9_2.1"},
        {"product_name": "Red Hat Enterprise Linux 9", "package": "nghttp2-0:1.43.0-5.el9_3.1"},
        {"product_name": "Red Hat Enterprise Linux 9", "package": "nginx-1:1.20.1-14.el9_2.1"},
        {"product_name": "Red Hat Enterprise Linux 9", "package": "nginx:1.22-9020020231011100034.9"},
    ]}
    rows, skipped = redhat.rows_from("CVE-2023-44487", document, "https://example.org/rh")
    assert sorted(_key(rows)) == [
        ("rhel", "9", "nghttp2", "0:1.43.0-5.el9_3.1", "fixed"), ("rhel", "9", "nginx", "1:1.20.1-14.el9_2.1", "fixed"),
    ]
    assert any("module stream" in s["reason"] and "nginx:1.22" in s["item"] for s in skipped)


def test_an_ubuntu_release_without_an_entry_is_listed():
    """OSV leaves out a release that is not affected. The scanner then says version_unknown, and the reviewer should know."""
    document = {"affected": [
        {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "openssh"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:8.9p1-3ubuntu0.3"}]}]},
        {"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssh-ssh1"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
    ]}
    rows, skipped, _ = osv.rows_from("CVE-2023-38408", document, "https://example.org/osv", ("22.04", "24.04"))
    assert len(rows) == 2
    assert [s["item"] for s in skipped] == ["ubuntu 24.04: openssh", "ubuntu 22.04: openssh-ssh1"]
    assert all("version_unknown" in s["reason"] for s in skipped)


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


def test_the_licence_of_alpine_is_the_one_it_publishes():
    """https://secdb.alpinelinux.org/license.txt is the text of CC BY-SA 4.0. Rows used to say "unstated"."""
    rows, _ = alpine.rows_from("CVE-2099-0001", [{"url": "https://secdb.alpinelinux.org/v3.25/main.json", "document": {
        "distroversion": "v3.25", "packages": [{"pkg": {"name": "a", "secfixes": {"1.0-r1": ["CVE-2099-0001"], "1.0-r9": ["CVE-2099-0001"], "1.0-0": ["CVE-2099-0001"]}}}]}}])
    assert [(r["fixed"], r["source"]["licence"].split(",")[0]) for r in rows] == [("1.0-r9", "CC-BY-SA-4.0")]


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
