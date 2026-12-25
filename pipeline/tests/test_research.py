"""The research stage against the captured evidence."""

from __future__ import annotations

import json

import pytest
from conftest import CVES, FIXTURES, NOW, FixtureFetcher

from vforge import config
from vforge.config import HostPolicy
from vforge.research import advisory_candidates, load_evidence, research
from vforge.util import PipelineError, sha256_hex


@pytest.mark.parametrize("cve_id", CVES)
def test_every_item_has_url_time_and_hash(work, scope, fetcher, cve_id):
    bundle = research(work, cve_id, fetcher=fetcher, scope=scope, now=NOW)
    assert bundle["cve"] == cve_id and bundle["created_at"] == "2026-12-25T12:00:00Z"
    directory = work / cve_id / "evidence"
    assert json.loads((directory / "bundle.json").read_text()) == bundle
    kinds = {item["kind"] for item in bundle["items"]}
    assert {"cve_record", "kev", "debian_tracker", "redhat", "alpine_secdb", "osv_ubuntu", "advisory"} <= kinds
    for item in bundle["items"]:
        assert item["url"].startswith("https://")
        if item["status"] == "failed":
            assert item["error"]
            continue
        assert len(item["sha256"]) == 64 and item["fetched_at"].endswith("Z") and item["bytes"] > 0
        if "text_file" in item:
            text = (directory / item["text_file"]).read_text()
            assert 0 < len(text) <= config.MAX_ITEM_TEXT_CHARS and item["text_chars"] == len(text)
        if "data_file" in item:
            json.loads((directory / item["data_file"]).read_text())


def test_hash_is_of_the_fetched_bytes(work, scope, fetcher):
    bundle = research(work, "CVE-2021-23017", fetcher=fetcher, scope=scope)
    item = next(i for i in bundle["items"] if i["url"].startswith("https://mailman.nginx.org/"))
    entry = fetcher.index[item["url"]]
    assert item["sha256"] == sha256_hex((FIXTURES / "http" / entry["file"]).read_bytes())
    assert item["fetched_at"] == entry["fetched_at"]


def test_summary_and_documents(work, scope, fetcher):
    research(work, "CVE-2024-47176", fetcher=fetcher, scope=scope)
    evidence = load_evidence(work, "CVE-2024-47176")
    assert evidence.summary["title"].startswith("cups-browsed binds to")
    assert evidence.summary["kev"] is False
    assert evidence.summary["cvss"]["score"] == 5.3
    urls = [d["url"] for d in evidence.documents()]
    assert urls[0] == "https://cveawg.mitre.org/api/cve/CVE-2024-47176"
    assert "https://access.redhat.com/security/vulnerabilities/RHSB-2024-002" in urls  # from the scope's extra_advisories
    assert all(d["text"].strip() for d in evidence.documents())
    sources = evidence.sources()
    assert all(s["sha256"] and s["fetched_at"] for s in sources)
    assert len({s["url"] for s in sources}) == len(sources)


def test_failed_pages_are_recorded_and_do_not_stop_the_stage(work, scope, fetcher):
    bundle = research(work, "CVE-2024-47176", fetcher=fetcher, scope=scope)
    failed = [i for i in bundle["items"] if i["status"] == "failed"]
    assert len(failed) == 4 and all(i["url"].startswith("https://github.com/OpenPrinting/") for i in failed)
    assert all("sha256" not in i for i in failed)
    absent = [i for i in bundle["items"] if i["status"] == "absent"]
    assert all(i["kind"] == "alpine_secdb" for i in absent) and len(absent) == 6


def test_only_allowlisted_hosts_are_fetched(work, scope, fetcher):
    research(work, "CVE-2024-6387", fetcher=fetcher, scope=scope)
    hosts = {url.split("/")[2] for url in fetcher.requested}
    assert hosts <= {
        "cveawg.mitre.org", "www.cisa.gov", "security-tracker.debian.org", "access.redhat.com",
        "secdb.alpinelinux.org", "api.osv.dev", "www.openssh.com", "ubuntu.com",
    }
    # The record links to dozens of other hosts (mailing lists, news sites). None was requested.
    assert not any("openwall" in url or "github.com" in url for url in fetcher.requested)


def test_references_on_excluded_hosts_never_reach_the_fetcher_or_the_bundle(work, scope):
    cve_url = config.CVE_RECORD_URL.format(id="CVE-2021-23017")
    base = FixtureFetcher()
    document = json.loads(base.get(cve_url, max_bytes=10**7, purpose="feed").body)
    document["containers"]["cna"]["references"] += [
        {"url": "https://www.tenable.com/plugins/nessus/150154"},
        {"url": "https://www.rapid7.com/db/vulnerabilities/x/"},
        {"url": "https://community.greenbone.net/t/x"},
    ]
    fetcher = FixtureFetcher(extra={cve_url: {"body": json.dumps(document).encode()}})
    bundle = research(work, "CVE-2021-23017", fetcher=fetcher, scope=scope)
    assert bundle["dropped_references"] == 3
    text = json.dumps(bundle)
    assert "tenable" not in text and "rapid7" not in text and "greenbone" not in text
    assert not any("tenable" in u or "rapid7" in u or "greenbone" in u for u in fetcher.requested)


def test_unpublished_or_missing_record_stops_the_stage(work, scope):
    with pytest.raises(PipelineError, match="cannot fetch the CVE record"):
        research(work, "CVE-2099-99999", fetcher=FixtureFetcher(), scope=scope)
    cve_url = config.CVE_RECORD_URL.format(id="CVE-2099-0001")
    rejected = {"cveMetadata": {"cveId": "CVE-2099-0001", "state": "REJECTED"}, "containers": {"cna": {}}}
    fetcher = FixtureFetcher(extra={cve_url: {"body": json.dumps(rejected).encode()}})
    with pytest.raises(PipelineError, match="REJECTED"):
        research(work, "CVE-2099-0001", fetcher=fetcher, scope=scope)
    with pytest.raises(PipelineError, match="not a CVE id"):
        research(work, "../../etc/passwd", fetcher=FixtureFetcher(), scope=scope)


def test_text_over_the_cap_is_cut_and_marked(work, scope, monkeypatch):
    monkeypatch.setattr(config, "MAX_ITEM_TEXT_CHARS", 200)
    bundle = research(work, "CVE-2024-6387", fetcher=FixtureFetcher(), scope=scope)
    long_items = [i for i in bundle["items"] if i.get("truncated")]
    assert long_items and all(i["text_chars"] == 200 for i in long_items)


def test_oversized_feed_is_a_recorded_failure(work, scope, monkeypatch):
    monkeypatch.setattr(config, "MAX_SMALL_FEED_BYTES", 100)
    bundle = research(work, "CVE-2024-6387", fetcher=FixtureFetcher(), scope=scope)
    redhat = next(i for i in bundle["items"] if i["kind"] == "redhat")
    assert redhat["status"] == "failed" and "over the cap" in redhat["error"]


def test_advisory_candidates_order_caps_and_filter():
    policy = HostPolicy()
    urls = [
        "https://news.example.org/story",
        "https://ubuntu.com/security/notices/USN-1-1",
        "https://ubuntu.com/security/notices/USN-1-2",
        "https://ubuntu.com/security/notices/USN-1-3",
        "https://ubuntu.com/security/notices/USN-1-4",
        "https://ubuntu.com/security/notices/USN-1-5",
        "http://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html",
        "https://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html#anchor",
        "https://access.redhat.com/errata/RHSA-2024:4312",
        "https://github.com/acme/app/commit/abcdef",
        "https://github.com/acme/app/security/advisories/GHSA-aaaa-bbbb-cccc",
        "https://www.qualys.com/2024/07/01/x.txt",
    ]
    chosen = advisory_candidates(urls, policy)
    assert chosen == [
        "https://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html",
        "https://github.com/acme/app/security/advisories/GHSA-aaaa-bbbb-cccc",
        "https://ubuntu.com/security/notices/USN-1-1",
        "https://ubuntu.com/security/notices/USN-1-2",
        "https://ubuntu.com/security/notices/USN-1-3",
        "https://ubuntu.com/security/notices/USN-1-4",
    ]
