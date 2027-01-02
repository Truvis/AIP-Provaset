"""The research stage against the captured evidence."""

from __future__ import annotations

import json

import pytest
from conftest import CVES, FIXTURES, NOW, FixtureFetcher

from provaforge import config
from provaforge.config import HostPolicy
from provaforge.fetch import FetchError
from provaforge.research import OMISSION_MARK, _fetch_elts, advisory_candidates, load_evidence, research, select_text
from provaforge.util import PipelineError, sha256_hex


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
        if item["kind"] == "redhat_vex" and item["status"] == "absent":
            continue  # no VEX document was captured for these CVEs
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
    assert [i["kind"] for i in absent] == ["alpine_secdb"] * 6 + ["redhat_vex", "debian_elts"]


def test_the_tracker_of_the_older_releases_is_kept_for_the_rows(fetcher):
    result, entries = _fetch_elts(fetcher, "CVE-2021-40438")
    assert list(entries) == ["apache2"] and sorted(entries["apache2"]["releases"]) == ["bullseye", "buster", "stretch"]
    assert result.url == config.ELTS_TRACKER_DATA_URL and _fetch_elts(fetcher, "CVE-2000-0001")[1] == {}
    cut = FixtureFetcher(extra={config.ELTS_TRACKER_DATA_URL: {"body": b'{"apache2": {"CVE-2021-40438": '}})
    with pytest.raises(FetchError, match="cut off"):
        _fetch_elts(cut, "CVE-2021-40438")


def test_only_allowlisted_hosts_are_fetched(work, scope, fetcher):
    research(work, "CVE-2024-6387", fetcher=fetcher, scope=scope)
    hosts = {url.split("/")[2] for url in fetcher.requested}
    assert hosts <= {
        "cveawg.mitre.org", "www.cisa.gov", "security-tracker.debian.org", "access.redhat.com", "security.access.redhat.com",
        "secdb.alpinelinux.org", "api.osv.dev", "www.openssh.com", "ubuntu.com", "deb.freexian.com",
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
    monkeypatch.setattr(config, "MAX_ITEM_TEXT_CHARS", 700)
    bundle = research(work, "CVE-2024-6387", fetcher=FixtureFetcher(), scope=scope)
    directory = work / "CVE-2024-6387" / "evidence"
    long_items = [i for i in bundle["items"] if i.get("truncated")]
    assert {i["text_selection"] for i in long_items} == {"mentions", "start"}
    slack = 800 + 5 * (len(OMISSION_MARK) + 2)  # both edges of a passage move to a line end
    for item in long_items:
        text = (directory / item["text_file"]).read_text()
        assert len(text) == item["text_chars"] and len(text) <= 700 + slack
        assert text.endswith(OMISSION_MARK)
        if item["text_selection"] == "mentions":
            assert "CVE-2024-6387" in text
    gaps = load_evidence(work, "CVE-2024-6387").gaps()
    assert all(any(i["url"] in gap for gap in gaps) for i in long_items)


def test_the_passage_about_the_cve_is_kept_wherever_it_is():
    """A project page lists years of flaws. Cut at the end, it would lose the one this is about."""
    filler = [f"CVE-2020-{n:05d}: some other flaw, fixed in 1.{n}." for n in range(3000)]
    passage = "CVE-2020-0123: the flaw. Only affects servers that set the option example_option."
    page = "\n".join(["Security page", *filler[:2500], passage, *filler[2500:]])
    text, how = select_text(page, "CVE-2020-0123", 20_000)
    assert how == "mentions" and passage in text and text.startswith("Security page") and OMISSION_MARK in text
    assert len(text) <= 20_000 + 3 * len(OMISSION_MARK) + 6
    assert select_text(page, "CVE-2020-9999", 20_000)[1] == "start"
    assert select_text("short", "CVE-2020-0123", 20_000) == ("short", "whole")
    # Mentions all over the page: the passages shrink and the size still holds.
    many = "\n".join(line + (" See CVE-2020-0123." if i % 100 == 0 else "") for i, line in enumerate(filler))
    text, how = select_text(many, "CVE-2020-0123", 20_000)
    assert how == "mentions" and 5_000 < len(text) <= 20_000 + 40 * (len(OMISSION_MARK) + 2)


def test_evidence_names_the_address_that_answered(work, scope):
    """The hash and the quotes belong to the page a redirect led to."""
    fetcher = FixtureFetcher(HostPolicy(extra_advisory_hosts=scope.advisory_hosts))
    bundle = research(work, "CVE-2024-6387", fetcher=fetcher, scope=scope)
    moved = [i for i in bundle["items"] if i.get("requested_url")]
    assert moved and all(i["url"] == i["final_url"] != i["requested_url"] for i in moved)
    assert "https://www.openssh.org/txt/release-9.8" in {d["url"] for d in load_evidence(work, "CVE-2024-6387").documents()}


def test_malformed_references_do_not_stop_the_stage(work, scope):
    cve_url = config.CVE_RECORD_URL.format(id="CVE-2021-23017")
    document = json.loads(FixtureFetcher().get(cve_url, max_bytes=10**7, purpose="feed").body)
    document["containers"]["cna"]["references"] += [
        {"url": u} for u in ("https://[broken/", "https://nginx.org:99999/x", "https://nginx.org:abc/x", "https://\u2100.example/", "//", "")
    ]
    bundle = research(work, "CVE-2021-23017", fetcher=FixtureFetcher(extra={cve_url: {"body": json.dumps(document).encode()}}), scope=scope)
    assert sum(1 for i in bundle["items"] if i["status"] == "ok") >= 7


def test_a_deeply_nested_feed_is_a_recorded_failure(work, scope):
    url = config.REDHAT_CVE_URL.format(id="CVE-2021-23017")
    fetcher = FixtureFetcher(extra={url: {"body": b"[" * 200_000 + b"]" * 200_000}})
    bundle = research(work, "CVE-2021-23017", fetcher=fetcher, scope=scope)
    assert next(i for i in bundle["items"] if i["kind"] == "redhat")["status"] == "failed"
    assert any("redhat" in f for f in load_evidence(work, "CVE-2021-23017").failed_feeds())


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
