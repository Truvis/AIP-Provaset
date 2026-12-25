"""The discover stage: explicit ids, the KEV feed, the delta log, the scope filter and the delta mark."""

from __future__ import annotations

import json

import pytest
from conftest import NOW, FixtureFetcher

from provaforge import config
from provaforge.discover import discover, load_candidates
from provaforge.scope import parse_scope
from provaforge.util import PipelineError, read_json


def body(document):
    return {"body": json.dumps(document).encode()}


def record(cve_id, vendor, product, state="PUBLISHED"):
    """A minimal CVE record in Record Format 5."""
    return {
        "dataType": "CVE_RECORD", "dataVersion": "5.1",
        "cveMetadata": {"cveId": cve_id, "state": state, "assignerShortName": "test"},
        "containers": {"cna": {
            "title": f"{product} flaw", "descriptions": [{"lang": "en", "value": "A flaw."}],
            "affected": [{"vendor": vendor, "product": product, "versions": []}], "references": [],
        }},
    }


def delta_run(minute, new=(), updated=()):
    """One run of the delta log, fetched at the given minute."""
    stamp = f"2026-12-24T10:{minute:02d}:00.000Z"
    item = lambda cve_id: {"cveId": cve_id, "dateUpdated": stamp}  # noqa: E731
    return {"fetchTime": stamp, "numberOfChanges": len(new) + len(updated), "new": [item(i) for i in new], "updated": [item(i) for i in updated], "error": []}


def delta_fetcher(log, records):
    extra = {config.DELTA_LOG_URL: body(log)}
    for cve_id, document in records.items():
        extra[config.CVE_RECORD_URL.format(id=cve_id)] = body(document)
    return FixtureFetcher(extra=extra)


def ids(result):
    return [c["id"] for c in result["candidates"]]


# --- explicit ids ----------------------------------------------------------------------


def test_explicit_ids_need_no_network_and_are_not_filtered(work, scope):
    result = discover(work, source="ids", scope=scope, ids=[" cve-2024-6387 ", "CVE-2099-0001", "CVE-2024-6387"], now=NOW)
    assert ids(result) == ["CVE-2024-6387", "CVE-2099-0001"]  # normalised, once each, in order, whatever the scope says
    assert result["generated_at"] == "2026-12-25T12:00:00Z" and result["out_of_scope"] == 0
    assert read_json(work / "candidates.json") == result
    assert load_candidates(work) == ["CVE-2024-6387", "CVE-2099-0001"]
    assert not (work / "state.json").exists()


@pytest.mark.parametrize("bad", ["CVE-24-1", "../../etc/passwd", "CVE-2024-6387/..", "GHSA-xxxx", ""])
def test_ids_that_are_not_cve_ids_are_refused(work, scope, bad):
    with pytest.raises(PipelineError, match="is not a CVE id"):
        discover(work, source="ids", scope=scope, ids=[bad])
    assert not work.exists()


def test_ids_source_needs_an_id_and_sources_are_a_closed_list(work, scope):
    with pytest.raises(PipelineError, match="at least one --id"):
        discover(work, source="ids", scope=scope, ids=[])
    with pytest.raises(PipelineError, match="unknown discover source"):
        discover(work, source="rss", scope=scope)
    with pytest.raises(PipelineError, match="run provaforge discover first"):
        load_candidates(work)


# --- KEV ---------------------------------------------------------------------------------


KEV = {
    "catalogVersion": "test", "count": 5,
    "vulnerabilities": [
        {"cveID": "CVE-2020-0001", "vendorProject": "OpenBSD", "product": "OpenSSH", "dateAdded": "2024-07-01"},
        {"cveID": "CVE-2020-0002", "vendorProject": "Acme", "product": "Router", "dateAdded": "2026-01-01"},
        {"cveID": "CVE-2020-0003", "vendorProject": "F5", "product": "NGINX Open Source", "dateAdded": "2026-05-05"},
        {"cveID": "CVE-2020-0004", "vendorProject": "Acme", "product": "nginxify", "dateAdded": "2026-06-06"},
        {"vendorProject": "no id"},
    ],
}


def test_kev_entries_are_filtered_by_scope_newest_first(work, scope):
    fetcher = FixtureFetcher(extra={config.KEV_URL: body(KEV)})
    result = discover(work, source="kev", scope=scope, fetcher=fetcher)
    assert ids(result) == ["CVE-2020-0003", "CVE-2020-0001"]
    assert result["candidates"][0]["matched"] == ["nginx", "product:nginx"]
    assert result["candidates"][0]["date_added"] == "2026-05-05"
    assert result["examined"] == 4 and result["out_of_scope"] == 2  # "nginxify" is not the word nginx
    assert fetcher.requested == [config.KEV_URL]


def test_the_captured_kev_feed_has_nothing_in_scope(work, scope, fetcher):
    result = discover(work, source="kev", scope=scope, fetcher=fetcher)
    assert result["candidates"] == [] and result["examined"] == result["out_of_scope"] == 3


def test_scope_decides_what_is_found(work):
    fetcher = FixtureFetcher(extra={config.KEV_URL: body(KEV)})
    narrow = parse_scope({"packages": [{"name": "router", "match": ["router"]}]})
    assert ids(discover(work, source="kev", scope=narrow, fetcher=fetcher)) == ["CVE-2020-0002"]
    assert ids(discover(work, source="kev", scope=parse_scope({}), fetcher=fetcher)) == []


def test_limit_names_what_it_left_out(work, scope):
    fetcher = FixtureFetcher(extra={config.KEV_URL: body(KEV)})
    result = discover(work, source="kev", scope=scope, fetcher=fetcher, limit=1)
    assert ids(result) == ["CVE-2020-0003"]
    assert result["notes"] == ["limit 1: 1 more candidates were found and not taken: CVE-2020-0001"]


# --- delta log ------------------------------------------------------------------------------


def test_delta_log_matches_records_against_the_scope(work, scope):
    log = [
        delta_run(30, new=["CVE-2099-0003"], updated=["CVE-2099-0001"]),
        delta_run(20, new=["CVE-2099-0002", "CVE-2099-0004", "CVE-2099-0005"]),
    ]
    fetcher = delta_fetcher(log, {
        "CVE-2099-0001": record("CVE-2099-0001", "OpenBSD", "OpenSSH"),
        "CVE-2099-0002": record("CVE-2099-0002", "Acme", "Router"),
        "CVE-2099-0003": record("CVE-2099-0003", "F5", "nginx"),
        "CVE-2099-0004": record("CVE-2099-0004", "F5", "nginx", state="REJECTED"),
        # CVE-2099-0005 has no record: the fetch fails.
    })
    result = discover(work, source="delta", scope=scope, fetcher=fetcher)
    assert ids(result) == ["CVE-2099-0003", "CVE-2099-0001"]
    assert [c["change"] for c in result["candidates"]] == ["new", "updated"]
    assert result["candidates"][1]["matched"] == ["openssh", "product:openssh"]
    assert result["examined"] == 5 and result["out_of_scope"] == 2
    assert [e["id"] for e in result["errors"]] == ["CVE-2099-0005"] and "404" in result["errors"][0]["error"]
    assert read_json(work / "state.json") == {"delta_last_fetch_time": "2026-12-24T10:30:00.000Z"}


def test_a_record_that_breaks_the_parser_does_not_stop_the_feed(work, scope, monkeypatch):
    """The mark moves on, or one odd record would end discovery for good."""
    log = [delta_run(20, new=["CVE-2099-0001", "CVE-2099-0002"])]
    bad = record("CVE-2099-0001", "OpenBSD", "OpenSSH")
    fetcher = delta_fetcher(log, {"CVE-2099-0001": bad, "CVE-2099-0002": record("CVE-2099-0002", "OpenBSD", "OpenSSH")})
    fetcher.extra[config.CVE_RECORD_URL.format(id="CVE-2099-0001")] = {"body": b"[" * 100_000}
    result = discover(work, source="delta", scope=scope, fetcher=fetcher)
    assert ids(result) == ["CVE-2099-0002"] and [e["id"] for e in result["errors"]] == ["CVE-2099-0001"]

    from provaforge.feeds import cve as cve_feed

    real = cve_feed.parse_cve_record

    def fragile(document):
        parsed = real(document)
        if parsed.id == "CVE-2099-0001":
            raise AttributeError("'str' object has no attribute 'get'")
        return parsed

    monkeypatch.setattr(cve_feed, "parse_cve_record", fragile)
    del fetcher.extra[config.CVE_RECORD_URL.format(id="CVE-2099-0001")]
    fetcher.extra[config.CVE_RECORD_URL.format(id="CVE-2099-0001")] = {"body": json.dumps(bad).encode()}
    result = discover(work, source="delta", scope=scope, fetcher=fetcher, since="2026-12-24T10:00:00.000Z")
    assert ids(result) == ["CVE-2099-0002"] and "unexpected AttributeError" in result["errors"][0]["error"]
    assert read_json(work / "state.json")["delta_last_fetch_time"] == log[0]["fetchTime"]


def test_the_next_delta_run_continues_after_the_mark(work, scope):
    records = {i: record(i, "OpenBSD", "OpenSSH") for i in ("CVE-2099-0001", "CVE-2099-0002")}
    first = [delta_run(10, new=["CVE-2099-0001"])]
    assert ids(discover(work, source="delta", scope=scope, fetcher=delta_fetcher(first, records))) == ["CVE-2099-0001"]
    second = [delta_run(20, new=["CVE-2099-0002"])] + first
    fetcher = delta_fetcher(second, records)
    assert ids(discover(work, source="delta", scope=scope, fetcher=fetcher)) == ["CVE-2099-0002"]
    assert fetcher.requested == [config.DELTA_LOG_URL, config.CVE_RECORD_URL.format(id="CVE-2099-0002")]
    assert discover(work, source="delta", scope=scope, fetcher=fetcher)["examined"] == 0  # nothing newer
    # --since wins over the stored mark. From a mark on, changes are taken oldest first.
    again = discover(work, source="delta", scope=scope, fetcher=fetcher, since="2026-12-24T10:05:00.000Z")
    assert ids(again) == ["CVE-2099-0001", "CVE-2099-0002"]


def test_first_delta_run_takes_the_newest_and_does_not_replay_history(work, scope):
    names = [f"CVE-2099-{n:04d}" for n in range(1, 6)]
    log = [delta_run(minute, new=[name]) for minute, name in zip((50, 40, 30, 20, 10), names)]
    fetcher = delta_fetcher(log, {n: record(n, "OpenBSD", "OpenSSH") for n in names})
    result = discover(work, source="delta", scope=scope, fetcher=fetcher, max_records=2)
    assert ids(result) == names[:2] and "skipped the older ones" in result["notes"][0]
    assert read_json(work / "state.json")["delta_last_fetch_time"] == log[0]["fetchTime"]


def test_a_backlog_is_worked_through_oldest_first_without_a_gap(work, scope):
    names = [f"CVE-2099-{n:04d}" for n in range(1, 6)]  # 0001 is the oldest
    log = [delta_run(minute, new=[name]) for minute, name in zip((10, 20, 30, 40, 50), names)][::-1]
    fetcher = delta_fetcher(log, {n: record(n, "OpenBSD", "OpenSSH") for n in names})
    work.mkdir()
    (work / "state.json").write_text(json.dumps({"delta_last_fetch_time": "2026-12-24T10:00:00.000Z"}))
    seen = []
    for expected_note in (True, True, False):
        result = discover(work, source="delta", scope=scope, fetcher=fetcher, max_records=2)
        assert bool(result["notes"]) is expected_note
        seen += ids(result)
    assert seen == names


def test_the_captured_delta_log_parses(work, scope, fetcher):
    result = discover(work, source="delta", scope=scope, fetcher=fetcher)
    assert result["examined"] == 4 and result["candidates"] == [] and len(result["errors"]) == 4  # their records were not captured
    assert read_json(work / "state.json")["delta_last_fetch_time"] == "2026-12-24T23:48:45.891Z"


# --- failures ---------------------------------------------------------------------------------


@pytest.mark.parametrize("source", ["kev", "delta"])
def test_feed_failures_are_pipeline_errors(work, scope, source):
    url = config.KEV_URL if source == "kev" else config.DELTA_LOG_URL
    with pytest.raises(PipelineError, match="needs network access"):
        discover(work, source=source, scope=scope)
    with pytest.raises(PipelineError, match="not JSON"):
        discover(work, source=source, scope=scope, fetcher=FixtureFetcher(extra={url: {"body": b"<html>"}}))
    missing = FixtureFetcher()
    del missing.index[url]
    with pytest.raises(PipelineError, match="cannot fetch"):
        discover(work, source=source, scope=scope, fetcher=missing)
    assert not (work / "candidates.json").exists()
