"""Reading the site politely, and what becomes of the links: provaforge intel from end to end, without a network."""

from __future__ import annotations

import json
import shutil
from datetime import timedelta

import httpx
import pytest
from conftest import REPO_ROOT
from ttisite import NOW, ROBOTS, URL, Tti, all_reports, text_of

from provaforge import cli, config, schemas
from provaforge.intel import links as links_file
from provaforge.intel import site as site_module
from provaforge.intel.build import build
from provaforge.util import PipelineError, pretty_json, read_json

ONE, TWO, THREE = "TT-20261201-1-first", "TT-20261202-2-second", "TT-20261203-3-third"
OBSERVED = "observed in the wild; latest reported activity 2026-12-01; as of 2026-12-24 [VERIFIED: https://example.org/campaign]"
USED = "CVE-2026-0002, used for a later step [VERIFIED: https://example.org/used]"
REVIEW = "format: provaset-intel-review/1\nconfirmed: []\nrefused: []\n"
LATER = NOW + timedelta(days=3)


def small() -> dict[str, bytes]:
    return {
        ONE: text_of("The first", "CVE-2026-0001"),
        TWO: text_of("The second", USED, OBSERVED),
        THREE: text_of("The third", "none. The way in is a person", OBSERVED, body="CVE-2026-0003 is a flaw."),
    }


@pytest.fixture
def content(tmp_path):
    directory = tmp_path / "content"
    (directory / "intel").mkdir(parents=True)
    (directory / "intel" / "tti-review.yaml").write_text(REVIEW)
    return directory


class Run:
    def __init__(self, tmp_path, content):
        self.content, self.work = content, tmp_path / "work"

    def __call__(self, tti, **options):
        accept = options.pop("accept_missing", False)
        return build(self.content, self.work, tti.reader(self.work, **options), accept_missing=accept)

    def links(self):
        return {(link["id"], link["report"]): link for link in read_json(self.content / "intel" / "tti.json")["links"]}

    def raw(self):
        return (self.content / "intel" / "tti.json").read_bytes()

    def report(self):
        return (self.work / "report.md").read_text()

    def decide(self, text):
        (self.content / "intel" / "tti-review.yaml").write_text(text)

    def statement(self):
        return next(line.split()[-1].strip('"') for line in self.report().splitlines() if line.strip().startswith("statement: "))


@pytest.fixture
def run(tmp_path, content):
    return Run(tmp_path, content)


# --- manners ----------------------------------------------------------------------------------


def test_the_first_run_reads_everything_once_with_a_pause(run):
    tti, naps = Tti(small()), []
    summary = run(tti, naps=naps)
    assert tti.asked() == ["/robots.txt", "/feed.xml", "/sitemap.xml", "/llms.txt", *(f"/reports/{n}.md" for n in (ONE, TWO, THREE))]
    assert naps == [1.0] * 6
    assert {r.headers["user-agent"] for r in tti.log} == {config.USER_AGENT} and "@" not in config.USER_AGENT
    assert summary["linked"] == ["CVE-2026-0001"] and summary["waiting"] == ["CVE-2026-0002 TT-20261202-2"] and summary["trouble"] == []
    assert summary["changes"] == {"new": 1, "changed": 0, "taken_out": 0}


def test_an_unchanged_report_is_not_asked_for_again(run):
    tti = Tti(small())
    run(tti)
    first = run.raw()
    tti.log.clear()
    # The site map knows days only, so the next day it is still asked, with the validators of the last answer.
    run(tti, now=NOW + timedelta(hours=20))
    assert len(tti.log) == 7 and all("if-none-match" in r.headers for r in tti.log)
    assert run.raw() == first
    tti.log.clear()
    run(tti, now=LATER)
    assert tti.asked() == ["/robots.txt", "/feed.xml", "/sitemap.xml", "/llms.txt"]
    assert run.raw() == first and "3 taken from the cache" in run.report()
    tti.log.clear()
    run(tti, now=LATER, refresh=True)
    assert len(tti.log) == 7


def test_a_report_with_a_new_day_in_the_site_map_is_read_again(run):
    tti = Tti(small())
    run(tti, now=LATER)
    tti.reports[ONE] = text_of("The first", "none. CVE-2026-0001 was a mistake")
    tti.changed[ONE] = "2026-12-28"
    tti.lay_out()
    tti.log.clear()
    summary = run(tti, now=LATER + timedelta(days=1))
    assert [p for p in tti.asked() if "/reports/" in p] == [f"/reports/{ONE}.md"]
    assert run.links() == {} and summary["changes"]["taken_out"] == 1
    assert "## Taken out" in run.report() and "TT-20261201-1: the CVEs line begins with" in run.report()


def test_the_cache_holds_no_report(run):
    secret = "A sentence that stands in the body only."
    run(Tti({ONE: text_of(body=secret + " CVE-2026-0007.")}))
    cached = (run.work / site_module.CACHE_FILE).read_text()
    assert secret not in cached and "CVE-2026-0007" in cached and "- **Description**" not in cached


def test_robots_txt_is_obeyed(run):
    tti = Tti(small())
    tti.put(URL + "robots.txt", ROBOTS + f"Disallow: /reports/{ONE}.md\nCrawl-delay: 7\n".encode())
    naps = []
    summary = run(tti, naps=naps)
    assert f"/reports/{ONE}.md" not in tti.asked() and "robots.txt" in summary["trouble"][0]
    assert set(naps) == {7.0}
    tti.put(URL + "robots.txt", b"User-agent: *\nDisallow: /\n")
    with pytest.raises(PipelineError, match="robots.txt of the site does not allow"):
        run(tti)


@pytest.mark.parametrize(
    "text, allowed",
    [
        ("", True),
        ("User-agent: *\nAllow: /\nDisallow: /reports/", False),  # the longest rule decides, in any order
        ("User-agent: *\nDisallow: /reports/\nAllow: /", False),
        ("User-agent: *\nDisallow: /\nAllow: /reports/", True),
        ("User-agent: *\nDisallow: /reports/x\nAllow: /reports/x", True),
        ("User-agent: *\nDisallow: /*.md$", False),
        ("User-agent: *\nDisallow: /*.pdf$", True),
        ("User-agent: *\nDisallow: /reports/x.md$", False),
        ("User-agent: *\nDisallow: /reports/x$", True),
        ("User-agent: *\nDisallow: *p*rts*x*$", False),
        ("User-agent: *\nDisallow: /reports/x.md*x.md$", True),
        ("User-agent: other\nDisallow: /", True),
        ("User-agent: *\nDisallow: /\n\nUser-agent: ProvaForge\nDisallow: /handoffs/", True),
        ("User-agent: provaforge\nUser-agent: other\nDisallow: / # not you\n", False),
        ("Disallow: /\nUser-agent: *\nDisallow:", True),
    ],
)
def test_the_rules_of_robots_txt(text, allowed):
    assert site_module.Robots(text).allows(URL + "reports/x.md") is allowed


def test_no_robots_txt_allows_everything_and_a_broken_one_nothing(run):
    tti = Tti(small())
    del tti.bodies[URL + "robots.txt"]
    assert run(tti)["trouble"] == []
    tti.status[URL + "robots.txt"] = 500
    with pytest.raises(PipelineError, match="nothing else was asked for"):
        run(tti)


@pytest.mark.parametrize("status", [429, 503])
def test_a_site_that_asks_for_a_rest_gets_it(run, status):
    tti = Tti(small())
    run(tti)
    before = run.raw()
    tti.log.clear()
    tti.status[f"{URL}reports/{TWO}.md"] = status
    summary = run(tti)
    assert tti.asked()[-1] == f"/reports/{TWO}.md" and f"/reports/{THREE}.md" not in tti.asked()
    assert f"HTTP {status}" in summary["trouble"][0] and run.raw() == before


def test_a_run_that_stops_early_goes_on_later(run):
    tti = Tti(small())
    tti.status[f"{URL}reports/{TWO}.md"] = 429
    summary = run(tti)
    assert "2 reports are not known yet" in summary["trouble"][0] and summary["linked"] == ["CVE-2026-0001"]
    tti.status.clear()
    tti.log.clear()
    assert run(tti)["trouble"] == [] and [r.headers.get("if-none-match") is not None for r in tti.log[4:]] == [True, False, False]


def test_a_site_that_keeps_failing_is_left_alone(run):
    reports = {f"TT-20261201-{n}-x": text_of(cves=f"CVE-2026-{1000 + n}") for n in range(1, 21)}
    tti = Tti(reports)
    for name in reports:
        tti.status[f"{URL}reports/{name}.md"] = 500
    summary = run(tti)
    assert sum("/reports/" in p for p in tti.asked()) == site_module.MAX_FAILURES_IN_A_ROW
    assert "5 requests in a row failed" in summary["trouble"][0]


# --- where it goes, and how much it takes ---------------------------------------------------------


def test_no_redirect_is_followed(run):
    tti = Tti(small())
    plain = tti.answer

    def answer(request):
        if request.url.path == f"/reports/{ONE}.md":
            tti.log.append(request)
            return httpx.Response(302, headers={"Location": "https://example.org/x"})
        return plain(request)

    tti.answer = answer
    summary = run(tti)
    assert {r.url.host for r in tti.log} == {config.TTI_HOST}
    assert "a redirect, and none is followed" in summary["trouble"][0] and run.links() == {}


def test_a_large_answer_is_cut_off(run, monkeypatch):
    monkeypatch.setattr(config, "MAX_TTI_REPORT_BYTES", 2000)
    summary = run(Tti({**small(), ONE: text_of(body="x" * 3000)}))
    assert "over the cap" in summary["trouble"][0] and run.links() == {}


@pytest.mark.parametrize(
    "address",
    ["http://tti.truv.is/reports/{}.md", "https://example.org/reports/{}.md", "https://tti.truv.is.example.org/reports/{}.md", "https://tti.truv.is/handoffs/{}.md", "https://tti.truv.is/reports/../{}.md", "https://tti.truv.is/reports/TT-20261202-2-second.md#{}"],
)
def test_an_address_of_the_index_that_is_not_https_on_the_site(run, address):
    tti = Tti(small())
    index = tti.bodies[URL + "llms.txt"].decode()
    tti.put(URL + "llms.txt", index.replace(f"https://tti.truv.is/reports/{ONE}.md", address.format(ONE)).encode())
    summary = run(tti)
    assert run.links() == {} and any("not one of this report" in line for line in summary["trouble"])
    assert {(r.url.scheme, r.url.host) for r in tti.log} == {("https", config.TTI_HOST)} and not any("handoffs" in p for p in tti.asked())


def test_an_index_that_names_a_report_twice_or_another_page(run):
    tti = Tti(small())
    index = tti.bodies[URL + "llms.txt"].decode()
    tti.put(URL + "llms.txt", (index + f"\n  - [TT-20261201-1 markdown source]({URL}reports/TT-20261201-1-other.md): x\n").encode())
    assert "names 2 sources" in run(tti)["trouble"][0] and run.links() == {}
    tti.put(URL + "llms.txt", index.replace(f"{ONE}.html", "TT-20261201-1-other.html").encode())
    assert "another page" in run(tti)["trouble"][0]


@pytest.mark.parametrize(
    "page, body, message",
    [
        ("feed.xml", b"<rss><channel></channel></rss>", "does not say when the site was built"),
        ("feed.xml", b"<rss><channel><lastBuildDate>yesterday</lastBuildDate></channel></rss>", "does not say when"),
        ("feed.xml", b"<rss><channel><lastBuildDate>Fri, 01 Jan 2038 00:00:00 +0000</lastBuildDate></channel></rss>", "in the future"),
        ("feed.xml", b"<rss>", "is not XML"),
        ("feed.xml", b'<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss>&x;</rss>', "document type"),
        ("sitemap.xml", b"\x00\x01", "is not XML"),
        ("llms.txt", b"<html>404</html>", "lists no report"),
        ("llms.txt", b"", "lists no report"),
    ],
)
def test_a_page_with_another_form_changes_nothing(run, page, body, message):
    tti = Tti(small())
    run(tti)
    before = run.raw()
    tti.put(URL + page, body)
    with pytest.raises(PipelineError, match=message):
        run(tti)
    assert run.raw() == before


def test_a_page_that_cannot_be_read_changes_nothing(run):
    for page in ("llms.txt", "feed.xml", "sitemap.xml"):
        tti = Tti(small())
        tti.status[URL + page] = 404
        with pytest.raises(PipelineError, match="nothing was changed"):
            run(tti)
    assert not (run.content / "intel" / "tti.json").exists()


def test_a_site_that_went_back_or_lost_its_reports(run):
    reports = {f"TT-20261201-{n}-x": text_of(cves=f"CVE-2026-{1000 + n}") for n in range(1, 21)}
    run(Tti(reports))
    before = run.raw()
    with pytest.raises(PipelineError, match="refuse data that goes back"):
        run(Tti(reports, built="Thu, 24 Dec 2026 00:00:00 +0000"))
    fewer = dict(list(reports.items())[:17])
    with pytest.raises(PipelineError, match="lists 17 reports, and it had 20"):
        run(Tti(fewer))
    assert run.raw() == before
    assert run(Tti(fewer), accept_missing=True)["changes"]["taken_out"] == 3


# --- links that come and go --------------------------------------------------------------------------


def test_a_report_that_disappears_takes_its_link_along(run):
    run(Tti(small()))
    rest = {name: text for name, text in small().items() if name != ONE}
    summary = run(Tti(rest), accept_missing=True)
    assert run.links() == {} and summary["changes"]["taken_out"] == 1 and "not in the index of the site any more" in run.report()


def test_a_report_that_the_index_names_and_the_site_does_not_have(run):
    run(Tti(small()))
    tti = Tti(small())
    tti.status[f"{URL}reports/{ONE}.md"] = 404
    summary = run(tti)
    assert run.links() == {} and "does not have it" in summary["trouble"][0] and "HTTP 404" in run.report()


def test_a_report_that_cannot_be_read_now_keeps_its_link(run, tmp_path):
    run(Tti(small()))
    before = run.raw()
    tti = Tti(small())
    tti.status[f"{URL}reports/{ONE}.md"] = 500
    assert "What was read earlier is used" in run(tti)["trouble"][0] and run.raw() == before
    # Also on a machine without the cache, as in a workflow.
    shutil.rmtree(run.work)
    assert "Its links stay as they are" in run(tti)["trouble"][0] and run.raw() == before
    # A person can take it out all the same.
    run.decide(refuse("CVE-2026-0001", "TT-20261201-1"))
    assert run(tti)["linked"] == [] and "refused by a person" in run.report()


@pytest.mark.parametrize(
    "text, why",
    [
        (text_of("The first", "none. CVE-2026-0001 was not used"), "begins with"),
        (text_of("The first", "CVE-2026-0001", OBSERVED), "observed, and not that this CVE was exploited"),
        (text_of("The first", "CVE-2026-0009"), "no longer names this CVE"),
        (text_of("The first", "CVE-2026-0001", status="Retracted"), "the status is none of"),
        (b"\xff\xfe", "no longer names this CVE"),
    ],
    ids=["denied", "weaker words", "another CVE", "taken back", "unreadable"],
)
def test_a_link_whose_proof_is_gone_goes(run, text, why):
    run(Tti({ONE: small()[ONE]}))
    assert list(run.links()) == [("CVE-2026-0001", "TT-20261201-1")]
    summary = run(Tti({ONE: text}))
    assert ("CVE-2026-0001", "TT-20261201-1") not in run.links() and summary["changes"]["taken_out"] == 1
    assert why in run.report().split("## Taken out")[1].split("##")[0].replace("\\", "")


def test_the_same_site_gives_the_same_bytes(run, tmp_path, content):
    run(Tti(small()))
    first = run.raw()
    # Read again from nothing, at another time: the link did not change, so its time stays.
    shutil.rmtree(run.work)
    run(Tti(small()), now=NOW + timedelta(hours=5))
    assert run.raw() == first
    # Another day of the site is another file, and only its date is new.
    run(Tti(small(), built="Sat, 26 Dec 2026 00:00:00 +0000"), now=LATER)
    assert json.loads(run.raw()) == {**json.loads(first), "feed_time": "2026-12-26T00:00:00Z"}


def test_a_new_date_is_a_changed_link(run):
    run(Tti({ONE: small()[ONE]}))
    summary = run(Tti({ONE: small()[ONE].replace(b"2026-12-01", b"2026-12-20")}), now=NOW + timedelta(hours=1))
    assert summary["changes"] == {"new": 0, "changed": 1, "taken_out": 0}
    link = run.links()[("CVE-2026-0001", "TT-20261201-1")]
    assert (link["last_reported"], link["read_at"]) == ("2026-12-20", "2026-12-25T13:00:00Z")
    assert "the latest activity" in run.report()


# --- decisions of people --------------------------------------------------------------------------------


def confirm(statement, cve="CVE-2026-0002", report="TT-20261202-2", day="2026-12-25"):
    return (
        f"format: provaset-intel-review/1\nconfirmed:\n  - report: {report}\n    cve: {cve}\n    statement: '{statement}'\n"
        f"    confirmed_by: Jane Example\n    confirmed_on: {day}\nrefused: []\n"
    )


def refuse(cve, report):
    return f"format: provaset-intel-review/1\nconfirmed: []\nrefused:\n  - report: {report}\n    cve: {cve}\n    refused_by: Jane Example\n    refused_on: 2026-12-25\n    reason: The attempt failed.\n"


def test_a_person_confirms_a_link(run):
    tti = Tti(small())
    run(tti)
    assert "used for a later step" in run.report() and "https://example.org/used" in run.report()
    run.decide(confirm(run.statement()))
    summary = run(tti)
    link = run.links()[("CVE-2026-0002", "TT-20261202-2")]
    assert (link["activity"], link["made_by"], link["confirmed_by"], link["confirmed_on"]) == ("observed in the wild", "person", "Jane Example", "2026-12-25")
    assert link["proofs"] == ["https://example.org/used"]  # and not the address about the campaign
    assert summary["waiting"] == [] and "1 of the 2 links were confirmed by a person" in run.report()
    # New dates do not end a confirmation. New words do.
    tti.reports[TWO] = text_of("The second", USED, OBSERVED.replace("2026-12-01", "2026-12-20"))
    tti.lay_out()
    assert len(run(tti)["linked"]) == 2
    tti.reports[TWO] = text_of("The second", USED + ". It failed", OBSERVED)
    tti.lay_out()
    summary = run(tti)
    assert summary["linked"] == ["CVE-2026-0001"] and "the report says something else since then" in run.report()


def test_a_confirmation_cannot_beat_a_denial(run):
    tti = Tti(small())
    run(tti)
    run.decide(confirm(run.statement()))
    tti.reports[TWO] = text_of("The second", "none. CVE-2026-0002 was named by mistake", OBSERVED)
    tti.lay_out()
    summary = run(tti)
    assert summary["linked"] == ["CVE-2026-0001"] and "the report now denies it" in summary["trouble"][0]


def test_a_confirmation_without_a_proof_waits(run):
    bare = OBSERVED.replace(" [VERIFIED: https://example.org/campaign]", "")
    tti = Tti({TWO: text_of("The second", "CVE-2026-0002, used later", bare)})
    run(tti)
    run.decide(confirm(run.statement()))
    assert run(tti)["linked"] == [] and "no address as proof" in run.report()


def test_the_campaign_is_no_proof_when_the_source_of_the_use_cannot_be_named(run):
    from provaforge.config import DENIED_HOST_SUFFIXES

    line = f"CVE-2026-0002, used in one case [VERIFIED: https://www.{DENIED_HOST_SUFFIXES[0]}/blog]"
    tti = Tti({TWO: text_of("The second", line, OBSERVED)})
    run(tti)
    assert "a confirmation makes no link" in run.report() and DENIED_HOST_SUFFIXES[0] not in run.report()
    run.decide(confirm(run.statement()))
    assert run(tti)["linked"] == [] and "https://example.org/campaign" not in json.dumps(list(run.links().values()))


def test_a_person_refuses_a_link_of_the_rule(run):
    tti = Tti(small())
    run(tti)
    run.decide(refuse("CVE-2026-0001", "TT-20261201-1"))
    summary = run(tti)
    assert summary["linked"] == [] and summary["refused"] == 1 and "The attempt failed" in run.report()
    # The file of before does not get past a release either.
    run.decide(REVIEW)
    run(tti)
    run.decide(refuse("CVE-2026-0001", "TT-20261201-1"))
    with pytest.raises(PipelineError, match="was refused"):
        links_file.index_entries(run.content, NOW)


def test_a_decision_about_nothing_is_named(run):
    run.decide(confirm("0" * 64, report="TT-20261202-9"))
    assert "not in the index" in run(Tti(small()))["trouble"][0]
    run.decide(refuse("CVE-2026-0009", "TT-20261201-1"))
    assert "does not name this CVE" in run(Tti(small()))["trouble"][0]


@pytest.mark.parametrize(
    "text, message",
    [
        (REVIEW.replace("review/1", "review/2"), "format"),
        ("format: provaset-intel-review/1\nconfirmed: []\nconfirmed: []\nrefused: []\n", "stands twice"),
        (confirm("0" * 63), "statement"),
        (confirm("0" * 64, day="2026-12-26"), "in the future"),
        (confirm("0" * 64, day="2026-02-30"), "is no day"),
        (confirm("0" * 64).replace("Jane Example", "''"), "confirmed_by"),
        (confirm("0" * 64).replace("refused: []\n", "") + refuse("CVE-2026-0002", "TT-20261202-2").split("confirmed: []\n")[1], "stand twice"),
        ("- nothing", "object"),
    ],
)
def test_a_wrong_review_file_stops_the_run(run, text, message):
    run.decide(text)
    tti = Tti(small())
    with pytest.raises(PipelineError, match=message):
        run(tti)
    assert tti.log == []


def test_a_missing_review_file_stops_the_run(run):
    (run.content / "intel" / "tti-review.yaml").unlink()
    with pytest.raises(PipelineError, match="cannot read"):
        run(Tti(small()))


# --- the change report -------------------------------------------------------------------------------------


def test_text_of_a_report_does_no_harm_in_the_change_report(run):
    evil = "CVE-2026-0002 @everyone <img src=x onerror=alert(1)> [click](https://evil.example) ``` ## Heading"
    run(Tti({TWO: text_of("A [title](https://evil.example) <b> @team #1 *x*", evil, OBSERVED)}))
    text = run.report()
    lines = [line for line in text.splitlines() if "onerror" in line]
    assert lines and all(line.startswith("    ") for line in lines)
    title = next(line for line in text.splitlines() if "evil.example" in line and not line.startswith("    "))
    assert r"\[title\]\(https://evil.example\)" in title and r"\<b\>" in title and r"\@team" in title


def test_the_change_report_counts_what_is_only_mentioned(run):
    run(Tti(small()))
    assert "1 CVE is named in 1 report outside of the CVEs line" in run.report()


# --- the file and the command --------------------------------------------------------------------------------


def test_the_real_heads_give_the_links_of_the_day(run):
    """The committed file came from all 351 reports. The 30 that name a CVE give the same links."""
    run(Tti(all_reports(), changed="2026-12-24"))
    committed = read_json(REPO_ROOT / "content" / "intel" / "tti.json")
    if committed["feed_time"] == "2026-12-25T00:00:00Z":
        strip = lambda links: [{k: v for k, v in link.items() if k != "read_at"} for link in links]  # noqa: E731
        by_rule = [link for link in committed["links"] if link["made_by"] == "rule"]
        assert strip(run.links().values()) == strip(by_rule)
    assert len(run.links()) == 12


def test_the_committed_files_pass_every_check():
    entries = links_file.index_entries(REPO_ROOT / "content", NOW + timedelta(days=36500))
    raw = (REPO_ROOT / "content" / "intel" / "tti.json").read_bytes()
    assert entries[0]["size"] == len(raw) and schemas.schema_errors(schemas.INTEL_REF, json.loads(raw)) == []


def test_only_title_words_and_dates_are_stored(run):
    run(Tti(all_reports()))
    allowed = {"id", "report", "title", "url", "activity", "last_reported", "as_of", "proofs", "made_by", "read_at"}
    assert all(set(link) <= allowed for link in run.links().values())
    assert "MadPot" not in run.raw().decode() and "NtSystem" not in run.raw().decode()


GOOD_LINK = {
    "id": "CVE-2026-0001", "report": "TT-20261201-1", "title": "The first", "url": f"{URL}reports/{ONE}.html", "activity": "exploited in the wild",
    "last_reported": "2026-12-01", "as_of": "2026-12-24", "proofs": ["https://example.org/proof"], "made_by": "rule", "read_at": "2026-12-25T12:00:00Z",
}


def changed(**fields):
    return {k: v for k, v in {**GOOD_LINK, **fields}.items() if v is not None}


@pytest.mark.parametrize(
    "links, message",
    [
        ([changed(url=f"http://tti.truv.is/reports/{ONE}.html")], "url"),
        ([changed(url=f"https://example.org/reports/{ONE}.html")], "not the https address of this report"),
        ([changed(url=f"{URL}reports/{TWO}.html")], "not the https address of this report"),
        ([changed(url="javascript:alert(1)")], "url"),
        ([changed(proofs=[])], "proofs"),
        ([changed(proofs=["javascript:alert(1)"])], "proofs"),
        ([changed(proofs=["https://localhost/"])], "cannot stand as proof"),
        ([changed(proofs=["https://www." + config.DENIED_HOST_SUFFIXES[0] + "/x"])], "cannot stand as proof"),
        ([changed(activity="observed in the wild")], "activity"),
        ([changed(activity="no in-the-wild use reported")], "activity"),
        ([changed(made_by="person")], "confirmed_by"),
        ([changed(confirmed_by="Jane Example")], "Jane Example"),
        ([changed(title="A\nB")], "title"),
        ([changed(title="A\u202eB")], "title"),
        ([changed(as_of="2026-02-30")], "is no day"),
        ([changed(as_of="2026-11-30")], "later than the day of the statement"),
        ([changed(id="CVE-2026-1")], "id"),
        ([changed(summary="text of the report")], "summary"),
        ([GOOD_LINK, GOOD_LINK], "one stands twice"),
        ([changed(id="CVE-2026-0002"), GOOD_LINK], "not in order"),
    ],
)
def test_a_file_that_a_scanner_would_refuse(links, message):
    good = links_file.document("2026-12-25T00:00:00Z", 3, [GOOD_LINK])
    links_file.check(pretty_json(good), "x")
    with pytest.raises(PipelineError, match=message):
        links_file.check(pretty_json({**good, "links": links}), "x")


def test_a_file_that_somebody_edited():
    raw = pretty_json(links_file.document("2026-12-25T00:00:00Z", 3, [GOOD_LINK]))
    for edited in (raw + b"\n", raw.replace(b'"reports": 3', b'"reports": 2, "reports": 3'), raw.replace(b"TRUV.IS\"", b"Someone\"")):
        with pytest.raises(PipelineError, match="not written the way|publisher"):
            links_file.check(edited, "x")
    with pytest.raises(PipelineError, match="is not JSON"):
        links_file.check(b"{", "x")


def test_the_command(run, monkeypatch, capsys):
    tti = Tti(small())
    monkeypatch.setattr(site_module, "Site", lambda cache, **options: tti.reader(cache, **{k: v for k, v in options.items() if k != "pause"}))
    arguments = ["intel", "--content", str(run.content), "--work", str(run.work)]
    assert cli.main(arguments) == 0
    assert json.loads(capsys.readouterr().out)["linked"] == ["CVE-2026-0001"]
    assert cli.main([*arguments, "--check"]) == 0
    assert json.loads(capsys.readouterr().out)["links"] == 1
    tti.log.clear()
    assert cli.main([*arguments, "--offline"]) == 0 and tti.log == []
    tti.status[f"{URL}reports/{TWO}.md"] = 404
    assert cli.main(arguments) == 1  # complete, and there is something to look at first
    tti.status[URL + "llms.txt"] = 404
    assert cli.main(arguments) == 2


def test_offline_without_a_cache(run):
    with pytest.raises(PipelineError, match="offline mode opens no connection"):
        run(Tti(small()), offline=True)


def test_a_damaged_cache_is_read_again(run):
    run(Tti(small()))
    (run.work / site_module.CACHE_FILE).write_text("{")
    tti = Tti(small())
    assert run(tti)["trouble"] == [] and len(tti.log) == 7
