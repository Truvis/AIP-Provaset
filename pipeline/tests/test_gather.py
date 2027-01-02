""""provaforge gather": one run for everything that is no package of a Linux distribution, and what stays when a source fails."""

from __future__ import annotations

import errno
import gzip
import json
import shutil
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import listsite
import msrcsite
import pytest
from conftest import fake_provaset
from feedsite import KEV, Site
from test_advisories import branch, csaf, flaw, nvd_answer
from test_bundle_prepared import DEV, documents

from provaforge.advisories import f5, sonicwall
from provaforge.advisories.publishers import PUBLISHERS
from provaforge.bundles import makers
from provaforge.bundles.build import build
from provaforge.bundles.download import Downloads
from provaforge.bundles.model import FeedError
from provaforge.cvelist import texts, vmware
from provaforge.cvelist.record import ARCHIVE_URL
from provaforge.gather import cvelist, run, steps
from provaforge.gather.kinds import NETWORK, PROGRAMS, WINDOWS, kind_of
from provaforge.lists import build as lists
from provaforge.release import release
from provaforge.util import PipelineError, read_json

NOW = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
FIRST, SECOND = "2026-12-26T03:00:00.100Z", "2026-12-26T11:00:00.200Z"

XE = "https://www.cisco.com/.well-known/csaf/2099/cisco-sa-xe-1.json"


def record(cve: str, cna: str, product: str, versions: list[dict], *, words: str = "A flaw. It is bad.", refs: tuple[str, ...] = (), changed: str = "2026-12-26T02:00:00.000Z", **more) -> bytes:
    return json.dumps({
        "dataType": "CVE_RECORD", "dataVersion": "5.2",
        "cveMetadata": {"cveId": f"CVE-{cve}", "state": "PUBLISHED", "assignerShortName": cna, "datePublished": "2026-12-01T00:00:00.000Z", "dateUpdated": changed},
        "containers": {
            "cna": {"title": f"A flaw of {product}", "affected": [{"vendor": more.get("vendor", cna), "product": product, "versions": versions}], "descriptions": [{"lang": "de", "value": "Nein"}, {"lang": "en", "value": words}],
                    "references": [{"url": url} for url in refs], "credits": [{"lang": "en", "value": "Jane Example"}]},
            "adp": [{"title": "CISA", "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}}]}],
        },
    }).encode()  # fmt: skip


def below(start: str, end: str) -> list[dict]:
    return [{"version": start, "lessThan": end, "status": "affected", "versionType": "custom"}]


def withdrawn(cve: str) -> bytes:
    return json.dumps({"cveMetadata": {"cveId": f"CVE-{cve}", "state": "REJECTED", "assignerShortName": "acme", "dateUpdated": "2026-12-26T10:00:00.000Z"}, "containers": {"cna": {}}}).encode()


RECORDS = {
    "2024-0001": record("2024-0001", "acme", "Kettle", below("1", "2")),
    "2099-0001": record("2099-0001", "microsoft", msrcsite.S25, below("10.0.26100.0", "10.0.26100.34029")),
    "2099-1000": record("2099-1000", "fortinet", "FortiOS", below("7.0.0", "7.0.4"), refs=("https://fortiguard.fortinet.com/psirt/FG-IR-99-015",)),
    "2099-10000": record("2099-10000", "cisco", "Cisco IOS XE Software", [{"version": "17.9.4", "status": "affected"}], refs=("https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-xe-1",)),
    "2099-1001": record("2099-1001", "zabbix", "Zabbix", below("7.0.0", "7.0.4"), vendor="Zabbix"),
}


def archive(records: dict[str, bytes], time: str = FIRST) -> bytes:
    """The whole list, with its files in the order of git."""
    names = {f"cves/{cvelist.place(cve)}": body for cve, body in records.items()}
    names |= {"README.md": b"hello", "cves/delta.json": json.dumps({"fetchTime": time}).encode(), "cves/deltaLog.json": b"[]"}
    return listsite.tarred(dict(sorted(names.items())), "cvelistV5-main")


def log(*runs: tuple[str, dict[str, str]]) -> bytes:
    """The log of changes: (when, flaw -> when it changed), the newest first."""
    return json.dumps([{"fetchTime": time, "new": [], "updated": [{"cveId": f"CVE-{cve}", "dateUpdated": day} for cve, day in changed.items()]} for time, changed in runs]).encode()


def one_record(cve: str) -> str:
    return cvelist.RECORD_URL.format(place=cvelist.place(cve))


LOG = cvelist.LOG_URL


def releases(kind: str) -> bytes:
    if kind == "vcenter":
        return json.dumps({"data": {"vcenterReleases": [{"fullName": f"vCenter Server 8.0 U3{chr(97 + n % 9)}", "build": 24000000 + n % 9} for n in range(vmware.LEAST[kind])]}}).encode()
    return json.dumps({"data": {"esxiReleases": [{"patchRelease": "ESXi670-202011001", "build": 17000000} for _ in range(vmware.LEAST[kind])]}}).encode()


F5_PAGE = ("<table>" + "".join(f"<tr><td>{n}-1</td><td>CVE-2099-{4000 + n}</td><td>K1</td><td>words</td><td>17.1.1.1</td></tr>" for n in range(12)) + "</table>").encode()
XE_NOTICE = json.dumps(csaf([branch("vendor", "Cisco", branch("product_family", "Cisco IOS XE Software", branch("product_version", "17.9", branch("service_pack", "17.9.4a", id="1"))))], {**flaw(known_affected=["1"]), "cve": "CVE-2099-10000"})).encode()


@pytest.fixture
def site(monkeypatch):
    for name, spec in lists.LISTS.items():
        monkeypatch.setitem(lists.LISTS, name, replace(spec, least=1))
    msrcsite.make_small(monkeypatch)
    monkeypatch.setattr(steps.readers, "LEAST_KEV", 1)
    kev = json.loads((Path(__file__).parent / "fixtures" / "feeds" / "kev.json").read_bytes())
    pages = {
        **listsite.pages(), **msrcsite.site_pages(),
        KEV: json.dumps(kev).encode(), ARCHIVE_URL: archive(RECORDS), LOG: log((FIRST, {}), ("2026-11-27T00:00:00.000Z", {})),
        PUBLISHERS["cisco"].lists[0]: b'"2099/cisco-sa-xe-1.json","2026-12-01T00:00:00Z"\n', XE: XE_NOTICE,
        PUBLISHERS["panw"].lists[0]: b"",
        sonicwall.URL: json.dumps([]).encode(), vmware.VCENTER_URL: releases("vcenter"), vmware.ESXI_URL: releases("esxi"),
        **dict.fromkeys(f5.URLS, F5_PAGE),
    }  # fmt: skip
    return Site(pages)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock():
    return Clock()


def store(tmp_path, site, clock) -> cvelist.Store:
    return cvelist.Store(tmp_path / "work" / "cvelist", transport=httpx.MockTransport(site.answer), sleep=lambda s: None, clock=clock, least=1)


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in gzip.decompress(path.read_bytes()).splitlines()]


# --- the CVE List --------------------------------------------------------------------------------


def test_what_stays_of_the_whole_list(tmp_path, site, clock):
    one = store(tmp_path, site, clock)
    assert one.bring_up_to_date() == cvelist.Done(True, 5, "2026-12-26T03:00:00Z")
    kept, titles = lines(one.records), lines(one.texts())
    # In the order of the archive: 10xxx comes before 1xxx there.
    assert [r["cveMetadata"]["cveId"] for r in kept] == ["CVE-2099-0001", "CVE-2099-10000", "CVE-2099-1000", "CVE-2099-1001"]
    assert "credits" not in kept[0]["containers"]["cna"] and kept[0]["containers"]["cna"]["descriptions"] == [{"lang": "en", "value": "A flaw. It is bad."}]
    assert titles == [{"id": "2024-0001", "title": "A flaw of Kettle", "cvss_v3": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]


def test_a_night_is_as_good_as_the_whole_list(tmp_path, site, clock):
    one = store(tmp_path, site, clock)
    one.bring_up_to_date()
    now = {
        **RECORDS,
        "2099-1000": record("2099-1000", "fortinet", "FortiOS", below("7.0.0", "7.0.9"), changed="2026-12-26T10:00:00.000Z"),  # changed
        "2099-0999": record("2099-0999", "fortinet", "FortiOS", below("7.4.0", "7.4.2"), changed="2026-12-26T10:00:00.000Z"),  # new
        "2024-0001": record("2024-0001", "zabbix", "Zabbix", below("6.0.0", "6.0.1"), vendor="Zabbix", changed="2026-12-26T10:00:00.000Z"),  # now about one of our programs
        "2099-1001": withdrawn("2099-1001"),
    }
    changed = {cve: "2026-12-26T10:00:00.000Z" for cve in now if now[cve] is not RECORDS.get(cve)}
    for cve in changed:
        site.put(one_record(cve), now[cve])
    site.put(LOG, log((SECOND, changed), (FIRST, {"2099-0001": "2026-12-26T02:00:00.000Z"}), ("2026-11-27T00:00:00.000Z", {})))
    before = len(site.log)
    assert one.bring_up_to_date() == cvelist.Done(False, 4, "2026-12-26T11:00:00Z")
    assert len(site.log) - before == 5  # the log and four records, and nothing that was known
    whole = cvelist.Store(tmp_path / "other", transport=httpx.MockTransport(Site({ARCHIVE_URL: archive(now, SECOND)}).answer), sleep=lambda s: None, clock=clock, least=1)
    whole.bring_up_to_date()
    assert lines(one.records) == lines(whole.records) and lines(one.texts()) == lines(whole.texts())
    # Nothing changed since: one request, and no new file.
    names = sorted(p.name for p in one.directory.iterdir())
    assert one.bring_up_to_date().changed == 0 and sorted(p.name for p in one.directory.iterdir()) == names


def test_a_record_that_the_servers_do_not_have_yet(tmp_path, site, clock):
    one = store(tmp_path, site, clock)
    one.bring_up_to_date()
    day = "2026-12-26T10:00:00.000Z"
    site.put(LOG, log((SECOND, {"2099-1000": day, "2099-2000": day}), ("2026-11-27T00:00:00.000Z", {})))
    site.put(one_record("2099-1000"), RECORDS["2099-1000"])  # a copy from before the change
    one.bring_up_to_date()
    assert set(one.state()["waiting"]) == {"2099-1000", "2099-2000"}
    site.put(one_record("2099-1000"), record("2099-1000", "fortinet", "FortiOS", below("7.0.0", "7.0.9"), changed=day))
    site.put(one_record("2099-2000"), record("2099-2000", "acme", "Kettle", below("1", "2"), changed=day))
    assert one.bring_up_to_date().changed == 2 and one.state()["waiting"] == {}
    # One that never comes is given up after three days.
    site.put(LOG, log(("2026-12-26T11:30:00.000Z", {"2099-3000": day}), ("2026-11-27T00:00:00.000Z", {})))
    one.bring_up_to_date()
    clock.now += timedelta(days=4)
    one.bring_up_to_date()
    assert one.state()["waiting"] == {}


@pytest.mark.parametrize("why, make", [
    ("there is no copy", lambda one, site, clock, patch: (one.directory / cvelist.STATE).unlink()),
    ("there is no copy", lambda one, site, clock, patch: one.records.write_bytes(b"cut off")),
    ("the tables of this program changed", lambda one, site, clock, patch: patch.setattr(cvelist, "tables", lambda: "other")),
    ("a month ago", lambda one, site, clock, patch: setattr(clock, "now", NOW + timedelta(days=31))),
    ("more changed than", lambda one, site, clock, patch: site.put(LOG, log(("2026-12-26T10:00:00.000Z", {})))),  # the log begins behind the last run
    ("more changed than", lambda one, site, clock, patch: patch.setattr(cvelist, "MOST_SINGLE", -1)),
    ("could not be read", lambda one, site, clock, patch: site.status.update({LOG: 403})),
])  # fmt: skip
def test_when_the_whole_list_is_read_again(tmp_path, site, clock, monkeypatch, capsys, why, make):
    one = store(tmp_path, site, clock)
    one.bring_up_to_date()
    make(one, site, clock, monkeypatch)
    capsys.readouterr()
    assert one.bring_up_to_date().whole and why in capsys.readouterr().err
    assert len(lines(one.records)) == 4


def test_a_whole_list_that_cannot_be_used_changes_nothing(tmp_path, site, clock, monkeypatch):
    one = store(tmp_path, site, clock)
    one.bring_up_to_date()
    before = {p.name: p.read_bytes() for p in one.directory.iterdir()}
    monkeypatch.setattr(cvelist, "tables", lambda: "other")
    good = site.bodies[ARCHIVE_URL]
    wrong = dict(RECORDS)
    del wrong["2099-0001"]
    unsorted = listsite.tarred({f"cves/{cvelist.place(cve)}": RECORDS[cve] for cve in ("2099-1001", "2024-0001")} | {"cves/delta.json": b"{}"})
    for body, message in (
        (good[: len(good) // 2], "damaged or cut off"), (b"<html>Please come back later</html>", "damaged or cut off"), (archive(wrong), "only 4 records"), (unsorted, "another order"),
        (listsite.tarred({f"cves/{cvelist.place(cve)}": body for cve, body in sorted(RECORDS.items(), key=lambda kv: cvelist.place(kv[0]))}), "does not say from when"),
        (archive({**RECORDS, "2099-1001": b"[]"}), "do not have the known form"),
    ):  # fmt: skip
        site.put(ARCHIVE_URL, body)
        with pytest.raises(FeedError, match=message):
            one.bring_up_to_date()
        assert {p.name: p.read_bytes() for p in one.directory.iterdir()} == before
    site.status[ARCHIVE_URL] = 403
    asked = len(site.log)
    with pytest.raises(FeedError, match="HTTP 403"):
        one.bring_up_to_date()
    assert len(site.log) == asked + 1  # nobody knocks a second time


# --- the notices of single makers ----------------------------------------------------------------


def context(tmp_path, site, days: int = 0) -> steps.Context:
    now = NOW + timedelta(days=days)
    return steps.Context(tmp_path / "work", now=now, net={"transport": httpx.MockTransport(site.answer), "sleep": lambda s: None, "clock": lambda: now}, least=1)


def go(tmp_path, site, *kinds, days: int = 0) -> dict[str, dict]:
    result = run.gather(context(tmp_path, site, days), kinds or (PROGRAMS, WINDOWS, NETWORK), runner=run.Here)
    assert result == run.read(tmp_path / "work")
    return {source["id"]: source for source in result["sources"]}


def rows_of(tmp_path) -> dict[str, dict]:
    """What the last run left: name of the file -> what it says."""
    return {path.name.removesuffix(".jsonl.gz"): makers.check(f"rows/{path.name}", gzip.decompress(path.read_bytes())).said() for path in (tmp_path / "work" / "rows").glob("*/rows/*.jsonl.gz")}


def test_one_run_makes_everything_and_the_next_one_asks_only_for_what_is_new(tmp_path, site):
    site.put(steps.fortinet.CVRF_URL.format(number="FG-IR-99-015"), b"no notice")
    said = go(tmp_path, site)
    assert {i for i, one in said.items() if one["status"] != "new"} == set(), said
    assert {"cve-list", "cisco", "panw", "fortinet", "sonicwall", "f5", "virten", "nvd", "microsoft-windows", "microsoft-products", "maker-tomcat", "maker-apple"} <= said.keys()
    made = rows_of(tmp_path)
    assert {"fortios-all", "iosxe-all", "windows-server-2025", "microsoft-365-apps-all", "maker-tomcat-all", "macos-all", "programs-all", "windows-programs-all"} <= made.keys()
    # The record names 17.9.4, and only Cisco's own notice names 17.9.4a.
    assert set(made["iosxe-all"][("iosxe", "2099-10000")]["listed"]) == {"17.9.4", "17.9.4a"}
    assert {kind_of(header) for directory in steps.directories_of(tmp_path / "work") for path in directory.glob("rows/*") for header in documents(path)[:1]} == {PROGRAMS, WINDOWS, NETWORK}
    # Every flaw has its title, the one that only a notice names too.
    assert texts.read(tmp_path / "work" / "rows" / "network")["2099-1000"]["title"] == "A flaw of FortiOS"

    asked = len(site.log)
    go(tmp_path, site)
    again = [str(request.url) for request in site.log[asked:]]
    assert XE not in again and ARCHIVE_URL not in again and not [url for url in again if "/cvrf/v3.0/cvrf/" in url], again
    assert rows_of(tmp_path) == made


def test_the_nvd_fills_the_second_system_of_a_record(tmp_path, site):
    """The record gives versions of Connect Secure and says nothing about Policy Secure, which has the same flaw. Found when the
    first whole run lacked two flaws that a list made by hand had."""
    cve = "2099-5000"
    kev = json.loads(site.bodies[KEV])
    kev["vulnerabilities"] += [{**kev["vulnerabilities"][0], "cveID": f"CVE-{cve}", "vendorProject": "Ivanti", "product": "Connect Secure and Policy Secure"},
                               {**kev["vulnerabilities"][0], "cveID": "CVE-2099-5001", "vendorProject": "Ivanti", "product": "Sentry"}]
    site.put(KEV, json.dumps({**kev, "count": len(kev["vulnerabilities"])}).encode())
    said = nvd_answer(("a:ivanti:connect_secure:9.0:r3:*:*:*:*:*:*", {}), ("a:ivanti:policy_secure:9.0:r3:*:*:*:*:*:*", {}))
    said["vulnerabilities"][0]["cve"]["id"] = f"CVE-{cve}"
    site.put(steps.nvd.API_URL.format(cve=f"CVE-{cve}"), json.dumps(said).encode())
    site.put(ARCHIVE_URL, archive({**RECORDS, cve: record(cve, "ivanti", "Connect Secure", [{"version": "9.1R1", "status": "affected"}])}))
    assert go(tmp_path, site, NETWORK)["nvd"]["status"] == "new"
    made = rows_of(tmp_path)
    assert "9.0R3" in made["ivanti-policy-secure-all"][("ivanti-policy-secure", cve)]["listed"]
    assert "9.0R3" not in json.dumps(made["ivanti-connect-secure-all"][("ivanti-connect-secure", cve)])  # its own maker speaks
    assert not [r for r in site.log if "CVE-2099-5001" in str(r.url)]  # no row is about that product


def test_only_one_kind(tmp_path, site):
    said = go(tmp_path, site, NETWORK)
    assert not [i for i in said if i.startswith(("microsoft", "maker"))]
    assert [d.name for d in steps.directories_of(tmp_path / "work")] == ["network"]


def test_a_maker_that_does_not_answer_keeps_its_rows(tmp_path, site):
    before = go(tmp_path, site) and rows_of(tmp_path)
    site.status.update({PUBLISHERS["cisco"].lists[0]: 403, msrcsite.months.INDEX_URL: 500, "https://tomcat.apache.org/security-9.html": 503})
    said = go(tmp_path, site, days=1)
    assert {i for i, one in said.items() if one["status"] == "kept"} == {"cisco", "microsoft-windows", "microsoft-products", "maker-tomcat"}
    assert "refuses with HTTP 403" in said["cisco"]["message"] and said["cisco"]["time"]
    assert rows_of(tmp_path) == before


def test_a_page_with_another_form_keeps_what_was_read_before(tmp_path, site):
    before = go(tmp_path, site) and rows_of(tmp_path)
    page = b"<html>We have moved</html>"
    site.put(PUBLISHERS["cisco"].lists[0], b'"2099/cisco-sa-xe-1.json","2026-12-24T00:00:00Z"\n')
    for url in (XE, f5.URLS[0], vmware.ESXI_URL, msrcsite.products.SHAREPOINT_URL, "https://httpd.apache.org/security/vulnerabilities_24.html"):
        site.put(url, page)
    said = go(tmp_path, site, days=1)
    assert {i for i, one in said.items() if one["status"] == "kept"} == {"cisco", "f5", "virten", "microsoft-products", "maker-httpd"}
    assert "came in a form that is not known" in said["cisco"]["message"] and "SharePoint" in said["microsoft-products"]["message"]
    after = rows_of(tmp_path)
    # The other products of Microsoft have new files. Those of SharePoint are missing here, and the bundle keeps the ones in use.
    assert before.keys() - after.keys() == {n for n in before if n.startswith("sharepoint")}
    assert {name: rows for name, rows in before.items() if name in after} == after


def test_a_list_of_a_maker_that_shrank_waits_for_a_person(tmp_path, site):
    before = go(tmp_path, site, PROGRAMS) and rows_of(tmp_path)
    url = "https://api.atlassian.com/vuln-transparency/v1/products"
    document = json.loads(site.bodies[url])
    site.put(url, json.dumps({**document, "products": dict(sorted(document["products"].items())[:1])}).encode())
    said = go(tmp_path, site, PROGRAMS)["maker-atlassian"]
    assert said["status"] == "kept" and "--accept-move maker-atlassian" in said["message"]
    assert rows_of(tmp_path) == before
    result = run.gather(replace(context(tmp_path, site), offline=True, accept=("maker-atlassian",)), (PROGRAMS,), runner=run.Here)
    assert {s["id"]: s["status"] for s in result["sources"]}["maker-atlassian"] == "new"
    assert 0 < len(rows_of(tmp_path)["maker-atlassian-all"]) < len(before["maker-atlassian-all"])


def test_a_damaged_document_is_fetched_again(tmp_path, site):
    before = go(tmp_path, site, NETWORK) and rows_of(tmp_path)
    (path,) = (tmp_path / "work" / "notices" / "cisco").glob("*xe-1*.gz")
    path.write_bytes(path.read_bytes()[:20])
    assert go(tmp_path, site, NETWORK)["cisco"]["status"] == "new"
    assert rows_of(tmp_path) == before


def stop(tmp_path, site) -> None:
    """A run that somebody stops while Cisco is asked."""

    class Stopped(run.Here):
        def wait(self):
            if self._next[0].id == "cisco":
                raise KeyboardInterrupt
            return super().wait()

    with pytest.raises(KeyboardInterrupt):
        run.gather(context(tmp_path, site, 1), (PROGRAMS, WINDOWS, NETWORK), runner=Stopped)


def test_a_run_that_is_stopped_names_what_it_did_not_get_to(tmp_path, site):
    """On GitHub the time of a run can be over, and the batch is made all the same. It may not take the good words of yesterday."""
    first = go(tmp_path, site)
    assert all(source["status"] == "new" for source in first.values())

    stop(tmp_path, site)
    said = {source["id"]: source for source in run.read(tmp_path / "work")["sources"]}
    assert said["cve-list"]["status"] == "new" and {name for name, source in said.items() if source["status"] != "new"} >= {"cisco", "network"}
    assert said["cisco"]["status"] == "kept" and "was stopped before this was done" in said["cisco"]["message"]


def test_without_the_cve_list_nothing_is_guessed(tmp_path, site):
    site.status[ARCHIVE_URL] = 403
    said = go(tmp_path, site)
    assert said["cve-list"]["status"] == "missing"
    # One sentence, and not one for each step that would have needed it. The lists of the makers of programs go on.
    assert [i for i, one in said.items() if one["status"] != "new"] == ["cve-list"]
    assert set(rows_of(tmp_path)) == {f"{n}-all" for n in ("maker-tomcat", "maker-httpd", "maker-postgresql", "maker-curl", "maker-mozilla", "maker-atlassian", "maker-zimbra", "macos")}


@pytest.mark.parametrize("error, words", [(OSError(errno.ENOSPC, "No space left on device"), "the disk is full"), (MemoryError(), "not enough memory"), (KeyError("x"), "KeyError")])
def test_a_step_that_fails_takes_nothing_with_it(tmp_path, site, monkeypatch, error, words):
    before = go(tmp_path, site) and rows_of(tmp_path)

    def broken(*args, **kwargs):
        raise error

    monkeypatch.setattr(steps.write, "write_devices", broken)
    said = go(tmp_path, site)
    assert said["network"]["status"] == "kept" and words in said["network"]["message"]
    assert rows_of(tmp_path) == before and not list((tmp_path / "work" / "rows").glob(".*"))


def test_a_process_that_the_system_ends(tmp_path, monkeypatch, capsys):
    """A real process, killed as the kernel does it when the memory is full."""
    monkeypatch.setattr(run, "STEPS", {"attacked": steps.STEPS["attacked"]})
    monkeypatch.setattr(run.sys, "executable", "/bin/sh")
    real = run.subprocess.Popen
    monkeypatch.setattr(run.subprocess, "Popen", lambda command, **more: real(["/bin/sh", "-c", "kill -9 $$"], **more))
    (source,) = run.gather(steps.Context(tmp_path / "work", now=NOW), (NETWORK,))["sources"]
    assert source["status"] == "missing" and "because the memory was full" in source["message"]


def test_a_disk_without_room_for_a_result(tmp_path, monkeypatch, capsys):
    """Tried on a full file system: the small file with the result of a step had no room either, so nobody knew the reason."""
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "kev.json").write_text("{}")

    def full(path, value, mode=0o644):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(steps, "write_json", full)
    monkeypatch.setattr(run, "perform", lambda step, ctx: [])
    assert run.main(["attacked", "--work", str(tmp_path / "work"), "--result", str(tmp_path / "result")]) == errno.ENOSPC
    monkeypatch.setattr(run, "STEPS", {"attacked": steps.STEPS["attacked"]})
    real = run.subprocess.Popen
    monkeypatch.setattr(run.subprocess, "Popen", lambda command, **more: real(["/bin/sh", "-c", f"exit {errno.ENOSPC}"], **more))
    (source,) = run.gather(steps.Context(tmp_path / "work", now=NOW), (NETWORK,))["sources"]
    assert (source["status"], source["message"]) == ("kept", "the disk is full")
    monkeypatch.setattr(run, "write_json", full)
    with pytest.raises(PipelineError, match="could not be written: the disk is full"):
        run.gather(steps.Context(tmp_path / "work", now=NOW), (NETWORK,))
    assert not list((tmp_path / "work").glob(".run*"))


def test_a_process_of_its_own_gives_the_same(tmp_path, site):
    ctx = context(tmp_path, site)
    go(tmp_path, site)
    before = rows_of(tmp_path)
    result = run.gather(steps.Context(tmp_path / "work", offline=True, now=NOW), (NETWORK, PROGRAMS))
    assert {s["id"]: s["status"] for s in result["sources"]}["cisco"] == "new", result
    assert rows_of(tmp_path) == before and ctx.work.is_dir()


def test_a_run_that_was_cut_off_between_two_names(tmp_path, site):
    """The old directory has another name already, and the new one is not in its place yet."""
    before = go(tmp_path, site, NETWORK) and rows_of(tmp_path)
    home = tmp_path / "work" / "rows"
    (home / "network").rename(home / ".old-network")
    (tmp_path / "work" / ".run-x").mkdir()
    with pytest.raises(FeedError):
        steps.put(home / "network", lambda directory: (_ for _ in ()).throw(FeedError("no")))
    assert rows_of(tmp_path) == before
    go(tmp_path, site, NETWORK)
    assert rows_of(tmp_path) == before and not list((tmp_path / "work").glob(".run*")) and not list(home.glob(".*"))


def test_two_runs_at_once(tmp_path, site):
    import fcntl

    (tmp_path / "work").mkdir()
    with open(tmp_path / "work" / ".lock", "w", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(PipelineError, match="another run"):
            go(tmp_path, site)


# --- into the content --------------------------------------------------------------------------


def bundle(tmp_path, *, sources=None, **options) -> dict:
    downloads = Downloads(tmp_path / "downloads", offline=True)
    work = tmp_path / "work"
    try:
        return build(tmp_path / "bundles", downloads=downloads, content=tmp_path / "content", only=(), prepared=steps.directories_of(work), sources=(run.read(work) or {"sources": []})["sources"] if sources is None else sources, now=NOW, **options)
    finally:
        downloads.close()


def sign(tmp_path) -> None:
    (tmp_path / "content").mkdir(exist_ok=True)
    release(tmp_path / "content", key=DEV, bundles=tmp_path / "bundles", allow_unreviewed=True, provaset_bin=str(fake_provaset(tmp_path / "scanner")), now=NOW)


def paths(tmp_path) -> set[str]:
    return {entry["path"] for entry in read_json(tmp_path / "content" / "index.json")["bundles"]}


def test_the_report_names_the_maker_that_did_not_answer(tmp_path, site):
    go(tmp_path, site)
    assert bundle(tmp_path)["gate"] == "passed"
    sign(tmp_path)
    site.status.update({PUBLISHERS["cisco"].lists[0]: 403, "https://tomcat.apache.org/security-9.html": 503})
    go(tmp_path, site)
    summary = bundle(tmp_path)
    assert summary["feeds"]["cisco"].startswith("kept: Cisco: ") and summary["feeds"]["maker-tomcat"].startswith("kept: Apache Tomcat: ")
    assert "Cisco: " in (tmp_path / "bundles" / "report.md").read_text()
    # The first content has titles although no list of a distribution was read.
    assert any(p.startswith("meta/") for p in paths(tmp_path))


@pytest.mark.parametrize("by", ["this version", "an earlier version"])
def test_the_batch_after_a_run_that_was_stopped_can_be_released(tmp_path, site, by):
    """The step that writes the titles had the name of the list that the batch makes of them, and the release refused all of it."""
    go(tmp_path, site)
    stop(tmp_path, site)
    path = tmp_path / "work" / run.GATHERED
    said = read_json(path)
    (texts,) = (source for source in said["sources"] if source["id"] == "texts")
    if by == "an earlier version":  # its file is still on the disk of the owner
        texts["id"] = "titles"
        path.write_text(json.dumps(said))
    summary = bundle(tmp_path)
    assert "was stopped before this was done" in summary["feeds"]["texts"] and summary["feeds"]["titles"] == "new"
    sign(tmp_path)
    assert any(p.startswith("meta/") for p in paths(tmp_path))


def test_no_source_has_the_name_of_a_list_of_the_batch():
    from provaforge.bundles import build as bundles

    assert not steps.names() & {"titles", "meta", bundles.KERNEL, bundles.APPLIES, *bundles.FEEDS}


def test_a_file_without_the_words_of_its_maker_does_not_replace_one_that_has_them(tmp_path, site):
    """The notices are gone from the disk, and Cisco does not answer: the new file would forget 17.9.4a."""
    go(tmp_path, site)
    bundle(tmp_path)
    sign(tmp_path)
    shutil.rmtree(tmp_path / "work" / "notices" / "cisco")
    site.status[PUBLISHERS["cisco"].lists[0]] = 403
    assert go(tmp_path, site)["cisco"]["status"] == "missing"
    assert set(rows_of(tmp_path)["iosxe-all"][("iosxe", "2099-10000")]["listed"]) == {"17.9.4"}
    summary = bundle(tmp_path)
    assert "lacks what Cisco says" in summary["feeds"]["cve-list"]
    sign(tmp_path)
    kept = next(e for e in read_json(tmp_path / "content" / "index.json")["bundles"] if e["path"] == "rows/iosxe-all.jsonl.gz")
    assert "17.9.4a" in makers.read(tmp_path / "content", kept).said()[("iosxe", "2099-10000")]["listed"]


def test_what_moved_too_much_is_held_back_alone(tmp_path, site):
    go(tmp_path, site)
    bundle(tmp_path)
    sign(tmp_path)
    before = paths(tmp_path)
    # A mistake of the maker of programs: thirty flaws are affected in nothing that was affected before.
    name = "rows/fortios-all.jsonl.gz"
    path = tmp_path / "work" / "rows" / "network" / name
    head = documents(path)[0]

    def filled(end: str) -> list[dict]:
        return [head, {"package": "fortios", "ranges": [{"introduced": "7.0.0", "fixed": end, "ids": [f"2099-1{n:03}" for n in range(60)]}]}]

    from test_bundle_prepared import put

    put(tmp_path / "work" / "rows" / "network", name, filled("7.0.9"))
    summary = bundle(tmp_path, accept_moves=[name])
    sign(tmp_path)
    put(tmp_path / "work" / "rows" / "network", name, filled("7.0.2"))
    assert bundle(tmp_path)["gate"] == "stopped"
    summary = bundle(tmp_path, hold_back=True)
    assert summary["gate"] == "passed" and {held.partition(":")[0] for held in summary["held_back"]} == {name}
    assert "**Held back:**" in (tmp_path / "bundles" / "report.md").read_text()
    sign(tmp_path)
    assert paths(tmp_path) == before
    entry = next(e for e in read_json(tmp_path / "content" / "index.json")["bundles"] if e["path"] == name)
    assert next(iter(makers.read(tmp_path / "content", entry).said().values()))["ranges"] == [{"introduced": "7.0.0", "fixed": "7.0.9"}]
    # When a person has looked, the same files are taken.
    assert bundle(tmp_path, hold_back=True, accept_moves=[name])["held_back"] == []


def test_a_first_file_of_a_kind_closes_no_gate(tmp_path, site):
    go(tmp_path, site, NETWORK)
    bundle(tmp_path)
    sign(tmp_path)
    go(tmp_path, site, PROGRAMS)
    summary = bundle(tmp_path)
    assert summary["gate"] == "passed"
    assert "are new. Nothing can be compared" in (tmp_path / "bundles" / "report.md").read_text()
