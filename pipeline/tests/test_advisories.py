"""Security notices of makers: fetching, reading and what they add to the CVE List.

The forms are those of real documents (December 2026), the ids and most versions are invented (year 2099).
"""

from __future__ import annotations

import gzip
import io
import json
import re
import tarfile
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

from provaforge.advisories import cisco, cvrf, document, f5, fortinet, network, nvd, paloalto, sonicwall, spans
from provaforge.advisories import __main__ as command
from provaforge.advisories.publishers import PUBLISHERS
from provaforge.advisories.shelf import Listed, Shelf, name_of, read_changes, read_feed
from provaforge.advisories.spans import ALL, Span
from provaforge.bundles.model import FeedError, Notes
from provaforge.cvelist import devices
from provaforge.cvelist.devices import AFFECTED, GOOD, UNKNOWN, judge
from provaforge.cvelist.record import from_document

CVE, SHORT = "CVE-2099-0001", "2099-0001"


# --- a document --------------------------------------------------------------------------


def branch(category: str, name: str, *inside: dict[str, Any], id: str = "", **helper: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"category": category, "name": name}
    if id:
        out["product"] = {"product_id": id, "name": f"full {name}", **({"product_identification_helper": helper} if helper else {})}
    if inside:
        out["branches"] = list(inside)
    return out


def csaf(tree: list[dict[str, Any]], *flaws: dict[str, Any], notes: tuple[tuple[str, str], ...] = (), **more: Any) -> dict[str, Any]:
    return {
        "document": {
            "csaf_version": "2.0", "title": "A notice", "category": "csaf_security_advisory", "publisher": {"name": "Maker PSIRT", "category": "vendor", "namespace": "https://maker.example"},
            "tracking": {"id": "SA-1", "current_release_date": "2099-01-02T00:00:00Z"}, "references": [{"category": "self", "url": "https://maker.example/sa-1"}],
            "notes": [{"category": "general", "title": title, "text": words} for title, words in notes],
        },
        "product_tree": {"branches": tree, **more},
        "vulnerabilities": list(flaws),
    }  # fmt: skip


def flaw(cve: str = CVE, fixes: list[dict[str, Any]] | None = None, **status: list[str]) -> dict[str, Any]:
    return {"cve": cve, "product_status": status, "remediations": fixes or []}


def test_the_tree_of_products() -> None:
    tree = [branch("vendor", "Maker",
        branch("product_family", "SIMATIC", branch("product_name", "SIMATIC S7-1500", branch("product_version_range", "<V3.0", id="1", model_numbers=["6ES7-1"]))),
        branch("product_family", "Router OS", branch("product_version", "16.6", branch("service_pack", "16.6.1", id="2"))),
        branch("product_name", "Box 9000", id="3", model_numbers=["BX-9"]),
    )]  # fmt: skip
    joined = [{"category": "installed_on", "product_reference": "2", "relates_to_product_reference": "3", "full_product_name": {"product_id": "2:3", "name": "Router OS 16.6.1 on Box 9000"}}]
    item = document.read(csaf(tree, flaw(known_affected=["1", "2:3"], fixed=["2"], fixes=[{"category": "vendor_fix", "details": "Update", "group_ids": ["g"]}]), relationships=joined, product_groups=[{"group_id": "g", "product_ids": ["1", "2"]}]))
    first, second = item.flaws[0].status["known_affected"]
    assert (first.vendor, first.name, first.version, first.is_range, first.models) == ("Maker", "SIMATIC S7-1500", "<V3.0", True, ("6ES7-1",))
    assert (second.name, second.version, second.platform, second.models) == ("Router OS", "16.6.1", "Box 9000", ("BX-9",))
    assert item.flaws[0].fixes[0].products == {"1", "2"} and (item.id, item.url) == ("SA-1", "https://maker.example/sa-1")


def test_a_document_that_contradicts_itself() -> None:
    # One number for two products: neither is believed.
    tree = [branch("vendor", "Maker", branch("product_name", "OS", branch("product_version_range", "<2", id="1"), branch("product_version_range", ">=2", id="1")))]
    assert document.read(csaf(tree, flaw(known_affected=["1"]))).flaws[0].status["known_affected"][0].name == ""
    # A number that the tree does not have: the statement would be lost, so the document is refused.
    for bad in (csaf(tree, flaw(known_affected=["7"])), csaf(tree, flaw(maybe_affected=["1"])), {"document": {}}, [], {"document": {"csaf_version": "3.0"}}):
        with pytest.raises(ValueError):
            document.read(bad)


@pytest.mark.parametrize("text, is_range, want", [
    ("vers:all/*", True, [ALL]), ("vers:all/*", False, [ALL]), ("All versions", True, [ALL]), ("*", False, [ALL]),
    ("<V3.01.012", True, [Span("", "3.01.012")]), ("vers:intdot/<4.3.4", True, [Span("", "4.3.4")]), ("<= 1.5", True, [Span("", "1.5", True, True)]),
    (" <2.420.HW01.33.20190812", True, [Span("", "2.420.HW01.33.20190812")]), ("<V7.1_SP2", True, [Span("", "7.1 SP2")]), ("All versions < V14", True, [Span("", "14")]),
    (">= 6.02 | <= 6.05", True, [Span("6.02", "6.05", True, True)]), (">=V6.2<V7.1", True, [Span("6.2", "7.1")]), (">2.0|<3.0", True, [Span("2.0", "3.0", False, False)]),
    ("vers:intdot/>=1|<2|>=3|<4", True, [Span("1", "2"), Span("3", "4")]), ("vers:intdot/1.0.0|1.0.1", True, [Span("1.0.0", "1.0.0", True, True), Span("1.0.1", "1.0.1", True, True)]),
    (">=4.2.0", True, [Span("4.2.0", "")]), ("V6.53", False, [Span("6.53", "6.53", True, True)]), ("9.21", False, [Span("9.21", "9.21", True, True)]),
    # What is not understood is not guessed.
    ("10.1 and earlier", True, None), ("9.21", True, None), ("<=the_first_5_digits_of_serial_number_24031", True, None), ("<with_U-Boot", True, None),
    ("NMC2 <= 6.9.6", True, None), ("<1|<2", True, None), (">=1|>=2", True, None), ("<=", True, None), ("", True, None), (">=1|", True, None), ("Only Windows 11", False, None),
])  # fmt: skip
def test_what_a_text_means(text: str, is_range: bool, want: list[Span] | None) -> None:
    assert spans.read(text, is_range=is_range) == want


# --- the shelf ---------------------------------------------------------------------------

MAKER = PUBLISHERS["schneider"]
BASE = "https://www.se.com/.well-known/csaf/"


def reply(content: bytes | dict[str, Any] = b"", status: int = 200, **headers: str) -> httpx.Response:
    """An answer that comes in pieces, as from a site."""
    raw = content if isinstance(content, bytes) else json.dumps(content).encode()
    return httpx.Response(status, stream=httpx.ByteStream(raw), headers=headers)


def shelf(tmp_path: Path, answer: Callable[[httpx.Request], httpx.Response], waits: list[float] | None = None) -> Shelf:
    return Shelf(tmp_path / "shelf", transport=httpx.MockTransport(answer), sleep=(waits if waits is not None else []).append)


def test_a_connection_that_breaks_once_ends_nothing(tmp_path: Path) -> None:
    """The NVD stayed silent at one of 55 questions, and 24 were left for the next day."""
    silent = {"2026/1.json": 1, "2026/3.json": 2}

    def answer(request: httpx.Request) -> httpx.Response:
        name = request.url.path.partition("csaf/")[2]
        if silent.get(name):
            silent[name] -= 1
            raise httpx.ReadTimeout("The read operation timed out")
        return reply({"name": name})

    waits: list[float] = []
    done = shelf(tmp_path, answer, waits).fill(MAKER, [Listed(f"{BASE}2026/{n}.json", "1") for n in range(5)])
    assert (done.new, done.left) == (3, 2) and "3.json: ReadTimeout" in done.stopped, "a site that stays silent twice is left alone"
    assert waits.count(30) == 2


def test_only_what_is_new_is_fetched_and_nothing_twice(tmp_path: Path) -> None:
    asked: list[tuple[str, str]] = []
    listing = {"a": "2026-01-01T00:00:00Z", "b": "2026-02-01T00:00:00Z"}

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append((request.url.path.rpartition("/")[2], request.headers.get("if-none-match", "")))
        if request.url.path.endswith("changes.csv"):
            return reply("".join(f'"2026/{name}.json","{time}"\n' for name, time in listing.items()).encode())
        if request.headers.get("if-none-match") == '"1"':
            return httpx.Response(304)
        return reply({"name": request.url.path}, etag='"1"')

    waits: list[float] = []
    one = shelf(tmp_path, answer, waits)
    done = one.fill(MAKER, one.listed(MAKER))
    assert (done.listed, done.asked, done.new, done.left) == (2, 2, 2, 0) and [name for name, _ in asked] == ["changes.csv", "b.json", "a.json"]
    assert waits == [MAKER.pause], "one pause between two requests"
    assert [url for url, _ in one.documents("schneider")] == [BASE + "2026/a.json", BASE + "2026/b.json"]
    asked.clear()
    assert one.fill(MAKER, one.listed(MAKER)).asked == 0 and [name for name, _ in asked] == ["changes.csv"]
    listing["a"] = "2026-03-01T00:00:00Z"
    done = one.fill(MAKER, one.listed(MAKER))
    assert (done.asked, done.new, done.same) == (1, 0, 1) and asked[-1] == ("a.json", '"1"')


@pytest.mark.parametrize("status, asked_before_it_stops", [(403, 1), (401, 1), (429, 2), (503, 2), (500, 1)])
def test_a_site_that_refuses_is_left_alone(tmp_path: Path, status: int, asked_before_it_stops: int) -> None:
    count = [0]

    def answer(request: httpx.Request) -> httpx.Response:
        count[0] += 1
        return httpx.Response(status)

    one = shelf(tmp_path, answer)
    done = one.fill(MAKER, [Listed(f"{BASE}2026/{n}.json", "1") for n in range(5)])
    assert count[0] == asked_before_it_stops and done.left == 5 and done.stopped and not list(one.documents("schneider"))
    with pytest.raises(FeedError):
        one.listed(MAKER)


def test_a_long_wait_and_a_slow_site_end_the_run(tmp_path: Path) -> None:
    done = shelf(tmp_path, lambda r: httpx.Response(429, headers={"retry-after": "3600"})).fill(MAKER, [Listed(BASE + "2026/a.json")])
    assert "3600" in done.stopped and done.asked == 1
    clock = iter(range(0, 10_000, 20))
    slow = Shelf(tmp_path / "slow", transport=httpx.MockTransport(lambda r: reply({})), sleep=lambda s: None, stopwatch=lambda: next(clock))
    done = slow.fill(MAKER, [Listed(f"{BASE}2026/{n}.json") for n in range(9)])
    assert done.asked == 4 and "more than" in done.stopped


def test_documents_that_are_gone(tmp_path: Path) -> None:
    one = shelf(tmp_path, lambda r: httpx.Response(404))
    done = one.fill(MAKER, [Listed(f"{BASE}2026/{n}.json", "1") for n in range(30)])
    assert done.asked == 10 and len(done.missing) == 10 and done.stopped
    assert one.fill(MAKER, [Listed(BASE + "2026/0.json", "1")]).asked == 0, "it is not asked for again before the list says that it changed"


def test_no_other_address_is_asked(tmp_path: Path) -> None:
    one = shelf(tmp_path, lambda r: reply({}))
    for url in ("https://example.org/a/b.json", "https://www.se.com/other/b.json"):
        with pytest.raises(FeedError):
            one.fill(MAKER, [Listed(url)])
    away = shelf(tmp_path / "2", lambda r: httpx.Response(302, headers={"location": "https://example.org/a.json"}))
    with pytest.raises(FeedError):
        away.fill(MAKER, [Listed(BASE + "2026/a.json")])


def test_a_damaged_document_is_noticed(tmp_path: Path) -> None:
    one = shelf(tmp_path, lambda r: reply({}))
    one.fill(MAKER, [Listed(BASE + "2026/a.json")])
    (tmp_path / "shelf" / "schneider" / "2026--a.json.gz").write_bytes(gzip.compress(b"{ }"))
    with pytest.raises(FeedError):
        list(one.documents("schneider"))


def test_the_archive_of_a_repository(tmp_path: Path) -> None:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for name in ("CSAF-develop/csaf_files/OT/white/2026/icsa-26-1.json", "CSAF-develop/csaf_files/IT/white/2026/va-26-1.json", "CSAF-develop/README.md"):
            member = tarfile.TarInfo(name)
            member.size = 2
            tar.addfile(member, io.BytesIO(b"{}"))
    one = shelf(tmp_path, lambda r: reply(raw.getvalue()))
    assert one.fill_from_archive(PUBLISHERS["cisaot"]).new == 1 and one.fill_from_archive(PUBLISHERS["cisaot"]).same == 1
    assert [url for url, _ in one.documents("cisaot")] == ["https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-1.json"]
    cut = shelf(tmp_path, lambda r: reply(raw.getvalue()[:60]))
    with pytest.raises(FeedError):
        cut.fill_from_archive(PUBLISHERS["cisaot"])


def test_lists_of_documents() -> None:
    assert read_changes('2026/a.json,2026-12-25T06:03:09Z\n"2026/b.json","x"\n', BASE + "changes.csv") == [Listed(BASE + "2026/a.json", "2026-12-25T06:03:09Z"), Listed(BASE + "2026/b.json", "x")]
    entry = {"id": "1", "updated": "2026-01-01", "link": [{"rel": "hash", "href": BASE + "a.json.sha512"}, {"rel": "self", "href": BASE + "a.json"}]}
    assert read_feed({"feed": {"entry": [entry]}}, BASE) == [Listed(BASE + "a.json", "2026-01-01")]
    for bad in ("<html>", "a.json"):
        with pytest.raises(FeedError):
            read_changes(bad, BASE)
    with pytest.raises(FeedError):
        read_feed({"feed": {}}, BASE)
    with pytest.raises(FeedError):
        name_of("https://www.se.com/a/..%2Fb.json")


# --- Cisco ---------------------------------------------------------------------------------

ASA, FTD, XE = "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software", "Cisco Secure Firewall Threat Defense (FTD) Software", "Cisco IOS XE Software"
TABLE = (
    "Customers should upgrade.\r\n        Cisco Secure Firewall ASA Software Release  First Fixed Release          9.16 and earlier  9.16.4.104      9.18  9.18.4.96      9.23  Migrate to a fixed release."
    "      9.24  9.24.1.27\r\n9.24.10.1\r\n         Cisco Secure FTD Software Release and Secure FMC Software Release  First Fixed Release          7.0 and earlier  7.0.11      7.4  Hot fix: 7.4.12-HZ-3\r\n7.4.13 (Jan 2027)"
    "      7.6  Not vulnerable\r\nThe Cisco Product Security Incident Response Team (PSIRT) validates only this."
)  # fmt: skip


def from_cisco(affected: dict[str, list[str]], text: str = "", *more: dict[str, list[str]]) -> dict[str, dict[str, Any]]:
    """System id -> line, from one document with a flaw per argument."""
    tree, ids, number = [], [], 0
    for one in (affected, *more):
        ids.append([])
        for name, versions in one.items():
            for version in versions:
                number += 1
                tree.append(branch("product_family", name, branch("product_version", version.rpartition(".")[0], branch("service_pack", version, id=str(number)))))
                ids[-1].append(str(number))
    flaws = [flaw(f"CVE-2099-000{n}", known_affected=found) for n, found in enumerate(ids, 1)]
    reader = devices.Reader()
    for system, cve, said in cisco.read(document.read(csaf([branch("vendor", "Cisco", *tree)], *flaws, notes=(("Fixed Software", text),)))):
        reader.merge(system, cve, said, cisco.FEED)
    return {system.id: reader.line(system) for system in devices.SYSTEMS if reader.said[system.id]}


def answers(line: dict[str, Any], scheme: str, *versions: str, cve: str = SHORT) -> list[str]:
    return [judge(line, scheme, version)[cve] for version in versions]


def test_a_release_that_cisco_does_not_name_is_unknown() -> None:
    lines = from_cisco({"IOS": ["12.2(55)SE3"], XE: ["16.6.1", "3.10.0cE"]})
    assert answers(lines["ios"], "ios", "12.2(55)SE3", "12.2(55)SE4") == [AFFECTED, UNKNOWN]
    assert answers(lines["iosxe"], "iosxe", "16.6.1", "3.10.0cE", "16.6.2", "17.9.1") == [AFFECTED, AFFECTED, UNKNOWN, UNKNOWN]


def test_the_table_of_first_fixed_releases() -> None:
    lines = from_cisco({ASA: ["9.16.4.92", "9.18.4.95", "9.24.1.26", "9.24.10"], FTD: ["7.0.10", "7.4.12", "6.4.0"]}, TABLE)
    asa, ftd = lines["asa"], lines["ftd"]
    # Between a listed release and the bound: affected. The bound and what follows: good. A train without a repair: affected as a whole.
    assert answers(asa, "asa", "9.16.4.92", "9.16.4.103", "9.16.4.104", "9.16(4)104", "9.16.5", "9.16.4.57") == [AFFECTED, AFFECTED, GOOD, GOOD, GOOD, UNKNOWN]
    assert answers(asa, "asa", "9.18.4.95", "9.18.4.96", "9.23.1.99", "9.12.4.67") == [AFFECTED, GOOD, AFFECTED, UNKNOWN]
    # Two repairs in one train: the first one is for 9.24.1 only, and what lies between them is affected.
    assert answers(asa, "asa", "9.24.1.26", "9.24.1.27", "9.24.2.1", "9.24.10", "9.24.10.1", "9.24.11") == [AFFECTED, GOOD, AFFECTED, AFFECTED, GOOD, GOOD]
    # A hot fix with a high number is built from an older release (CVE-2026-131525 and 9.20.4.235).
    assert answers(asa, "asa", "9.18.4.235", "9.16.4.120") == [UNKNOWN, UNKNOWN]
    # A hot fix has a name of its own, so the release behind it counts. 7.6 is not vulnerable.
    assert answers(ftd, "ftd", "7.0.10", "7.0.11", "7.4.11", "7.4.12", "7.4.13", "7.6.0", "7.6.5", "7.2.1") == [AFFECTED, GOOD, UNKNOWN, AFFECTED, GOOD, GOOD, GOOD, UNKNOWN]


def test_a_repair_that_the_list_contradicts_is_not_believed() -> None:
    lines = from_cisco({ASA: ["9.16.4.92", "9.16.4.110", "9.18.4.5"]}, TABLE)
    assert answers(lines["asa"], "asa", "9.16.4.104", "9.16.4.111", "9.18.4.96") == [UNKNOWN, UNKNOWN, GOOD]


def test_one_table_for_flaws_with_different_lists() -> None:
    lines = from_cisco({ASA: ["9.16.4.92"]}, TABLE, {ASA: ["9.16.4.92", "9.16.4.57"]})
    assert "repaired" not in lines["asa"]
    assert "repaired" in from_cisco({ASA: ["9.16.4.92"]}, TABLE, {ASA: ["9.16.4.92"]})["asa"]
    named = TABLE.replace("Release          9.16", "Release for CVE-2099-0002          9.16", 1)
    line = from_cisco({ASA: ["9.16.4.92"]}, named, {ASA: ["9.16.4.92", "9.16.4.57"]})["asa"]
    assert answers(line, "asa", "9.16.4.104") == [UNKNOWN] and answers(line, "asa", "9.16.4.104", cve="2099-0002") == [GOOD]


def test_two_tables_that_do_not_say_which_flaw_they_are_about() -> None:
    """CVE-2023-20163 and CVE-2023-20164 of ISE: one table calls 3.0 not vulnerable, and it was believed for both."""
    head = "Cisco ASA Software Release  First Fixed Release          "
    two = f"{head}9.16  Not vulnerable.\nCVE-2099-0002          {head}9.16  9.16.4.104\n1. Text"
    line = from_cisco({ASA: ["9.18.1"]}, two, {ASA: ["9.18.1"]})["asa"]
    assert answers(line, "asa", "9.16.4.1", "9.16.4.104") == [UNKNOWN, UNKNOWN] and "repaired" not in line
    assert answers(from_cisco({ASA: ["9.18.1"]}, two)["asa"], "asa", "9.16.4.1") == [AFFECTED], "one flaw, and affected goes before not vulnerable"


def test_a_table_with_more_columns_and_old_spaces() -> None:
    old = "Cisco ASA Software\r\n                                Cisco ASA Software Release              First Fixed Release for This Vulnerability                    First Fixed Release for All Vulnerabilities Described in the Collection of Advisories"
    old += "                 Prior to 9.1(<sup>1</sup>)                             Migrate to 9.1.7.29               Migrate to 9.4                   9.1                9.1.7.29               9.1.7.32                9.3(<sup>1</sup>)                Migrate to 9.4.4.18          Migrate to 9.4.4.20"
    line = from_cisco({ASA: ["9.1.7.28"]}, old)["asa"]
    assert answers(line, "asa", "9.1.7.28", "9.1.7.29", "9.3.1", "9.4.4.18", "8.4.7") == [AFFECTED, GOOD, AFFECTED, UNKNOWN, AFFECTED]


def test_a_row_about_every_older_train() -> None:
    """cisco-sa-asaftd-ro-path-KJuQhB86: ASA "Earlier than 9.6: Migrate", FTD "Earlier than 6.2.2: Not vulnerable", and 9.13.1.7 is in no tree."""
    table = "Cisco ASA Software Release  First Fixed Release for This Vulnerability          Earlier than 9.6(<sup>1</sup>)  Migrate to a fixed release.      9.7(<sup>1</sup>)  Migrate to a fixed release.      9.13  9.13.1.10\n1. Text"
    table += "          Cisco FTD Software Release  First Fixed Release for This Vulnerability          Earlier than 6.2.2(<sup>1</sup>)  Not vulnerable.      6.2.2  Migrate to a fixed release.      6.2.3  6.2.3.16\n1. Text"
    lines = from_cisco({ASA: ["9.13.1", "9.5.1"], FTD: ["6.2.2", "6.2.3.1"]}, table)
    assert answers(lines["asa"], "asa", "9.5.3.9", "8.2.5", "9.7.1.21", "9.13.1.7", "9.13.1.10", "9.12.1", "9.6.4") == [AFFECTED, AFFECTED, AFFECTED, AFFECTED, GOOD, UNKNOWN, UNKNOWN]
    # The tree has no release of 9.13 at all, and the table has a first fixed one.
    line = from_cisco({ASA: ["9.5.1"]}, table)["asa"]
    assert answers(line, "asa", "9.13.1.7", "9.13.1.10") == [AFFECTED, GOOD]
    assert answers(lines["ftd"], "ftd", "6.1.0", "6.2.0", "6.2.2", "6.2.2.5", "6.2.3.15", "6.2.3.16") == [GOOD, GOOD, AFFECTED, AFFECTED, AFFECTED, GOOD]
    # A hot fix keeps the number of the release, so what lies in front of the next release is not called affected.
    hot = "Cisco FTD Software Release  First Fixed Release for This Vulnerability          6.7.0  Cisco_FTD_Hotfix_AA-6.7.0.4-2.sh.REL.tar\n6.7.0.4\n1. Text"
    line = from_cisco({FTD: ["6.7.0"]}, hot)["ftd"]
    assert answers(line, "ftd", "6.7.0", "6.7.0.3") == [AFFECTED, UNKNOWN]


# --- Palo Alto and Fortinet ----------------------------------------------------------------


def listed(versions: list[dict[str, Any]], name: str, cna: str, default: str | None = "unaffected") -> dict[str, Any]:
    entry = {"product": name, "versions": versions, **({"defaultStatus": default} if default else {})}
    return {"cveMetadata": {"cveId": CVE, "state": "PUBLISHED", "assignerShortName": cna, "datePublished": "2099-01-01T00:00:00Z"}, "containers": {"cna": {"affected": [entry]}}}


def reader_of(*documents: dict[str, Any]) -> devices.Reader:
    reader = devices.Reader()
    for item in documents:
        record = from_document(item)
        assert record
        reader.take(record)
    return reader


def test_the_maker_says_what_an_old_record_of_palo_alto_leaves_out() -> None:
    reader = reader_of(listed([{"version": "PAN-OS 7.1.18 and earlier, and PAN-OS 8.1.2 and earlier releases", "status": "affected"}], "PAN-OS", "palo_alto", None))
    line = reader.line(devices.BY_ID["panos"])
    assert answers(line, "panos", "7.1.18", "7.1.18-h1", "8.1.2", "8.1.3", "8.0.1") == [AFFECTED, UNKNOWN, AFFECTED, UNKNOWN, UNKNOWN]
    versions = [{"version": v, "lessThanOrEqual": last, "status": "affected", "changes": [{"at": at, "status": "unaffected"}]} for v, last, at in (("7.1", "7.1.18", "7.1.19"), ("8.1", "8.1.2", "8.1.3"))]
    for system, cve, said in paloalto.read(listed(versions, "PAN-OS", "panw")):
        assert reader.merge(system, cve, said, paloalto.FEED) == "filled"
    line = reader.line(devices.BY_ID["panos"])
    assert answers(line, "panos", "7.1.18", "7.1.19", "8.1.2", "8.1.3", "8.0.1") == [AFFECTED, GOOD, AFFECTED, GOOD, UNKNOWN], "the notice says nothing about 8.0"
    assert paloalto.address("https://security.paloaltonetworks.com/.well-known/csaf/2026/cve-2026-0257.json") == "https://security.paloaltonetworks.com/json/CVE-2026-0257"
    assert paloalto.address("https://security.paloaltonetworks.com/.well-known/csaf/2026/pan-sa-2026-0005.json") is None


def notice(affected: str, solution: str = "", versions: tuple[str, ...] = (), cves: tuple[str, ...] = (CVE,)) -> bytes:
    ids = "".join(f"<ProductID>{v}</ProductID>" for v in versions)
    tree = "".join(f'<Branch Name="{v.partition("-")[0]}" Type="Product Name"><Branch Name="{v.partition("-")[2]}" Type="Product Version"><FullProductName ProductID="{v}">{v}</FullProductName></Branch></Branch>' for v in versions)
    flaws = "".join(f'<Vulnerability Ordinal="1"><cvrf:CVE>{cve}</cvrf:CVE><ProductStatuses><Status Type="Known Affected">{ids}</Status></ProductStatuses></Vulnerability>' for cve in cves)
    return f"""<?xml version="1.0"?><cvrf:cvrfdoc xmlns:cvrf="x"><cvrf:DocumentTitle>Out-of-bound Write in sslvpnd</cvrf:DocumentTitle>
      <cvrf:DocumentTracking><cvrf:Identification><cvrf:ID>FG-IR-99-015</cvrf:ID></cvrf:Identification><cvrf:CurrentReleaseDate>2099-01-01T00:00:00</cvrf:CurrentReleaseDate></cvrf:DocumentTracking>
      <cvrf:DocumentNotes><cvrf:Note Title="Affected Products">{affected}</cvrf:Note><cvrf:Note Title="Solutions">{solution}</cvrf:Note></cvrf:DocumentNotes>
      <ProductTree><Branch Name="Fortinet" Type="Vendor">{tree}</Branch></ProductTree>{flaws}</cvrf:cvrfdoc>""".encode()


def from_fortinet(raw: bytes, system: str = "fortios", reader: devices.Reader | None = None) -> dict[str, Any]:
    reader = reader or devices.Reader()
    for found, cve, said in fortinet.from_notice(cvrf.read(raw), reader):
        reader.merge(found, cve, said, fortinet.FEED)
    return reader.line(devices.BY_ID[system])


def test_the_sentences_of_an_old_notice() -> None:
    # Letter by letter the note of FG-IR-18-384. The line breaks were lost at the maker.
    affected = "FortiOS 6.0 - 6.0.0 to 6.0.4FortiOS 5.6 - 5.6.3 to 5.6.7FortiOS 5.4 - 5.4.6 to 5.4.12(other branches and versions than above are not impacted)ONLY if the SSL VPN service is enabled."
    line = from_fortinet(notice(affected, "Upgrade to FortiOS 5.4.13, 5.6.8, 6.0.5 or 6.2.0 and above.Workarounds:As a temporary solution"))
    assert answers(line, "fortios", "6.0.4", "6.0.5", "5.6.2", "5.6.3", "5.6.7", "5.6.8", "5.4.13", "6.2.0", "6.4.1") == [AFFECTED, GOOD, UNKNOWN, AFFECTED, AFFECTED, GOOD, GOOD, GOOD, GOOD]
    # "6.2.0 and above" is about every later branch. Without these words the newer branches are unknown.
    line = from_fortinet(notice(affected, "Upgrade to FortiOS 5.4.13, 5.6.8 or 6.0.5."))
    assert answers(line, "fortios", "6.0.5", "6.2.0", "7.4.1") == [GOOD, UNKNOWN, UNKNOWN]


@pytest.mark.parametrize("affected, solution, want", [
    ("FortiOS 6.4.0, 6.2.0 to 6.2.3, 6.0.9 and below", "Upgrade to the following FortiOS version:6.4.1 or later 6.2.4 or later 6.0.10 or later",
     {"6.4.0": AFFECTED, "6.4.1": GOOD, "6.2.3": AFFECTED, "6.2.4": GOOD, "6.0.0": AFFECTED, "6.0.9": AFFECTED, "6.0.10": GOOD, "5.6.1": UNKNOWN}),
    ("FortiOS versions 6.0.13 and below,FortiOS versions 7.0.2 and below.", "Upgrade to FortiOS 6.0.14 or above,Upgrade to FortiOS 7.0.3 or above.",
     {"6.0.13": AFFECTED, "6.0.14": GOOD, "7.0.2": AFFECTED, "7.0.3": GOOD, "6.4.1": UNKNOWN}),
    ("FortiOS 6.2 all versions, FortiProxy 7.0.1 and below", "", {"6.2.0": AFFECTED, "6.2.17": AFFECTED, "7.0.1": UNKNOWN}),
    # A setting has to be made as well: the new version alone is no repair.
    ("FortiOS 7.0.0 to 7.0.5", "Upgrade to FortiOS version 7.0.6 and above,ANDSet the admin-host property to the device hostname", {"7.0.5": AFFECTED, "7.0.6": UNKNOWN}),
    # An exception behind the list.
    ("FortiOS 5.4.1 to 5.4.10only if SSL VPN is enabled.Versions 5.4.0 and below are not affected.", "", {"5.4.1": AFFECTED, "5.4.10": AFFECTED, "5.4.0": UNKNOWN}),
    ("FortiOS 5.2.0 to 6.0.4", "", {"5.2.7": AFFECTED, "6.0.4": AFFECTED, "6.0.5": UNKNOWN, "5.6.1": UNKNOWN}),
])  # fmt: skip
def test_sentences(affected: str, solution: str, want: dict[str, str]) -> None:
    line = from_fortinet(notice(affected, solution))
    assert {version: judge(line, "fortios", version)[SHORT] for version in want} == want


def test_a_notice_about_several_flaws_and_products() -> None:
    text = "CVE-2099-0001: FortiOS 6.2.0.CVE-2099-0002: FortiManager 6.2.4 and below"
    raw = notice(text, cves=(CVE, "CVE-2099-0002"))
    assert from_fortinet(raw)["listed"] == {"6.2.0": [SHORT]}
    assert from_fortinet(raw, "fortimanager")["ranges"] == [{"introduced": "6.2.0", "fixed": "6.2.5", "ids": ["2099-0002"]}]
    # The note does not say which flaw it means.
    assert from_fortinet(notice("FortiOS 6.2.0", cves=(CVE, "CVE-2099-0002"))) == {"package": "fortios"}


def test_the_newest_version_of_the_day_is_no_repair() -> None:
    """CVE-2021-43074: "FortiOS 6.2 all versions" by the notice, "6.2.0 up to 6.2.12" in the record."""
    record = listed([{"version": "7.0.0", "lessThanOrEqual": "7.0.3", "status": "affected"}, {"version": "6.2.0", "lessThanOrEqual": "6.2.12", "status": "affected"}], "FortiOS", "fortinet")
    reader = reader_of(record)
    line = reader.line(devices.BY_ID["fortios"])
    assert answers(line, "fortios", "6.2.12", "6.2.13", "7.0.3", "7.0.4", "7.2.0") == [AFFECTED, UNKNOWN, AFFECTED, UNKNOWN, GOOD]
    line = from_fortinet(notice("FortiOS versions 7.0.3 and below.FortiOS 6.2 all versions", "Upgrade to FortiOS version 7.0.4 or above."), reader=reader)
    assert answers(line, "fortios", "6.2.12", "6.2.13", "6.2.17", "7.0.3", "7.0.4", "7.2.0") == [AFFECTED, AFFECTED, AFFECTED, AFFECTED, GOOD, GOOD]


def test_the_csaf_document_of_fortinet() -> None:
    names = [("product_version_range", "FortiOS/>=7.4.0|<=7.4.2"), ("product_version", "FortiOS/7.2.6"), ("product_version_range", "FortiOS/7.0 all versions")]
    tree = [branch("vendor", "Fortinet PSIRT", branch("product_family", "FortiOS", *(branch(kind, name, id=str(n)) for n, (kind, name) in enumerate(names)), branch("product_version", "FortiOS 7.4.3", id="good")))]
    reader = devices.Reader()
    for system, cve, said in fortinet.from_csaf(document.read(csaf(tree, flaw(known_affected=["0", "1", "2"], known_not_affected=["good"]))), reader):
        reader.merge(system, cve, said, fortinet.FEED)
    line = reader.line(devices.BY_ID["fortios"])
    assert answers(line, "fortios", "7.4.2", "7.4.3", "7.2.6", "7.2.7", "7.0.99", "7.6.0") == [AFFECTED, GOOD, AFFECTED, UNKNOWN, AFFECTED, UNKNOWN]
    # In most documents the tree lacks the good versions. Their number says which ones they are.
    odd = csaf([], flaw(known_not_affected=["FortiWeb-upcoming  7.2.13", "FortiAnalyzer-BigData-7.4.1"]))
    assert [(p.name, p.version) for p in document.read(fortinet.mend(odd)).flaws[0].status["known_not_affected"]] == [("FortiWeb", "7.2.13"), ("FortiAnalyzer-BigData", "7.4.1")]
    broken = csaf([branch("vendor", "Fortinet", branch("product_family", "FortiOS", branch("product_version_range", "FortiOS/>=7.4.0|<=7.4.2", id="0")))], flaw(known_affected=["0"], known_not_affected=["FortiOS-7.4.3"]))
    with pytest.raises(ValueError):
        document.read(broken)
    ((_, _, said),) = fortinet.from_csaf(document.read(fortinet.mend(broken)), devices.Reader())
    assert said.ranges == {("7.4.0", "7.4.3")} and said.repaired == {("7.4.3", "")}
    with pytest.raises(ValueError):
        document.read(fortinet.mend(csaf([], flaw(known_affected=["P-1"]))))
    raw = notice("", versions=("FortiOS-7.4.2",))
    assert from_fortinet(raw)["listed"] == {"7.4.2": [SHORT]}
    assert fortinet.csaf_wanted([("x", raw), ("y", notice("", versions=("FortiFone-1.0.0",))), ("z.json", b"{}")]) == [fortinet.csaf_address(cvrf.read(raw))]
    where = fortinet.csaf_address(cvrf.read(raw))
    assert where == Listed("https://filestore.fortinet.com/fortiguard/psirt/csaf_out-of-bound-write-in-sslvpnd_fg-ir-99-015.json", "2099-01-01T00:00:00")


def test_the_older_format_of_cisco() -> None:
    raw = b"""<cvrf:cvrfdoc xmlns:cvrf="a" xmlns:prod="b" xmlns:vuln="c"><cvrf:DocumentTitle>IKEv1</cvrf:DocumentTitle><cvrf:DocumentTracking><cvrf:Identification><cvrf:ID>cisco-sa-1</cvrf:ID></cvrf:Identification></cvrf:DocumentTracking>
      <prod:ProductTree><prod:Branch Type="Vendor" Name="Cisco"><prod:Branch Type="Product Name" Name="IOS"><prod:Branch Type="Product Version" Name="12.2SE">
      <prod:Branch Type="Service Pack" Name="12.2(55)SE3"><prod:FullProductName ProductID="CVRFPID-1">12.2(55)SE3</prod:FullProductName></prod:Branch></prod:Branch></prod:Branch></prod:Branch></prod:ProductTree>
      <vuln:Vulnerability Ordinal="1"><vuln:CVE>CVE-2099-0001</vuln:CVE><vuln:ProductStatuses><vuln:Status Type="Known Affected"><vuln:ProductID>CVRFPID-1</vuln:ProductID></vuln:Status></vuln:ProductStatuses></vuln:Vulnerability></cvrf:cvrfdoc>"""
    ((system, cve, said),) = cisco.read(cvrf.read(raw))
    assert (system.id, cve, said.listed, said.open) == ("ios", SHORT, {"12.2(55)SE3"}, True)


def test_xml_that_is_no_notice() -> None:
    for raw in (b"<html/>", b"<!DOCTYPE x [<!ENTITY a 'b'>]><cvrfdoc/>", b"<cvrfdoc>", b"<cvrfdoc/>", b""):
        with pytest.raises(ValueError):
            cvrf.read(raw)


# --- SonicWall --------------------------------------------------------------------------------


def number(limit: int) -> str:
    """0 to limit as the maker writes it: "(?:[0-9]|[1-9]\\d|...)". Here simply every number."""
    return "(?:" + "|".join(map(str, range(limit + 1))) + ")"


def test_a_pattern_and_the_rows_from_it_say_the_same() -> None:
    gen7 = rf"^(?:(?:7\.0\.0-R\d{{1,4}}|7\.0\.1-R\d{{1,4}})|(?:7\.0\.0-\d+|7\.0\.1-{number(49)}|7\.0\.1-50)|(?:7\.1\.[0-1]-\d+|7\.1\.2-{number(18)}|7\.1\.2-19))$"
    gen6 = rf"^(?:6\.[0-4]\.\d+\.\d+-\d+n|6\.5\.[0-3]\.\d+-\d+n|6\.5\.4\.(?:[0-9]|1[0-3])-\d+n|6\.5\.4\.14-{number(108)}n|6\.5\.4\.14-109n)$"
    sma = rf"^(?:12\.4\.[0-2]-\d+|12\.4\.3-{number(279)}|12\.4\.3-00280)$"
    names = {"SonicOS Gen7 Platform - TZ/NSa/NSsp/NSv": gen7, "SonicOS Gen6 Platform - TZ/NSa/SM/NSv": gen6, "Secure Mobile Access (SMA) 1000 Series": sma}
    entry = {"advisory_id": "SNWLID-2099-0001", "cve": CVE, "patterns": [{"id": 1, "name": name, "pattern": pattern} for name, pattern in names.items()]}
    reader, unusable = devices.Reader(), Notes()
    for system, cve, said in sonicwall.read([entry], unusable):
        reader.merge(system, cve, said, sonicwall.FEED)
    assert not unusable
    versions = [f"7.{a}.{b}-{c}" for a in range(4) for b in range(4) for c in (0, 1, 17, 18, 19, 20, 49, 50, 51, 9000)]
    versions += [f"6.{a}.{b}.{c}-{d}n" for a in range(6) for b in (0, 3, 4, 5) for c in (0, 13, 14, 15) for d in (0, 108, 109, 110)]
    line = reader.line(devices.BY_ID["sonicos"])
    truth = {v: AFFECTED if re.fullmatch(gen7, v) or re.fullmatch(gen6, v) else GOOD for v in versions}
    assert {v: judge(line, "sonicos", v)[SHORT] for v in versions} == truth
    # No pattern for the generations 5 and 8, and none for virtual machines of generation 6: nothing is said.
    assert answers(line, "sonicos", "5.9.2.14-12o", "8.0.1-8017", "6.5.4.4-44v-21-1452") == [UNKNOWN, UNKNOWN, UNKNOWN]
    assert answers(reader.line(devices.BY_ID["sma1000"]), "sma1000", "12.4.3-00280", "12.4.3-00281", "12.4.2-05352", "12.5.0-02283") == [AFFECTED, GOOD, AFFECTED, GOOD]


def test_patterns_that_are_not_used() -> None:
    def said(pattern: str, cve: str = CVE) -> tuple[int, int]:
        unusable = Notes()
        found = list(sonicwall.read([{"advisory_id": "1", "cve": cve, "patterns": [{"name": "SonicOS Gen7 Platform", "pattern": pattern}]}], unusable))
        return len(found), len(unusable)

    good = r"^(?:7\.0\.0-\d+|7\.0\.1-(?:[0-9]|1\d)|7\.0\.1-20)$"
    assert said(good) == (1, 0)
    assert said(good, f"{CVE}, CVE-2099-0002") == (0, 0), "one pattern for two flaws does not say which version has which"
    for bad in (r"^(?:(?:7+)+)+$", r"^(?!7\.0\.1-\d{1,4}$)7\.0\.1-20$", r"^.*$", "7", r"^(?:7\.0\.1-20$", "^" + "7" * 6000 + "$"):
        assert said(bad) == (0, 1), bad[:40]
    # A second part in the same line: 7.0.1-20 is the end of the first one and no repair for what follows.
    unusable = Notes()
    ((_, _, found),) = sonicwall.read([{"advisory_id": "1", "cve": CVE, "patterns": [{"name": "SonicOS Gen7 Platform", "pattern": r"^(?:7\.0\.0-\d+|7\.0\.1-(?:[0-9]|1\d)|7\.0\.1-20|7\.0\.1-5\d)$"}]}], unusable)
    assert ("7.0.0-0", "7.0.1-21") in found.ranges and ("7.0.1-21", "") not in found.repaired


# --- the NVD ----------------------------------------------------------------------------------


def nvd_answer(*matches: tuple[str, dict[str, str]]) -> dict[str, Any]:
    found = [{"vulnerable": True, "criteria": f"cpe:2.3:{name}", **more} for name, more in matches]
    return {"format": "NVD_CVE", "vulnerabilities": [{"cve": {"id": CVE, "configurations": [{"nodes": [{"cpeMatch": found}]}]}}]}


def test_the_nvd_only_says_affected() -> None:
    def line(system: str, *matches: tuple[str, dict[str, str]]) -> dict[str, Any]:
        reader = devices.Reader()
        for found, cve, said in nvd.read(nvd_answer(*matches)):
            assert not said.repaired and said.open
            reader.merge(found, cve, said, nvd.FEED)
        return reader.line(devices.BY_ID[system])

    # CVE-2023-46805: HackerOne calls 9.1R17 good.
    gate = line("ivanti-connect-secure", ("a:ivanti:connect_secure:9.1:r17.2:*:*:*:*:*:*", {}), ("a:ivanti:connect_secure:9.0:*:*:*:*:*:*:*", {}), ("a:pulsesecure:pulse_connect_secure:22.1:r6:*:*:*:*:*:*", {}))
    assert answers(gate, "ivanti", "9.1R17.2", "9.1R17.3", "9.0R4", "22.1R6", "22.7R2.4") == [AFFECTED, UNKNOWN, AFFECTED, AFFECTED, UNKNOWN]
    adc = "o:citrix:application_delivery_controller_firmware:*:*:*:*:{}:*:*:*"
    first = {"versionStartIncluding": "12.1", "versionEndExcluding": "12.1-65.25"}
    line_ = line("netscaler", (adc.format("*"), first), (adc.format("fips"), {**first, "versionEndExcluding": "12.1-55.291"}), ("o:citrix:sd-wan_wanop:*:*:*:*:*:*:*:*", {"versionEndExcluding": "10.2.7"}))
    assert answers(line_, "netscaler", "12.1-65.24", "12.1-65.25", "12.1-55.290 FIPS", "12.1-55.291 FIPS") == [AFFECTED, UNKNOWN, AFFECTED, UNKNOWN]
    phones = line("ivanti-epmm", ("a:ivanti:endpoint_manager_mobile:*:*:*:*:*:*:*:*", {"versionStartIncluding": "11.10", "versionEndExcluding": "11.10.0.2"}), ("a:mobileiron:core:*:*:*:*:*:*:*:*", {"versionEndExcluding": "10.3.0.4"}))
    assert answers(phones, "ivanti", "11.10.0.1", "11.10.0.2", "10.3.0.3", "10.2.0.1") == [AFFECTED, UNKNOWN, AFFECTED, UNKNOWN]
    assert line("ivanti-connect-secure", ("a:ivanti:connect_secure:*:*:*:*:*:*:*:*", {"versionEndIncluding": "9.0"})) == {"package": "ivanti-connect-secure"}
    # CVE-2019-19781: "13.0" is a whole branch, the repaired builds included.
    assert line("netscaler", ("o:citrix:application_delivery_controller_firmware:13.0:*:*:*:*:*:*:*", {})) == {"package": "netscaler"}
    for bad in ({}, [], {"vulnerabilities": [{}]}, {"vulnerabilities": [{"cve": {"id": CVE, "configurations": [{"negate": True, "nodes": []}]}}]}):
        with pytest.raises(ValueError):
            list(nvd.read(bad))
    assert [one.url for one in nvd.wanted(["cve-2099-0001", " CVE-2099-0001", "x"], "2026-12")] == ["https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2099-0001"]
    assert name_of(nvd.API_URL.format(cve=CVE)) == f"cves--{CVE}"


# --- both together ---------------------------------------------------------------------------


def test_the_makers_are_put_beside_the_list(tmp_path: Path) -> None:
    home = tmp_path / "shelf"

    def answer(request: httpx.Request) -> httpx.Response:
        if "cisco" in request.url.host:
            tree = [branch("vendor", "Cisco", branch("product_family", XE, branch("product_version", "17.9", branch("service_pack", "17.9.4", id="1"))))]
            return reply(csaf(tree, flaw(known_affected=["1"])))
        return reply(notice("FortiOS 7.0.2 and below", "Upgrade to FortiOS 7.0.4 or above"))

    one = Shelf(home, transport=httpx.MockTransport(answer), sleep=lambda s: None)
    one.fill(PUBLISHERS["cisco"], [Listed("https://www.cisco.com/.well-known/csaf/2099/cisco-sa-x.json")])
    one.fill(PUBLISHERS["fortinet"], fortinet.wanted(["see https://fortiguard.com/advisory/FG-IR-99-015"]))
    record = listed([{"version": "7.0.0", "lessThan": "7.0.2", "status": "affected"}], "FortiOS", "fortinet")
    reader = reader_of(record)
    done = {item.feed: item for item in network.merge(one, reader)}
    assert done["cisco-csaf"].did == {"new": 1} and done["fortinet-psirt"].did == {"kept": 1}
    # The record calls 7.0.2 good, the notice affected. It is in the report.
    assert done["fortinet-psirt"].differ.as_list()[0]["reason"] == "fortios: not affected by the CVE List, affected by the maker"


def test_the_repairs_of_a_notice_that_lists_versions() -> None:
    """Between 2022 and 2023 the list of versions stands in the tree, and what repairs them only in the text (FG-IR-23-204)."""
    versions = ("FortiOS-7.4.0", "FortiOS-7.2.3", "FortiOS-7.2.4", "FortiOS-7.0.6")
    line = from_fortinet(notice("", "Please upgrade to FortiOS version 7.4.1 or above Please upgrade to FortiOS version 7.2.5 or above Please upgrade to FortiOS version 7.0.8 or above", versions))
    assert answers(line, "fortios", "7.4.0", "7.4.1", "7.2.4", "7.2.5", "7.0.6", "7.0.7", "7.0.8", "7.6.0", "6.4.9") == [AFFECTED, GOOD, AFFECTED, GOOD, AFFECTED, UNKNOWN, GOOD, GOOD, UNKNOWN]
    # The list calls 7.4.2 affected and the text calls it the repair: affected.
    line = from_fortinet(notice("", "Upgrade to FortiOS 7.4.2 or above", ("FortiOS-7.4.1", "FortiOS-7.4.2")))
    assert answers(line, "fortios", "7.4.2", "7.4.3") == [AFFECTED, UNKNOWN]
    line = from_fortinet(notice("", "Upgrade to FortiOS 7.4.3 or above AND Set the admin-host", ("FortiOS-7.4.2",)))
    assert answers(line, "fortios", "7.4.2", "7.4.3") == [AFFECTED, UNKNOWN], "the version alone repairs nothing"


def test_a_branch_that_fortinet_calls_not_affected() -> None:
    names = [("product_version_range", "FortiOS/>=7.0.0|<=7.0.5"), ("product_version_range", "FortiOS/ 6.4 all versions"), ("product_version_range", "FortiOS/ 7.2 all versions")]
    tree = [branch("vendor", "Fortinet PSIRT", branch("product_family", "FortiOS", *(branch(kind, name, id=str(n)) for n, (kind, name) in enumerate(names))))]
    reader = devices.Reader()
    for system, cve, said in fortinet.from_csaf(document.read(csaf(tree, flaw(known_affected=["0"], known_not_affected=["1", "2"]))), reader):
        reader.merge(system, cve, said, fortinet.FEED)
    line = reader.line(devices.BY_ID["fortios"])
    assert answers(line, "fortios", "7.0.5", "7.0.6", "6.4.9", "7.2.1", "6.2.4") == [AFFECTED, UNKNOWN, GOOD, GOOD, UNKNOWN]


# --- pages of the makers for people ----------------------------------------------------------


def page(*rows: tuple[str, str, str], tables: int = 1) -> bytes:
    body = "".join(f"<tr><td>{a}</td><td>{b}</td><td>{c}</td></tr>" for a, b, c in rows)
    return (f"<html><table><thead><tr><th>Version</th><th>Affected</th><th>Solution</th></tr></thead><tbody>{body}</tbody></table>" * tables).encode()


def test_the_page_of_fortinet_has_a_line_for_each_branch() -> None:
    """FG-IR-24-535: the record names 7.0 only, and the page says of 6.4, 7.2 and 7.4 "Not affected"."""
    found = fortinet.from_page(
        page(
            ("FortiOS 7.6", "Not affected", "Not Applicable"), ("FortiOS 7.0", "7.0.0 through 7.0.16", "Upgrade to 7.0.17 or above"), ("FortiOS 6.4", "Not affected", "Not Applicable"),
            ("FortiOS 6.0", "6.0 all versions", "Migrate to a fixed release"), ("FortiProxy 7.2", "7.2.0 through 7.2.12", "Upgrade to 7.2.13 or above"), ("FortiGadget 1.0", "1.0.0", "Upgrade to 1.0.1 or above"),
        )
    )  # fmt: skip
    assert set(found) == {"fortios", "fortiproxy"}
    reader = devices.Reader()
    assert reader.merge(devices.BY_ID["fortios"], SHORT, found["fortios"], fortinet.FEED) == "new"
    line = reader.line(devices.BY_ID["fortios"])
    assert answers(line, "fortios", "7.0.16", "7.0.17", "7.6.0", "6.4.9", "6.0.18", "7.2.1") == [AFFECTED, GOOD, GOOD, GOOD, AFFECTED, UNKNOWN]
    assert fortinet.about(b'<button data-cveid="CVE-2024-55591"></button><button data-cveid="CVE-2025-24472">') == ["2024-55591", "2025-24472"]
    last = fortinet.from_page(page(("FortiOS 7.0", "7.0.0 through 7.0.16", "Migrate to a fixed release")))["fortios"]
    assert last.ranges == {("7.0.0", "7.0.17")} and last.unsure == {"7.0.17"}, "nothing is said about what comes behind it"


@pytest.mark.parametrize(
    "raw",
    [
        page(("FortiOS 7.0", "7.0.0 through 7.0.6 (special below for FG6000F)", "Upgrade to 7.0.7 or above")),
        page(("FortiOS 7.0", "7.0.0 through 7.0.6", "Upgrade to 7.0.5 or above")),
        page(("FortiOS 7.0", "7.0.6 through 7.0.0", "Upgrade to 7.0.7 or above")),
        page(("FortiOS 7.0", "7.0.0 through 7.0.6", "Upgrade to 7.0.7 or above"), tables=2),
        b"<html>FortiOS 7.0 Not affected</html>",
    ],
)
def test_a_page_of_fortinet_that_is_not_used(raw: bytes) -> None:
    with pytest.raises(ValueError):
        fortinet.from_page(raw)


def notes(*rows: tuple[str, ...]) -> bytes:
    filler = [(str(100000 + n), "CVE-2098-0001", "K1", "other", "17.1.0") for n in range(f5.LEAST)]
    return ("<table>" + "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in [("ID Number", "CVE", "Links", "Description", "Fixed Versions"), *filler, *rows]) + "</table>").encode()


def test_the_release_notes_of_big_ip() -> None:
    """CVE-2023-46747: the record names engineering hotfixes only, and 17.1.1.1, 16.1.4.2 and 15.1.10.3 have the repair."""
    pages = [
        notes(("1240121-5", "CVE-2098-0002", "K2", f"{CVE} and CVE-2098-0002: requests", "17.1.1.1, 16.1.4.2"), ("1391357-4", "CVE-2098-0003", "K3", "words", "17.1.1.1")),
        notes(("1240121-2", CVE, "K2", "requests", "17.1.1.1, 16.1.4.2, 15.1.10.3")),
        notes(("1117229", "K4", f"a second piece, {CVE}", "17.1.1.2, 16.1.4.2")),  # a page without the column of the CVE
    ]
    found = f5.read(pages)
    assert found[SHORT] == {(17, 1): "17.1.1.2", (16, 1): "16.1.4.2"}, "15.1 lacks the second piece"
    open_ = [{"version": v, "lessThan": "*", "status": "affected"} for v in ("17.1.0", "16.1.0", "15.1.0")]
    reader = reader_of(listed(open_, "BIG-IP", "f5"))
    assert f5.put(reader, found) == {"ended": 2, "named": 0, "same": 0}
    line = reader.line(devices.BY_ID["bigip"])
    assert answers(line, "bigip", "17.1.1.1", "17.1.1.2", "17.1.3", "16.1.4.1", "16.1.4.2", "15.1.10.8") == [AFFECTED, GOOD, GOOD, AFFECTED, GOOD, AFFECTED]
    # A record that names a later repair keeps it, and a flaw without a record gets none.
    reader = reader_of(listed([{"version": "17.1.0", "lessThan": "17.1.3", "status": "affected"}], "BIG-IP", "f5"))
    assert f5.put(reader, {**found, "2098-0003": {(17, 1): "17.1.1.1"}})["same"] == 1
    assert answers(reader.line(devices.BY_ID["bigip"]), "bigip", "17.1.2", "17.1.3") == [AFFECTED, GOOD]
    assert "2098-0003" not in reader.said["bigip"]
    with pytest.raises(ValueError):
        f5.read([b"<table><tr><td>1</td><td>CVE-2098-0001</td><td></td><td></td><td>17.1.0</td></tr></table>"])


def test_a_copy_without_the_meaning_of_an_unnamed_version() -> None:
    """CVE-2024-3388: the list says "unaffected" for every version that it does not name, and the site of the maker says nothing."""
    versions = [{"version": "10.2", "lessThan": "10.2.7-h3", "status": "affected"}]
    reader = reader_of(listed(versions, "PAN-OS", "palo_alto"))
    for system, cve, said in paloalto.read(listed([{**versions[0], "lessThan": "10.2.7-h4"}], "PAN-OS", "panw", None)):
        assert reader.merge(system, cve, said, paloalto.FEED, instead=True) == "filled"
    assert answers(reader.line(devices.BY_ID["panos"]), "panos", "10.2.7-h3", "10.2.7-h4", "10.2.8", "11.1.0") == [AFFECTED, GOOD, GOOD, GOOD]


def test_the_record_of_a_notice_with_a_number_of_its_own() -> None:
    """changes.csv names PAN-SA-2024-0015 and not CVE-2024-0012, and nobody asked for the record of that flaw."""
    asked = paloalto.wanted({"cve-2024-0012", "cve-2024-3400", "nothing", "cve-1/../x"}, {"cve-2024-3400"})
    assert [one.url for one in asked] == ["https://security.paloaltonetworks.com/json/CVE-2024-0012"]


def test_an_attacked_flaw_that_only_a_notice_names(tmp_path: Path) -> None:
    """Log4j in ISE: the notice of Cisco names it, no record does, and the count found the flaw in a package of Linux."""

    class Notices:
        def documents(self, publisher: str) -> list[tuple[str, bytes]]:
            return [("https://example.org/one", f"{CVE} and CVE-2099-0002 and CVE-2099-0003".encode())] if publisher == "cisco" else []

    (tmp_path / "ise-all.jsonl.gz").write_bytes(gzip.compress(b'{"package":"ise","undetermined":["2099-0002"]}'))
    (tmp_path / "panos-all.jsonl.gz").write_bytes(gzip.compress(b'{"package":"panos","undetermined":["2099-0001"]}'))
    found = command.silent(Notices(), {"2099-0001", "2099-0002"}, tmp_path)  # type: ignore[arg-type]
    assert found == [{"maker": "cisco", "cve": CVE, "notices": ["https://example.org/one"]}]


def test_a_page_of_fortinet_about_two_flaws() -> None:
    table = page(("FortiOS 7.0", "7.0.0 through 7.0.16", "Upgrade to 7.0.17 or above"), ("FortiWeb 7.6", "7.6.0 through 7.6.4", "Upgrade to 7.6.5 or above"))
    raw = table + b'<a data-cveid="CVE-2099-0001"></a><a data-cveid="CVE-2099-0002"></a>'

    class Pages:
        def documents(self, publisher: str) -> list[tuple[str, bytes]]:
            return [("https://fortiguard.fortinet.com/psirt/FG-IR-99-001", raw)]

    reader = reader_of(listed([{"version": "7.0.0", "lessThanOrEqual": "7.0.16", "status": "affected"}], "FortiOS", "fortinet"))
    out = network.Merged("x")
    found = {(system.id, cve) for system, cve, _ in network._fortinet(Pages(), reader, out)}  # type: ignore[arg-type]
    assert found == {("fortios", "2099-0001")} and not out.unusable.as_list()
    raw = table + b'<a data-cveid="CVE-2099-0001"></a>'
    assert {(system.id, cve) for system, cve, _ in network._fortinet(Pages(), devices.Reader(), out)} == {("fortios", "2099-0001"), ("fortiweb", "2099-0001")}  # type: ignore[arg-type]
