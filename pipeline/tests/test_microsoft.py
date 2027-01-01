"""Microsoft's own data: the places where its sources do not agree, and the traps that were found in them."""

from __future__ import annotations

import gzip
import json
from typing import Any

import msrcsite as ms
import pytest
from feedsite import Site

from provaforge.bundles.model import FeedError, Notes
from provaforge.cvelist import windows as cve_list
from provaforge.cvelist.record import from_document
from provaforge.microsoft import __main__ as command
from provaforge.microsoft import builds, health, months, place, products, rows, steps

SERVER25, X64 = "windows-server-2025", "windows-x64"


@pytest.fixture(autouse=True)
def small(monkeypatch):
    ms.make_small(monkeypatch)


def flaws(*items: dict[str, Any], month: str = "2026-12") -> list[months.Flaw]:
    bad = Notes()
    _, out = months.reduce(ms.document("2026-Dec", month, *items), bad)
    assert not len(bad)
    return out


def histories() -> dict[builds.Where, builds.History]:
    notes = health.read_notes(ms.NOTES)
    return builds.histories(health.read_all(ms.PAGES, notes), notes.beside)


def record(cve: str, product: str, below: str, *, start: str = "10.0.26100.0") -> dict[str, Any]:
    return {
        "cveMetadata": {"cveId": f"CVE-{cve}", "state": "PUBLISHED", "assignerShortName": "microsoft", "datePublished": "2026-12-08T17:00:00.000Z"},
        "containers": {"cna": {"affected": [{"vendor": "Microsoft", "product": product, "platforms": ["x64-based Systems"], "versions": [{"version": start, "status": "affected", "lessThan": below}]}]}},
    }


def joined(found: list[months.Flaw], *records: dict[str, Any]) -> list[rows.ReleaseResult]:
    reader = cve_list.Reader()
    for item in records:
        reader.take(from_document(item))  # type: ignore[arg-type]
    return rows.join(reader, found, histories(), Notes())


def settle(found: list[months.Flaw], *records: dict[str, Any]) -> dict[str, dict[tuple[str, str], rows.Row]]:
    return {r.release.key: r.rows for r in joined(found, *records)}


# --- the pages ---------------------------------------------------------------------------


def test_builds_of_windows_have_a_kind_and_a_baseline() -> None:
    server, client = histories()[("server", 26100)], histories()[("client", 26100)]
    assert [(b.number, b.kind) for b in server.builds] == [
        (1742, "first"), (32995, "monthly"), (33650, "monthly"), (33674, "out-of-band"), (33730, "hotpatch"), (33822, "monthly"), (33917, "hotpatch"), (33923, "hotpatch"), (34029, "monthly"), (34034, "out-of-band"),
    ]  # fmt: skip
    # The hotpatch of 14 December stands in the release notes only. All three have the full update of October below them.
    assert {n: server.baseline(n) for n in (33730, 33917, 33923)} == dict.fromkeys((33730, 33917, 33923), 33650)
    assert client.baseline(10191) == 9711 and server.beside.keys() == {"5135386"}
    # The same line, and other numbers.
    assert not client.by_number.keys() & {33650, 34029}


def test_a_number_can_be_a_cumulative_update_and_a_hotpatch() -> None:
    both = histories()[("server", 20348)].by_number[1251]
    assert both.kind == "out-of-band" and both.hot and both.kbs == ("5019080", "5021656")


@pytest.mark.parametrize(
    ("page", "old", "new"),
    [
        ("windows-server-release-info", "2026-12 OOB", "2026-12 Z"),
        ("windows-server-release-info", "Baseline (Restart)", "Baseline (perhaps)"),
    ],
)
def test_a_kind_that_nobody_knows_stops_the_page(page: str, old: str, new: str) -> None:
    with pytest.raises(FeedError):
        health.read(page, ms.PAGES[page].replace(old, new))


def test_a_new_line_in_the_release_notes_stops_them() -> None:
    for old, new in (("Hotpatch KB5143994", "Coldpatch KB5143994"), ("Windows Server 2025 Datacenter", "Windows Server 2028 Datacenter")):
        with pytest.raises(FeedError):
            health.read_notes(ms.NOTES.replace(old, new))


# --- which update repairs a flaw ------------------------------------------------------------


def test_the_kb_number_leads_from_an_old_record_to_its_build() -> None:
    """CVE-2018-8653 came between two monthly updates, and the document names no build. The flaw is in Internet Explorer, which the update of Windows repairs."""
    found = settle(flaws(ms.flaw("2018-8653", ms.update(["Internet Explorer 11 on Windows Server 2016", "Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems"], "4483229"))))
    assert found["windows-server-2016"][(X64, "2018-8653")].fixed == 2670 and found["windows-client-10-1607"][(X64, "2018-8653")].fixed == 2670
    assert ("windows-core-x64", "2018-8653") not in found["windows-server-2016"]


def test_a_build_that_is_typed_wrong_is_put_right() -> None:
    """KB5003197 is 14393.4402. Both the document and the CVE List say 4401, and no machine has that."""
    found = settle(flaws(ms.flaw("2020-24587", ms.update([ms.S16], "5003197", "10.0.14393.4401"))), record("2020-24587", ms.S16, "10.0.14393.4401", start="10.0.14393.0"))
    assert found["windows-server-2016"][(X64, "2020-24587")] == rows.Row(4402, rows.NO_BUILD)
    # The number of a hotpatch beside the KB number of the monthly update.
    found = settle(flaws(ms.flaw("2022-30190", ms.update([ms.S22], "5014678", "10.0.20348.770"))))
    assert found["windows-server-2022"][(X64, "2022-30190")].fixed == 768


def test_a_package_of_its_own_is_never_read_as_a_build() -> None:
    """KB5012170 changes Secure Boot and calls itself 14393.5285. The monthly update 5291 of the same day does not hold it."""
    found = settle(flaws(ms.flaw("2022-34301", ms.update([ms.S16], "5012170", "10.0.14393.5285", restart="Maybe"))), record("2022-34301", ms.S16, "10.0.14393.5285", start="10.0.14393.0"))
    row = found["windows-server-2016"][(X64, "2022-34301")]
    assert row.fixed is None and row.packages == ("5012170",) and row.how == rows.PACKAGE


def test_the_servicing_stack_comes_with_the_next_update_except_on_server_2016() -> None:
    client = "Windows 11 Version 24H2 for x64-based Systems"
    found = settle(flaws(ms.flaw("2024-43516", ms.update([client], "5047621", "10.0.26100.2303", "ServicingStackUpdate")), ms.flaw("2026-88235", ms.update([ms.S16], "5131083", "10.0.14393.9681", "Servicing Stack Update"))))
    assert found["windows-client-11-24h2"][(X64, "2024-43516")].fixed == 2314
    assert found["windows-server-2016"][(X64, "2026-88235")].packages == ("5131083",)


def test_the_update_of_windows_11_says_nothing_about_the_server() -> None:
    """CVE-2026-50507: both sources give Server 2025 the June update of Windows 11."""
    client = "Windows 11 Version 24H2 for x64-based Systems"
    found = settle(flaws(ms.flaw("2026-50507", ms.update([client, ms.S25], "5094126", "10.0.26100.8655"))), record("2026-50507", ms.S25, "10.0.26100.8655"))
    assert found[SERVER25][(X64, "2026-50507")].fixed is None
    assert found["windows-client-11-24h2"][(X64, "2026-50507")].fixed == 8655


def test_two_builds_and_only_one_source() -> None:
    december = flaws(ms.flaw("2099-0001", ms.update([ms.S25], "5131080", "10.0.26100.33822")))
    row = settle(december, record("2099-0001", ms.S25, "10.0.26100.34029"))[SERVER25][(X64, "2099-0001")]
    assert row == rows.Row(34029, rows.LATER)
    # Rare, and a real build: no person has to look at it. A number that no page has stays open.
    assert settle([], record("2099-0002", ms.S25, "10.0.26100.34034"))[SERVER25][(X64, "2099-0002")] == rows.Row(34034, rows.KEPT)
    assert settle([], record("2099-0002", ms.S25, "10.0.26100.33000"))[SERVER25][(X64, "2099-0002")] == rows.Row(None, rows.OPEN)
    assert settle([], record("2099-0002", ms.S25, "10.0.26100.33917"))[SERVER25][(X64, "2099-0002")] == rows.Row(None, rows.OPEN)


def test_an_affected_release_without_an_update_stays_open() -> None:
    assert settle(flaws(ms.flaw("2013-3900", affected=[ms.S25])))[SERVER25][(X64, "2013-3900")] == rows.Row(None, rows.OPEN)


def test_the_day_of_a_flaw_stands_in_for_a_build(tmp_path) -> None:
    """Only where the CVE List names the release, the documents have an update for other ones, and nobody has a build."""
    found = flaws(
        ms.flaw("2020-1040", affected=[ms.S25]),  # Microsoft names the release and no update: that is no question of days
        ms.flaw("2020-0689", ms.update([ms.S16], "4535680")),  # a package of its own
        ms.flaw("2026-50509", ms.update([ms.S16], "5134786", "10.0.14393.9782")),
    )
    said = [record(cve, ms.S25, "10.0.26100.1") for cve in ("2020-1040", "2020-0689", "2026-50509", "2099-0005")]
    result = {r.release.key: r for r in joined(found, *said)}[SERVER25]
    days = {cve: row.day for (package, cve), row in result.rows.items() if package == X64}
    day = next(f.published for f in found if f.id == "2026-50509")
    assert days == {"2020-1040": "", "2020-0689": "", "2026-50509": day, "2099-0005": ""}  # nobody knows the last one but the CVE List
    head = rows.header(result, "2026-12-20T01:00:00Z")
    assert head["days"]["10.0.26100.34029"] == "2026-12-08" and "10.0.26100.33917" not in head["days"]  # that one is a hotpatch
    assert rows.package_line(X64, {"2026-50509": result.rows[(X64, "2026-50509")]}, "10.0.26100", set())["day"] == {day: ["2026-50509"]}


# --- machines ----------------------------------------------------------------------------


@pytest.fixture
def server(tmp_path) -> place.File:
    found = [f for d in (ms.NOVEMBER, ms.DECEMBER) for f in months.reduce(d, Notes())[1]]
    rows.write(tmp_path, rows.join(cve_list.Reader(), found, histories(), Notes()), "2026-12-20T01:00:00Z")
    return place.read(tmp_path / "rows" / f"{SERVER25}.jsonl.gz")


@pytest.mark.parametrize(
    ("host", "hot", "kbs", "want"),
    [
        # 1 has a hotpatch in December, 2 only the full update and needs a step, 3 a package beside the hotpatches, 4 only the full update of November.
        (33650, True, None, "affected affected affected affected"),
        (33730, True, None, "affected affected unknown affected"),
        (33730, True, ["5135386"], "affected affected repaired affected"),
        (33822, True, None, "affected affected repaired repaired"),
        (33917, True, None, "repaired affected unknown affected"),  # above 33822 and without the repair of flaw 4
        (33923, True, None, "repaired affected unknown affected"),
        (34029, True, None, "repaired unknown repaired repaired"),
        (34029, False, None, "repaired unknown repaired repaired"),
    ],
)
def test_a_machine_is_placed_exactly(server: place.File, host: int, hot: bool, kbs: list[str] | None, want: str) -> None:
    answers = place.judge(server, X64, host, hot=hot, kbs=kbs)
    assert " ".join(answers[f"2099-000{i}"] for i in range(1, 5)) == want


def test_a_number_that_microsoft_does_not_list_is_not_placed(server: place.File) -> None:
    assert place.judge(server, X64, 34100, hot=True) == {} and place.judge(server, X64, 33700, hot=False) == {}


def test_a_file_has_the_form_that_the_scanner_reads(server: place.File) -> None:
    assert server.head["feed"] == "msrc-cvrf" and server.head["updates"][-1] == 34034 and server.head["hotpatches"]["33923"] == 33650
    assert server.head["months"]["10.0.26100.33822"] == "2026-11" and "10.0.26100.33674" not in server.head["months"]


# --- more than an update ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "needs"),
    [
        ("These updates change the Boot Manager, but the protections are not enabled by default.", True),
        ("Are there additional steps I need to take to be protected from this vulnerability? Yes. Create a registry value.", True),
        ("Do I need to take further steps to be protected? No. Install the update.", False),
        ("Where can I find more? See How to manage Netlogon Protocol changes related to CVE-2022-38023.", True),
        ("The WSUS Server Role is not enabled by default on Windows servers.", False),  # that is about the part with the flaw
        ("What could an attacker do? The attacker has to take additional actions prior to exploitation.", False),
        ("Are there further steps I need to take to be protected? Customers running Windows Server 2016 or older MUST install both the Servicing Stack Update (SSU) and the Security Update.", False),
    ],
)
def test_microsofts_words_about_further_steps(answer: str, needs: bool) -> None:
    found = flaws(ms.flaw("2099-0001", ms.update([ms.S25], "5134635"), answers=(answer,)))[0]
    assert bool(steps.step(found)) is needs and steps.needs_stack(found) is ("Server 2016 or older" in answer)


# --- the monthly documents ---------------------------------------------------------------------


def test_documents_are_fetched_again_only_when_they_changed(tmp_path) -> None:
    site = Site(ms.site_pages())
    store = months.Store(tmp_path / "msrc")
    feeds = site.downloads(tmp_path / "feeds")
    assert store.bring_up_to_date(feeds, unusable=Notes()) == ["2026-Dec", "2026-Nov"]
    assert {r.headers["accept"] for r in site.log} == {"application/json"}
    # The large documents do not stay on the disk.
    assert not [p for p in (tmp_path / "feeds").iterdir() if "2026-" in p.name]
    december = {f.id: f for f in store.all() if f.month == "2026-12"}
    assert december["2099-0001"].exploited is True and december["2099-0001"].mitigations == ("Only servers with the role are affected.",) and "2099-0009" not in december
    changed = ms.document("2026-Nov", "2026-11", changed="2026-12-25T00:00:00")
    site.put(months.INDEX_URL, ms.index(changed, ms.DECEMBER))
    site.put(months.DOCUMENT_URL + "2026-Nov", json.dumps(changed).encode())
    again = site.downloads(tmp_path / "other")
    assert store.bring_up_to_date(again, unusable=Notes()) == ["2026-Nov"] and store.newest() == "2026-12-25T00:00:00"


def test_an_unknown_structure_is_an_error() -> None:
    with pytest.raises(FeedError):
        months.reduce({"DocumentTracking": {}}, Notes())
    with pytest.raises(FeedError):
        months.listed(b'{"value": [{"ID": 1}]}')


# --- products --------------------------------------------------------------------------------


def judge(product: products.Product, version: str) -> dict[str, str]:
    number = products.version(version)
    branch = product.branch_of(number)  # type: ignore[arg-type]
    out = {}
    for cve, (status, text) in product.rows()[branch.id].items():  # type: ignore[union-attr]
        at = products.version(text)
        out[cve] = {"fixed": "repaired" if at and number >= at else "affected", "since": "repaired" if at and number >= at else "unknown", "unfixed": "affected"}.get(status, "unknown")  # type: ignore[operator]
    return out


def exchange(*items: dict[str, Any], month: str = "2026-11") -> products.Product:
    found = {p.id: p for p in products.exchange(ms.EXCHANGE)}
    products.take(found, flaws(*items, month=month), Notes())
    return found["exchange-15.2"]


def test_exchange_every_cumulative_update_is_a_branch() -> None:
    name = "Microsoft Exchange Server {}".format
    product = exchange(
        # ProxyLogon: one KB number for many branches, and the document has the build of another product.
        ms.flaw("2021-26855", ms.update([name("2019 Cumulative Update 1")], "5000871", "15.01.1979.006"), ms.update([name("2019 Cumulative Update 4")], "5000871", "15.02.0529.013"), day="2021-03-02"),
        ms.flaw("2099-0201", ms.update([name("Subscription Edition RTM")], "5133453", "15.02.2562.057"), day="2026-11-10"),
        ms.flaw("2026-145693", affected=[name("Subscription Edition RTM")]),
    )
    assert product.said["2021-26855"].fixed == {"15.2.330": (15, 2, 330, 11), "15.2.529": (15, 2, 529, 13)}
    assert judge(product, "15.2.529.5")["2021-26855"] == "affected" and judge(product, "15.2.529.13")["2021-26855"] == "repaired"
    assert judge(product, "15.2.1748.10")["2021-26855"] == "repaired"  # made years after the repair
    assert judge(product, "15.2.529.13")["2099-0201"] == "affected"  # gets no updates any more
    # Update 1 of the Subscription Edition is a month younger than the repair. The real one lacks it.
    assert judge(product, "15.2.2956.4")["2099-0201"] == "unknown"
    # Attacked, and Microsoft names no update.
    assert judge(product, "15.2.2562.57")["2026-145693"] == "unknown"
    # A version of a line that no table has belongs to no branch. The next lower one would call it repaired.
    assert product.branch_of((15, 2, 2700, 1)) is None and product.branch_of((15, 2, 1748, 1)).id == "15.2.1748"  # type: ignore[union-attr]
    first = next(products.lines(product, {"2021-26855", "2099-0201"}))
    assert first["line"] == "15.2.330" and first["step"] == ["2021-26855"]  # the other one is not repaired there


def test_the_update_of_march_2021_for_old_exchange_holds_four_repairs() -> None:
    name = "Microsoft Exchange Server 2019 Cumulative Update {}".format
    product = exchange(
        # The document of Microsoft has the builds of CU4 and CU6 exchanged. The KB number leads to the right one.
        ms.flaw("2021-26855", ms.update([name(4)], "5000871", "15.02.0330.011"), ms.update([name(1)], "5000871", "15.02.0529.013"), day="2021-03-02"),
        ms.flaw("2020-0688", ms.update([name(4)], "4536987"), day="2020-02-11"),
        ms.flaw("2018-0001", ms.update([name(1)], "9999999", "15.02.0330.005"), day="2019-02-12"),
        month="2020-02",
    )
    assert product.said["2021-26855"].fixed == {"15.2.330": (15, 2, 330, 11), "15.2.529": (15, 2, 529, 13)}
    found = {line["package"]: line for line in products.lines(product)}
    head, lines = {"scheme": "numbers"}, list(found.values())

    def ask(version: str, cve: str) -> str:
        answers = products.judge(head, lines, version)
        assert answers is not None
        return answers[cve]

    # 15.2.529.8 stands in the list of files of KB4536987, and the page of builds does not have it.
    assert [ask(v, "2020-0688") for v in ("15.2.529.5", "15.2.529.8", "15.2.529.13")] == ["affected", "not affected", "unknown"]
    assert [ask(v, "2020-0688") for v in ("15.2.330.5", "15.2.330.11")] == ["affected", "affected"], "CU1 got nothing after its first month but that one update"
    assert [ask(v, "2021-26855") for v in ("15.2.529.8", "15.2.529.13", "15.2.330.5", "15.2.330.11")] == ["affected", "not affected", "affected", "not affected"]
    assert ask("15.2.330.11", "2018-0001") == "not affected", "the cumulative update itself had it"
    assert "15.2.1748.55" not in found
    # The same number is a whole update for a branch that was cared for.
    whole = products.Branch("15.2.721", "Exchange Server 2019 CU7", [products.Release((15, 2, 721, 2), "2020-09-15"), products.Release((15, 2, 721, 13), "2021-03-02", ("5000871",))])
    assert products._pack(whole) is None
    whole.id = "15.2.529"
    assert products._pack(whole) is whole.builds[1]


def test_a_new_installation_belongs_to_a_branch() -> None:
    """A SharePoint 2019 that never got an update has version 16.0.10337.12109. The list of updates begins behind it, and it had no flaw at all."""
    found = {p.id: p for p in products.sharepoint(ms.SHAREPOINT)}
    items = [record("2025-53770", "Microsoft SharePoint Server 2019", "16.0.10417.20037")]
    products.take_records(found, [from_document(i) for i in items], Notes())  # type: ignore[list-item]
    assert judge(found["sharepoint-2019"], "16.0.10337.12109") == {"2025-53770": "affected"}
    assert found["sharepoint-2016"].branch_of((16, 0, 4351, 1000)) and found["sharepoint-se"].branch_of((16, 0, 14326, 20450))


def test_an_office_that_got_no_update_since_its_installation() -> None:
    branch = products.Branch("all", "Office 2019", [products.Release((16, 0, 10325, 0), ""), products.Release((16, 0, 10356, 20006), "2020-02-11"), products.Release((16, 0, 10364, 20059), "2020-08-11")])
    product = products.Product("office-2019", "Office 2019", [branch], ("x",))
    product.said = {
        "2018-0001": products.Said("2018-11-13", {"all": (16, 0, 10356, 20006)}),  # repaired in a build that no page names
        "2020-0001": products.Said("2020-02-11", {"all": (16, 0, 10356, 20006)}), "2020-0002": products.Said("2020-08-11", {"all": (16, 0, 10364, 20059)}),
    }  # fmt: skip
    assert judge(product, "16.0.10346.20002") == {"2018-0001": "unknown", "2020-0001": "affected", "2020-0002": "affected"}
    assert judge(product, "16.0.10363.20015") == {"2018-0001": "repaired", "2020-0001": "repaired", "2020-0002": "affected"}
    assert set(products._BEGIN) == set(products._LINES) and all(b[2] >= products._BEGIN["office-2019"][2] for b in products._OLD_OFFICE["office-2019"])


def test_sql_server_has_two_lines() -> None:
    found = {p.id: p for p in products.sql_server(ms.SQL)}
    assert [b.id for b in found["mssql-2022"].branches] == ["sp0-gdr", "sp0-cu"]
    assert [b.id for b in found["mssql-2016"].branches] == ["sp0-gdr", "sp2-gdr", "sp3-gdr"]  # one line calls a security update "CU3"
    names = ["Microsoft SQL Server 2022 for x64-based Systems (CU28)", "Microsoft SQL Server 2022 for x64-based Systems (GDR)"]
    products.take(found, flaws(ms.flaw("2099-0202", ms.update(names[:1], "5133578", "16.0.4335.5"), ms.update(names[1:], "5136059", "16.0.1230.4"))), Notes())
    # The CVE List lets the range of the second line begin at 16.0.0. A repaired machine of the first line is below its end.
    assert judge(found["mssql-2022"], "16.0.1230.4") == {"2099-0202": "repaired"} and judge(found["mssql-2022"], "16.0.4325.4") == {"2099-0202": "affected"}


def test_the_cve_list_is_the_second_source_for_products() -> None:
    found = {p.id: p for p in products.sharepoint(ms.SHAREPOINT)}
    products.take(found, flaws(ms.flaw("2018-0909", ms.update(["Microsoft SharePoint Enterprise Server 2016"], "4018293"))), Notes())
    notes = Notes()
    items = [record("2018-0909", "Microsoft SharePoint Enterprise Server 2016", "publication"), record("2025-53770", "Microsoft SharePoint Server 2019", "16.0.10417.20037"), record("2099-0001", "Microsoft SharePoint Server 2019", "16.0.10417.11111")]
    products.take_records(found, [from_document(i) for i in items], notes)  # type: ignore[list-item]
    assert found["sharepoint-2016"].said["2018-0909"].fixed == {"all": (16, 0, 4666, 1002)}
    assert judge(found["sharepoint-2019"], "16.0.10338.12107") == {"2025-53770": "affected"}
    assert notes.counts == {"only the CVE List has a version": 1, "the CVE List names a version that is no build of this branch": 1}


def test_office_both_pages_have_gaps() -> None:
    ltsc = "Microsoft Office LTSC 2024 for 64-bit editions"
    apps, *volumes = products.office(ms.OFFICE_FIXES, ms.OFFICE_BUILDS, flaws(ms.flaw("2099-0101", ms.update([ltsc], build="https://aka.ms/OfficeSecurityReleases"))), Notes())
    fixed = {b.id: apps.said["2099-0102"].fixed.get(b.id) for b in apps.branches}
    # In August the page of the fixes repeats the build of July.
    assert fixed["16.0.19127"] == (16, 0, 19127, 20752) and judge(apps, "16.0.19127.20730") == {"2099-0101": "affected", "2099-0102": "affected", "2099-0103": "repaired"}
    # The history of builds lacks this one of July. After it the line got nothing.
    assert judge(apps, "16.0.17928.20604") == {"2099-0101": "affected", "2099-0102": "affected", "2099-0103": "repaired"}
    # The lowest build of the day in the line, and a version made later.
    assert apps.said["2099-0101"].fixed["16.0.20625"] == (16, 0, 20625, 20202) and set(judge(apps, "16.0.20729.20116").values()) == {"repaired"}
    assert volumes[0].id == "office-ltsc-2024" and volumes[0].said["2099-0101"].fixed == {"all": (16, 0, 17932, 21216)}


def test_dotnet_a_flaw_of_one_system_and_the_number_of_the_sdk() -> None:
    documents = {"8.0": json.loads(ms.site_pages()[products.DOTNET_URL.format("8.0")])}
    items = [ms.flaw("2099-0301", ms.update([".NET 8.0 installed on Windows"], "5000001", "8.0.100")), ms.flaw("2099-0302", ms.update([".NET 8.0"], "5000001", "8.0.9"))]
    runtime = products.dotnet(documents, flaws(*items), Notes())[0]
    assert runtime.said["2099-0301"].fixed == {"8.0": (8, 0, 9)} and runtime.only == {"2099-0301": ("windows",)}
    assert judge(runtime, "8.0.0") == {"2099-0301": "affected", "2099-0302": "affected"}


def test_net_framework_goes_by_kb_numbers() -> None:
    name = "Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2019"
    items = [*flaws(ms.flaw("2099-0401", ms.update([name], "5122222")), month="2026-09"), *flaws(ms.flaw("2099-0402", ms.update([name], "5137289", replaces="5122222")))]
    line = next(products.lines(products.framework(items, Notes())))
    assert line == {"package": "windows-server-2019 windows-x64 3.5+4.8", "updates": ["5122222", "5137289"], "fixed": {"5122222": ["2099-0401"], "5137289": ["2099-0402"]}}


def test_an_exchange_with_the_update_can_lack_the_setting() -> None:
    (one,) = flaws(ms.flaw("2024-21410", ms.update(["Microsoft Exchange Server 2019 Cumulative Update 14"], "5035606", "15.02.1544.004")))
    assert "Extended Protection" in steps.step(one)


def test_office_2016_and_defender() -> None:
    old = flaws(ms.flaw("2018-0802", ms.update(["Microsoft Excel 2016 (32-bit edition)"], "4011627")), month="2018-01")
    new = flaws(ms.flaw("2099-0501", ms.update(["Microsoft Excel 2016 (32-bit edition)"], "5002900", "16.0.5500.1000")))
    excel = products.office_2016([*old, *new])[0]
    assert judge(excel, "16.0.4300.1000") == {"2018-0802": "unknown", "2099-0501": "affected"} and judge(excel, "16.0.5500.1000")["2018-0802"] == "repaired"
    # A document names a build of the Office that updates itself. No program from an installer gets there, so every machine would be affected.
    wrong = flaws(ms.flaw("2025-24078", ms.update(["Microsoft Excel 2016 (64-bit edition)"], "5002700", "16.0.18526.20080")), month="2025-03")
    later = flaws(ms.flaw("2099-0502", ms.update(["Microsoft Excel 2016 (64-bit edition)"], "5002950", "16.0.5510.1000")), month="2099-02")
    excel = products.office_2016([*new, *wrong, *later])[0]
    assert judge(excel, "16.0.5510.1000")["2025-24078"] == "repaired" and judge(excel, "16.0.4300.1000")["2025-24078"] == "unknown"
    text = "Last version of the Microsoft Malware Protection Engine affected by this vulnerability Version 1.1.17600.5 First version of the Microsoft Malware Protection Engine with this vulnerability addressed Version 1.1.17700.4 See"
    engine = products.by_version(flaws(ms.flaw("2021-1647", affected=["Microsoft Malware Protection Engine"], answers=(text,))), Notes())[0]
    assert judge(engine, "1.1.17600.5") == {"2021-1647": "affected"} and judge(engine, "1.1.17700.4") == {"2021-1647": "repaired"}


# --- the command -------------------------------------------------------------------------------


def test_the_command_writes_every_file_and_counts(tmp_path, capsys) -> None:
    archive = tmp_path / "list.jsonl"
    archive.write_text(json.dumps(record("2099-0001", ms.S25, "10.0.26100.34029")) + "\n", encoding="utf-8")
    downloads = Site(ms.site_pages()).downloads(tmp_path / "feeds")
    assert command.main(["rows", str(archive), str(tmp_path / "out"), "--downloads", "x"], downloads=downloads) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["windows"][SERVER25]["rows"] == 4 and {"microsoft-365-apps", "dotnet-runtime"} <= summary["products"].keys()
    assert all(gzip.decompress(p.read_bytes()).endswith(b"\n") for p in (tmp_path / "out" / "rows").iterdir())
    counted = command.attacked(tmp_path / "out", {"2099-0001", "2099-0999"})
    assert counted == {"listed": 2, "found": 1, "nothing": 1, "nothing_about": ["2099-0999"], "unknown_about": []}
    # Rows are for work only, until a release takes them.
    assert command.main(["rows", str(archive), str(tmp_path / "content" / "x"), "--downloads", "x"], downloads=downloads) == 2
