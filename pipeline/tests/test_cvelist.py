"""The reader of the CVE List: the rules of docs/PLATFORMS.md section 4.2 and its fixed cases.

The ids and versions of the fixed cases are those of the public records. All
other records are invented (year 2099).
"""

from __future__ import annotations

import gzip
import io
import itertools
import json
import random
import tarfile
from typing import Any

import pytest

from provaforge.bundles.model import FIXED, UNDETERMINED, FeedError
from provaforge.cvelist import boxes, devices, sentences, vmware, windows, write
from provaforge.cvelist.__main__ import main
from provaforge.cvelist.record import Read, from_document, records
from provaforge.cvelist.schemes import SCHEMES, compare, parse
from provaforge.util import PipelineError

X64 = ["x64-based Systems"]


def document(cve: str, affected: list[dict[str, Any]], *, cna: str = "microsoft", day: str = "2026-06-09", state: str = "PUBLISHED") -> dict[str, Any]:
    return {
        "cveMetadata": {"cveId": cve, "state": state, "assignerShortName": cna, "datePublished": day + "T17:00:00.000Z"},
        "containers": {"cna": {"affected": affected}},
    }


def product(name: str, start: str, below: str | None, *, platforms: list[str] | None = X64, **more: Any) -> dict[str, Any]:
    version = {"version": start, "status": "affected", "versionType": "custom", **({"lessThan": below} if below is not None else {}), **more}
    return {"vendor": "Microsoft", "product": name, "platforms": platforms or [], "versions": [version]}


def read(*documents: dict[str, Any], reviewed: dict[tuple[str, str], str] | None = None) -> dict[str, windows.ReleaseResult]:
    reader = windows.Reader(reviewed)
    for item in documents:
        record = from_document(item)
        if record:
            reader.take(record)
    result = reader.result()
    out = {r.release.key: r for r in result.releases}
    out["result"] = result  # type: ignore[assignment]
    return out


def month(name: str, start: str, below: str, number: int, day: str, count: int = 10) -> list[dict[str, Any]]:
    """An ordinary month: many CVEs with one bound."""
    return [document(f"CVE-2099-{number}{i:03d}", [product(name, start, below)], day=day) for i in range(count)]


SERVER, CLIENT = "Windows Server 2025", "Windows 11 Version 24H2"
JUNE = month(SERVER, "10.0.26100.0", "10.0.26100.32995", 1, "2026-06-09") + month(CLIENT, "10.0.26100.0", "10.0.26100.8655", 2, "2026-06-09")


# --- fixed cases -----------------------------------------------------------------------


def test_the_bitlocker_record_does_not_make_an_old_server_look_repaired() -> None:
    """CVE-2026-50507 gives Server 2025 the June build of Windows 11. A server from January is above it."""
    got = read(*JUNE, document("CVE-2026-50507", [product(SERVER, "10.0.26100.0", "10.0.26100.8655"), product(CLIENT, "10.0.26100.0", "10.0.26100.8655")]))
    assert got["windows-server-2025"].rows.packages[("windows-x64", "")]["2026-50507"] == (UNDETERMINED, "")
    assert got["windows-client-11-24h2"].rows.packages[("windows-x64", "")]["2026-50507"] == (FIXED, "10.0.26100.8655")
    assert got["windows-server-2025"].rare == {"10.0.26100.8655": ["2026-50507"]}
    assert "10.0.26100.8655" not in got["windows-server-2025"].months


def test_server_2025_and_windows_11_have_rows_of_their_own() -> None:
    got = read(*JUNE)
    server = got["windows-server-2025"].rows.packages[("windows-x64", "")]
    client = got["windows-client-11-24h2"].rows.packages[("windows-x64", "")]
    assert set(server.values()) == {(FIXED, "10.0.26100.32995")} and set(client.values()) == {(FIXED, "10.0.26100.8655")}
    assert not set(server) & set(client)


@pytest.mark.parametrize(
    ("bound", "reason"),
    [
        ("publication", windows.PUBLICATION),
        ("10.0.26200.4349", windows.OTHER_LINE),  # stands in two records of 2025 for Server 2025
        ("10.0.26100.32995\u200b\u200b", windows.CHARACTERS),
        ("10.0.26100.32995 ", windows.CHARACTERS),
        ("10.0.26100", windows.NO_BUILD),
        ("10.0.26100.32995.", windows.NO_BUILD),
        ("https://aka.ms/OfficeSecurityReleases", windows.NO_BUILD),
        (None, windows.NO_BOUND),
        ("", windows.NO_BOUND),
    ],
)
def test_a_bound_that_cannot_be_used_is_undetermined_and_not_dropped(bound: str | None, reason: str) -> None:
    item = read(*JUNE, document("CVE-2099-9001", [product(SERVER, "10.0.26100.0", bound)]))["windows-server-2025"]
    assert item.rows.packages[("windows-x64", "")]["2099-9001"] == (UNDETERMINED, "")
    assert item.doubts == {reason: 1} and item.unreadable == 1


def test_one_unusable_bound_leaves_the_statement_open() -> None:
    entry = product(SERVER, "10.0.26100.0", "10.0.26100.32995")
    entry["versions"].append({"version": "10.0.0", "lessThan": "publication", "status": "affected"})
    item = read(*JUNE, document("CVE-2099-9001", [entry]))["windows-server-2025"]
    assert item.rows.packages[("windows-x64", "")]["2099-9001"] == (UNDETERMINED, "")


def test_an_inclusive_end_a_change_and_an_unaffected_entry_are_not_interpreted() -> None:
    for more in ({"lessThanOrEqual": "10.0.26100.1"}, {"changes": [{"at": "10.0.26100.1", "status": "unaffected"}]}, {"status": "unaffected"}):
        below = "10.0.26100.32995" if "lessThanOrEqual" not in more else None
        item = read(*JUNE, document("CVE-2099-9001", [product(SERVER, "10.0.26100.0", below, **more)]))["windows-server-2025"]
        assert item.rows.packages[("windows-x64", "")]["2099-9001"] == (UNDETERMINED, "")


def test_a_rare_bound_is_believed_after_a_person_has_looked_and_is_still_no_month() -> None:
    odd = [document(f"CVE-2099-900{i}", [product(SERVER, "10.0.26100.0", "10.0.26100.33000")]) for i in range(3)]
    before = read(*JUNE, *odd)["windows-server-2025"]
    assert set(before.rows.packages[("windows-x64", "")][f"2099-900{i}"] for i in range(3)) == {(UNDETERMINED, "")}
    after = read(*JUNE, *odd, reviewed={("windows-server-2025", "10.0.26100.33000"): "ok"})["windows-server-2025"]
    assert after.rows.packages[("windows-x64", "")]["2099-9001"] == (FIXED, "10.0.26100.33000")
    assert after.months == {"10.0.26100.32995": "2026-06"} == before.months
    wrong = read(*JUNE, *odd, reviewed={("windows-server-2025", "10.0.26100.33000"): "wrong"})["windows-server-2025"]
    assert wrong.rows.packages[("windows-x64", "")]["2099-9001"] == (UNDETERMINED, "")
    four = read(*JUNE, *odd, document("CVE-2099-9004", [product(SERVER, "10.0.26100.0", "10.0.26100.33000")]))["windows-server-2025"]
    assert four.rare == {}


def test_months_never_go_backwards() -> None:
    late = month(SERVER, "10.0.26100.0", "10.0.26100.33158", 3, "2026-05-12")
    item = read(*JUNE, *late)["windows-server-2025"]
    assert item.months == {"10.0.26100.32995": "2026-06", "10.0.26100.33158": "2026-06"} and len(item.disorder) == 1


def test_a_build_of_another_product_that_many_cves_name() -> None:
    """The June build of Windows 11 in five records about the server: 8655 is below the server's 32230 of January."""
    january = month(SERVER, "10.0.26100.0", "10.0.26100.32230", 7, "2026-01-13", 40)
    client = month(SERVER, "10.0.26100.0", "10.0.26100.8655", 5, "2026-06-09", 5)
    item = read(*january, *client, *JUNE)["windows-server-2025"]
    rows = item.rows.packages[("windows-x64", "")]
    assert rows["2099-5000"] == (UNDETERMINED, "") and rows["2099-7000"] == (FIXED, "10.0.26100.32230")
    assert list(item.out_of_order) == ["10.0.26100.8655"] and item.rare == {} and item.disorder == []
    assert item.months == {"10.0.26100.32230": "2026-01", "10.0.26100.32995": "2026-06"}
    asked = read(*january, *client, *JUNE, reviewed={("windows-server-2025", "10.0.26100.8655"): "ok"})["windows-server-2025"]
    assert asked.rows.packages[("windows-x64", "")]["2099-5000"] == (FIXED, "10.0.26100.8655")


# --- names -----------------------------------------------------------------------------


def lines(name: str, version: str, platforms: list[str] | None = None, below: str | None = None, day: str = "2026-06-09") -> set[str]:
    got = read(document("CVE-2099-9001", [product(name, version, below, platforms=platforms)], day=day))
    return {f"{key} {package}" for key, item in got.items() if key != "result" for package, _ in item.rows.packages}


def test_names_of_new_and_old_records() -> None:
    assert lines("Windows Server 2025 (Server Core installation)", "10.0.26100.0", X64) == {"windows-server-2025 windows-core-x64"}
    # One name for both kinds of installation, and a release that exists as Server Core only.
    assert lines("Windows Server 2022", "10.0.20348.0", X64) == {"windows-server-2022 windows-x64", "windows-server-2022 windows-core-x64"}
    assert lines("Windows Server 2022, 23H2 Edition (Server Core installation)", "10.0.25398.0", X64) == {"windows-server-2022-23h2 windows-core-x64"}
    assert lines("Windows 11 version 22H3", "10.0.22631.0", ["ARM64-based Systems"]) == {"windows-client-11-23h2 windows-arm64"}
    assert lines("Windows 10 Version 1809", "10.0.17763.0", ["32-bit Systems", "x64-based Systems"]) == {
        "windows-client-10-1809 windows-x86",
        "windows-client-10-1809 windows-x64",
    }
    assert lines("Windows", "10 Version 1809 for ARM64-based Systems") == {"windows-client-10-1809 windows-arm64"}
    assert lines("Windows Server", "2019  (Core installation)") == {"windows-server-2019 windows-core-x64"}
    assert lines("Windows Server 2016", "(Server Core installation)") == {"windows-server-2016 windows-core-x64"}
    assert lines("Windows GDI", "Windows 10 Gold, 1511, 1607, and 1703, and Windows Server 2016", day="2017-03-14") == {
        f"windows-client-10-1607 windows-{a}" for a in ("x64", "x86", "arm64")
    } | {"windows-server-2016 windows-x64", "windows-server-2016 windows-core-x64"}
    # Later on 1809 is the version of another program.
    assert lines("Windows Admin Center", "1809.0", below="2.4.12.1") == set()


def test_unknown_names_and_architectures_are_in_the_report() -> None:
    got = read(
        document("CVE-2099-9001", [product("Windows Server 2028", "10.0.29000.0", "10.0.29000.1")]),
        document("CVE-2099-9002", [product("Windows Server 2012 R2", "6.3.9600.0", "6.3.9600.1")]),
        document("CVE-2099-9003", [product(CLIENT, "10.0.26100.0", "10.0.26100.1", platforms=["RISC-V Systems"])]),
    )
    result: Any = got["result"]
    assert result.names.as_list() == [{"reason": "a product whose name is not in the table", "count": 1, "examples": ["CVE-2099-9001: windows server 2028"]}]
    assert len(result.platforms) == 1
    assert {package for package, _ in got["windows-client-11-24h2"].rows.packages} == {"windows-x64", "windows-arm64"}


def test_only_the_maker_speaks_about_its_product() -> None:
    got = read(document("CVE-2099-9001", [product(SERVER, "10.0.26100.0", "10.0.26100.1")], cna="somebody"))
    assert not len(got["windows-server-2025"].rows)
    assert got["result"].others.as_list() == [{"reason": "written by somebody", "count": 1, "examples": ["CVE-2099-9001: windows server 2025"]}]  # type: ignore[attr-defined]
    added = document("CVE-2099-9002", [])
    added["containers"]["adp"] = [{"affected": [product(SERVER, "10.0.26100.0", "10.0.26100.1")]}]
    assert not len(read(added)["windows-server-2025"].rows)
    assert not len(read(document("CVE-2099-9003", [product(SERVER, "10.0.26100.0", "10.0.26100.1")], state="REJECTED"))["windows-server-2025"].rows)


# --- schemes ---------------------------------------------------------------------------


def test_winbuild() -> None:
    assert compare("winbuild", "10.0.26100.9974", "10.0.26100.33822") == -1
    assert compare("winbuild", "10.0.26100.33822", "10.0.26100.33822") == 0
    assert compare("winbuild", "10.0.26200.9974", "10.0.26100.33822") is None
    for text in ("10.0.26100", "10.0.26100.", "10.0.26100.01", "10.0.26100.1\n", "10.0.26100.\u0661", "", "publication", "10.0.26100.99999999"):
        assert parse("winbuild", text) is None


SAMPLES = {
    "winbuild": ["10.0.26100.1", "10.0.26100.9974", "10.0.26100.33822", "10.0.26200.1", "10.0.26100.10248"],
    "fortios": ["7.4.0", "7.4.9", "7.4.10", "7.6.0", "8.0.2"],
    "panos": ["10.2.4", "10.2.4-h2", "10.2.4-h16", "10.2.5", "10.2.10-h1", "11.1.0"],
    "netscaler": ["14.1-8.50", "14.1-73.64", "14.1-73.64 FIPS", "13.1-37.293 FIPS", "13.1-48.47"],
    "vsphere": ["8.0.2-24585300", "8.0.3-24585383", "8.0.3-24022510", "7.0.3-23794019", "8.0.1-99999999"],
    "ios": ["15.2(7)E3", "15.2(7)E3a", "12.2(33)SXI"],
    "iosxe": ["17.9.4", "17.9.4a", "16.12.5b", "17.9.5", "16.12.1z1", "3.16.10S", "3.16.10aS", "3.16.11S", "3.16.4bE"],
    "junos": ["23.4", "23.4R1.10", "23.4R2-S8.13", "23.4R2-S10", "23.4R3", "15.1X49-D100", "15.1X49-D90.2", "15.1X53-D47", "15.1R7-S4"],
    "junos-evo": ["23.4R2-S8.11-EVO", "23.4R2-S8-EVO", "23.4R3-EVO", "25.2X100-D35-EVO"],
    "bigip": ["17.5.1.11", "17.5.1.9", "17.5.1", "17.5.2", "17.1.3.5", "16.1.2.2"],
    "eos": ["4.32.2F", "4.32.10M", "4.33.0F", "4.32.2.1F", "4.9.9M"],
    "gaia": ["R81.20", "R81.20 Take 99", "R81.20 Take 130", "R82", "R82 Take 14", "R82.10"],
    "sonicos": ["7.0.1-5035", "7.0.1-5161", "7.1.1-7058", "7.1.2-7019", "6.5.4.14-109n", "6.5.4.4-44n", "6.5.4.4-44v-21-1452", "6.5.4.4-44v-21-2340", "5.9.2.14-12o"],
    "sma100": ["10.2.1.13-72sv", "10.2.1.9-57sv", "10.2.0.7-34sv", "10.2.1.14-75sv"],
    "sma1000": ["12.4.3-03245", "12.4.3-02804", "12.4.2-05352", "12.5.0-02283"],
    "ivanti": ["22.7R2.4", "22.7R2.14", "22.7R1.9", "9.1R18.9", "25.1.3.0", "12.5.0.1", "22.7R3"],
    "fmc": ["7.4.2.1", "7.4.2", "7.4.10", "7.6.0"],
    "ise": ["3.3 Patch 6", "3.3.0 p10", "3.3", "3.4P1"],
    "cisco": ["20.9.9.1", "14SU1", "12.5(1)SU2", "15.5.5-014", "20.9.1_LI_Images"],
    "iosxr": ["7.11.2", "24.1.2", "7.11.21"],
    "nxos": ["7.0(3)I7(10)", "9.3(10)", "10.2(5)M"],
    "asa": ["9.16.4.55", "9.16.4", "9.18.1", "9.16.4.235", "9.16.3.90"],
    "ftd": ["7.4.1.1", "7.4.1", "6.4.0.17"],
    "dotted": ["131.0.2", "131", "128.3.1", "8.9", "8.10", "1.5.0.1"],
    "dotted1": ["115.16.1", "115.9", "128", "128.3.1"],
    "early2": ["9.0.0.M9", "9.0.0.M26", "9.0.0-RC1", "9.0.0", "9.0.98", "10.1.0-M1", "9.3.0-eap01", "9.3.0-alpha", "9.3.0-beta2"],
    "zimbra": ["8.8.15", "8.8.15-P9", "8.8.15-P46", "9.0.0", "10.0.9"],
    "jenkins": ["2.46", "2.440", "2.57", "2.46.1", "2.46.2", "2.440.1", "1.625.2"],
    "nagiosxi": ["2011R1.9", "2014R2.7", "5R1.0", "5.2.0", "5.6.6", "5.7.5", "2024R1", "2024R1.0.1", "2024R1.1.2", "2024R2", "2026R2.1.1"],
    "drupal": ["6.38", "7.0", "7.58", "7.98", "8.3.9", "8.10.0", "10.6.22", "11.0.0-rc1", "11.0.0"],
    "sfos": ["18.5.3-408", "18.5.3", "18.5.4", "18.5.10", "19.0.0", "21.0.1-277"],
    "dsm": ["7.2-64570", "7.2-64570-4", "7.2.1-69057", "7.2.1-69057-6", "7.2.1-69057-11", "6.2.4-25556-8", "7.2.2-72806"],
    "qts": ["5.1.2.2533", "5.1.10.2533", "5.2.0.2737", "4.3.6.2805", "4.5.4.2790"],
    "routeros": ["7.24.2", "7.24", "7.24rc2", "7.24beta10", "7.23.10", "6.49.21", "6.49"],
    "numbers": ["15.2.1748.53", "15.2.986", "15.2.986.5", "16.0.20625.20001"],
}


@pytest.mark.parametrize("scheme", sorted(SCHEMES))
def test_every_scheme_has_an_order(scheme: str) -> None:
    versions = SAMPLES[scheme]
    assert all(parse(scheme, v) for v in versions)
    for a, b in itertools.product(versions, repeat=2):
        there, back = compare(scheme, a, b), compare(scheme, b, a)
        assert (there is None) == (back is None) and (there is None or there == -back)
        assert (there == 0) == (a == b)
    for a, b, c in itertools.product(versions, repeat=3):
        if compare(scheme, a, b) == -1 and compare(scheme, b, c) == -1:
            assert compare(scheme, a, c) == -1


def test_how_a_program_is_ordered() -> None:
    assert compare("dotted", "15", "15.0") == 0 and compare("dotted", "3.10", "3.9") == 1
    assert compare("early2", "9.0.0.M27", "9.0.0") == -1 and compare("early2", "9.0.0-RC1", "9.0.0-M27") == 1
    assert compare("zimbra", "9.0.0-P41", "9.0.0") == 1 and compare("zimbra", "9.0.0-P41", "10.0.0") == -1
    assert compare("jenkins", "2.46.2", "2.50") is None and compare("jenkins", "2.440", "2.57") == 1  # a repair of one line says nothing about the other
    # 2014R2.7 is of April 2015 and 5R1.0 of September. The year came back in 2024.
    assert [compare("nagiosxi", a, b) for a, b in (("2014R2.7", "5R1.0"), ("5R1.0", "5.2.0"), ("5.11.3", "2024R1"), ("2012R1.6", "2014R1"))] == [-1] * 4
    assert parse("nagiosxi", "2024R2B1") is None
    assert compare("drupal", "7.98", "8.0.0") == -1 and compare("drupal", "11.0.0-rc1", "11.0.0") == -1 and parse("drupal", "7.58.1") is None and parse("drupal", "8") is None
    assert parse("early2", "9.0.0-SNAPSHOT") is None and parse("dotted", "v1.2") is None and parse("dotted", "1.2.") is None


# --- network systems -------------------------------------------------------------------


def line(system: str, name: str, versions: list[dict[str, Any]], cna: str, default: str | None = "unaffected") -> dict[str, Any]:
    reader = devices.Reader()
    entry = {"vendor": cna, "product": name, "versions": versions, **({"defaultStatus": default} if default else {})}
    record = from_document(document("CVE-2099-0001", [entry], cna=cna))
    assert record
    reader.take(record)
    return reader.line(next(s for s in devices.SYSTEMS if s.id == system))


def spans(item: dict[str, Any]) -> list[tuple[str, str]]:
    return [(r["introduced"], r.get("fixed", "")) for r in item.get("ranges", [])]


def test_a_hotfix_of_panos_repairs_its_own_maintenance_release_only() -> None:
    ordered = [{"at": at, "status": "unaffected"} for at in ("10.2.4-h16", "10.2.7-h3", "10.2.8")]
    want = [("10.2.0", "10.2.4-h16"), ("10.2.5", "10.2.7-h3")]
    got = []
    for changes in itertools.permutations(ordered):  # the schema warns that the list may not be sorted
        got.append(spans(line("panos", "PAN-OS", [{"version": "10.2.0", "lessThan": "10.2.8", "status": "affected", "changes": list(changes)}], "palo_alto")))
    assert all(g == got[0] for g in got)
    assert got[0][:2] == want and got[0][2:] == []


def test_the_lowest_fix_of_panos_as_the_end() -> None:
    """CVE-2026-0309: the end is the lowest repaired version. 12.1.5 to 12.1.7-h4 have the flaw."""
    changes = [{"at": at, "status": "unaffected"} for at in ("12.1.10", "12.1.7-h5", "12.1.4-h10")]
    item = line("panos", "PAN-OS", [{"version": "12.1.0", "lessThan": "12.1.4-h10", "status": "affected", "changes": changes}], "palo_alto")
    assert spans(item) == [("12.1.0", "12.1.4-h10"), ("12.1.5", "12.1.7-h5"), ("12.1.8", "12.1.10")]


def test_an_entry_for_each_fix_of_panos() -> None:
    """CVE-2024-3386: 10.1.9-h3 is repaired, although it is below 10.1.10."""
    entries = [{"version": "10.1.0", "lessThan": end, "status": "affected"} for end in ("10.1.10", "10.1.9-h3")]
    assert spans(line("panos", "PAN-OS", entries, "palo_alto")) == [("10.1.0", "10.1.9-h3")]
    entries = [{"version": "10.1.0", "lessThan": end, "status": "affected"} for end in ("10.1.12", "10.1.9-h3")]
    assert spans(line("panos", "PAN-OS", entries, "palo_alto")) == [("10.1.0", "10.1.9-h3"), ("10.1.10", "10.1.12")]


def test_a_list_in_one_change_of_panos() -> None:
    change = {"at": "9.0.6, 9.0.5-h3", "status": "unaffected"}
    assert spans(line("panos", "PAN-OS", [{"version": "9.0", "lessThan": "9.0.5-h3", "status": "affected", "changes": [change]}], "palo_alto")) == [("9.0.0", "9.0.5-h3")]


def test_changes_out_of_order() -> None:
    changes = [{"at": "7.4.8", "status": "affected"}, {"at": "7.4.5", "status": "unaffected"}]
    item = line("fortios", "FortiOS", [{"version": "7.4.0", "lessThan": "7.4.9", "status": "affected", "changes": changes}], "fortinet")
    assert spans(item) == [("7.4.0", "7.4.5"), ("7.4.8", "7.4.9")] and "else_unknown" not in item


def test_fortios() -> None:
    versions = [
        {"version": "7.4.0", "lessThanOrEqual": "7.4.9", "status": "affected"},
        {"version": "7.2.0", "lessThan": "7.2.*", "status": "affected"},
        {"version": "7.0.1", "status": "affected"},
    ]
    item = line("fortios", "FortiOS", versions, "fortinet")
    assert spans(item) == [("7.2.0", ""), ("7.4.0", "7.4.10")] and item["listed"] == {"7.0.1": ["2099-0001"]} and "else_unknown" not in item
    # A range over several branches says nothing about the versions between them.
    item = line("fortios", "FortiOS", [{"version": "6.0.0", "lessThan": "7.2.1", "status": "affected"}], "fortinet")
    assert item == {"package": "fortios", "undetermined": ["2099-0001"]}


def test_a_version_that_nobody_names_is_unknown_when_the_record_does_not_say_what_it_means() -> None:
    versions = [{"version": "17.9.4a", "status": "affected"}, {"version": "17.9.5", "status": "affected"}]
    for default in (None, "unknown"):
        item = line("iosxe", "Cisco IOS XE Software", versions, "cisco", default)
        assert item == {"package": "iosxe", "listed": {"17.9.4a": ["2099-0001"], "17.9.5": ["2099-0001"]}, "else_unknown": ["2099-0001"]}
    item = line("ios", "IOS", [{"version": "15.2(7)E3", "status": "affected"}, {"version": "n/a", "status": "affected"}], "cisco")
    assert item["listed"] == {"15.2(7)E3": ["2099-0001"]} and item["else_unknown"] == ["2099-0001"]
    # "affected" for everything that is not named: only what is named can be said.
    item = line("netscaler", "NetScaler ADC", [{"version": "0", "lessThan": "14.1-73.64", "status": "affected"}], "netscaler", "affected")
    assert spans(item) == [("14.1-0.0", "14.1-73.64")] and item["else_unknown"] == ["2099-0001"]


def test_netscaler_has_a_second_line_of_builds() -> None:
    versions = [
        {"version": "13.1-FIPS", "lessThan": "37.236", "status": "affected"},
        {"version": "14.1", "lessThan": "43.50", "status": "affected"},
        {"version": "0", "lessThan": "13.1-37.293 FIPS and NDcPP", "status": "affected"},
        {"version": "13.1", "lessThan": "13.1-48.47\u202f", "status": "affected"},
    ]
    item = line("netscaler", "NetScaler ADC", versions, "netscaler")
    assert spans(item) == [("13.1-0.0 FIPS", "13.1-37.236 FIPS"), ("13.1-0.0 FIPS", "13.1-37.293 FIPS"), ("14.1-0.0", "14.1-43.50")]
    assert item["else_unknown"] == ["2099-0001"]


def test_every_update_of_esxi_has_builds_of_its_own() -> None:
    versions = [{"version": "8.0", "lessThan": bound, "status": "affected"} for bound in ("ESXi80U3d-24585383", "ESXi80U2d-24585300")]
    assert spans(line("esxi", "VMware ESXi", versions, "vmware")) == [("8.0.0-00000", "8.0.2-24585300"), ("8.0.3-00000", "8.0.3-24585383")]
    # Without the table of releases the name of a patch says nothing.
    assert line("esxi", "ESXi", [{"version": "6.7", "lessThan": "ESXi670-202011301-SG", "status": "affected"}], "vmware") == {"package": "esxi", "undetermined": ["2099-0001"]}


def releases(monkeypatch: pytest.MonkeyPatch) -> vmware.Builds:
    """A piece of the two release lists, with the real numbers."""
    monkeypatch.setattr(vmware, "LEAST", {"vcenter": 1, "esxi": 1})
    vcenter = {
        "8.0 U3b": 24262322, "8.0 U3": 24022515, "8.0 U2d": 23929136, "8.0 U1e": 24005165, "7.0 U3s": 24201990, "7.0 U1c": 17327586, "7.0 U1": 16858589, "8.0b": 21216066, "8.0": 20519528,
    }  # fmt: skip
    entries = [{"fullName": f"vCenter Server {name}", "build": build} for name, build in vcenter.items()]
    entries += [{"fullName": "vCenter Server Appliance 6.7 U3l", "build": 17137327}, {"fullName": "vCenter Server 6.7 U3l", "build": 17137232}, {"fullName": "vCenter Server Appliance 6.0 U2m", "build": 4191365}]
    patches = [("ESXi670-202011001", 17098360), ("ESXi670-202011002", 17167734), ("ESXi670-202011002", 17167699), ("ESXi670-202010001", 16773714), ("ESXi650-202010001", 16901156), ("ESXi700-update1", 16850804)]
    esxi = [{"patchRelease": name, "build": build} for name, build in patches]
    return vmware.read(json.dumps({"data": {"vcenterReleases": entries}}).encode(), json.dumps({"data": {"esxiReleases": esxi}}).encode())


def vsphere(builds: vmware.Builds, system: str, name: str, versions: list[dict[str, Any]], default: str | None = "unaffected") -> dict[str, Any]:
    reader = devices.Reader(builds)
    entry = {"product": name, "versions": [{"status": "affected", **v} for v in versions], **({"defaultStatus": default} if default else {})}
    record = from_document(document("CVE-2099-0001", [entry], cna="vmware"))
    assert record
    reader.take(record)
    return reader.line(devices.BY_ID[system])


def said(item: dict[str, Any], scheme: str, *versions: str) -> str:
    """One letter per version: a(ffected), n(ot affected), u(nknown)."""
    return "".join(devices.judge(item, scheme, version)["2099-0001"][0] for version in versions)


def test_vcenter_names_updates_and_the_machine_tells_builds(monkeypatch: pytest.MonkeyPatch) -> None:
    builds = releases(monkeypatch)
    # CVE-2024-37079: three bounds. 8.0 U1e has a higher build than 8.0 U2d.
    item = vsphere(builds, "vcenter", "VMware vCenter Server", [{"version": "8.0", "lessThan": "8.0 U2d"}, {"version": "8.0", "lessThan": "8.0 U1e"}, {"version": "7.0", "lessThan": "7.0U3s"}])
    assert said(item, "vsphere", "8.0.1-24005164", "8.0.1-24005165", "8.0.2-23929135", "8.0.2-23929136", "8.0.3-24022515", "8.0.0-20519528") == "ananna"
    assert said(item, "vsphere", "7.0.3-24201989", "7.0.3-24201990", "7.0.1-17327586") == "ana"
    # Sentences of 2021 and 2022. The build is the one that the running server tells, and 6.7 U3 calls itself 6.7.0.
    item = vsphere(builds, "vcenter", "VMware vCenter Server and VMware Cloud Foundation", [{"version": "VMware vCenter Server (7.x before 7.0 U1c and 6.7 before 6.7 U3l) and VMware Cloud Foundation (4.x before 4.2)"}], None)
    assert said(item, "vsphere", "7.0.1-17327585", "7.0.1-17327586", "7.0.2-17958471", "6.7.0-17137231", "6.7.0-17137232", "6.7.0-17137327", "6.5.0-1000000") == "annannu"
    assert said(item, "vsphere", "6.7.3-1000000", "6.7.3-99999999") == "uu", "a machine with 6.7 Update 3 says 6.7.0"
    item = vsphere(builds, "vcenter", "vCenter", [{"version": "9.0.x.x", "lessThan": "9.0.2.0300"}, {"version": "8.0", "lessThan": "8.0 U3b"}])
    assert said(item, "vsphere", "8.0.3-24262321", "8.0.3-24262322", "9.0.2-25148086") == "anu", "no build is known for 9.0.2.0300"
    assert vsphere(vmware.Builds(), "vcenter", "vCenter", [{"version": "8.0", "lessThan": "8.0 U3b"}]) == {"package": "vcenter", "undetermined": ["2099-0001"]}


def test_a_bulletin_of_esxi_belongs_to_a_patch(monkeypatch: pytest.MonkeyPatch) -> None:
    builds = releases(monkeypatch)
    item = vsphere(builds, "esxi", "VMware ESXi", [{"version": "VMware ESXi (7.0 before ESXi_7.0.1-0.0.16850804, 6.7 before ESXi670-202010401-SG, 6.5 before ESXi650-202010401-SG)"}], None)
    assert said(item, "vsphere", "7.0.1-16850803", "7.0.1-16850804", "7.0.2-17867351", "6.7.0-16773713", "6.7.0-16773714", "6.5.0-16901155", "6.5.0-16901156", "6.0.0-15169789") == "annananu"
    # Two patches in one month: the bulletin does not say which. Between the two is unknown.
    item = vsphere(builds, "esxi", "ESXi", [{"version": "6.7 before ESXi670-202011101-SG"}], None)
    assert said(item, "vsphere", "6.7.0-17098359", "6.7.0-17098360", "6.7.0-17167698", "6.7.0-17167699") == "auun"
    item = vsphere(builds, "esxi", "ESX", [{"version": "9.0.x.x", "lessThan": "ESXi-9.0.2.0100-25595025"}, {"version": "8.0", "lessThan": "ESXi80U3j-25429389"}])
    assert said(item, "vsphere", "9.0.2-25595024", "9.0.2-25595025", "9.0.1-24957456", "8.0.3-25429388", "8.0.3-25429389") == "anaan"
    for words in ("6.0 U3 without patch ESXi600-201703401-SG", "VMware ESXi (6.7 before tomorrow)", "6.7, 6.5", "ESXi 6.7 and VMware Workstation 15.x before 15.5"):
        assert "undetermined" in vsphere(builds, "esxi", "ESXi", [{"version": words}], None), words


def test_the_release_lists_have_to_fit_what_was_typed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert releases(monkeypatch).vcenter_version("8.0 U3m") == "8.0.3-25934264"
    monkeypatch.setattr(vmware, "typed", lambda: [("8.0", "3", "b", 1)])
    with pytest.raises(FeedError, match="U3b"):
        releases(monkeypatch)
    with pytest.raises(FeedError):
        vmware.read(b'{"data": {"vcenterReleases": []}}', b"{}")


def test_several_ends_in_one_field_of_panos() -> None:
    """CVE-2026-0257: "lessThan": "12.1.7, 12.1.4-h6"."""
    good = [{"at": at, "status": "unaffected"} for at in ("12.1.7", "12.1.4-h6")]
    item = line("panos", "PAN-OS", [{"version": "12.1.0", "lessThan": "12.1.7, 12.1.4-h6", "status": "affected", "changes": good}], "palo_alto")
    assert said(item, "panos", "12.1.4-h5", "12.1.4-h6", "12.1.5", "12.1.6-h9", "12.1.7") == "anaan"
    # Old records have no default and name good branches one by one.
    versions = [{"version": "8.0", "lessThan": "8.0.19", "status": "affected"}, {"version": "9.0 All", "status": "unaffected"}, {"version": "8.1.8", "lessThan": "8.1*", "status": "unaffected"}, {"version": "7.1.*", "status": "unaffected"}]
    item = line("panos", "PAN-OS", versions, "palo_alto", None)
    assert said(item, "panos", "8.0.18", "8.0.19", "9.0.3", "8.1.7", "8.1.8", "7.1.1", "10.2.4") == "annunnu"
    item = line("panos", "PAN-OS", [{"version": "9.0.10", "lessThan": "9.0*", "status": "affected", "changes": [{"at": "9.0.15", "status": "unaffected"}]}], "palo_alto")
    assert said(item, "panos", "9.0.9", "9.0.10", "9.0.14", "9.0.15") == "naan"


def test_a_service_release_of_junos() -> None:
    # One end: everything behind it in the branch is repaired. The device tells a build as well, 23.4R2-S8.13.
    item = line("junos", "Junos OS", [{"version": "23.4", "lessThan": "23.4R2-S8", "status": "affected"}], "juniper", None)
    assert said(item, "junos", "23.4R1.10", "23.4R2-S7.9", "23.4R2-S8.13", "23.4R3.4", "24.2R1.17") == "aannu"
    # Several ends: 15.1R5 does not hold what 15.1R4-S9 repaired.
    item = line("junos", "Junos OS", [{"version": "15.1", "lessThan": "15.1R4-S9, 15.1R7-S1", "status": "affected"}], "juniper")
    assert said(item, "junos", "15.1R4-S8", "15.1R4-S9.2", "15.1R5", "15.1R6-S9", "15.1R7", "15.1R7-S1", "15.1R7-S9", "15.1X49-D10") == "anaaannn"
    item = line("junos", "Junos OS", [{"version": "13.3 prior to 13.3R4-S11, 13.3R9", "status": "affected"}, {"version": "12.1X44 prior to 12.1X44-D55", "status": "affected"}], "juniper")
    assert said(item, "junos", "13.3R4-S10", "13.3R4-S11", "13.3R8", "13.3R9", "12.1X44-D54", "12.1X44-D55") == "ananan"
    # "0" means all versions before: the older branches are affected as a whole.
    item = line("junos", "Junos OS", [{"version": "0", "lessThan": "21.2R3-S9", "status": "affected"}, {"version": "21.4", "lessThan": "21.4R3-S8", "status": "affected"}], "juniper")
    assert said(item, "junos", "20.4R3-S9.4", "21.2R3-S8.5", "21.2R3-S9.21", "21.3R3", "21.4R3-S7.6", "21.4R3-S8.9", "22.2R1") == "aanuann", "nobody speaks about 21.3, and that is no answer"
    item = line("junos-evo", "Junos OS Evolved", [{"version": "23.4", "lessThan": "23.4R2-S5-EVO", "status": "affected"}], "juniper")
    assert said(item, "junos-evo", "23.4R2-S4.11-EVO", "23.4R2-S5.8-EVO") == "an"


def test_the_forms_of_big_ip() -> None:
    item = line("bigip", "BIG-IP", [{"version": "15.1.0", "lessThan": "15.1.6.1", "status": "affected"}, {"version": "13.1.0", "lessThan": "*", "status": "affected"}, {"version": "17.0.0", "lessThan": "*", "status": "unaffected"}], "f5", "unknown")
    assert said(item, "bigip", "15.1.6", "15.1.6.1", "15.1.10", "13.1.5.1", "17.0.0.1", "16.1.2") == "annanu"
    item = line("bigip", "BIG-IP (APM)", [{"version": "15.0.0-15.0.1.3, 14.1.x before 14.1.4", "status": "affected"}, {"version": "BIG-IP 13.0.0-13.1.1.4", "status": "affected"}], "f5", None)
    assert said(item, "bigip", "15.0.1.3", "15.0.1.4", "14.1.3.1", "14.1.4", "13.0.1", "13.1.1.4", "13.1.1.5") == "auauaau"
    # CVE-2026-94127: only an engineering hotfix repairs it, and the version does not show it.
    item = line("bigip", "BIG-IP", [{"version": "17.5.0", "lessThan": "Hotfix-BIGIP-17.5.1.9.0.160.12-ENG", "status": "affected"}], "f5")
    assert said(item, "bigip", "17.5.1.8", "17.5.1.9", "17.5.1.10", "17.1.0") == "aauu"
    reader = devices.Reader()
    record = from_document(document("CVE-2099-0001", [{"product": "BIG-IP Edge Client", "versions": [{"version": "7.2.3", "status": "affected"}]}], cna="f5"))
    assert record
    reader.take(record)
    assert not reader.said["bigip"]


def test_eos_and_gaia() -> None:
    item = line("eos", "EOS", [{"version": "4.30.1F", "lessThanOrEqual": "4.30.9M", "status": "affected"}, {"version": "EOS-4.23", "lessThan": "EOS-4.23.10", "status": "affected"}], "arista")
    assert said(item, "eos", "4.30.0F", "4.30.1F", "4.30.9M", "4.30.9.1M", "4.30.10M", "4.23.9M", "4.23.10M", "4.31.0F") == "naannann"
    versions = [{"version": v, "status": "affected"} for v in ("R82 with Jumbo Hotfix Take 130 or below", "R81.10 (EOS)", "R80.30, R80.20, and R80.10")]
    item = line("gaia", "Quantum Security Gateway", versions, "checkpoint")
    assert said(item, "gaia", "R82", "R82 Take 130", "R82 Take 131", "R82.10 Take 5", "R81.10 Take 200", "R80.20", "R81.20") == "aannaau"
    item = line("gaia", "Quantum Security Management", [{"version": "All releases from R81.10 and below", "status": "affected"}], "checkpoint")
    assert said(item, "gaia", "R81.10 Take 9", "R77.30", "R81.20") == "aan"


def test_the_words_of_sonicwall() -> None:
    item = line("sonicos", "SonicOS", [{"version": "7.0.1-5161 and older versions", "status": "affected"}, {"version": "8.0.0-8035", "status": "affected"}, {"version": "SonicOS 6.5.4.15-117n and earlier", "status": "affected"}], "sonicwall", "unknown")
    assert said(item, "sonicos", "7.0.0-906", "7.0.1-5161", "7.0.1-5162", "8.0.0-8035", "8.0.0-8037", "6.5.4.15-117n", "6.5.4.15-118n", "7.1.1-7000") == "aauauauu"
    item = line("sma100", "SMA100", [{"version": "10.2.1.9-57sv and earlier versions", "status": "affected"}], "sonicwall")
    assert said(item, "sma100", "10.2.1.9-57sv", "10.2.1.9-58sv", "10.2.0.7-34sv") == "auu"
    item = line("sma1000", "SMA1000", [{"version": "12.4.3-02804 (platform-hotfix) and earlier versions.", "status": "affected"}], "sonicwall")
    assert said(item, "sma1000", "12.4.3-02804", "12.4.3-02854", "12.4.2-05352") == "auu"


def test_a_record_that_names_good_versions_only() -> None:
    """CVE-2026-104935: "affected" for everything, and 25.1.3.0, 25.1.3.1, 22.8R2.5 and 22.7R2.14 are not."""
    versions = [{"version": v, "status": "unaffected"} for v in ("25.1.3.1", "25.1.3.0", "22.8R2.5", "22.7R2.14")]
    item = line("ivanti-connect-secure", "Connect Secure", versions, "ivanti", "affected")
    assert said(item, "ivanti", "22.7R2.4", "22.7R2.13", "22.7R2.14", "22.8R2", "22.8R2.5", "25.1.2.9", "25.1.3.0", "25.1.3.1") == "aananaun"
    # 9.1 is most probably affected, but the same words would call 25.2 affected too.
    assert said(item, "ivanti", "9.1R18.9", "25.2.0.1") == "uu"
    # CVE-2026-1281: the repair is a file that leaves the version as it was.
    item = line("ivanti-epmm", "Endpoint Manager Mobile", [{"version": "12.x.1.x RPM", "status": "unaffected"}], "ivanti", "affected")
    assert item == {"package": "ivanti-epmm", "undetermined": ["2099-0001"]}
    # A record of another writer calls every older version good (CVE-2023-46805: "9.1R18 up to 9.1R18"). Only the maker's own count.
    assert line("ivanti-connect-secure", "Connect Secure", [{"version": "9.1R18", "lessThanOrEqual": "9.1R18", "status": "affected"}], "hackerone") == {"package": "ivanti-connect-secure"}


def test_the_forms_of_palo_altos_own_site() -> None:
    """Each of these was once read as a single version, and 11.2.8 would have been called good."""
    good = [{"at": at, "status": "unaffected"} for at in ("11.2.12", "11.2.10-h7", "11.2.7-h14", "11.2.4-h17")]
    item = line("panos", "PAN-OS", [{"version": "11.2.0", "status": "affected", "changes": good}, {"version": "10.2.0", "status": "affected"}], "palo_alto")
    assert said(item, "panos", "11.2.4-h16", "11.2.4-h17", "11.2.5", "11.2.8", "11.2.10-h7", "11.2.11", "11.2.12", "11.2.13") == "anaanann"
    assert said(item, "panos", "10.2.0", "10.2.8", "10.2.18-h9", "10.1.4") == "aaau", "no end: no repair for this branch is out"
    # "Up to and including 9.0.2" and "good from 9.0.2 on" in one entry (CVE-2019-1575).
    for last, at, versions, want in (("9.0.2", "9.0.2", ("9.0.1", "9.0.2", "9.0.3"), "aau"), ("8.1.8-h4", "8.1.8", ("8.1.7", "8.1.8", "8.1.8-h4", "8.1.8-h5"), "aaau"), ("10.1.13", "10.1.9-h3", ("10.1.9-h2", "10.1.9-h3", "10.1.10", "10.1.13", "10.1.14"), "anaan")):
        item = line("panos", "PAN-OS", [{"version": last.rpartition(".")[0], "lessThanOrEqual": last, "status": "affected", "changes": [{"at": at, "status": "unaffected"}]}], "palo_alto")
        assert said(item, "panos", *versions) == want, last


def test_the_last_affected_build_of_netscaler() -> None:
    item = line("netscaler", "ADC", [{"version": "14.1", "lessThanOrEqual": "73.32", "status": "affected"}, {"version": "0", "lessThan": "13.1.37.283 FIPS", "status": "affected"}], "netscaler")
    assert said(item, "netscaler", "14.1-73.32", "14.1-73.33", "13.1-37.282 FIPS", "13.1-37.283 FIPS", "13.1-37.1") == "ananu"


def test_every_product_name_with_a_known_word_is_noticed() -> None:
    """Cisco renamed its firewall software, and 53 records were in no file and in no report."""
    for cna, name, system in (("cisco", "Cisco ASA of tomorrow", "asa"), ("vmware", "VMware ESXi and Fusion", "esxi"), ("fortinet", "FortiOS, FortiProxy", "fortios"), ("cisco", "Cisco IOS XE Everywhere", "iosxe")):
        reader = devices.Reader()
        record = from_document(document("CVE-2099-0001", [{"product": name, "versions": [{"version": "n/a", "status": "affected"}]}], cna=cna))
        assert record
        reader.take(record)
        assert reader.line(devices.BY_ID[system]) == {"package": system, "undetermined": ["2099-0001"]} and len(reader.near) >= 1, name
    record = from_document(document("CVE-2099-0001", [{"product": "Cisco IOS XR Software", "versions": [{"version": "7.0.1", "status": "affected"}]}], cna="cisco"))
    reader = devices.Reader()
    assert record
    reader.take(record)
    assert not reader.said["ios"] and reader.said["iosxr"]


# --- files, archive, gate --------------------------------------------------------------


def archive(path: Any, documents: list[dict[str, Any]]) -> Any:
    with tarfile.open(path, "w:gz") as tar:
        for item in documents:
            cve = item["cveMetadata"]["cveId"]
            raw = json.dumps(item).encode()
            for name in (f"cvelistV5-main/cves/{cve[4:8]}/{cve[9:-3]}xxx/{cve}.json", f"cvelistV5-main/other/{cve}.json"):
                member = tarfile.TarInfo(name)
                member.size = len(raw)
                tar.addfile(member, io.BytesIO(raw))
    return path


def test_the_archive_is_read_as_a_stream(tmp_path: Any) -> None:
    documents = JUNE + [document("CVE-2099-9001", [], state="REJECTED"), {"cveMetadata": {"cveId": "CVE-2099-9002"}}]
    seen = Read()
    assert len(list(records(archive(tmp_path / "list.tar.gz", documents), seen))) == len(JUNE)
    assert (seen.files, seen.rejected, len(seen.unusable)) == (len(JUNE) + 2, 1, 1)
    whole = (tmp_path / "list.tar.gz").read_bytes()
    (tmp_path / "cut.tar.gz").write_bytes(whole[: len(whole) // 2])
    with pytest.raises(FeedError):
        list(records(tmp_path / "cut.tar.gz", Read()))


def run(tmp_path: Any, name: str, documents: list[dict[str, Any]], least: int = 1) -> tuple[int, Any]:
    out = tmp_path / name
    path = archive(tmp_path / f"{name}.tar.gz", documents)
    return main(["rows", str(path), str(out), "--feed-time", "2026-12-25T00:00:00Z", "--least", str(least)]), out


def test_files_are_the_same_for_the_same_statements(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(boxes, "typed", list)
    more = [document("CVE-2099-9100", [{"product": "Cisco IOS XE Software", "versions": [{"version": "17.9.4a", "status": "affected"}]}], cna="cisco")]
    documents = JUNE + more
    assert run(tmp_path, "one", documents)[0] == 0
    random.Random(1).shuffle(documents)
    assert run(tmp_path, "two", documents)[0] == 0
    first = sorted((tmp_path / "one").rglob("*.gz"))
    assert [p.name for p in first] == ["iosxe-all.jsonl.gz", "windows-client-11-24h2.jsonl.gz", "windows-server-2025.jsonl.gz"]
    for path in first:
        assert path.read_bytes() == (tmp_path / "two" / "rows" / path.name).read_bytes()
    header, _ = write.read_rows(first[2])
    assert header["months"] == {"10.0.26100.32995": "2026-06"} and header["line"] == "10.0.26100" and header["ecosystem"] == "windows"
    assert json.loads(gzip.decompress(first[0].read_bytes()).splitlines()[0])["scheme"] == "iosxe"


def test_no_file_goes_where_a_scanner_could_find_it(tmp_path: Any) -> None:
    for place in ("content", "content/rows", "with-index/below"):
        directory = tmp_path / place
        directory.mkdir(parents=True, exist_ok=True)
        if place.startswith("with-index"):
            (tmp_path / "with-index" / "index.json").write_text("{}")
        with pytest.raises(PipelineError):
            write.check_directory(directory)
    holder = tmp_path / "holder"
    (holder / "deep").mkdir(parents=True)
    (holder / "deep" / "index.json").write_text("{}")
    with pytest.raises(PipelineError):
        write.check_directory(holder)


def test_a_cut_off_list_writes_nothing(tmp_path: Any) -> None:
    code, out = run(tmp_path, "short", JUNE, least=1000)
    assert code == 2 and not out.exists()


def test_the_gate(tmp_path: Any) -> None:
    many = month(SERVER, "10.0.26100.0", "10.0.26100.32995", 1, "2026-06-09", 200)
    _, old = run(tmp_path, "old", many)
    assert write.gate(old, old) == []

    def after(name: str, documents: list[dict[str, Any]]) -> str:
        code, out = run(tmp_path, name, documents)
        assert code == 0
        return "\n".join(write.gate(old, out))

    assert after("grown", many + month(SERVER, "10.0.26100.0", "10.0.26100.33158", 7, "2026-07-14", 10)) == ""
    assert "rows moved" in after("doubled", many + month(SERVER, "10.0.26100.0", "10.0.26100.33158", 7, "2026-07-14", 100))
    lowered = month(SERVER, "10.0.26100.0", "10.0.26100.32860", 1, "2026-06-09", 5) + many[5:]
    assert "hide a finding" in after("lowered", lowered)
    assert "hide a finding" in after("lost", many[5:])
    unreadable = [document(d["cveMetadata"]["cveId"], [product(SERVER, "10.0.0", "publication")]) for d in many[:2]] + many[2:]
    assert "cannot be read rose" in after("unreadable", unreadable)
    assert "there are no rows any more" in after("gone", month(CLIENT, "10.0.26100.0", "10.0.26100.8655", 1, "2026-06-09"))
    assert "is now from 2026-07" in after("months", month(SERVER, "10.0.26100.0", "10.0.26100.32995", 1, "2026-07-14", 200))


def test_what_a_person_says_about_a_bound_needs_a_name_a_day_and_a_reason(tmp_path: Any) -> None:
    path = tmp_path / "reviewed.json"
    entry = {"release": "windows-server-2025", "bound": "10.0.26100.6905", "answer": "ok", "by": "Jane Example", "day": "2026-12-25", "why": "update outside of the cycle"}
    path.write_text(json.dumps([entry]))
    assert write.read_reviewed(path) == {("windows-server-2025", "10.0.26100.6905"): "ok"}
    for change in ({"by": " "}, {"day": "today"}, {"answer": "yes"}, {"why": ""}):
        path.write_text(json.dumps([{**entry, **change}]))
        with pytest.raises(PipelineError):
            write.read_reviewed(path)


# --- silence about a branch ------------------------------------------------------------------


def test_a_branch_that_the_maker_cares_for_no_more_is_unknown() -> None:
    """CVE-2025-5777 (attacked). Citrix names 14.1 and 13.1 and calls the rest good. 13.0 and 12.1 had ended and were open, and the FIPS builds of 13.1 needed 37.235."""
    item = line("netscaler", "ADC", [{"version": "14.1", "lessThan": "43.56", "status": "affected"}, {"version": "13.1", "lessThan": "58.32", "status": "affected"}], "citrix")
    assert said(item, "netscaler", "14.1-43.55", "14.1-43.56", "13.1-58.32", "13.0-92.31", "12.1-65.35", "13.1-37.200 FIPS", "14.2-1.1") == "annuuun"


def test_a_branch_between_two_affected_ones_is_unknown() -> None:
    """CVE-2025-0108 (attacked). PAN-OS 11.0 had ended. The page: "These versions are presumed to be affected."."""
    versions = [{"version": f"{b}.0", "lessThan": end, "status": "affected", "changes": [{"at": end, "status": "unaffected"}]} for b, end in (("10.1", "10.1.14-h9"), ("10.2", "10.2.13-h3"), ("11.1", "11.1.6-h1"), ("11.2", "11.2.4-h4"))]
    item = line("panos", "PAN-OS", versions, "palo_alto")
    assert said(item, "panos", "10.1.14-h8", "10.1.14-h9", "11.0.4", "10.0.12", "9.1.19", "11.2.5", "12.1.2") == "anuuunn"


def test_a_branch_that_is_called_good_by_name_is_good() -> None:
    # CVE-2024-5916: beside PAN-OS 11.1, 10.1 and 9.1 the page says "None" and "All".
    versions = [{"version": "9.1", "status": "unaffected"}, {"version": "10.1.0", "status": "unaffected"}, {"version": "9.0", "lessThan": "All", "status": "unaffected"},
                {"version": "10.2", "lessThan": "10.2.8", "status": "affected"}, {"version": "8.1.0", "lessThan": "8.1.9", "status": "unaffected"}]
    item = line("panos", "PAN-OS", versions, "palo_alto")
    assert said(item, "panos", "9.1.2", "10.1.14-h1", "9.0.17", "10.0.5", "10.2.7", "8.1.8", "8.1.9") == "nnnuanu"
    # CVE-2023-28967: "unspecified up to 21.1R1" is every older branch.
    item = line("junos", "Junos OS", [{"version": "unspecified", "lessThan": "21.1R1", "status": "unaffected"}, {"version": "21.4", "lessThan": "21.4R3", "status": "affected"}], "juniper")
    assert said(item, "junos", "18.4R3", "20.4R3-S9", "21.1R2", "21.2R1", "21.4R2", "21.4R3") == "nnuuan"
    # CVE-2022-29473: "12.1.x" and "16.1.0 up to 16.1.x*".
    versions = [{"version": "12.1.x", "status": "unaffected"}, {"version": "16.1.0", "lessThan": "16.1.x*", "status": "unaffected"}, {"version": "15.1.x", "lessThan": "15.1.5.1", "status": "affected"}]
    assert said(line("bigip", "BIG-IP", versions, "f5", None), "bigip", "12.1.6", "16.1.2", "15.1.5", "15.1.5.1", "14.1.4") == "nnanu"


def test_eos_has_branches_in_one_line() -> None:
    item = line("eos", "EOS", [{"version": "4.30.0", "lessThanOrEqual": "4.30.9M", "status": "affected"}, {"version": "4.32.0", "lessThanOrEqual": "4.32.2F", "status": "affected"}], "arista")
    assert said(item, "eos", "4.30.9M", "4.30.10M", "4.31.2F", "4.29.9M", "4.32.3M", "4.33.0F") == "anuunn"


def test_between_the_last_affected_and_the_first_repaired_version() -> None:
    record = devices.Reader()
    record.said["fortios"]["2099-0001"] = devices.Said(ranges={("7.2.0", "7.2.4"), ("7.4.2", "7.4.4")}, repaired={("7.2.5", ""), ("7.4.4", ""), ("7.0.9", "")})
    item = record.line(devices.BY_ID["fortios"])
    assert said(item, "fortios", "7.2.3", "7.2.4", "7.2.5", "7.4.1", "7.4.3", "7.4.4", "7.0.8", "7.0.9") == "aunnanun"


def test_the_sentence_of_a_record_counts_where_the_fields_are_silent() -> None:
    """CVE-2024-32123: the fields begin at 6.2, and the sentence names 6.0 and 5.6 too."""
    words = ("Multiple improper neutralization in Fortinet FortiManager, FortiAnalyzer versions 7.4.0 through 7.4.2 7.2.0 through 7.2.5 and 6.2.0 through 6.2.12 and 6.0.0 through 6.0.12 and 5.6 all versions,"
             " FortiAnalyzer-BigData 7.0.1 allows a user to execute commands")
    entry = {"product": "FortiAnalyzer", "defaultStatus": "unaffected", "versions": [
        {"version": "7.4.0", "lessThanOrEqual": "7.4.2", "status": "affected"}, {"version": "7.2.0", "lessThanOrEqual": "7.2.5", "status": "affected"}, {"version": "6.2.1", "lessThanOrEqual": "6.2.12", "status": "affected"}]}
    reader = devices.Reader()
    reader.take(from_document({"cveMetadata": {"cveId": "CVE-2099-0001", "state": "PUBLISHED", "assignerShortName": "fortinet", "datePublished": "2024-03-12T00:00:00Z"},
                               "containers": {"cna": {"affected": [entry], "descriptions": [{"lang": "en", "value": words}]}}}))
    item = reader.line(devices.BY_ID["fortianalyzer"])
    assert said(item, "fortios", "7.4.2", "6.2.0", "6.0.12", "6.0.14", "5.6.11", "7.0.1", "7.6.0") == "aaauaun"
    assert not reader.said["fortios"], "a sentence says nothing about a system that the fields do not name"


def test_a_repair_of_the_maker_ends_what_an_older_sentence_says() -> None:
    said_ = devices.Said(ranges={("7.2.0", "7.2.9")}, repaired={("7.2.9", "")}, words={("7.2.0", ""), ("7.0.0", ""), ("6.4.2", "6.4.9")})
    reader = devices.Reader()
    reader.said["fortios"]["2099-0001"] = said_
    item = reader.line(devices.BY_ID["fortios"])
    assert said(item, "fortios", "7.2.8", "7.2.9", "7.2.12", "7.0.17", "6.4.8", "6.4.9") == "annaau"


def test_a_sentence_that_says_what_is_not_affected_is_left_alone() -> None:
    # CVE-2012-6598: "This issue affects PAN-OS 4.0.7 and earlier; PAN-OS 3.0.x is not affected."
    entry = {"product": "FortiOS", "defaultStatus": "unaffected", "versions": [{"version": "7.4.0", "lessThanOrEqual": "7.4.2", "status": "affected"}]}
    reader = devices.Reader()
    reader.take(from_document({"cveMetadata": {"cveId": "CVE-2099-0001", "state": "PUBLISHED", "assignerShortName": "fortinet"},
                               "containers": {"cna": {"affected": [entry], "descriptions": [{"lang": "en", "value": "A flaw in FortiOS 7.4.0 through 7.4.2. FortiOS 7.2 all versions are not affected"}]}}}))
    assert said(reader.line(devices.BY_ID["fortios"]), "fortios", "7.4.1", "7.2.5") == "au"


def test_a_branch_whose_first_version_is_the_good_one() -> None:
    """CVE-2026-18851: 12.10.0.0 and 12.9.0.2 are good, everything else is affected. "12.10.0" is the same version as 12.10.0.0."""
    item = line("ivanti-epmm", "Endpoint Manager Mobile", [{"version": "12.10.0.0", "status": "unaffected"}, {"version": "12.9.0.2", "status": "unaffected"}], "ivanti", "affected")
    assert said(item, "ivanti", "12.10.0", "12.10.0.0", "12.10.1.0", "12.9.0.1", "12.9.0.2", "12.8.0.9") == "nnnanu"


def test_words_of_fortinet_that_turn_a_sentence_around() -> None:
    found = sentences.affected(" 7.2 all versions are not affected")
    assert not found.branches
    found = sentences.affected(" 5.2.0 -> 5.2.9")  # FG-IR-17-099
    assert found.ranges == {("5.2.0", "5.2.9")}
    assert sentences.affected(" 6.4 all versions").branches == {"6.4"}


def test_versions_that_are_names_do_not_stop_the_judge() -> None:
    """IOS XE has trains by number and builds for one platform. A flaw that names both once ended the judge with an error."""
    said = {"package": "iosxe", "listed": {"17.9.4": ["2099-0001"], "16.12.1z1": ["2099-0001"]}}
    assert [devices.judge(said, "iosxe", v)["2099-0001"] for v in ("17.9.4", "16.12.1z1", "17.9.5", "18.1.1")] == ["affected", "affected", "not affected", "unknown"]


def test_a_repair_that_leaves_the_version() -> None:
    said = {
        "package": "ivanti-epmm", "ranges": [{"introduced": "12.5.0.0", "fixed": "12.5.0.9", "ids": ["2099-0001", "2099-0002"]}],
        "unless": [{"patch": "RPM 2026-01", "from": "12.5.0.0", "below": "12.5.0.5", "ids": ["2099-0001"]}],
    }  # fmt: skip
    for patches, version, want in ((None, "12.5.0.1", "affected"), ([], "12.5.0.1", "affected"), (["rpm 2026-01"], "12.5.0.1", "not affected"), (["RPM 2026-01"], "12.5.0.5", "affected")):
        answers = devices.judge(said, "ivanti", version, patches)
        assert (answers["2099-0001"], answers["2099-0002"]) == (want, "affected")
    assert devices.unless(said, "ivanti", "12.5.0.1") == {"2099-0001": ["RPM 2026-01"]} and devices.unless(said, "ivanti", "12.5.0.5") == {}


# --- several branches in one breath, and what was typed (boxes.py) ------------------------


def until(*ends: str, start: str = "unspecified") -> list[dict[str, Any]]:
    return [{"version": start, "lessThan": end, "status": "affected", "versionType": "custom"} for end in ends]


def test_sophos_names_several_maintenance_releases() -> None:
    item = line("sfos", "Sophos Firewall", until("18.5 MR5", "19.0 MR2", "19.5 GA"), "sophos")
    # Everything below the highest end is affected, but what the end of its own branch has repaired.
    assert said(item, "sfos", "17.5.14", "18.0.3", "18.5.4", "18.5.5", "18.5.6-100", "19.0.1-365", "19.0.2-472", "19.5.0-197", "20.0.0-222") == "aaannannn"


def test_synology_repairs_releases_side_by_side() -> None:
    item = line("dsm", "DiskStation Manager (DSM)", until("7.2.1-69057-6", "7.2-64570-4", "6.2.4-25556-8"), "synology")
    assert said(item, "dsm", "6.2.4-25556-7", "6.2.4-25556-8", "7.2-64570-3", "7.2-64570-4", "7.2.1-69057-5", "7.2.1-69057-6", "7.2.2-72806") == "anananN".lower()
    # The way in does not tell the small update, so the finding says "unless".
    assert set(devices.unless(item, "dsm", "7.2.1-69057")["2099-0001"]) == {"7.2.1-69057 Update 6"}
    assert devices.unless(item, "dsm", "7.2.2-72806") == {}


def test_qnap_has_branches_of_three_numbers() -> None:
    item = line("qts", "QTS", [{"version": "5.1.x", "lessThan": "5.1.2.2533 build 20230926", "status": "affected"}, {"version": "4.5.x", "lessThan": "4.5.4.2467 build 20230718", "status": "affected"}], "qnap")
    assert said(item, "qts", "5.1.1.2491", "5.1.2.2533", "4.5.4.2466", "4.5.4.2467", "4.3.6.2805") == "ananu"


def test_a_record_that_another_wrote_is_believed_for_affected_only() -> None:
    item = line("routeros", "RouterOS", until("7.24.2", start="0"), "vulncheck")
    assert said(item, "routeros", "6.49.10", "7.24.1", "7.24.2", "7.25beta3") == "aauu"


def test_what_was_typed_from_the_pages_of_the_makers(tmp_path: Any) -> None:
    entries = boxes.typed()
    assert len({(e["system"], e["cve"]) for e in entries}) == len(entries) >= 20
    reader = devices.Reader()
    boxes.merge(reader, entries)

    def judged(system: str, cve: str, *versions: str) -> str:
        item = reader.line(next(s for s in devices.SYSTEMS if s.id == system))
        return "".join(devices.judge(item, next(s.scheme for s in devices.SYSTEMS if s.id == system), v)[cve][0] for v in versions)

    # https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-020a: 13.1 is newer, and the page does not name it.
    assert judged("netscaler", "2019-19781", "13.0-47.23", "13.0-47.24", "12.1-55.17", "12.1-55.18", "10.5-70.11", "13.1-4.43") == "ananau"
    # https://mikrotik.com/supportsec/winbox-vulnerability/
    assert judged("routeros", "2018-14847", "6.40.7", "6.40.8", "6.42", "6.42.1", "6.43rc3", "6.43rc4", "6.28") == "anananu"
    assert judged("ivanti-connect-secure", "2020-8218", "9.1R7", "9.1R8", "9.0R4") == "aua"

    good = {"system": "routeros", "cve": "CVE-2099-0001", "feed": "mikrotik-supportsec", "affected": [["6.0", "6.1"]], "page": "https://example.org/", "words": "x", "read_on": "2026-12-26"}
    path = tmp_path / "typed.yaml"
    for change in ({"system": "nothing"}, {"page": "http://example.org/"}, {"words": " "}, {"affected": [["6.1", "6.0"]]}, {"affected": [["six", ""]]}, {"more": 1}, {"page": None}):
        path.write_text(json.dumps({"flaws": [{**good, **change}]}))
        with pytest.raises(FeedError):
            boxes.typed(path)
    path.write_text(json.dumps({"flaws": [good]}))
    assert boxes.typed(path) == [good]


def test_an_engineering_hotfix_leaves_the_version_of_big_ip() -> None:
    changes = [{"at": "17.5.1.11.0.177.12-EHF", "status": "unaffected"}]
    item = line("bigip", "BIG-IP", [{"version": "17.5.0", "lessThan": "17.5.2", "status": "affected", "changes": changes}], "f5")
    assert said(item, "bigip", "17.5.1.11")[0] == "a"
    assert devices.unless(item, "bigip", "17.5.1.11")["2099-0001"] == ["Hotfix-BIGIP-17.5.1.11.0.177.12-ENG"]
    assert "2099-0001" not in devices.unless(item, "bigip", "17.5.1.10")


# --- what the attackers of December 2026 found (docs/REVIEW.md) ----------------------------


def test_a_branch_that_is_named_without_a_version() -> None:
    """ "22.3" beside "22.4 below 22.4R2-S3" is the whole branch (CVE-2024-39526). It was read as one version."""
    versions = [{"version": "22.3", "status": "affected"}, {"version": "22.4", "lessThan": "22.4R2-S3, 22.4R3", "status": "affected"}]
    item = line("junos", "Junos OS", versions, "juniper")
    assert said(item, "junos", "22.3R1", "22.3R3-S4", "22.4R2-S2", "22.4R2-S3", "22.4R3", "23.2R1") == "aaannn"
    # 7.0 of ESXi gets no repair for CVE-2024-37085.
    versions = [{"version": "8.0", "lessThan": "ESXi80U3-24022510"}, {"version": "7.0"}]
    item = vsphere(vmware.Builds(), "esxi", "VMware ESXi", versions)
    assert said(item, "vsphere", "7.0.0-15843807", "7.0.3-24784741", "8.0.2-23825572", "8.0.3-24022510") == "aaan"
    item = line("netscaler", "Citrix ADC", [{"version": "12.1", "status": "affected"}, {"version": "13.0", "lessThan": "13.0-58.32", "status": "affected"}], "citrix")
    assert said(item, "netscaler", "12.1-55.18", "13.0-58.31", "13.0-58.32") == "aan"


def juniper(field: str, words: str = "", solution: str = "") -> dict[str, Any]:
    record = document("CVE-2099-0001", [{"product": "Junos OS", "defaultStatus": "unaffected", "versions": [{"version": "21.2", "lessThan": field, "status": "affected"}]}], cna="juniper")
    record["containers"]["cna"].update(descriptions=[{"lang": "en", "value": words}], solutions=[{"lang": "en", "value": solution}])
    reader = devices.Reader()
    taken = from_document(record)
    assert taken
    reader.take(taken)
    return reader.line(devices.BY_ID["junos"])


def test_the_fields_of_juniper_against_its_words() -> None:
    """CVE-2023-36844: the field has 21.2R3-S6, the sentence and the solution have 21.2R3-S7."""
    words = "This issue affects Junos OS: 21.2 versions prior to 21.2R3-S7; 21.3 versions prior to 21.3R3-S5."
    asked = ("21.2R3-S5", "21.2R3-S6", "21.2R3-S7", "21.4R1")
    assert said(juniper("21.2R3-S6", words), "junos", *asked) == "aann"
    assert said(juniper("21.2R3-S6", "", "The following releases have the repair: 21.2R3-S7, 22.4R1, and all later ones."), "junos", *asked) == "aann"
    assert said(juniper("21.2R3-S6", "21.2 versions prior to 21.2R3-S6"), "junos", *asked) == "annn"
    # Words that name a lower one take nothing back, and another maintenance release leaves the space between open.
    assert said(juniper("21.2R3-S6", "21.2 versions prior to 21.2R3-S4"), "junos", *asked) == "annn"
    assert said(juniper("21.2R2", "21.2 versions prior to 21.2R3"), "junos", "21.2R1", "21.2R2", "21.2R2-S1", "21.2R3") == "auun"


def test_a_good_range_that_turns() -> None:
    """CVE-2024-3393 on the site of the maker: "10.2.0 below 10.2.8" is good, and the list of changes goes on with "affected"."""
    changes = [{"at": "10.2.8", "status": "affected"}, {"at": "10.2.9", "status": "unaffected"}, {"at": "10.2.8-h19", "status": "unaffected"}]
    item = line("panos", "PAN-OS", [{"version": "10.2.0", "lessThan": "10.2.8", "status": "unaffected", "changes": changes}], "palo_alto")
    assert said(item, "panos", "10.2.7", "10.2.8", "10.2.8-h18", "10.2.8-h19", "10.2.9") == "naann"
    twice = [*changes, {"at": "10.2.12", "status": "affected"}]
    item = line("panos", "PAN-OS", [{"version": "10.2.0", "lessThan": "10.2.8", "status": "unaffected", "changes": twice}], "palo_alto")
    assert item == {"package": "panos", "undetermined": ["2099-0001"]}


def test_the_cloud_service_of_palo_alto_has_repairs_of_its_own() -> None:
    reader = devices.Reader()
    firewall = {"product": "PAN-OS", "defaultStatus": "unaffected", "versions": [{"version": "10.2.8", "lessThan": "10.2.8-h19", "status": "affected"}]}
    service = {"product": "PAN-OS", "platforms": ["Prisma Access"], "defaultStatus": "unaffected", "versions": [{"version": "10.2.8", "lessThan": "10.2.9-h19", "status": "affected"}]}
    record = from_document(document("CVE-2099-0001", [firewall, service], cna="palo_alto"))
    assert record
    reader.take(record)
    assert said(reader.line(devices.BY_ID["panos"]), "panos", "10.2.8-h18", "10.2.8-h19") == "an"


def test_a_blank_in_front_of_a_version_of_panos() -> None:
    item = line("panos", "PAN-OS", [{"version": "10.2.0", "lessThan": "10.2.12-h2", "status": "affected", "changes": [{"at": " 10.2.10-h9", "status": "unaffected"}, {"at": "10.2.12-h2", "status": "unaffected"}]}], "palo_alto")
    assert said(item, "panos", "10.2.10-h8", "10.2.10-h9", "10.2.11", "10.2.12-h2") == "anan"


def test_a_release_of_vsphere_without_an_end(monkeypatch: pytest.MonkeyPatch) -> None:
    """ "8.0 below U1e" and "8.0": what stands behind the last repair is affected."""
    reader = devices.Reader(releases(monkeypatch))
    reader.said["vcenter"]["2099-0001"] = devices.Said(ranges={("8.0.0-00000", "8.0.1-24005165"), ("8.0.0-00000", "")})
    assert said(reader.line(devices.BY_ID["vcenter"]), "vsphere", "8.0.1-24005164", "8.0.1-24005165", "8.0.2-23929136") == "ana"


def test_what_the_makers_corrected_and_the_records_did_not() -> None:
    """The versions stand on the pages that device_typed.yaml names. Before, seven of these answers were a wrong "not affected"."""
    reader = devices.Reader()
    old = {
        "esxi": ("2020-3992", {("6.7.0-00000", "6.7.0-16773714"), ("7.0.0-00000", "7.0.1-16850804")}),
        "vcenter": ("2024-38812", {("8.0.0-00000", "8.0.3-24262322"), ("7.0.0-00000", "7.0.3-24201990")}),
        "netscaler": ("2023-4966", {("13.1-0.0", "13.1-49.15"), ("12.1-0.0 FIPS", "12.1-55.300 FIPS")}),
    }
    for system, (cve, ranges) in old.items():
        reader.said[system][cve] = devices.Said(ranges=set(ranges), repaired={(end, "") for _, end in ranges})
    boxes.merge(reader, boxes.typed())
    boxes.merge(reader, boxes.typed(), last=True)

    def judged(system: str, cve: str, *versions: str) -> str:
        item = reader.line(devices.BY_ID[system])
        return "".join(devices.judge(item, devices.BY_ID[system].scheme, v)[cve][0] for v in versions)

    assert judged("esxi", "2020-3992", "6.7.0-16773714", "6.7.0-17098359", "6.7.0-17098360", "7.0.1-16850804", "7.0.1-17119627", "6.5.0-17097217", "8.0.0-20513097") == "aananan"
    assert judged("vcenter", "2024-38812", "8.0.3-24262322", "8.0.3-24322831", "8.0.2-24321653", "8.0.2-23929136", "7.0.3-24201990", "7.0.3-24322018") == "annaan"
    assert judged("vcenter", "2021-44228", "7.0.2-17958471", "7.0.3-18901211", "7.0.3-19234570", "6.7.0-18831016", "6.7.0-19299562", "6.5.0-19261680", "6.0.0-14510545", "8.0.0-20519528") == "aanannun"
    assert judged("netscaler", "2023-4966", "12.1-65.35", "12.1-55.300 FIPS", "13.1-49.15", "13.1-49.14") == "anna"
    assert judged("netscaler", "2022-27518", "12.1-65.24", "12.1-65.25", "13.0-58.31", "13.0-58.32", "13.1-4.43", "12.1-55.290 FIPS") == "ananna"
    assert judged("netscaler", "2025-5777", "12.1-65.35", "13.0-92.31") == "aa"
    assert judged("sma100", "2024-38475", "10.2.1.13-72sv", "10.2.1.14-75sv", "10.2.0.9-41sv", "10.2.2.2-92sv") == "anau"


def test_versions_below_the_lowest_one_that_a_record_names() -> None:
    """Twelve attacked pairs whose sentence says "and below", "and prior" or "22.x". They were unknown."""
    reader = devices.Reader()
    # What the fields of the record, the notice of Cisco and the list of the NVD say. The NVD names no 22.5R1 and no 9.0R3.4.
    reader.said["fortios"]["2020-12812"] = devices.Said(ranges={("6.0.0", "6.0.10"), ("6.2.0", "6.2.4")}, repaired={("6.0.10", ""), ("6.2.4", "")})
    reader.said["fortios"]["2019-5591"] = devices.Said(ranges={("6.2.0", "6.2.1")}, open=True)
    reader.said["ivanti-epmm"]["2025-4427"] = devices.Said(ranges={("12.5.0", "12.5.0.1")}, repaired={("12.5.0.1", "")}, open=True)
    boxes.merge(reader, boxes.typed())
    reader.said["ivanti-connect-secure"]["2024-21887"] = devices.Said(listed={"22.4R2.1", "22.5R2.1", "9.1R18"}, open=True)
    reader.said["ivanti-connect-secure"]["2021-22893"] = devices.Said(listed={"9.0R3.3", "9.0R3.5", "9.1R11.3"}, open=True)
    reader.said["ftd"]["2020-3452"] = devices.Said(listed={"6.4.0.9", "6.6.0"}, repaired={("6.0.0", "")}, open=True)
    boxes.merge(reader, boxes.typed(), last=True)

    def judged(system: str, cve: str, *versions: str) -> str:
        item = reader.line(devices.BY_ID[system])
        return "".join(devices.judge(item, devices.BY_ID[system].scheme, v)[cve][0] for v in versions)

    assert judged("fortios", "2020-12812", "5.6.8", "6.0.9", "6.0.10", "6.2.4") == "aann"
    assert judged("fortios", "2019-5591", "5.6.9", "6.0.8", "6.2.0", "6.2.1", "6.4.0") == "aaauu"  # the setting stays off after an update
    assert judged("ivanti-epmm", "2025-4427", "11.12.0.4", "12.4.0.1", "12.2.0.1", "12.5.0.0", "12.4.0.2", "12.5.0.1") == "aaaaun"
    assert judged("ivanti-connect-secure", "2024-21887", "22.5R1", "22.5R1.1", "22.5R2.1", "9.1R18", "9.1R18.3") == "auaau"
    assert judged("ivanti-connect-secure", "2021-22893", "9.0R3.4", "9.0R3.3", "9.1R11.3", "9.1R11.4") == "aaau"
    assert judged("ftd", "2020-3452", "6.5.0.2", "6.5.0.5", "6.4.0.9", "6.0.1") == "auan"
    assert judged("sma100", "2021-20016", "10.2.0.3-24sv", "10.2.0.2-20sv", "10.2.0.5-29sv", "9.0.0.10-28sv") == "aauu"
    listed = {item for l in reader.line(devices.BY_ID["ivanti-connect-secure"])["listed"] for item in [l]}
    assert "22.5R1" in listed and not any("22.5R1.1" in str(r) for r in reader.line(devices.BY_ID["ivanti-connect-secure"]).get("ranges", []))  # it is no repair that somebody named


def test_a_typed_line_says_what_it_means_for_the_record(tmp_path: Any) -> None:
    good = {"system": "netscaler", "cves": ["CVE-2099-0001", "CVE-2099-0002"], "feed": "citrix-bulletins", "affected": [["12.1-0.0", ""]], "page": "https://example.org/", "words": "x", "read_on": "2026-12-26"}
    path = tmp_path / "typed.yaml"

    def result(stance: dict[str, str]) -> str:
        path.write_text(json.dumps({"flaws": [{**good, **stance}]}))
        reader = devices.Reader()
        reader.said["netscaler"]["2099-0001"] = devices.Said(ranges={("13.1-0.0", "13.1-49.15")}, repaired={("13.1-49.15", "")})
        entries = boxes.typed(path)
        assert [e["cve"] for e in entries] == good["cves"]
        boxes.merge(reader, entries)
        boxes.merge(reader, entries, last=True)
        return said(reader.line(devices.BY_ID["netscaler"]), "netscaler", "12.1-1.1", "13.1-49.14", "13.1-49.15", "14.1-8.50")

    assert (result({}), result({"record": "stands"}), result({"record": "is wrong"})) == ("aanu", "aann", "annn")
    # "fills" comes behind the notices, takes nothing away and calls nothing good.
    assert result({"record": "fills"}) == "aann" and result({"record": "fills", "affected": [], "listed": ["12.1-1.1"]}) == "aann"
    for wrong in ({"record": "maybe"}, {"record": "fills", "good": [["12.1-2.1", ""]]}, {"listed": ["twelve"]}):
        with pytest.raises(FeedError):
            result(wrong)


def test_the_solution_of_fortinet_names_the_repair() -> None:
    """CVE-2024-55591: the fields end at 7.0.16, and 7.0.17 was unknown."""

    def ask(solution: str, *versions: str) -> str:
        entry = {"product": "FortiOS", "defaultStatus": "unaffected", "versions": [{"version": "7.0.0", "lessThanOrEqual": "7.0.16", "status": "affected"}]}
        record = document("CVE-2099-0001", [entry], cna="fortinet")
        record["containers"]["cna"]["solutions"] = [{"lang": "en", "value": solution}]
        reader, taken = devices.Reader(), from_document(record)
        assert taken
        reader.take(taken)
        return said(reader.line(devices.BY_ID["fortios"]), "fortios", *versions)

    assert ask("Upgrade to FortiOS version 7.0.17 or above\r\nUpgrade to FortiProxy version 7.0.20 or above", "7.0.16", "7.0.17", "7.0.18") == "ann"
    for words in ("Upgrade to upcoming FortiOS version 7.0.17 or above", "Upgrade to FortiOS version 7.0.17 or above AND Set the admin-host", "Upgrade to FortiOS-6K7K version 7.0.17 or above", "Upgrade to FortiOS Cloud version 7.0.17 or above"):
        assert ask(words, "7.0.16", "7.0.17") == "au", words


def test_the_branches_of_panos_that_only_the_solution_names() -> None:
    """CVE-2025-0108: 11.0 is in no field, and the solution says "PAN-OS 11.0 (EoL) Upgrade to a supported fixed version"."""

    def ask(solution: str, *versions: str) -> str:
        fields = [("10.2.0", "10.2.13-h3"), ("11.1.0", "11.1.6-h1")]
        entry = {"product": "PAN-OS", "defaultStatus": "unaffected", "versions": [*({"version": a, "lessThan": b, "status": "affected"} for a, b in fields), {"version": "10.0.0", "status": "unaffected"}]}
        record = document("CVE-2099-0001", [entry], cna="palo_alto")
        record["containers"]["cna"]["solutions"] = [{"lang": "en", "value": solution}]
        reader, taken = devices.Reader(), from_document(record)
        assert taken
        reader.take(taken)
        return said(reader.line(devices.BY_ID["panos"]), "panos", *versions)

    asked = ("11.0.6-h1", "10.1.14", "10.0.12", "10.2.13", "10.2.13-h3", "11.2.4")
    assert ask("PAN-OS 11.0 (EoL)\xa0Upgrade to a supported fixed version", *asked) == "aunann"
    assert ask("All other older\nunsupported\nPAN-OS versions\xa0Upgrade to a supported fixed version", *asked) == "aanann", "10.0 is called good by name"
    assert ask("Upgrade to 11.1.6-h1 or later", *asked) == "uunann"


def test_a_comma_in_the_name_of_a_branch_of_junos() -> None:
    item = line("junos", "Junos OS", [{"version": "23,2", "lessThan": "23.2R1-S1, 23.2R2", "status": "affected"}], "juniper")
    assert said(item, "junos", "23.2R1", "23.2R1-S1", "23.2R2") == "ann"
