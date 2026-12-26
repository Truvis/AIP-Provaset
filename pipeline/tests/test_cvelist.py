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
from provaforge.cvelist import devices, windows, write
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
    "iosxe": ["17.9.4", "17.9.4a", "16.12.5b"],
    "asa": ["9.16.4.55", "9.16.4", "9.18.1"],
    "ftd": ["7.4.1.1", "7.4.1", "6.4.0.17"],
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
    assert line("esxi", "ESXi", [{"version": "6.7", "lessThan": "ESXi670-202011301-SG", "status": "affected"}], "vmware") == {
        "package": "esxi",
        "undetermined": ["2099-0001"],
    }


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


def test_files_are_the_same_for_the_same_statements(tmp_path: Any) -> None:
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
