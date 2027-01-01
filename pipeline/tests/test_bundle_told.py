"""Ways to take a flaw of Windows, a device, a program or a library away, and whether the change report sees them.

Each test is an attack: a job that reads the lists lies, or a list was damaged. What is changed looks like good news or
stands in a table that no row shows.
"""

from __future__ import annotations

import gzip
import json
from copy import deepcopy

import pytest
from conftest import REPO_ROOT

from provaforge.bundles import makers, report, told

ROWS = REPO_ROOT / "schema" / "testdata" / "makers" / "rows"
DEVICE = {"kind": "rows", "schema_version": "1.3", "distro": "fortios", "release": "all", "ecosystem": "device", "package_kind": "binary", "scheme": "fortios"}
PROGRAMS = {**DEVICE, "distro": "windows-programs", "ecosystem": "program", "scheme": "dotted"}


def example(name: str) -> tuple[dict, list[dict]]:
    head, *lines = (json.loads(line) for line in gzip.decompress((ROWS / f"{name}.jsonl.gz").read_bytes()).splitlines())
    return head, lines


def file(head: dict, lines: list[dict]) -> makers.Statements:
    return makers.Statements(f"rows/{head['distro']}-{head['release']}.jsonl.gz", head, lines)


def change(head: dict, before: list[dict], now: list[dict], *, new_head: dict | None = None) -> report.MakerChange:
    return report.MakerChange("rows/x-all.jsonl.gz", file(head, before), file(new_head or head, now))


def kinds(found: report.MakerChange) -> dict[str, str]:
    return {one.cve: one.kind for one, _, _ in found.less}


def line(**said) -> dict:
    return {"package": "fortios", **said}


def open_from(version: str, *cves: str, fixed: str = "") -> dict:
    return {"introduced": version, **({"fixed": fixed} if fixed else {}), "ids": list(cves)}


def test_a_repair_in_an_old_version_is_no_good_news():
    """ "No fix" became "fixed in 7.4.1", and every machine had 7.4.1 long ago."""
    other = open_from("7.4.0", "2099-0009", fixed="7.4.11")
    before = [line(ranges=[open_from("7.4.0", "2099-0001"), other])]
    bad = change(DEVICE, before, [line(ranges=[open_from("7.4.0", "2099-0001", fixed="7.4.1"), other])])
    assert kinds(bad) == {"2099-0001": "known fix"} and bad.counts[report.LOWERED] == 1 and bad.new_fixes == 0
    good = change(DEVICE, before, [line(ranges=[open_from("7.4.0", "2099-0001", fixed="7.4.12"), other])])
    assert not good.less and good.counts[report.GOT_FIX] == good.new_fixes == 1
    # The repair of another branch says nothing about this one.
    elsewhere = change(DEVICE, before, [line(ranges=[open_from("7.4.0", "2099-0001", fixed="7.4.5"), other, open_from("7.6.0", "2099-0001", fixed="7.6.9")])])
    assert kinds(elsewhere) == {"2099-0001": "known fix"}


@pytest.mark.parametrize("now, kind", [
    ({"ranges": [open_from("7.4.0", "2099-0001", fixed="7.4.8")]}, "weaker"),  # was 7.4.9
    ({"ranges": [open_from("7.4.3", "2099-0001", fixed="7.4.9")]}, "weaker"),  # 7.4.0 to 7.4.2 are not named any more
    ({"undetermined": ["2099-0001"]}, "no answer"),
    ({"ranges": [open_from("7.4.0", "2099-0001", fixed="7.4.9")], "unless": [{"patch": "FG-IR-99", "ids": ["2099-0001"]}]}, "known fix"),
])  # fmt: skip
def test_less_about_a_device(now, kind):
    before = [line(ranges=[open_from("7.4.0", "2099-0001", fixed="7.4.9")], unknown=[{"from": "7.2.0", "ids": ["2099-0001"]}])]
    assert kinds(change(DEVICE, before, [line(**now)])) == {"2099-0001": kind}


def test_nobody_knew_and_now_all_is_well():
    before = [line(undetermined=["2099-0001"], ranges=[open_from("7.4.0", "2099-0002", fixed="7.4.9")])]
    now = [line(ranges=[open_from("7.4.0", "2099-0002", fixed="7.4.9"), open_from("7.4.0", "2099-0001", fixed="7.4.1")])]
    found = change(DEVICE, before, now)
    assert kinds(found) == {"2099-0001": "was open"} and found.counts[report.DECIDED] == 1


def test_a_long_list_hides_no_version_behind_its_length():
    """The first 400 versions were looked at, and the one that went was behind them."""
    listed = {f"7.{n // 100}.{n % 100}": ["2099-0001"] for n in range(900)}
    less = {k: v for k, v in listed.items() if k != "7.8.99"}
    found = change(DEVICE, [line(listed=listed, else_unknown=["2099-0001"])], [line(listed=less, else_unknown=["2099-0001"])])
    assert [(one.kind, one.version) for one, _, _ in found.less] == [("no answer", "7.8.99")]


def test_one_version_in_the_middle_of_a_range():
    """The range became a list of its versions, and one is missing."""
    before = [line(ranges=[open_from("7.4.0", "2099-0001", fixed="7.4.9")])]
    now = [line(listed={f"7.4.{n}": ["2099-0001"] for n in range(9) if n != 4}, repaired=[{"from": "7.4.9", "ids": ["2099-0001"]}])]
    assert [(one.kind, one.version) for one, _, _ in change(DEVICE, before, now).less] == [("no answer", "7.4.4")]


def test_another_way_to_compare():
    """Under "dotted1" 9.10 can be lower than 9.9. Not one row has changed."""
    rows = [{"package": "x", "ranges": [open_from("9.0", "2099-0001", fixed="9.9")]}]
    other = {**PROGRAMS, "scheme": "dotted1"}
    assert change(PROGRAMS, rows, rows, new_head=other).tables == ["versions were compared as dotted and are compared as dotted1"]
    found = change(PROGRAMS, rows, [{**rows[0], "scheme": "early2"}])
    assert found.tables == ["x: versions were compared as dotted and are compared as early2"]


def test_a_new_branch_takes_versions_away():
    """SQL Server: a branch begins at a build. A new one in between holds half of the machines, and names no flaw."""
    head = {**PROGRAMS, "distro": "mssql-2022", "scheme": "numbers", "name": "SQL Server 2022"}
    gdr = {"package": "GDR", "from": "16.0.1000.6", "fixed": {"16.0.1180.1": ["2099-0001"]}}
    cu = {"package": "CU", "from": "16.0.4003.1", "fixed": {"16.0.4260.1": ["2099-0001"]}}
    assert not change(head, [gdr, cu], [gdr, cu]).less
    found = change(head, [gdr, cu], [gdr, cu, {"package": "New", "from": "16.0.4100.1", "fixed": {"16.0.4300.1": ["2099-0002"]}}])
    assert kinds(found) == {"2099-0001": "weaker"} and found.counts[report.LOWERED] == 1
    moved = change(head, [gdr, cu], [gdr, {**cu, "from": "16.0.1100.1", "fixed": {"16.0.1101.1": ["2099-0001"]}}])
    assert kinds(moved) == {"2099-0001": "weaker"}


def test_the_order_of_updates():
    """.NET Framework: whoever has the later update has the repair."""
    head, lines = example("dotnet-framework-all")
    now = deepcopy(lines)
    now[0]["updates"].reverse()
    found = change(head, lines, now)
    assert found.tables and kinds(found) == {"2099-0401": "weaker"}
    now = deepcopy(lines)
    now[0]["updates"].append("5099999")  # the update of this month
    assert not change(head, lines, now).tables and not change(head, lines, now).less


def test_what_a_step_and_a_system_say():
    head, lines = example("exchange-15.2-all")
    now = deepcopy(lines)
    del now[1]["step"]  # the update alone is called enough now
    now[1]["only"] = {"linux": ["2099-0302"]}  # and the other flaw is of Linux
    assert kinds(change(head, lines, now)) == {"2099-0301": "was open", "2099-0302": "was open"}


WINDOWS = {
    "a lower build": (lambda h, x: x[1]["fixed"].update({"10.0.26100.33650": x[1]["fixed"].pop("10.0.26100.34029")}), {"2099-0103": "weaker"}),
    "no build any more": (lambda h, x: (x[1]["fixed"].pop("10.0.26100.34029"), x[1].pop("step"), x[1].update(undetermined=["2099-0103", "2099-0104", "2099-0105"])), {"2099-0103": "no answer"}),
    "a hotpatch for an old flaw": (lambda h, x: x[1]["hotpatch"]["10.0.26100.33730"].append("2099-0102"), {"2099-0102": "known fix"}),
    "a package beside the hotpatch": (lambda h, x: x[1].update(hotpatch_kb={"5099998": ["2099-0101"]}), {"2099-0101": "known fix"}),
    "the setting is not needed": (lambda h, x: x[1].pop("step"), {"2099-0103": "was open"}),
    "an earlier day": (lambda h, x: x[1].update(day={"2026-09-08": ["2099-0105"]}), {"2099-0105": "weaker"}),
    "a build that was known": (lambda h, x: (x[1]["fixed"]["10.0.26100.33822"].append("2099-0104"), x[1].pop("package_kb"), x[1].update(undetermined=["2099-0105"])), {"2099-0104": "was open"}),
}


@pytest.mark.parametrize("name", WINDOWS)
def test_less_about_windows(name):
    head, lines = example("windows-server-2025")
    edit, want = WINDOWS[name]
    now = deepcopy(lines)
    edit(head, now)
    assert kinds(change(head, lines, now)) == want


TABLES = {
    "a hotpatch is called a full update": lambda h: h["updates"].insert(1, 33730),
    "the month of an update is another one": lambda h: h["months"].update({"10.0.26100.33822": "2026-10"}),
    "an update that nobody has seen": lambda h: h["months"].update({"10.0.26100.33900": "2026-11"}),
    "a hotpatch holds more": lambda h: h["hotpatches"].update({"33730": 33822}),
    "the day of an update": lambda h: h["days"].update({"10.0.26100.33650": "2026-12-01"}),
}


@pytest.mark.parametrize("name", TABLES)
def test_the_tables_of_windows(name):
    """No row changes, and the scanner answers in another way."""
    head, lines = example("windows-server-2025")
    now = deepcopy(head)
    TABLES[name](now)
    found = change(head, lines, lines, new_head=now)
    assert len(found.tables) == 1 and not found.less
    (move,) = report._kinds_of_others("rows/windows-server-2025.jsonl.gz", found, [], [])
    assert "the tables by which versions are compared are others" in move.what and not move.accepted


def test_the_update_of_this_month_is_no_change():
    head, lines = example("windows-server-2025")
    now, rows = deepcopy(head), deepcopy(lines)
    now["months"]["10.0.26100.34500"], now["days"]["10.0.26100.34500"] = "2027-01", "2027-01-12"
    now["updates"].append(34500)
    now["hotpatches"]["34400"] = 34029
    rows[1]["fixed"]["10.0.26100.34500"] = ["2099-0104"]  # nobody knew the build, and it came out today
    rows[1]["undetermined"] = ["2099-0105"]
    del rows[1]["package_kb"]
    found = change(head, lines, rows, new_head=now)
    assert not found.tables and not found.less and found.new_fixes == 1


def test_every_file_has_a_name_for_a_person():
    from provaforge.bundles.summary import system
    from provaforge.cvelist.devices import SYSTEMS
    from provaforge.cvelist.windows import RELEASES

    assert system("rows/windows-client-11-24h2.jsonl.gz") == "Windows 11 24H2" and system("rows/windows-server-2022.jsonl.gz") == "Windows Server 2022"
    for name in [s.id for s in SYSTEMS] + [r.key for r in RELEASES]:
        path = f"rows/{name}.jsonl.gz" if name.startswith("windows-") else f"rows/{name}-all.jsonl.gz"
        assert system(path) not in (path, name) and not system(path).islower(), name


def test_ten_flaws_of_one_file_are_the_limit_however_large_it_is():
    """One hundredth of Chrome's flaws would be sixty."""
    ids = [f"2099-{n:04d}" for n in range(3000)]
    before = [{"package": "google-chrome", "ranges": [open_from("0", *ids, fixed="159.0")]}]

    def after(n: int) -> report.MakerChange:
        return change(PROGRAMS, before, [{"package": "google-chrome", "ranges": [open_from("0", *ids[:n], fixed="9.0"), open_from("0", *ids[n:], fixed="159.0")]}])

    for n, stops in ((10, 0), (11, 1)):
        found = after(n)
        suspects = report._suspects(found, "https://example.com/{id}")
        assert len(suspects) == n and all(s.other and s.kind == "weaker" for s in suspects)
        assert len(report._kinds_of_others("rows/windows-programs-all.jsonl.gz", found, suspects, [])) == stops
    assert told.tables(file(PROGRAMS, before), file(PROGRAMS, before)) == []


def test_a_first_batch_names_what_it_lacks(monkeypatch):
    """Nothing can be seen to vanish in it. So half of Windows, and a device that is not there at all, have to show by their size."""
    from collections import Counter

    from provaforge.bundles import sizes, summary

    windows, device = "rows/windows-server-2025.jsonl.gz", "rows/fortios-all.jsonl.gz"
    monkeypatch.setattr(sizes, "table", lambda: {windows: {"entries": 1000, "packages": 2}, device: {"entries": 260, "packages": 1}})

    def gate(now: int) -> list:
        return report._gate(Counter(), Counter({windows: now}), Counter(), [], True, {windows}, Counter())

    assert not gate(760) and "740 entries, and about 1000 are expected" in gate(740)[0].what
    none = {"flaws": 0, "packages": 0, "rows": 1000}
    # Whoever gets Windows alone has fewer titles, and that is no damaged list.
    monkeypatch.setattr(sizes, "table", lambda: {windows: {"entries": 1000, "packages": 2}, device: {"entries": 260, "packages": 1}, "meta": {"entries": 900, "packages": 0}})
    assert not report._gate(Counter(), Counter({windows: 1000, "meta": 300}), Counter(), [], True, {windows}, Counter())
    assert report._gate(Counter(), Counter({windows: 1000, device: 260, "meta": 300}), Counter(), [], True, {windows, device}, Counter())[0].group == "meta"
    counted = summary.Counted("2027-01-01", first=True, version=None, feeds=[], now=none, sizes=[("Windows and the products of Microsoft, 1 files", 1000, None, 1000)], absent=[device])
    page = "\n".join(summary.lines(counted))
    assert "| Windows and the products of Microsoft, 1 files | 1,000 | about 1,000 |  |" in page
    assert "**1 file is not in this batch** that this program makes when it reads every list: FortiOS. Nothing is known about these systems." in page
