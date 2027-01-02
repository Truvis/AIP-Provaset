"""Rows about programs on Windows: how a record is read, the typed statements, and the traps that they are for."""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any

import pytest

from provaforge import proof_programs
from provaforge.cvelist import devices, programs, schemes
from provaforge.cvelist.record import Record
from provaforge.microsoft import ended
from provaforge.util import PipelineError

GO = Path(__file__).resolve().parents[2] / "internal" / "document" / "programs.go"


def entry(*versions: dict[str, Any], product: str = "Example", **more: Any) -> dict[str, Any]:
    return {"product": product, "vendor": "x", "versions": list(versions), **more}


def affected(version: str, **more: str) -> dict[str, Any]:
    return {"version": version, "status": "affected", **more}


def read(*records: Record, table: tuple[programs.Program, ...] | None = None, name: str = "example") -> dict[str, Any]:
    reader = programs.Reader(table or (programs.Program("example", "Example", products=("example",), spoken=("Example Server",)),))
    for record in records:
        reader.take(record)
    reader.typed()
    program = next(p for p in reader.programs if p.id == name)
    line = reader.line(program)
    assert line is not None
    return line


def judge(line: dict[str, Any], version: str, cve: str = "2099-0001") -> str:
    """The answer of the reference, which the scanner is held against."""
    return str(devices.judge(line, line.get("scheme", "dotted"), version)[cve])


def one(entries: list[dict[str, Any]], words: str = "", cna: str = "maker") -> dict[str, Any]:
    return read(Record("2099-0001", cna, "2099-01", entries, words))


def test_what_a_field_means() -> None:
    below = one([entry(affected("0", lessThan="2.5"))])
    assert [judge(below, v) for v in ("2.4.9", "2.5", "3.0")] == ["affected", "not affected", "not affected"]
    # "Up to 23.9.7" holds every build of 23.9.7. What comes after it is not said.
    last = one([entry(affected("0", lessThanOrEqual="23.9.7"), defaultStatus="unaffected")])
    assert [judge(last, v) for v in ("23.9.7", "23.9.7.8804", "23.9.8", "24.1")] == ["affected", "affected", "unknown", "unknown"]
    # A range that ends where it begins is one version that somebody tried, and everything else is unknown.
    tried = one([entry(affected("12.1.2", lessThanOrEqual="12.1.2"), defaultStatus="unaffected")])
    assert [judge(tried, v) for v in ("12.1.1", "12.1.2", "12.2")] == ["unknown", "affected", "unknown"]
    # Google writes every repair like that, and its sentence says what it means.
    chrome = one([entry(affected("134.0.1", lessThan="134.0.1"))], "Bad thing in Example prior to 134.0.1 allowed a remote attacker")
    assert [judge(chrome, v) for v in ("100.0", "134.0.0", "134.0.1")] == ["affected", "affected", "not affected"]
    silent = one([entry(affected("134.0.1", lessThan="134.0.1"))], "Bad thing in Example")
    assert judge(silent, "100.0") == "unknown"
    # Silence about an old version is no statement, whatever the record calls the versions that it does not name.
    young = one([entry(affected("12.2", lessThan="12.4"), defaultStatus="unaffected")])
    assert [judge(young, v) for v in ("11.0", "12.3", "12.4")] == ["unknown", "affected", "not affected"]
    # "Whatever is not named is affected" is every older version.
    older = one([entry(affected("8.7", lessThan="8.7.4"), affected("8.8", lessThan="8.8.2"), defaultStatus="affected")])
    assert [judge(older, v) for v in ("7.0", "8.7.3", "8.7.4", "8.8.1", "8.8.2")] == ["affected", "affected", "not affected", "affected", "not affected"]


@pytest.mark.parametrize("text, open_, good", [
    ("All versions prior to 26.6.5", "26.6.4", "26.6.5"), ("All server versions prior to 26.1", "26.0", "26.1"), ("12.x prior to 12.5.3", "12.0.1", "12.5.3"), (">= 8.9.4, < 8.9.6", "8.9.5", "8.9.6"),
])  # fmt: skip
def test_words_in_the_place_of_a_version(text: str, open_: str, good: str) -> None:
    line = one([entry(affected(text))])
    assert judge(line, open_) == "affected" and judge(line, good) == "not affected"


def test_a_range_that_ends_where_it_begins() -> None:
    """ "12.2, up to and including 12.2" of VMware Workstation holds 12.2.0.334. It was one version that no program shows."""
    line = one([entry(affected("12.2", lessThanOrEqual="12.2"))])
    assert [judge(line, v)[0] for v in ("12.2.0.334", "12.2", "12.1.9", "12.3")] == ["a", "a", "u", "u"]


@pytest.mark.parametrize("text, open_, unsaid", [
    ("Build 5 and earlier", None, "5"), ("5.61 and earlier", "5.61.0", "5.62"), ("15.5.4 HF1 and below", "15.5.4", "15.5.5"), ("6.4.1, 6.4.0, 6.2.9", "6.4.0", "6.4.2"), ("7.11 (64-bit)", "7.11.0", "7.12"), ("something", None, "1.0"),
])  # fmt: skip
def test_words_that_say_nothing_about_the_rest(text: str, open_: str | None, unsaid: str) -> None:
    line = one([entry(affected(text))])
    assert judge(line, unsaid) == "unknown" and (open_ is None or judge(line, open_) == "affected")


def test_a_sentence_counts_only_when_it_begins_with_the_program() -> None:
    nothing = [{"product": "n/a", "vendor": "n/a", "versions": [affected("n/a")]}]
    line = read(Record("2099-0001", "mitre", "2099-01", nothing, "Example Server before 6.23 allows attackers to run code."), Record("2099-0002", "mitre", "2099-01", nothing, "Example Server through 9.1 has a flaw."))
    assert judge(line, "6.22") == "affected" and judge(line, "6.23") == "not affected"
    assert judge(line, "9.1.5", "2099-0002") == "affected" and judge(line, "9.2", "2099-0002") == "unknown"
    reader = programs.Reader((programs.Program("example", "Example", spoken=("Example Server",)),))
    reader.take(Record("2099-0003", "mitre", "2099-01", nothing, "A plugin for Example Server before 2.0 has a flaw."))
    reader.take(Record("2099-0004", "mitre", "2099-01", nothing, "Example Server has a flaw in 2.0."))
    assert not reader.said["example"] and any("2099-0004" in str(n) for n in reader.notes.as_list())


def test_other_systems_and_other_writers() -> None:
    table = (programs.Program("example", "Example", products=("example",), maker="maker"),)
    reader = programs.Reader(table)
    reader.take(Record("2099-0001", "maker", "2099-01", [entry(affected("0", lessThan="2"), platforms=["Android"])]))
    reader.take(Record("2099-0002", "somebody", "2099-01", [entry(affected("0", lessThan="2"))]))
    assert not reader.said["example"]


@pytest.mark.parametrize("words, here", [
    ("Bad thing in Google Chrome on Android prior to 134.0.1 allowed", False), ("Bad thing in Google Chrome on Mac, Linux and ChromeOS prior to 134.0.1 allowed", False),
    ("Bad thing in Google Chrome on Windows prior to 134.0.1 allowed", True), ("Bad thing in Google Chrome on Android and Windows prior to 134.0.1 allowed", True), ("Bad thing in Google Chrome prior to 134.0.1 allowed", True),
])  # fmt: skip
def test_chrome_on_another_system(words: str, here: bool) -> None:
    reader = programs.Reader()
    reader.take(Record("2099-0001", "chrome", "2099-01", [entry(affected("134.0.1", lessThan="134.0.1"), product="Chrome")], words))
    assert ("2099-0001" in reader.said["google-chrome"]) == here


def test_the_name_for_customers_is_not_the_number_of_the_program() -> None:
    table = (programs.Program("example", "Example", scheme="early2", products=("example",), years=2008),)
    line = read(Record("2099-0001", "maker", "2099-01", [entry(affected("2023.0.0 (15.0.0)", lessThan="2023.0.6 (15.0.6)"), affected("2022.1.0", lessThan="2022.1.9"))]), table=table)
    assert [judge(line, v) for v in ("15.0.5", "15.0.6", "14.1.8", "14.1.9")] == ["affected", "not affected", "affected", "not affected"]


def test_the_lines_of_acrobat_are_never_mixed() -> None:
    reader = programs.Reader()
    product = [entry(affected("unspecified", lessThanOrEqual="2020.001.30020"), product="Acrobat Reader")]
    reader.take(Record("2099-0001", "adobe", "2099-01", product, "Acrobat Reader DC versions versions 2021.001.20150 (and earlier), 2020.001.30020 (and earlier) and 2017.011.30194 (and earlier) are affected by a flaw, 2099.001.20001."))
    reader.take(Record("2099-0002", "adobe", "2099-01", product, "Adobe Acrobat Reader versions 22.003.20282 (and earlier), 22.003.20281 (and earlier) and 20.005.30418 (and earlier) are affected"))
    lines = {p.id: reader.line(p) for p in reader.programs if p.id.startswith("acrobat")}
    assert [judge(lines["acrobat"], v) for v in ("19.0.1", "21.001.20150", "21.001.20155")] == ["affected", "affected", "not affected"]  # type: ignore[arg-type]
    assert [judge(lines["acrobat-2020"], v) for v in ("20.001.30020", "20.001.30025")] == ["affected", "not affected"]  # type: ignore[arg-type]
    assert judge(lines["acrobat"], "22.003.20282", "2099-0002") == "affected" and lines["acrobat-2024"] is None and "2099-0002" not in str(lines["acrobat-2017"])  # type: ignore[arg-type]
    assert not re.search("Android", str(reader.notes.as_list()))


# --- the table and its traps -----------------------------------------------------------------


@pytest.fixture(scope="module")
def table() -> dict[str, dict[str, Any]]:
    """The rows that the typed statements alone make."""
    reader = programs.Reader()
    reader.typed()
    return {p.id: line for p in reader.programs if (line := reader.line(p))}


@pytest.mark.parametrize("program, cve, answers", [
    # The record names 12.1.2 alone and calls everything else good.
    ("veeam-backup-replication", "2024-40711", {"12.1.1.56": "affected", "12.1.2.172": "affected", "12.2.0.334": "not affected", "11.0.1.1261": "affected"}),
    # A patch leaves the build as it was, so exactly this build is open too.
    ("veeam-backup-replication", "2023-27532", {"12.0.0.1420": "affected", "11.0.1.1261": "affected", "11.0.1.1262": "unknown", "12.1.0.2131": "not affected"}),
    ("screenconnect", "2025-3935", {"25.2.3.9209": "affected", "25.2.4.9229": "not affected"}),
    ("backup-exec-agent", "2021-27877", {"21.0.1200.1204": "affected", "21.0.1200.1500": "unknown", "21.0.1200.1930": "not affected", "22.0.1193.1097": "not affected"}),
    ("moveit-transfer", "2023-34362", {"15.0.0.49": "affected", "15.0.1": "not affected", "14.0.3": "affected", "14.0.4": "not affected", "12.1.10": "affected", "15.1": "not affected"}),
    ("telerik-ui", "2019-18935", {"2019.3.1023.45": "affected", "2020.1.114.45": "not affected"}),
    ("telerik-ui", "2017-11357", {"2017.2.621.45": "affected", "2017.2.711.45": "not affected"}),
    ("apex-one", "2025-54948", {"14.0.0.14039": "affected", "14.0.0.14060": "unknown", "14.0.0.14081": "not affected"}),
    ("winrar", "2023-38831", {"6.22.0": "affected", "6.23.0": "not affected"}), ("winrar", "2025-8088", {"7.12.0": "affected", "7.13.0": "not affected"}),
    ("7-zip", "2025-0411", {"24.08.00.0": "affected", "24.09": "not affected"}),
    ("smartermail", "2025-52691", {"100.0.9406.16812": "affected", "100.0.9410": "unknown", "100.0.9413": "not affected", "17.0": "affected"}),
    ("ws-ftp-server", "2023-40044", {"8.7.3": "affected", "8.7.4": "not affected", "8.8.1": "affected", "8.8.2": "not affected", "7.8": "affected"}),
    ("citrix-storefront", "2019-13608", {"3.0.7000": "affected", "3.0.8000": "not affected", "3.12.3000": "affected", "3.12.4000": "not affected", "1811.0": "affected", "1903.0": "not affected"}),
    ("citrix-session-recording", "2024-8069", {"19.12.9000.3": "affected", "19.12.9100.6": "not affected", "23.11.1.1": "affected", "24.2.1200.16": "not affected", "24.5.100.1": "affected", "24.5.200.8": "not affected"}),
    ("citrix-workspace-app", "2019-11634", {"19.3.0.5": "affected", "19.4.0.11006": "not affected", "14.9.6000": "unknown"}),
    ("intel-iqvw64", "2015-2291", {"1.3.0.7": "affected", "1.3.1.0": "not affected"}), ("dell-dbutil", "2021-21551", {"2.3": "affected"}),
])  # fmt: skip
def test_the_traps_of_the_typed_statements(table: dict[str, dict[str, Any]], program: str, cve: str, answers: dict[str, str]) -> None:
    line = table[program]
    assert {v: judge(line, v, cve) for v in answers} == answers


def test_a_repair_that_leaves_the_number(table: dict[str, dict[str, Any]]) -> None:
    patches = {(u["patch"], u.get("from"), u.get("below")) for u in table["veeam-backup-replication"]["unless"]}
    assert ("12 P20230223", "12.0.0.1420", "12.0.0.1421") in patches
    assert {u["patch"] for u in table["telerik-ui"]["unless"]} == {"patch of June 2017", "patch of August 2017"}
    assert not any("2019-18935" in u["ids"] for u in table["telerik-ui"]["unless"]), "no patch of an old version repairs it"
    # The list of programs has 12.3.2.3617 also when the patch 12.3.2.4165 is in place.
    hidden = programs.Program("example", "Example", products=("example",), patches_hide="In the console")
    line = read(Record("2099-0001", "maker", "2099-01", [entry(affected("12", lessThan="12.3.2.4165"))]), table=(hidden,))
    assert line["unless"] == [{"patch": "Example 12.3.2.4165", "where": "In the console", "from": "12.3.2", "below": "12.3.2.4165", "ids": ["2099-0001"]}]


def test_the_table_and_the_reader_have_the_same_names() -> None:
    go = GO.read_text(encoding="utf-8")
    known = set(re.findall(r'[nN]ame: "([a-z0-9.-]+)"', go)) | set(re.findall(r'r\.file\("[a-z0-9_.]+", "([a-z0-9-]+)"', go))
    assert {p.id for p in programs.load()} <= known


@pytest.mark.parametrize("change, why", [
    ('ranges: [["0", "6.23"]]', "no address"), ('ranges: [["7", "6.23"]], source: "https://x"', "no two versions"), ('ranges: [["0", "six"]], source: "https://x"', "no two versions"),
    ('ranges: [["0", "7"]], repaired: [["6.23"]], source: "https://x"', "called affected and repaired"), ('repaired: [["6.23"]], source: "https://x"', "says of no version"), ('range: [], source: "https://x"', "not known"),
])  # fmt: skip
def test_a_mistake_in_the_table_stops(tmp_path: Path, change: str, why: str) -> None:
    path = tmp_path / "x.yaml"
    path.write_text(f"- id: winrar\n  name: WinRAR\n  flaws:\n    2023-38831: {{{change}}}\n", encoding="utf-8")
    with pytest.raises(PipelineError, match=why):
        programs.load(path)


def test_the_file(tmp_path: Path) -> None:
    reader = programs.Reader()
    reader.take(Record("2099-0001", "chrome", "2099-01", [entry(affected("134.0.1", lessThan="134.0.1"), product="Chrome")], "X in Google Chrome prior to 134.0.1 allowed"))
    summary = programs.write(tmp_path, reader, "2026-12-26T00:00:00Z")
    head, *lines = map(json.loads, gzip.open(tmp_path / "rows" / "windows-programs-all.jsonl.gz"))
    names = [line["package"] for line in lines]
    assert head["distro"] == "windows-programs" and head["ecosystem"] == "program" and "name" not in head and names == sorted(names) and "google-chrome" in names
    typed = next(len(program.flaws) for program in reader.programs if program.id == "google-chrome")
    assert summary["programs"]["google-chrome"]["flaws"] == 1 + typed
    for line in lines:
        for item in line.get("ranges", []):
            assert "fixed" not in item or schemes.compare(line.get("scheme", "dotted"), item["introduced"], item["fixed"]) == -1


# --- the machines of --prove ------------------------------------------------------------------


def test_a_machine_that_lacks_the_repair() -> None:
    many = b'{"scheme":"dotted"}\n{"package":"a","ranges":[{"introduced":"0","fixed":"12.2.0.334","ids":["2099-0001"]},{"introduced":"13.0","fixed":"13.0.1","ids":["2099-0001"]}]}\n'
    assert [(m.name, m.version) for m in proof_programs.machines(many, "2099-0001", "a")] == [("a", "12.2.0.333"), ("a", "13.0.0")]
    assert list(proof_programs.machines(many, "2099-0001", "b")) == []
    branches = b'{"scheme":"numbers","name":"X","distro":"exchange-15.2"}\n{"package":"15.2.1748","line":"15.2.1748","fixed":{"15.2.1748.24":["2099-0002"],"15.2.1748.37":["2099-0001"]}}\n{"package":"15.2.1118","line":"15.2.1118","unfixed":["2099-0001"]}\n'
    assert [(m.name, m.version) for m in proof_programs.machines(branches, "2099-0001")] == [("exchange-15.2", "15.2.1748.24"), ("exchange-15.2", "15.2.1118.0")]
    kb = b'{"scheme":"kb","name":".NET Framework","distro":"dotnet-framework"}\n{"package":"windows-server-2022 windows-x64 3.5+4.8","updates":["5000001","5000002"],"fixed":{"5000002":["2099-0001"]}}\n'
    (found,) = proof_programs.machines(kb, "2099-0001")
    more, machine = proof_programs.answers(found)
    assert more == {"rights.net_framework": 528449, "programs.net_framework_35": 1} and machine == {"where": "windows-server 2022", "package": "windows-x64", "kb": "5000001"}


# --- releases without repairs ------------------------------------------------------------------


def test_which_release_a_record_names() -> None:
    words = "The kernel in Windows 7 SP1, Windows 8.1, Windows Server 2012 Gold and R2, Windows RT 8.1, Windows 10 Gold, 1511, and 1607, and Windows Server 2016 allows"
    assert ended.releases(words) == {("windows-client", r) for r in ("7", "8.1", "10-1507", "10-1511", "10-1607")} | {("windows-server", "2012"), ("windows-server", "2012-r2")}
    assert ended.releases("Windows Server 2008 R2 Systems Service Pack 1 ; Windows 10 Version 1909 for x64-based Systems ; Windows Server, version 20H2") == {("windows-server", "2008-r2"), ("windows-client", "10-1909"), ("windows-server", "20h2")}
    record = Record("2099-0001", "microsoft", "2099-01", [entry(affected("2010 Service Pack 2 (32-bit editions)"), product="Microsoft Office")], "")
    other = Record("2099-0002", "adobe", "2099-01", [], "Adobe Flash Player 21.0.0.242 and earlier. Adobe Reader and Acrobat 9.x before 9.3.4")
    assert ended.attacked(["2099-0001", "2099-0002"], [record, other]) == {"office-2010": ["2099-0001"], "flash-player": ["2099-0002"], "acrobat-9": ["2099-0002"]}
