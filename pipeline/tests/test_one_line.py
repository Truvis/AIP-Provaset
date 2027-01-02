"""A program with one line of versions, against the real lists of its maker.

testdata/one_line.json has every version that the makers of five programs gave out, with its day, the records of the CVE List
about these programs, and what the NVD says about the same flaws. It was read on 2027-01-01.

The rule (provaforge/cvelist/programs.py): every version after one that somebody calls repaired has the repair, where no
version came out after a higher one. A version far above the last affected one proves nothing.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import pytest

from provaforge.cvelist import devices, programs
from provaforge.cvelist.record import Record, from_document
from provaforge.cvelist.schemes import compare, parse

DATA = json.loads((Path(__file__).parent / "testdata" / "one_line.json").read_text(encoding="utf-8"))
TABLE = {program.id: program for program in programs.load()}
# The NVD lists WinRAR 7.00 for CVE-2024-30370. The record names 7.00 beta 4, and the notes of 7.00 name the repair.
NVD_IS_WRONG = {("winrar", "2024-30370", "7.00")}


@lru_cache(maxsize=1)
def lines() -> dict[str, dict]:
    reader = programs.Reader()
    for flaw in DATA["flaws"]:
        reader.take(from_document(flaw["record"]))
    reader.typed()
    return {program.id: line for program in reader.programs if (line := reader.line(program))}


def answers(program: str, version: str) -> dict[str, str]:
    return devices.judge(lines()[program], TABLE[program].scheme, version)


def test_every_program_with_one_line_was_looked_through():
    assert set(DATA["versions"]) == {program.id for program in TABLE.values() if program.one_line}


@pytest.mark.parametrize("program", DATA["versions"])
def test_no_version_came_out_after_a_higher_one(program):
    """This is what "one line" means, and what the rule rests on. One repair that went back into an older line would break it."""
    known = DATA["versions"][program]
    assert known["source"] == TABLE[program].one_line and len(known["list"]) >= 5
    scheme = TABLE[program].scheme
    for (version, day), (later, later_day) in zip(known["list"], known["list"][1:]):
        assert day <= later_day and compare(scheme, version, later) in (-1, 0), (version, later)


@pytest.mark.parametrize("program", DATA["versions"])
def test_no_version_that_the_nvd_calls_affected_is_called_fine(program):
    """The NVD is read by others than we are. Every pair of a real version and a flaw that it calls affected is looked at."""
    scheme, pairs = TABLE[program].scheme, 0
    for version, _ in DATA["versions"][program]["list"]:
        said = answers(program, version)
        for flaw in (f for f in DATA["flaws"] if f["program"] == program):
            cve = flaw["record"]["cveMetadata"]["cveId"].removeprefix("CVE-")
            for first, last, included in flaw["nvd"]:
                if cve not in said or parse(scheme, last) is None or first and compare(scheme, first, version) == 1:
                    continue
                if compare(scheme, version, last) in ((-1, 0) if included else (-1,)):
                    pairs += 1
                    assert said[cve] != devices.GOOD or (program, cve, version) in NVD_IS_WRONG, (cve, version, last)
    assert pairs > 50


def test_the_newest_version_of_today():
    """What is still not known about it. The reasons stand in data/windows_programs.yaml."""
    newest = {program: known["list"][-1][0] for program, known in DATA["versions"].items()}
    left = {program: sorted(cve for cve, said in answers(program, version).items() if said != devices.GOOD) for program, version in newest.items()}
    assert left["7-zip"] == ["2018-10172", "2022-29072", "2022-47111", "2022-47112"]
    assert left["winrar"] == ["2019-25677"] and left["notepad-plus-plus"] == ["2023-6401"]
    assert set(left["wing-ftp-server"]) == {"2020-37032", "2023-37875", "2023-37878", "2023-37879", "2023-37881", "2025-47811"}


def test_a_version_above_the_last_affected_one_is_no_repair():
    """Wing FTP Server 6.0.8 to 6.1.8 came after the only version that the record names, and the repair came in 6.1.9."""
    said = {version: answers("wing-ftp-server", version)["2019-25267"] for version, _ in DATA["versions"]["wing-ftp-server"]["list"]}
    assert said["6.0.7"] == said["6.0.8"] == said["6.1.8"] == devices.AFFECTED and said["6.1.9"] == said["8.2.9"] == devices.GOOD
    assert answers("7-zip", "26.07")["2018-10172"] == devices.UNKNOWN  # its code still does what the record says about 18.01


def record(words: str = "", remedy: str = "", **entry) -> Record:
    return Record("2099-0001", "example", "2099-01", [{"product": "thing", "versions": [], **entry}], words, remedy)


def program(**more) -> programs.Program:
    return programs.Program("thing", "Thing", products=("thing",), spoken=("Thing",), **more)


def said(one: programs.Program, what: Record) -> programs.Said:
    reader = programs.Reader((one,))
    reader.take(what)
    return reader.said["thing"]["2099-0001"]


ONE, MANY = program(one_line="https://example.com/list"), program()
TRIED = [{"version": "8.1.2", "status": "affected"}]
UP_TO = [{"version": "0", "lessThanOrEqual": "8.1.2", "status": "affected"}]


@pytest.mark.parametrize("versions, words, remedy, first", [
    (TRIED, "", "Users should upgrade to Thing version 8.1.3 as soon as is practical.", "8.1.3"),
    (UP_TO, "Thing before 8.1.4 lets others in.", "", "8.1.4"),
    (UP_TO, "Thing has a flaw. This is fixed in 8.2.", "Update to the latest version 8.3.", "8.2"),  # the first one that is named
    ([*TRIED, {"version": "8.1.5", "status": "unaffected"}], "", "", "8.1.5"),
    (TRIED, "", "Upgrade to Thing 8.1.2 Hotfix 1.", ""),  # the machine shows 8.1.2 before and after
    (TRIED, "", "Upgrade to Thing 9.0 beta 2.", ""),
    (TRIED, "", "Apply the newest version.", ""),
    (UP_TO, "Thing uses zlib before 1.2.11.", "", ""),  # lower than what is affected: another program
    ([*UP_TO, {"version": "9.0", "lessThanOrEqual": "9.0.4", "status": "affected"}], "", "Upgrade to 8.1.3 or 9.0.5.", ""),  # the first number speaks about the lower range
    ([{"version": "0", "lessThan": "*", "status": "affected"}], "", "Upgrade to 8.1.3.", ""),
])  # fmt: skip
def test_who_names_a_repair(versions, words, remedy, first):
    one = said(ONE, record(words, remedy, versions=versions))
    assert {(start, end) for start, end in one.repaired if not end} == ({(first, "")} if first else set())


def test_with_several_lines_a_repair_speaks_for_itself_alone():
    """Zabbix 5.0.19 is repaired and 5.4.8 is not. The record of CVE-2022-23133 has the same form as those of the others."""
    versions = [{"version": "5.0.18", "status": "affected"}, {"version": "5.0.19", "status": "unaffected"}]
    what = record("", "Upgrade to 5.0.19.", versions=versions)
    assert said(MANY, what).repaired == {("5.0.19", "5.0.20")}
    for entry in programs.load():
        assert not entry.one_line or entry.id in DATA["versions"], entry.id
