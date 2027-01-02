"""The lists of makers as rows: what a list says, and what that means for one version."""

from __future__ import annotations

import gzip
import json
from typing import Any

import pytest

from provaforge.bundles.model import Notes
from provaforge.cvelist.devices import judge
from provaforge.lists import rows


def answers(name: str, flaw: dict[str, Any], *versions: str, program: str = "x") -> str:
    """One letter for each version: affected, unknown or good."""
    found = rows.programs(name, {program: {"id": program, "name": "X", "scheme": "", "flaws": [{"id": "CVE-2099-0001", "cve": ["2099-0001"], **flaw}]}}, Notes())
    (_, (title, scheme, flaws)), = found.items()
    line = rows.line(program, title, flaws, scheme, rows.TRAIN[name][0])
    return "".join({"affected": "a", "unknown": "u", "not affected": "g"}[judge(line, scheme, v)["2099-0001"]] for v in versions)


def test_atlassian_names_every_version() -> None:
    flaw = {"versions": ["8.4.0", "8.4.2", "8.5.0", "8.5.1"], "fixed": ["8.4.3", "8.5.2", "8.6.0"]}
    # 8.4.1 lies between a version with the flaw and the first repaired one of its line.
    assert answers("maker-atlassian", flaw, "7.19.1", "8.3.9", "8.4.1", "8.4.2", "8.4.3", "8.4.9", "8.5.1", "8.5.2", "8.6.0", "9.2.1") == "uuaaggaggg"


def test_atlassian_names_the_first_or_the_last_version_of_a_line() -> None:
    first = {"versions": ["2.7.0", "7.19.0", "8.4.0", "8.5.0", "8.7.1"], "fixed": ["7.19.18", "8.5.5", "8.7.2", "8.8.0"]}  # as for CVE-2024-21678
    assert answers("maker-atlassian", first, "7.18.0", "7.19.17", "7.19.18", "8.4.0", "8.4.5", "8.5.3", "8.5.5", "8.6.0", "8.7.1", "8.7.2") == "uagauaguag"
    # Of CVE-2026-21589 the interface names only the last one, and what lies below it stays unknown.
    assert answers("maker-atlassian", {"versions": ["9.2.17"], "fixed": ["9.2.19"]}, "9.2.16", "9.2.17", "9.2.18", "9.2.19") == "uaag"


def test_a_repair_of_an_old_line_says_nothing_about_newer_ones() -> None:
    """9.2 is cared for longer than the others. Its repair is the highest number, and 9.5 has the flaw."""
    flaw = {"versions": ["9.2.7", "9.4.0", "9.5.0"], "fixed": ["9.2.8"]}
    assert answers("maker-atlassian", flaw, "9.2.7", "9.2.8", "9.3.0", "9.4.0", "9.5.0", "9.5.1", "9.6.0") == "aguaauu"


def test_tomcat_names_ranges_and_the_release_with_the_repair() -> None:
    flaw = {"ranges": [{"introduced": "9.0.0.M1", "last_affected": "9.0.97"}, {"introduced": "11.0.0-M1", "last_affected": "11.0.2"}], "fixed": ["9.0.99", "11.0.3"]}
    # 9.0.98 was never released: nobody says what it holds. 8.5 and 10.1 are older than the newest affected line, and silent.
    assert answers("maker-tomcat", flaw, "8.5.100", "9.0.0.M1", "9.0.0", "9.0.97", "9.0.98", "9.0.99", "10.1.30", "11.0.2", "11.0.3", "12.0.0") == "uaaauguagg"


def test_a_flaw_of_another_system_is_left_out() -> None:
    notes = Notes()
    flaws = [{"id": f"CVE-{cve}", "cve": [cve], "ranges": [{"introduced": "7.0.0", "last_affected": "7.0.79"}]} for cve in ("2017-12615", "2017-12617")]
    found = rows.programs("maker-tomcat", {"tomcat": {"id": "tomcat", "name": "Apache Tomcat", "scheme": "", "flaws": flaws}}, notes)
    assert set(found["tomcat"][2]) == {"2017-12617"} and notes.as_list()[0]["examples"] == ["tomcat: CVE-2017-12615"]


def test_mozilla_names_only_the_repair() -> None:
    assert answers("maker-mozilla", {"fixed": ["131.0.2"]}, "3.6", "131.0.1", "131.0.2", "132") == "aagg"
    # Two lines were repaired side by side, and nobody says anything about the versions between them.
    assert answers("maker-mozilla", {"fixed": ["1.0.8", "1.5.0.1"]}, "0.9", "1.0.7", "1.0.8", "1.0.9", "1.1", "1.4.9", "1.5.0.0", "1.5.0.1", "2.0") == "aagguuagg"
    assert answers("maker-mozilla", {"fixed": ["115.16.1", "128.3.1"]}, "102.9", "115.16.0", "115.16.1", "120.0", "128.3.0", "128.3.1", "140.1", program="firefox-esr") == "uaguagg"


def test_zimbra_has_patches() -> None:
    assert answers("maker-zimbra", {"fixed": ["8.8.15-P46", "9.0.0-P41", "10.0.9"]}, "8.7.11", "8.8.15", "8.8.15-P45", "8.8.15-P46", "9.0.0-P40", "9.0.0-P41", "10.0.8", "10.0.9", "10.1.0") == "uaagagagg"


def test_curl_looks_at_every_version() -> None:
    assert answers("maker-curl", {"ranges": [{"introduced": "7.69.0", "fixed": "8.4.0"}], "complete": True}, "7.68.0", "7.69.0", "8.3.0", "8.4.0", "8.15.0") == "gaagg"


def test_postgresql_names_the_supported_lines() -> None:
    flaw = {"ranges": [{"introduced": "16", "fixed": "16.5"}, {"introduced": "17", "fixed": "17.1"}]}
    assert answers("maker-postgresql", flaw, "15.9", "16.4", "16.5", "16.9", "17.0", "17.1", "18.0") == "uaggagg"


def test_the_releases_of_macos_are_one_system() -> None:
    lines = {f"macos-{n}": {"id": f"macos-{n}", "name": f"macOS {n}", "scheme": "dotted", "flaws": [{"id": "x", "cve": ["2099-0001"], "fixed": [v]}]} for n, v in ((14, "14.7.5"), (15, "15.4"))}
    (program, (title, scheme, flaws)), = rows.programs("maker-apple", lines, Notes()).items()
    line = rows.line(program, title, flaws, scheme, scheme)
    assert (line["package"], line["name"], "scheme" in line) == ("macos", "macOS", False)
    assert [judge(line, scheme, v)["2099-0001"] for v in ("13.7", "14.7.4", "14.7.5", "15.3", "15.4", "26.0")] == ["unknown", "affected", "not affected", "affected", "not affected", "not affected"]


def test_what_has_no_number_or_no_version_is_told() -> None:
    notes = Notes()
    lines = {"jenkins": {"id": "jenkins", "name": "Jenkins", "scheme": "jenkins", "flaws": [{"id": "core-2_107", "ranges": [{"introduced": "0", "last_affected": "2.106"}]}]}}
    assert rows.programs("maker-tomcat", lines, notes) == {} and notes.counts == {rows.NO_NUMBER: 1}
    assert answers("maker-tomcat", {"fixed": ["9.x"]}, "9.0.1") == "u"


def test_the_files(tmp_path) -> None:
    from provaforge import register
    from provaforge.lists import build

    lists = tmp_path / "lists"
    spec, times = build.LISTS["maker-curl"], {"curl": "2026-12-09T07:45:06Z"}
    head = build.header("maker-curl", spec, register.load(), times)
    flaw = {"id": "CVE-2023-38545", "cve": ["2023-38545"], "ranges": [{"introduced": "7.69.0", "fixed": "8.4.0"}], "complete": True}
    entry = build.write(lists, "maker-curl", head, {"curl": {"id": "curl", "name": "curl, the program", "scheme": "dotted", "flaws": [flaw]}})
    (lists / "manifest.json").write_text(json.dumps({"format": build.MANIFEST_FORMAT, "lists": [entry]}))
    summary = rows.write(lists, tmp_path / "out")
    first, line = map(json.loads, gzip.decompress((tmp_path / "out/rows/maker-curl-all.jsonl.gz").read_bytes()).splitlines())
    assert summary["lists"] == {"maker-curl": {"programs": 1, "flaws": 1}}
    assert (first["ecosystem"], first["scheme"], first["feed"], first["feed_time"]) == ("program", "dotted", "maker-curl", "2026-12-09T07:45:06Z")
    assert line == {"package": "curl", "name": "curl, the program", "ranges": [{"introduced": "7.69.0", "fixed": "8.4.0", "ids": ["2023-38545"]}]}
    with pytest.raises(Exception, match="content directory"):
        rows.write(lists, tmp_path / "content")


def test_the_records_of_the_same_makers(tmp_path) -> None:
    """Apache's page of Tomcat 8.5 ends with its last release, and the record of CVE-2025-24813 names 8.5.0 through 8.5.100."""

    def record(number: int, cna: str, product: str, versions: list[dict[str, Any]]) -> str:
        meta = {"cveId": f"CVE-2099-000{number}", "state": "PUBLISHED", "assignerShortName": cna, "datePublished": "2099-01-01T00:00:00Z"}
        return json.dumps({"cveMetadata": meta, "containers": {"cna": {"affected": [{"product": product, "defaultStatus": "unaffected", "versions": versions}]}}})

    def span(start: str, last: str, status: str = "affected") -> dict[str, Any]:
        return {"version": start, "lessThanOrEqual": last, "status": status}

    path = tmp_path / "records.jsonl.gz"
    lines = [
        record(1, "apache", "Apache Tomcat", [span("9.0.0.M1", "9.0.98"), span("8.5.0", "8.5.100"), span("7.0.0", "7.0.109", "unknown")]),
        record(2, "apache", "Apache Tomcat", [span("9.0.0.M1", "9.0.120"), span("8.5.60", "8.5.100")]),
        record(3, "atlassian", "Confluence Data Center", [{"version": "< 8.0.0", "status": "unaffected"}, {"version": ">= 8.0.0", "status": "affected"}]),
        record(4, "other", "Apache Tomcat", [span("8.5.0", "8.5.100")]),
    ]
    path.write_bytes(gzip.compress("\n".join(lines).encode()))
    more = rows.beside(path)
    assert set(more["maker-tomcat"]["tomcat"]) == {"2099-0001", "2099-0002"} and set(more["maker-atlassian"]) == {"confluence-data-center"}

    known = rows.Said(ranges=[("9.0.0", "9.0.98", True)], fixed={"9.0.99"})
    for item in more["maker-tomcat"]["tomcat"]["2099-0001"]:
        known.add(item, "early2")
    line = rows.line("tomcat", "Tomcat", {"2099-0001": known}, "early2", "early2")
    assert "".join(judge(line, "early2", v)["2099-0001"][0] for v in ("8.5.57", "8.5.100", "7.0.109", "9.0.98", "9.0.99")) == "aauan"
    # The page does not have the second flaw yet, and the record does: 9.0 must not be good because of a line about 8.5.
    late = rows.Said(unread=True)
    for item in more["maker-tomcat"]["tomcat"]["2099-0002"]:
        late.add(item, "early2")
    line = rows.line("tomcat", "Tomcat", {"2099-0002": late}, "early2", "early2")
    assert "".join(judge(line, "early2", v)["2099-0002"][0] for v in ("8.5.60", "8.5.59", "9.0.119", "10.1.1")) == "auuu"

    older = rows.Said(versions={"8.0.0", "8.5.3"}, fixed={"8.5.4"}, older=more["maker-atlassian"]["confluence-data-center"]["2099-0003"][0]["older"])
    line = rows.line("c", "C", {"2099-0003": older}, "early2", "early2")
    assert "".join(judge(line, "early2", v)["2099-0003"][0] for v in ("7.19.16", "8.0.0", "8.5.4")) == "nan"
    older.fixed.add("7.19.16")  # a repair below it contradicts the record
    assert judge(rows.line("c", "C", {"2099-0003": older}, "early2", "early2"), "early2", "7.13.0")["2099-0003"] == "unknown"
