"""Programs that no distribution packages: what the records and the typed lines say, and what that means for one version."""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from provaforge.bundles import makers
from provaforge.cvelist.devices import judge
from provaforge.cvelist.record import Record
from provaforge.programs import __main__ as command
from provaforge.programs import machine, reader, write
from provaforge.util import PipelineError

ROOT = Path(__file__).resolve().parents[2]
LETTER = {"affected": "a", "unknown": "u", "not affected": "g"}


def table(tmp_path: Path, scheme: str = "early2", **more: Any) -> list[reader.Program]:
    path = tmp_path / "table.yaml"
    entry = {"id": "x", "name": "Example", "scheme": scheme, "records": [{"cna": "maker", "product": "example(?: pro)?"}], **more}
    path.write_text(yaml.safe_dump({"programs": [entry]}))
    return reader.load(path)


def answers(programs: list[reader.Program], versions: list[Any] | None, *asked: str, default: str = "unaffected", product: str = "Example") -> str:
    """One letter for each version: affected, unknown or good."""
    found = reader.Reader(programs)
    if versions is not None:
        found.take(Record("2099-0001", "maker", "2099-01", [{"product": product, "defaultStatus": default, "versions": versions}]))
    line = reader.line(programs[0], found.said["x"])
    return "".join(LETTER[judge(line, programs[0].scheme, v)["2099-0001"]] for v in asked)


def one(version: str, **more: str) -> dict[str, str]:
    return {"version": version, "status": "affected", **more}


@pytest.mark.parametrize(
    "versions, asked, want",
    [
        # JetBrains names the repair of each branch in one field. The branch between them is open.
        ([one("0", lessThan="2026.3, 2026.2.3, 2026.1.7")], ["2025.11", "2026.1.6", "2026.1.7", "2026.2.0", "2026.2.3", "2026.3", "2027.1"], "aagaggg"),
        ([one("0", lessThan="2026.1.3\n2025.11.7")], ["2025.11.6", "2025.11.7", "2026.1.2", "2026.1.3"], "agag"),
        # PaperCut writes an entry for each branch, and every one begins at 0.
        ([one("0", lessThan="23.0.7", changes=[{"at": "23.0.7", "status": "unaffected"}]), one("0", lessThan="22.1.5")], ["21.0", "22.1.4", "22.1.5", "23.0.6", "23.0.7"], "aagag"),
        # Atlassian: an entry with the beginning, and the next one with the end.
        ([one("unspecified", lessThan="7.4.17"), one("7.13.0", lessThan="unspecified"), one("unspecified", lessThan="7.13.7")], ["7.4.16", "7.4.17", "7.12.1", "7.13.6", "7.13.7", "7.14.0"], "aguagg"),
        ([one(">=10.5, <13.6.7"), one(">=13.7 <13.7.7")], ["10.4.9", "13.6.6", "13.6.7", "13.7.0", "13.7.7", "14.0"], "uagagg"),
        ([one("before 5.6.15 and 6.6.1")], ["5.6.14", "5.6.15", "6.6.0", "6.6.1", "7.0"], "agagg"),
        ([one("7.x before 7.0.73"), one("8.5.x before 8.5.7")], ["6.0.1", "7.0.72", "7.0.73", "8.5.6", "8.5.7"], "uagag"),
        ([one("4.0.0-4.2.7")], ["4.0.0", "4.2.7", "4.2.8", "3.9"], "aagu"),
        ([one("6.5.0 and 6.5.1")], ["6.5.1", "6.5.2", "6.4.0"], "auu"),
        ([one("= 1.121.0")], ["1.121.0", "1.121.1"], "au"),
        # A range that ends where it begins is one version, and nothing follows for those below it.
        ([one("9.1.18", lessThan="9.1.18")], ["9.1.17", "9.1.18", "9.1.19"], "uau"),
    ],
)
def test_the_forms_of_the_records(tmp_path: Path, versions: list[Any], asked: list[str], want: str) -> None:
    assert answers(table(tmp_path), versions, *asked) == want


def test_a_repaired_version_speaks_for_its_own_branch(tmp_path: Path) -> None:
    """CVE-2023-22518: from 1.0.0 on affected, and five versions "and later" that are not."""
    versions = [one(">= 1.0.0"), *({"version": f">= {v}", "status": "unaffected"} for v in ("7.19.16", "8.3.4", "8.5.3", "8.6.1"))]
    assert answers(table(tmp_path), versions, "7.19.15", "7.19.16", "8.0.0", "8.3.3", "8.3.4", "8.4.4", "8.5.2", "8.5.3", "8.6.0", "8.6.1", "9.0") == "agaagaagagg"


def test_the_last_affected_version(tmp_path: Path) -> None:
    versions = [one("5.0.0", lessThanOrEqual="5.0.19")]
    # Behind it nobody says anything, unless the maker calls every version that he does not name good.
    assert answers(table(tmp_path), versions, "4.4", "5.0.19", "5.0.20", default="unknown") == "uau"
    assert answers(table(tmp_path), versions, "4.4", "5.0.19", "5.0.20") == "uag"


def test_what_cannot_be_read_is_open(tmp_path: Path) -> None:
    for version in ("SDK build 7", "next week", ""):
        assert answers(table(tmp_path), [one(version)], "1.0", "99.0") == "uu"
    assert answers(table(tmp_path), [one("0", lessThan="1.0"), one("odd")], "0.9", "1.1", "2.0") == "agu"[:2] + "g"
    assert answers(table(tmp_path), [one("0", lessThan="1.0")], "0.9", "1.0", "3.0", default="affected") == "agg"
    found = reader.Reader(table(tmp_path))
    found.take(Record("2099-0001", "somebody", "", [{"product": "Example", "versions": [one("0", lessThan="1.0")]}]))
    found.take(Record("2099-0002", "maker", "", [{"product": "Example Client", "versions": [one("0", lessThan="1.0")]}]))
    assert found.said["x"] == {}  # another writer, and another product


def test_a_typed_line_goes_before_the_record(tmp_path: Path) -> None:
    flaws = {"2099-0001": {"affected": [["0", "5.5.8"]], "unless": [{"patch": "P1", "where": "in the log", "from": "5.4.10", "below": "5.4.11"}], "from": ["the record"]}}
    programs = table(tmp_path, flaws=flaws)
    assert answers(programs, [one("0", lessThan="1.0")], "0.9", "5.5.7", "5.5.8", "6.0") == "aagg"
    line = reader.line(programs[0], programs[0].typed)
    assert line["unless"] == [{"patch": "P1", "where": "in the log", "from": "5.4.10", "below": "5.4.11", "ids": ["2099-0001"]}]
    assert judge(line, "early2", "5.4.10", ["P1"])["2099-0001"] == "not affected" and judge(line, "early2", "5.4.9", ["P1"])["2099-0001"] == "affected"
    for wrong in ({"affected": [["2.0", "1.0"]], "from": ["the record"]}, {"affected": [["0", "1.0"]]}, {"affected": [["0", "x"]], "from": ["the record"]}, {"afected": [], "from": ["the record"]}):
        with pytest.raises(PipelineError):
            table(tmp_path, flaws={"2099-0001": wrong})


def test_two_lines_of_jenkins(tmp_path: Path) -> None:
    programs = table(tmp_path, "jenkins", flaws={"2099-0001": {"affected": [["1.0", "2.57"], ["1.0.0", "2.46.2"]], "from": ["the record"]}})
    assert answers(programs, None, "2.46.1", "2.46.2", "2.50", "2.57", "2.440", "2.440.1") == "agaggg"


def test_the_repairs_of_both_lines_of_jenkins_are_kept() -> None:
    """Neither line stands in front of the other, so no order of a set may decide which one is the newest."""
    program = next(p for p in reader.load() if p.id == "jenkins")
    for repairs in ([("1.0", "2.154"), ("1.0.0", "2.138.4")], [("1.0.0", "2.138.4"), ("1.0", "2.154")]):
        said = reader.Said()
        for span in repairs:
            said.ranges.add(span)
        assert set(reader.statements(program, said).good) == {("2.154", ""), ("2.138.4", "")}
    line = reader.line(program, {"2099-0001": said})
    assert [LETTER[judge(line, "jenkins", v)["2099-0001"]] for v in ("2.153", "2.154", "2.138.3", "2.138.4", "2.150.1")] == list("agagg")


def test_drupal_seven_has_two_numbers(tmp_path: Path) -> None:
    programs = table(tmp_path, "drupal", flaws={"2099-0001": {"affected": [["7.0", "7.58"], ["8.0", "8.3.9"], ["8.4.0", "8.4.6"]], "from": ["the record"]}})
    assert answers(programs, None, "6.38", "7.57", "7.58", "7.98", "8.3.8", "8.3.9", "8.4.5", "8.4.6", "8.5.0") == "uaggagagg"


# --- the real table ----------------------------------------------------------------------


def test_the_real_table() -> None:
    programs = {p.id: p for p in reader.load()}
    for program in programs.values():
        for cve, said in program.typed.items():
            made = reader.statements(program, said)
            assert made.ranges or made.versions, cve
    # Numbers that a wrong answer would hide.
    def ask(name: str, cve: str, *versions: str) -> str:
        line = reader.line(programs[name], programs[name].typed)
        return "".join(LETTER[judge(line, programs[name].scheme, v)[cve]] for v in versions)

    assert ask("papercut", "2023-27350", "7.5", "19.2.7", "20.1.7", "21.2.10", "21.2.11", "22.0.8", "22.0.9", "23.0") == "uagagagg"
    assert ask("java", "2016-3427", "7.0.99", "7.0.101", "8.0.77", "8.0.91", "11.0.2", "6.0.113") == "agagga"
    assert ask("simplehelp", "2024-57727", "5.3.9", "5.4.10", "5.5.7", "5.5.8") == "aaag"
    assert ask("cpanel", "2026-41940", "11.110.0.96", "11.110.0.97", "11.38.0.1") == "agu"
    assert ask("zimbra", "2022-24682", "8.8.15-P29", "8.8.15-P30", "8.8.15-P31") == "aag"
    assert ask("nagiosxi", "2021-25296", "2014R2.7", "5.7.5", "5.8.0", "2026R2.1.1") == "aauu"


def test_a_browser_on_another_system() -> None:
    """Google writes flaws of Chrome on Android and of Chrome on Linux under one product."""
    chrome = [p for p in reader.load() if p.id == "google-chrome"]
    found = reader.Reader(chrome)
    sentences = {
        "2099-0001": "Use after free in Payments in Google Chrome on Android prior to 100.0.1.2 allowed a remote attacker", "2099-0002": "Use after free in Views in Google Chrome on Linux and ChromeOS prior to 100.0.1.2 allowed",
        "2099-0003": "Type Confusion in V8 in Google Chrome prior to 100.0.1.2 allowed a remote attacker on Windows", "2099-0004": "Overflow in Google Chrome on on Mac prior to 100.0.1.2 allowed",
    }  # fmt: skip
    for cve, words in sentences.items():
        found.take(Record(cve, "chrome", "2099-01", [{"product": "Chrome", "vendor": "Google", "versions": [one("100.0.1.2", lessThan="100.0.1.2")]}], words))
    line = reader.line(chrome[0], {cve: said for cve, said in found.said["google-chrome"].items() if cve in sentences})
    assert line["ranges"] == [{"introduced": "0", "fixed": "100.0.1.2", "ids": ["2099-0002", "2099-0003"]}]


def test_the_scanner_and_the_table_have_the_same_names() -> None:
    text = (ROOT / "internal/collect/programtable.go").read_text(encoding="utf-8")
    engine = set(re.findall(r'^\t\tname: "([a-z0-9-]+)"', text, re.M)) | set(re.findall(r'^\t(?:manageEngine|joomlaExtension|wordpressPlugin|maker|wso2|jenkinsPlugin)\("([a-z0-9-]+)"', text, re.M))
    assert set(machine.names()) == engine
    assert engine - {p.id for p in reader.load()} <= {"tomcat"}  # its rows are the list of its maker


def test_the_scanner_can_read_every_library() -> None:
    """A row about a library that no reader looks for would count as found and never be reported."""
    text = (ROOT / "internal/collect/libraries.go").read_text(encoding="utf-8")
    groups = dict(re.findall(r'"([a-z0-9-]+)":\s+"([a-z0-9.-]+)"', text[text.index("var mavenGroups") : text.index("var jarNameRE")]))
    npm = re.findall(r'"([^"]+)"', text[text.index("var npmNames") : text.index("var npmVersionRE")])
    for one in reader.load(reader.LIBRARIES):
        if one.kind == "maven":
            group, _, artifact = one.id.partition(":")
            assert groups[artifact] == group
        elif one.kind == "npm":
            assert one.id in npm
        else:
            assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*" if one.kind == "pypi" else r"[a-z0-9-]+/[a-z0-9-]+", one.id)


def test_libraries() -> None:
    libraries = {p.id: p for p in reader.load(reader.LIBRARIES)}

    def ask(name: str, cve: str, *versions: str) -> str:
        line = reader.line(libraries[name], libraries[name].typed)
        return "".join(LETTER[judge(line, libraries[name].scheme, v)[cve]] for v in versions)

    assert ask("org.apache.struts:struts2-core", "2017-5638", "2.3.31", "2.3.32", "2.5.10", "2.5.10.1", "2.5.33", "6.1.2", "2.1.8") == "agagggu"
    assert ask("org.apache.struts:struts2-core", "2020-17530", "2.5.25", "2.5.26", "6.0.3") == "agg"
    assert ask("next", "2025-29927", "12.3.4", "12.3.5", "13.5.8", "14.2.25", "15.2.2", "15.2.3", "16.0.0", "11.1.3") == "agagagga"
    assert ask("next", "2025-55182", "13.5.6", "14.2.35", "15.0.4", "15.0.5", "15.2.5", "15.2.6", "15.5.6", "16.0.6", "16.0.7", "16.1.0", "15.6.0-canary.58") == "ugagagaaggu"
    assert ask("apache-airflow", "2020-13927", "1.10.10", "1.10.11", "2.9.0") == "auu"
    assert ask("litellm", "2026-33634", "1.82.6", "1.82.7", "1.82.8", "1.83.0") == "uaau"
    assert ask("craftcms/cms", "2025-32432", "3.9.14", "3.9.15", "4.14.15", "5.6.16", "5.6.17", "2.9.2") == "aggagu"


def test_libraries_that_the_first_table_had_wrong() -> None:
    """docs/REVIEW.md, the attack of December 2026: each of these was called "not affected", or affected without a flaw."""
    ask = _ask({p.id: p for p in reader.load(reader.LIBRARIES)})
    assert ask("topthink/framework", "2019-9082", "5.0.22", "5.0.23", "5.0.24", "5.1.30", "5.1.31", "6.0.0") == "aggagg"
    assert ask("org.apache.spark:spark-core", "2022-33891", "2.4.8", "3.1.2", "3.1.3", "3.2.1", "3.2.2", "3.5.0") == "aaaagg"
    assert ask("org.springframework.cloud:spring-cloud-gateway-core", "2022-22947", "2.2.6", "2.2.10") == "aa"
    assert ask("strapi", "2023-22894", "3.6.11", "3.2.0") == "ag"
    ask = _ask({p.id: p for p in reader.load()})
    assert ask("glpi", "2022-35914", "9.5.8", "9.5.9", "10.0.2", "10.0.3") == "agag"
    assert ask("dotcms", "2022-26352", "5.3.8.9", "5.3.8.10", "20.11", "21.06.6", "21.06.7", "21.12", "22.02", "22.03") == "agaagaag"
    assert ask("webmin", "2019-15107", "1.850", "1.882", "1.890", "1.920", "1.930") == "gaaag"


def _ask(programs: dict[str, reader.Program]) -> Any:
    def ask(name: str, cve: str, *versions: str) -> str:
        line = reader.line(programs[name], programs[name].typed)
        return "".join(LETTER[judge(line, programs[name].scheme, v)[cve]] for v in versions)

    return ask


@pytest.mark.parametrize(
    "more, versions, asked, want",
    [
        # MongoDB, CVE-2025-14847: "4.2" beside "8.0 below 8.0.17" is the branch. It was read as version 4.2.
        ({}, [one("4.2"), one("8.0", lessThan="8.0.17")], ["4.2.0", "4.2.24", "4.3.1", "8.0.16", "8.0.17"], "aauag"),
        ({}, [one("4.2"), one("4.4")], ["4.2", "4.2.24"], "au"),  # nothing in the record has more places, so it is a version
        # The first good version of the branch ends it.
        ({}, [one("4.2"), one("8.0", lessThan="8.0.17"), {"version": "4.2.25", "status": "unaffected"}], ["4.2.24", "4.2.25"], "ag"),
        # Splunk, CVE-2025-20366: "10.0 below 10.0.0" holds no version.
        ({}, [one("10.0", lessThan="10.0.0"), one("9.4", lessThan="9.4.4")], ["10.0.0", "10.0.1", "9.4.3", "9.4.4"], "ggag"),
        # TeamCity: "2022.04 below 2022.04", and the sentence says "before 2022.04".
        ({"same": "repaired"}, [one("2022.04", lessThan="2022.04")], ["2021.2", "2022.04", "2023.1"], "agg"),
        # The same form in a record with a line for each branch: 9.0 is the first good one, and says nothing about 7.
        ({"same": "repaired"}, [one("8.2", lessThan="8.2.6"), one("9.0", lessThan="9.0")], ["7.3", "8.2.5", "8.2.6", "9.0"], "uagg"),
        # Atlassian: "< 8.0.0" is unaffected (CVE-2023-22527). Not believed where a repair of an older branch stands beside it.
        ({}, [{"version": "< 8.0.0", "status": "unaffected"}, one(">= 8.0.0"), {"version": ">= 8.5.4", "status": "unaffected"}], ["7.19.16", "8.0.0", "8.5.3", "8.5.4"], "gaag"),
        ({}, [{"version": "< 7.20.2", "status": "unaffected"}, one(">= 7.20.2"), {"version": ">= 7.13.5", "status": "unaffected"}, {"version": ">= 8.2.0", "status": "unaffected"}], ["7.13.4", "7.20.2", "8.2.0"], "uag"),
    ],
)
def test_the_forms_that_the_attack_found(tmp_path: Path, more: dict[str, Any], versions: list[Any], asked: list[str], want: str) -> None:
    assert answers(table(tmp_path, **more), versions, *asked, default="") == want


def test_a_file_is_written_that_the_bundle_takes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    records = tmp_path / "list.jsonl"
    document = {
        "cveMetadata": {"cveId": "CVE-2026-9999", "state": "PUBLISHED", "assignerShortName": "JetBrains", "datePublished": "2026-01-01T00:00:00Z"},
        "containers": {"cna": {"affected": [{"product": "TeamCity", "defaultStatus": "unaffected", "versions": [one("0", lessThan="2026.1.1")]}]}},
    }
    records.write_text(json.dumps(document) + "\n")
    out = tmp_path / "out"
    assert command.main(["rows", str(records), str(out), "--feed-time", "2026-12-25T00:00:00Z", "--least", "1"]) == 0
    path = out / "rows" / f"{write.DISTRO}-all.jsonl.gz"
    checked = makers.check(f"rows/{path.name}", gzip.decompress(path.read_bytes()))
    lines = {line["package"]: line for line in checked.lines}
    assert "2026-9999" in {cve for item in lines["teamcity"]["ranges"] for cve in item["ids"]} and lines["java"]["scheme"] == "dotted1" and "scheme" not in lines["teamcity"]
    assert makers.collect([out])[1] == []
    assert sorted(p.name for p in (out / "rows").iterdir()) == ["composer-all.jsonl.gz", "maven-all.jsonl.gz", "npm-all.jsonl.gz", "programs-all.jsonl.gz", "pypi-all.jsonl.gz"]
    head = json.loads(gzip.decompress((out / "rows/maven-all.jsonl.gz").read_bytes()).splitlines()[0])
    assert (head["ecosystem"], head["distro"]) == ("lib", "maven") and "ghsa" in [m["feed"] for m in head["more"]]
    assert "teamcity: 5 flaws, 4 typed" in capsys.readouterr().out
    assert command.main(["rows", str(records), str(out), "--feed-time", "2026-12-25T00:00:00Z"]) == 2  # one record is no CVE List


def test_two_editions_in_one_record_are_read_together() -> None:
    """Atlassian writes an entry for Confluence Data Center and one for Confluence Server, which ended with 8.5. Alone, the
    second one has ">= 8.6.0" without a repair (CVE-2024-21672), and every newer Confluence would be called affected."""
    point = lambda version, status: {"version": f">= {version}", "status": status}  # noqa: E731
    server = [point("7.19.0", "affected"), point("8.5.0", "affected"), point("8.6.0", "affected"), point("7.19.18", "unaffected"), point("8.5.5", "unaffected")]
    program = next(p for p in reader.load() if p.id == "confluence-data-center")
    for entries in ([[*server, point("8.7.2", "unaffected")], server], [server, [*server, point("8.7.2", "unaffected")]]):
        found = reader.Reader([program])
        found.take(Record("2099-0001", "atlassian", "2099-01", [{"product": f"Confluence {n}", "vendor": "Atlassian", "versions": e} for n, e in zip(("Data Center", "Server"), entries)]))
        line = reader.line(program, {"2099-0001": found.said["confluence-data-center"]["2099-0001"]})
        assert [LETTER[judge(line, program.scheme, v)["2099-0001"]] for v in ("7.19.17", "7.19.18", "8.5.4", "8.5.5", "8.7.1", "8.7.2", "10.2.2")] == list("agagagg")


def test_a_key_that_stands_twice_is_an_error(tmp_path: Path) -> None:
    """YAML takes the second one and says nothing. A second "left_out" once hid that three flaws are on Windows only."""
    path = tmp_path / "table.yaml"
    path.write_text("programs:\n  - id: x\n    name: X\n    scheme: early2\n    left_out: {2099-0001: only on Windows}\n    left_out: {2099-0002: another program}\n")
    with pytest.raises(PipelineError, match="table.yaml, line 6: left_out stands twice in one entry"):
        reader.load(path)
    confluence = next(p for p in reader.load() if p.id == "confluence-data-center")
    assert {"2022-26138", "2024-21703"} <= set(confluence.left_out)


def test_the_lines_of_a_release_for_a_few_flaws(tmp_path: Path) -> None:
    """A proof of a real test needs what a release says about its flaws. The same code makes it, from their records alone."""
    def document(cve: str, product: str, cna: str) -> dict[str, Any]:
        return {"dataType": "CVE_RECORD", "cveMetadata": {"cveId": cve, "state": "PUBLISHED", "assignerShortName": cna, "datePublished": "2026-12-16T00:00:00Z"},
                "containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}], "affected": [{"vendor": "Drupal", "product": product, "versions": [{"version": "0.0.0", "lessThan": "10.6.24", "status": "affected", "versionType": "semver"}]}]}}}  # fmt: skip

    made = write.of_flaws([document("CVE-2026-154269", "Drupal core", "drupal"), document("CVE-2026-161211", "vnu", "validator")], tmp_path, "2027-01-02T00:00:00Z")
    assert made == [f"Drupal core, {tmp_path / 'rows' / 'programs-all.jsonl.gz'}"]
    head, line = gzip.decompress((tmp_path / "rows/programs-all.jsonl.gz").read_bytes()).decode().splitlines()
    assert json.loads(head)["distro"] == "programs" and {"introduced": "0.0", "fixed": "10.6.24", "ids": ["2026-154269"]} in json.loads(line)["ranges"]
    assert write.of_flaws([document("CVE-2026-161211", "vnu", "validator")], tmp_path / "none", "2027-01-02T00:00:00Z") == []
