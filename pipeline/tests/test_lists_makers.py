"""What the makers of programs say about their versions. A wrong "repaired" is the worst error, so most tests are about what is left unknown."""

from __future__ import annotations

import json
import re

import pytest
from listsite import MAKERS, files_below, tarred

from provaforge.bundles.model import FeedError
from provaforge.lists import makers


@pytest.fixture
def put(tmp_path):
    def write(name: str, body: bytes | str):
        path = tmp_path / name
        path.write_bytes(body if isinstance(body, bytes) else body.encode())
        return path

    return write


def flaws(made, program: str) -> dict[str, dict]:
    return {f["id"]: f for f in made.lines[program]["flaws"]}


def test_atlassian():
    made = makers.read_atlassian(MAKERS / "atlassian.json")
    confluence = flaws(made, "confluence-data-center")
    assert confluence["CVE-2023-22515"] == {"id": "CVE-2023-22515", "cve": ["2023-22515"], "severity": "critical", "versions": ["8.5.1"], "fixed": ["8.5.2"]}
    # In the order of the numbers and not of the letters.
    assert confluence["CVE-2026-0002"]["versions"] == ["8.9.0", "8.10.0"] and "fixed" not in confluence["CVE-2026-0002"]
    # Called affected and repaired at once: affected stands.
    assert confluence["CVE-2026-0003"]["versions"] == ["8.9.0"] and "fixed" not in confluence["CVE-2026-0003"]
    # A new word is no statement.
    assert len(made.unusable) == 1 and "PERHAPS" in made.unusable.as_list()[0]["examples"][0]
    # The API names 1.0.0 for "everything from 1.0.0 on". The list does not turn that into a statement about 8.5.2.
    assert confluence["CVE-2023-22518"] == {"id": "CVE-2023-22518", "cve": ["2023-22518"], "versions": ["1.0.0"], "fixed": ["8.5.3"]}
    assert not [f for l in made.lines.values() for f in l["flaws"] if "complete" in f or "ranges" in f]


def test_tomcat():
    made = makers.read_tomcat([MAKERS / "tomcat-9.html", MAKERS / "tomcat-8.html"])
    tomcat = flaws(made, "tomcat")
    assert tomcat["CVE-2025-24813"] == {"id": "CVE-2025-24813", "cve": ["2025-24813"], "severity": "high", "ranges": [{"introduced": "9.0.0.M1", "last_affected": "9.0.98"}], "fixed": ["9.0.99"]}
    # The word "High" stands on the page only four times, and one of them is Ghostcat.
    assert tomcat["CVE-2020-1938"]["fixed"] == ["8.5.51", "9.0.31"] and len(tomcat["CVE-2020-1938"]["ranges"]) == 2
    assert tomcat["CVE-2016-6797"]["ranges"] == [{"introduced": "8.5.0", "last_affected": "8.5.4"}, {"introduced": "8.0.0.RC1", "last_affected": "8.0.36"}]
    assert tomcat["CVE-2014-0119"]["ranges"] == [{"introduced": "7.0.0", "last_affected": "7.0.53"}] and tomcat["CVE-2017-15706"]["ranges"][0]["last_affected"] == "9.0.1"
    # 9.0.9 was never released, so nobody is told to install it.
    assert "fixed" not in tomcat["CVE-2018-8034"] and tomcat["CVE-2018-8034"]["ranges"][0]["last_affected"] == "9.0.8"
    # Without versions there is no statement, and it is counted. Numbers in a text and what is no flaw of Tomcat are not read.
    assert len(made.unusable) == 1 and not {"CVE-2018-8014", "CVE-2019-2684", "CVE-2099-0001", "CVE-2099-0002"} & tomcat.keys()
    assert made.lines["tomcat"]["scheme"] == "tomcat"


def test_a_release_of_tomcat_that_never_came_out(tmp_path):
    # 6.0.50 on the page of Tomcat 6: "not yet released", for good. Nobody can install it.
    page = (MAKERS / "tomcat-9.html").read_text()
    head = re.search(r'<h3 id="Fixed_in_Apache_Tomcat_9\.0\.99">\s*<span class="pull-right">([^<]*)</span>', page)
    (tmp_path / "page.html").write_text(page.replace(head[0], head[0].replace(head[1], "not yet released")))
    flaw = flaws(makers.read_tomcat([tmp_path / "page.html"]), "tomcat")["CVE-2025-24813"]
    assert "fixed" not in flaw and flaw["ranges"] == [{"introduced": "9.0.0.M1", "last_affected": "9.0.98"}]


@pytest.mark.parametrize("words", ["all versions", "9.0.0.M1 to 8.5.3", "9.0.9 to 9.0.1", "9.0.0.M1 to 9.0.x", "9.0.0.M1 to", "9.0.1 and later", "9.0.0.M1 to 9.0.98, and others", ""])
def test_a_sentence_of_tomcat_in_another_form_is_left_out(words, put):
    page = (MAKERS / "tomcat-9.html").read_text().replace("Affects: 9.0.0.M1 to 9.0.98", f"Affects: {words}")
    made = makers.read_tomcat([put("t.html", page)])
    assert "CVE-2025-24813" not in flaws(made, "tomcat") and len(made.unusable) == 2


def test_httpd():
    made = makers.read_httpd([MAKERS / "httpd-24.html", MAKERS / "httpd-22.html"])
    httpd = flaws(made, "httpd")
    assert httpd["CVE-2023-38709"]["ranges"] == [{"introduced": "0", "last_affected": "2.4.58"}] and httpd["CVE-2024-27316"]["ranges"] == [{"introduced": "2.4.17", "last_affected": "2.4.58"}]
    assert httpd["CVE-2021-42013"] == {"id": "CVE-2021-42013", "cve": ["2021-42013"], "severity": "critical", "versions": ["2.4.49", "2.4.50"], "fixed": ["2.4.51"]}
    assert httpd["CVE-2022-28330"]["ranges"] == [{"introduced": "2.4.7", "last_affected": "2.4.53"}] and httpd["CVE-2022-26377"]["ranges"] == [{"introduced": "2.4.0", "last_affected": "2.4.53"}]
    assert httpd["CVE-2023-25690"]["ranges"] == [{"introduced": "0", "fixed": "2.4.56"}]
    assert httpd["CVE-2011-3192"]["versions"] == ["1.3.42", "2.0.64", "2.2.18", "2.2.19"] and "2.3.5-alpha" in httpd["CVE-2010-2068"]["versions"] and not made.unusable


@pytest.mark.parametrize("words", ["2.4.x", "all", "2.4.1 through", "through", "<2.4.7", "2.4.1; 2.4.2", "2.4.1 through 2.4.5 and 2.2.0"])
def test_a_field_of_httpd_in_another_form_is_left_out(words):
    assert makers._httpd_affects(words) is None


def test_postgresql(put):
    made = makers.read_postgresql(MAKERS / "postgresql.html")
    server = flaws(made, "postgresql")
    assert server["CVE-2024-10979"]["ranges"][:2] == [{"introduced": "17", "fixed": "17.1"}, {"introduced": "16", "fixed": "16.5"}] and server["CVE-2024-10979"]["severity"] == "high"
    assert server["CVE-2017-7546"]["ranges"][0] == {"introduced": "9.6", "fixed": "9.6.4"}
    # A flaw of the client programs is no flaw of the server.
    assert "CVE-2022-41862" not in server and "CVE-2022-41862" in flaws(made, "postgresql-client")
    # The page leaves out lines without support. They are unknown and not good.
    assert not [f for l in made.lines.values() for f in l["flaws"] if "complete" in f]
    # Two columns that do not fit together say nothing.
    page = (MAKERS / "postgresql.html").read_text()
    for before, after in (("17.1, 16.5", "16.5, 17.1"), ("<td>15, 14</td>", "<td>15</td>"), ("9.6.4", "none")):
        assert len(makers.read_postgresql(put("p.html", page.replace(before, after))).unusable) == 1


def test_the_lines_of_postgresql_without_support():
    first, ended = MAKERS / "postgresql.html", MAKERS / "postgresql-9.4.html"
    assert makers.postgresql_ended(first) == ["9.4"], "19 is newer than every affected line, and the table has 17 and 9.5"
    server = flaws(makers.read_postgresql(first, ended), "postgresql")
    assert {r["introduced"]: r["fixed"] for r in server["CVE-2017-7546"]["ranges"]} == {"9.6": "9.6.4", "9.5": "9.5.8", "9.4": "9.4.13"}
    assert server["CVE-2015-0241"]["ranges"] == [{"introduced": "9.4", "fixed": "9.4.1"}, {"introduced": "9.3", "fixed": "9.3.6"}]
    assert "CVE-2015-0241" not in flaws(makers.read_postgresql(first), "postgresql")


def test_curl():
    made = makers.read_curl(MAKERS / "curl.json")
    library, program = flaws(made, "libcurl"), flaws(made, "curl")
    assert library["CVE-2023-38545"]["ranges"] == [{"introduced": "7.69.0", "fixed": "8.4.0"}] and library["CVE-2023-38545"]["complete"] is True
    assert "CVE-2022-27778" in program and "CVE-2022-27778" not in library
    # An end where the range begins holds no version, and the list of versions says the same.
    assert {"introduced": "8.21.0", "fixed": "8.21.0"} not in library.get("CVE-2026-8925", program.get("CVE-2026-8925"))["ranges"]
    # Ranges and list do not agree: nothing may count as good because of it.
    assert "CVE-2019-5443" not in program | library and len(made.unusable) == 1


def test_curl_that_leaves_out_a_version_is_not_believed(put):
    records = json.loads((MAKERS / "curl.json").read_text())
    record = next(r for r in records if r["id"] == "CURL-CVE-2023-38545")
    record["affected"][0]["ranges"][0]["events"][0]["introduced"] = "7.70.0"  # the list still has 7.69.0
    made = makers.read_curl(put("c.json", json.dumps(records)))
    assert "CVE-2023-38545" not in flaws(made, "curl") and len(made.unusable) == 2


def test_mozilla(put):
    made = makers.read_mozilla(put("m.tar.gz", tarred(files_below("makers/mozilla"))))
    assert flaws(made, "firefox")["CVE-2024-9680"] == {"id": "CVE-2024-9680", "cve": ["2024-9680"], "severity": "critical", "fixed": ["131.0.2"], "url": "https://www.mozilla.org/security/advisories/mfsa2024-51/"}
    # Each line of ESR has a repair of its own, and the two programs are never mixed.
    assert flaws(made, "firefox-esr")["CVE-2024-9680"]["fixed"] == ["115.16.1", "128.3.1"] and flaws(made, "firefox-esr")["CVE-2013-1670"]["fixed"] == ["17.0.6"]
    assert flaws(made, "thunderbird")["CVE-2013-1670"]["severity"] == "high" and "firefox-os" not in made.lines
    # The advisory does not say where a flaw began.
    assert not [f for l in made.lines.values() for f in l["flaws"] if "ranges" in f or "versions" in f or "complete" in f]
    assert made.notes.counts["flaw without a CVE"] == 1 and "Some Person" not in json.dumps(made.lines)


def test_zimbra():
    made = makers.read_zimbra(MAKERS / "zimbra.html")
    zimbra = flaws(made, "zimbra")
    assert zimbra["CVE-2024-45519"] == {"id": "CVE-2024-45519", "cve": ["2024-45519"], "severity": "critical", "fixed": ["8.8.15-P46", "9.0.0-P41", "10.0.9", "10.1.1"]}
    assert zimbra["CVE-2018-6882"]["fixed"] == ["8.6.0-P10", "8.7.11-P1", "8.8.7"] and made.lines["zimbra"]["scheme"] == "zimbra"
    # 4.38.0 is the desktop program. As a repair of the server it would have cleared every server.
    assert "CVE-2023-4863" not in zimbra and made.notes.counts["version of another program of the maker"] == 1
    # "8.7.x see 109129" is not guessed at, and the rest of the cell is not used without it.
    assert "CVE-2018-20160" not in zimbra and "Some Person" not in json.dumps(made.lines)


def test_jenkins(put):
    made = makers.read_jenkins(MAKERS / "jenkins.json")
    core = flaws(made, "jenkins")
    assert core["core-2_442"]["ranges"] == [{"introduced": "0", "last_affected": "2.441"}, {"introduced": "0", "last_affected": "2.426.2"}] and made.lines["jenkins"]["scheme"] == "jenkins"
    # The pattern means one version, so older ones are not called affected.
    assert core["core-2_276"] == {"id": "core-2_276", "versions": ["2.263.2"], "url": "https://www.jenkins.io/security/advisory/2021-01-26/"}
    assert flaws(made, "jenkins-plugin/example-plugin")["SECURITY-2841"]["ranges"] == [{"introduced": "0", "last_affected": "1.22"}]
    # Nothing repairs this one.
    assert flaws(made, "jenkins-plugin/other-plugin")["SECURITY-1295/1"]["ranges"] == [{"introduced": "0"}]
    # The pattern and the version beside it do not agree.
    assert "jenkins-plugin/monitoring" not in made.lines and len(made.unusable) == 1
    document = json.loads((MAKERS / "jenkins.json").read_text())
    for pattern in ("(a+)+b", "x" * 3000, "(", None):
        document["warnings"][2]["versions"][0]["pattern"] = pattern
        assert len(makers.read_jenkins(put("j.json", json.dumps(document))).unusable) == 2, pattern


def test_apple():
    made = makers.read_apple(MAKERS / "apple.json")
    assert flaws(made, "macos-27")["CVE-2026-145443"]["fixed"] == ["27.3.1"] and flaws(made, "macos-15")["CVE-2026-145443"] == {
        "id": "CVE-2026-145443", "cve": ["2026-145443"], "fixed": ["15.8.5"], "on": "2026-12-21", "url": "https://support.apple.com/en-us/150285"}
    # macOS 15 says nothing about this flaw. That is no "not affected", so nothing stands there.
    assert "CVE-2026-114015" not in flaws(made, "macos-15")
    assert len(made.unusable) == 1 and made.notes.counts["flaw without a usable CVE"] == 1


@pytest.mark.parametrize("read", [makers.read_atlassian, makers.read_curl, makers.read_jenkins, makers.read_apple, lambda p: makers.read_tomcat([p]), lambda p: makers.read_httpd([p])])
def test_another_page_in_place_of_the_data(read, put):
    for body in ("<html><body>Please log in</body></html>", "{}", ""):
        with pytest.raises(FeedError):
            read(put("x", body))


@pytest.mark.parametrize("read", [makers.read_postgresql, makers.read_zimbra])
def test_a_page_without_its_table_makes_no_list(read, put):
    with pytest.raises(FeedError, match="at least"):
        read(put("x", "<html><body>Please log in</body></html>")).check("maker", 1)
