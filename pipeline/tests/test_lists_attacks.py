"""The lists about attacks beside the one of CISA: the EU, Exploit-DB, repositories at GitHub, EPSS. And their form for the console."""

from __future__ import annotations

import gzip
import json
import re
from datetime import datetime, timezone

import pytest
from conftest import REPO_ROOT
from listsite import EPSS, EUKEV, EUVD, LISTS, POC, files_below, pages, site, tarred

from provaforge import cli, config, register, schemas
from provaforge.bundles import readers
from provaforge.bundles.model import FeedError
from provaforge.lists import attacks, build, signs, use
from provaforge.util import PipelineError

NOW = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
NAMES = ("attacked", "attacked-eu", "exploit-db", "exploit-repositories", "exploit-forecast")


@pytest.fixture(autouse=True)
def small(monkeypatch):
    monkeypatch.setattr(readers, "LEAST_KEV", 1)
    monkeypatch.setattr(build, "LISTS", {n: build.Spec(s.about, s.sources, 1, s.make, s.dated) for n, s in build.LISTS.items()})


@pytest.fixture
def put(tmp_path):
    def write(name: str, body: bytes):
        path = tmp_path / name
        path.write_bytes(body)
        return path

    return write


def made(tmp_path, where=None, now=NOW, **options):
    where = where or site()
    return where, build.build(tmp_path / "out", downloads=where.downloads(tmp_path / "feeds", clock=lambda: now), only=NAMES, now=now, **options)


# --- the readers ------------------------------------------------------------------------


def test_what_the_eu_says(put):
    eu = signs.read_eu(LISTS / "eukev.json")
    assert eu.lines["2024-9380"]["by"] == ["CSIRTs network"] and eu.lines["2025-59719"]["by"] == ["CERT-AT"] and eu.lines["2026-74232"]["by"] == ["ENISA"]
    assert eu.lines["2026-145459"] == {
        "id": "2026-145459", "vendor": "Apple", "product": "iOS and iPadOS", "added": "2026-12-22", "by": ["maker of the product"], "fixed_since": "2026-12-21",
        "cwe": ["CWE-89"], "euvd": "EUVD-2026-163445", "references": ["https://support.apple.com/en-us/150281"],
    }
    # Only a use that somebody named gets into a line. "unknown" is no "no".
    assert eu.lines["2022-26134"]["use"] == ["state"] and [i for i, l in eu.lines.items() if l.get("use") == ["ransomware"]] == ["2026-20079"]
    assert "use" not in eu.lines["2024-9380"]


def test_no_attacker_gets_a_name_from_a_list(put):
    eu = signs.read_eu(LISTS / "eukev.json")
    assert b"INVENTED BEAR" in (LISTS / "eukev.json").read_bytes() and "BEAR" not in json.dumps(eu.lines)
    assert "references" not in eu.lines["2022-26134"], "an address can hold the name too"
    assert [n for n in eu.notes.counts if "name of an attacker" in n]


def test_the_euvd_adds_only_what_the_two_lists_do_not_have(put):
    """It repeats both lists. A repeated statement is no second one."""
    alone = signs.read_eu(LISTS / "eukev.json", [LISTS / "euvd.json"])
    assert alone.lines["2026-156442"]["by"] == ["ENISA"]
    eu = signs.read_eu(LISTS / "eukev.json", [LISTS / "euvd.json"], ["2026-156442"])
    assert eu.lines.keys() - signs.read_eu(LISTS / "eukev.json").lines.keys() == {"2026-80325", "2026-69836"}
    assert eu.lines["2026-80325"] == {"id": "2026-80325", "vendor": "Ping Identity", "product": "PingIDM", "added": "2026-12-04", "by": ["ENISA"], "euvd": "EUVD-2026-141864"}
    assert eu.lines["2026-145459"]["by"] == ["maker of the product"], "the first list decides"


def test_what_circl_has_seen_itself(put):
    eu = signs.read_eu(LISTS / "eukev.json", circl=LISTS / "circl.json")
    assert eu.lines["2026-39813"] == {"id": "2026-39813", "vendor": "not named", "product": "not named", "added": "2026-06-22", "by": ["CIRCL"]}
    assert (eu.lines["2025-59719"]["by"], eu.lines["2025-59719"]["added"]) == (["CERT-AT", "CIRCL"], "2026-01-20"), "two who say the same, and the first day"
    assert "2026-0001" not in eu.lines and "entry of CIRCL that is not confirmed" in eu.notes.counts
    assert "PAYLOAD" not in json.dumps(eu.lines) and "192.0.2.1" not in json.dumps(eu.lines)
    document = json.loads((LISTS / "circl.json").read_text())
    other = json.loads(json.dumps(document))
    other["data"][0]["gcve"]["origin_uuid"] = "00000000-0000-4000-8000-000000000002"  # the list of somebody else, passed on
    assert "2026-39813" not in signs.read_eu(LISTS / "eukev.json", circl=put("c.json", json.dumps(other).encode())).lines
    document["metadata"]["count"] = 1000
    with pytest.raises(FeedError, match="more than one page"):
        signs.read_eu(LISTS / "eukev.json", circl=put("c.json", json.dumps(document).encode()))


def test_every_page_of_the_euvd_is_read(tmp_path):
    items = json.loads((LISTS / "euvd.json").read_text())["items"]
    where = site()
    first = [dict(items[0], id=f"EUVD-2099-{n}", aliases=f"CVE-2099-{n}\n") for n in range(1000, 1100)]
    where.put(EUVD, json.dumps({"items": first, "total": 102}).encode())
    where.put(EUVD.replace("page=0", "page=1"), json.dumps({"items": items[2:], "total": 102}).encode())
    _, summary = made(tmp_path, where)
    lines = use.Lists(tmp_path / "out").lines("attacked-eu")
    assert not summary["failed"] and {"2099-1000", "2099-1099", "2026-80325"} <= lines.keys()
    # A page that comes back short would drop attacked flaws, so the list of the last run stays.
    where.put(EUVD, json.dumps({"items": first[:50], "total": 102}).encode())
    _, summary = made(tmp_path, where)
    assert summary["failed"] == ["attacked-eu"] and "speaks of 102" in summary["lists"]["attacked-eu"]
    assert use.Lists(tmp_path / "out").lines("attacked-eu") == lines


@pytest.mark.parametrize("change", [{"cveID": "CVE-1"}, {"dateReported": "22 December"}, {"dateReported": "2026/02/30"}, {"exploitationType": []}, {"originCNW": ["<b>x</b>"]}, {"originCNW": None, "originSupplier": None, "exploitationType": None}])
def test_an_entry_of_the_eu_in_another_form_is_counted_and_not_guessed(change, put):
    entries = json.loads((LISTS / "eukev.json").read_text())
    entries[0].update(change)
    eu = signs.read_eu(put("e.json", json.dumps(entries).encode()))
    assert len(eu.unusable) == 1 and len(eu.lines) == len(entries) - 1


def test_the_index_of_exploit_db():
    edb = signs.read_exploit_db(LISTS / "exploit-db.csv")
    assert edb.lines["2021-44228"] == {"id": "2021-44228", "at": "www.exploit-db.com", "since": "2021-12-14", "entries": 2, "kinds": ["remote", "webapps"], "tried": True}
    assert edb.lines["2002-0639"]["kinds"] == ["dos"] and edb.lines["2002-0639"]["tried"] is False and edb.notes.counts["entry without a CVE"] == 1


def test_repositories(put):
    poc = signs.read_repositories(put("p.tar.gz", pages()[POC]))
    # A copy of another repository does not count.
    assert poc.lines["2021-44228"] == {"id": "2021-44228", "at": "github.com", "since": "2021-12-09", "entries": 2} and poc.entries == 2


def test_no_code_no_link_no_title_and_no_person_gets_into_a_file(tmp_path):
    made(tmp_path)
    for name in ("exploit-db", "exploit-repositories"):
        raw = gzip.decompress((tmp_path / "out" / build.path_of(name)).read_bytes()).decode()
        head, lines = raw.split("\n", 1)
        assert lines and not re.search(r"https?:|exploits/|[Ii]nvented|[Ss]omebody|Some Person|9000000|\.py|\.txt", lines), name


def test_the_forecast(put):
    scores = signs.read_forecast(put("e.gz", pages()[EPSS]))
    assert scores.lines["2021-44228"] == {"id": "2021-44228", "probability": 0.99999, "percentile": 1.0} and (scores.version, scores.time) == ("v2026.06.15", "2026-12-25T12:00:20Z")
    raw = (LISTS / "epss.csv").read_text()
    for bad in ("cve,epss,percentile\nCVE-2021-44228,0.9,0.9\n", raw.replace("cve,epss", "cve,score"), raw.replace("score_date:2026-12-25T12:00:20Z", "score_date:today"), ""):
        with pytest.raises(FeedError):
            signs.read_forecast(put("e.gz", gzip.compress(bad.encode())))
    with pytest.raises(FeedError):
        signs.read_forecast(put("e.gz", pages()[EPSS][:40]))
    odd = signs.read_forecast(put("e.gz", gzip.compress((raw + "CVE-2024-1,2,0.5\nCVE-2024-0002,nan,0.5\nCVE-2024-0003,0.1\n").encode())))
    assert len(odd.unusable) == 3 and len(odd.lines) == 4


def test_a_forecast_that_unpacks_to_too_much_is_refused(put, monkeypatch):
    monkeypatch.setattr(config, "MAX_EPSS_UNPACKED_BYTES", 100)
    with pytest.raises(FeedError, match="cap"):
        signs.read_forecast(put("e.gz", pages()[EPSS]))


# --- all of them, and their form for the console -----------------------------------------------


def test_the_day_on_which_a_source_was_asked_stands_in_the_file(tmp_path):
    where, _ = made(tmp_path)
    heads = {n: use.Lists(tmp_path / "out").head(n) for n in NAMES}
    assert all(heads[n]["read_on"] == "2026-12-26" for n in NAMES[1:]) and "read_on" not in heads["attacked"]
    assert heads["exploit-forecast"]["version"] == "v2026.06.15"
    # Nothing new, and yet the source was asked two days later.
    _, summary = made(tmp_path, where, now=datetime(2026, 12, 28, 12, tzinfo=timezone.utc))
    assert summary["lists"]["exploit-db"].startswith("same") and use.Lists(tmp_path / "out").head("exploit-db")["read_on"] == "2026-12-28"
    # A source that refuses keeps the old day, so that its silence gets old.
    where.status[POC] = 403
    made(tmp_path, where, now=datetime(2027, 1, 5, 12, tzinfo=timezone.utc))
    lists = use.Lists(tmp_path / "out")
    assert lists.head("exploit-repositories")["read_on"] == "2026-12-28" and lists.head("exploit-db")["read_on"] == "2027-01-05"


def test_the_form_that_the_console_reads(tmp_path):
    made(tmp_path)
    lists = use.Lists(tmp_path / "out")
    entries = attacks.write(lists, tmp_path / "a")
    assert [e["path"] for e in entries] == [f"attacks/{f}.jsonl.gz" for f in ("eu-kev", "exploit-db", "poc-in-github", "first-epss")]
    known = register.load()
    for entry in entries:
        raw = gzip.decompress((tmp_path / "a" / entry["path"]).read_bytes())
        head, *lines = map(json.loads, raw.decode().splitlines())
        name = attacks.FEEDS[entry["feed"]][0]
        assert len(raw) == entry["raw_size"] and len(lines) == entry["records"] and head["kind"] == entry["kind"] == "attacks"
        assert schemas.schema_errors(schemas.LIST_REF + "#/$defs/attacks_header", head) == [] and head["read_on"] == "2026-12-26" and head["notice"]
        assert [l["id"] for l in lines] == sorted(l["id"] for l in lines) and {l["id"]: l for l in lines} == lists.lines(name)
        assert known.of_feed(entry["feed"]).id in {s["id"] for s in lists.sources(name)}
    # Only the flaws that something names, when somebody asks for that.
    few = attacks.write(lists, tmp_path / "a", {"2021-44228"}.__contains__)
    assert {e["feed"]: e["records"] for e in few} == {"exploit-db": 1, "poc-in-github": 1, "first-epss": 1}
    (tmp_path / "a" / "attacks" / "cisa-kev.jsonl.gz").write_bytes(b"x")
    with pytest.raises(PipelineError, match="not overwritten"):
        attacks.write(lists, tmp_path / "a")
    with pytest.raises(PipelineError, match="none of the lists"):
        build.build(tmp_path / "ports", downloads=site().downloads(tmp_path / "feeds"), only=("ports",), now=NOW)
        attacks.write(use.Lists(tmp_path / "ports"), tmp_path / "b")


def test_nothing_says_that_a_flaw_is_not_attacked(tmp_path):
    """Neither a file nor an answer has a word for it. A flaw without a line was not named."""
    made(tmp_path)
    lists = use.Lists(tmp_path / "out")
    attacks.write(lists, tmp_path / "a")
    for path in (tmp_path / "a" / "attacks").iterdir():
        head, _, lines = gzip.decompress(path.read_bytes()).decode().partition("\n")
        assert not re.search(r"not (?:attacked|exploited|used)|\bnone\b|\bsafe\b|\bno_\w+", lines, re.IGNORECASE), path.name
    assert "never says that a flaw is not attacked" in attacks.FEEDS["first-epss"][2]
    said = lists.about("CVE-2026-156442")
    assert said["attacked"] and said["exploit-forecast"]["says"]["probability"] < 0.01, "a low forecast stands beside the attack and hides nothing"
    assert "exploit-db" not in said and lists.about("CVE-1999-0001") == {"id": "CVE-1999-0001"}
    schema = json.loads((REPO_ROOT / "schema" / "list.schema.json").read_text())["$defs"]
    for name in NAMES[1:]:
        assert not {"exploited", "attacked", "status", "exploitation"} & schema[name]["properties"].keys()


def test_the_flaws_of_the_eu_count_as_work(tmp_path):
    made(tmp_path)
    lists = use.Lists(tmp_path / "out")
    work = {w["id"]: w for w in use.next_work(lists, [])}
    assert work["CVE-2011-3192"]["said_by"] == ["attacked-eu"] and work["CVE-2026-20079"]["ransomware"] is True and work["CVE-2026-156442"]["said_by"] == ["attacked"]
    assert "CVE-2011-3192" not in {w["id"] for w in use.next_work(lists, ["2011-3192"])}


def test_the_command(tmp_path, monkeypatch, capsys):
    where = site()
    monkeypatch.setattr("provaforge.bundles.download.Downloads", lambda directory, **options: where.downloads(directory, **options))
    out = str(tmp_path / "out")
    assert cli.main(["lists", "build", "--out", out, "--downloads", str(tmp_path / "feeds"), *(w for n in NAMES for w in ("--only", n))]) == 0
    capsys.readouterr()
    assert cli.main(["lists", "attacks", "--lists", out, "--out", str(tmp_path / "a")]) == 0
    assert {e["feed"] for e in json.loads(capsys.readouterr().out)} == set(attacks.FEEDS)
    assert EUKEV in {str(r.url) for r in where.log}


def test_the_terms_of_a_source_may_stand_on_another_site():
    """And nothing else of that site is read."""
    from provaforge.fetch import PURPOSE_FEED, FetchError, check_url

    check_url("https://www.first.org/epss/faq", config.HostPolicy(), PURPOSE_FEED)
    for url in ("https://www.first.org/epss/", "https://www.first.org/", "https://www.oracle.com/", "https://www.tenable.com/"):
        with pytest.raises(FetchError):
            check_url(url, config.HostPolicy(), PURPOSE_FEED)
    assert files_below("poc") and tarred({})
