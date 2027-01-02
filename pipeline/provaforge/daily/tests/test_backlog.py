"""The list of attacked flaws of earlier years: what the lane takes and what it leaves to the daily agent, and the page about how far it is."""

import gzip
import json
from datetime import date, datetime, timezone

import pytest

from provaforge import ledger, onlyadds, realtests
from provaforge.daily import backlog, cli, progress, tree, worklist
from provaforge.util import PipelineError

from .test_daily import asking, content, line, made  # noqa: F401 - fixture
from .test_publish import clone, git, origin  # noqa: F401 - fixtures

DAY = date(2027, 1, 2)
HEAD = {"made": "2027-01-02", "lists": {"cisa": {"url": "https://example.org", "day": "2026-12-31", "flaws": 3, "sha256": "0" * 64}}, "common": {"httpd": {"why": "on many"}}, "read": "2027-01-02", "not_read": []}


def flaw(name: str, **more) -> dict:
    return {"id": name, "list": "cisa", "added": "2025-01-01", "ransomware": False, "maker": "Apache", "product": "HTTP Server", "place": "free", "program": "httpd", "decides": "set", "condition": "mod_x is on", "comes": "shut", "row": True, "check": [], "test": None} | more


@pytest.fixture
def listed(tmp_path):
    def make(*flaws: dict):
        path = tmp_path / "backlog.jsonl"
        path.write_text("".join(json.dumps(one) + "\n" for one in (HEAD, *flaws, {"rest": "the version decides", "flaws": ["CVE-2020-9999"]})))
        return path

    return make


def ids(document: dict) -> list[str]:
    return [one["id"] for one in document["work"]]


# --- the list of the repository -------------------------------------------------------------------------


def test_the_list_holds_together():
    head, flaws, rest = backlog.read()
    names = [one["id"] for one in flaws]
    assert names == sorted(set(names)) and not set(names) & {name for some in rest.values() for name in some}
    assert len(names) + sum(map(len, rest.values())) == head["lists"]["cisa"]["flaws"] + head["lists"]["eu"]["flaws"]
    fields = {"id", "list", "added", "ransomware", "maker", "product", "place", "program", "decides", "condition", "comes", "row", "check", "test"}
    for one in flaws:
        assert fields <= one.keys() <= fields | {"door", "page"} and one["list"] in ("cisa", "eu") and one["comes"] in ("", "shut", "open"), one
        for needs in (one["check"], one["test"]):
            assert needs in (None, "there") or all(need.partition(":")[0] in backlog.KINDS and need.partition(":")[2] for need in needs), one
        assert one["check"] is not None or one["test"] is not None, "nothing is to be added to it, so it belongs to the rest"
        assert (one["decides"] in backlog.DECIDES) is (one["check"] is not None) and (one["test"] is None or one["door"]), one
    used = {one["program"] for one in flaws}
    assert head["common"].keys() <= used and all(entry["why"] for entry in head["common"].values())
    text = backlog.PATH.read_text()
    assert "\u2014" not in text and "\\u2014" not in text
    # The numbers of the study of 2 January 2027 (CISA's list alone): what a setting decides, and where a door can be tried.
    decides = [one for one in flaws if one["list"] == "cisa" and one["decides"] in backlog.DECIDES]
    assert head["lists"]["cisa"]["day"] != "2026-12-31" or len(decides) == 389


def test_making_it_again_from_itself_changes_nothing(tmp_path):
    """What was read stays. CISA's list says when, and whether with ransomware."""
    head, flaws, rest = backlog.read()
    entry = lambda name, one: {"cveID": name, "dateAdded": one.get("added", "2020-01-01"), "knownRansomwareCampaignUse": "Known" if one.get("ransomware") else "Unknown", "vendorProject": one.get("maker", "x"), "product": one.get("product", "x")}  # noqa: E731
    catalogue = {"dateReleased": "2026-12-31T16:00:17.7836Z", "vulnerabilities": [entry(one["id"], one) for one in flaws if one["list"] == "cisa"] + [entry(name, {}) for some in rest.values() for name in some]}
    out = tmp_path / "again.jsonl"
    said = backlog.build(backlog.PATH, None, date.fromisoformat(head["made"]), out, ask={worklist.KEV: catalogue}.get)
    assert backlog.read(out)[1:] == (flaws, rest) and f"{len(flaws)} attacked flaws" in said
    first = next(one for one in flaws if one["list"] == "cisa")
    changed = [one for one in catalogue["vulnerabilities"] if one["cveID"] != first["id"]] + [entry("CVE-2027-0001", {})]
    changed[0] = changed[0] | {"knownRansomwareCampaignUse": "Known", "dateAdded": "2026-12-30"}
    said = backlog.build(out, None, DAY, out, ask={worklist.KEV: {**catalogue, "vulnerabilities": changed}}.get)
    now = {one["id"]: one for one in backlog.read(out)[1]}
    assert first["id"] not in now and f"No longer on that list: {first['id']}" in said and backlog.read(out)[0]["not_read"] == ["CVE-2027-0001"]
    assert (now[changed[0]["cveID"]]["ransomware"], now[changed[0]["cveID"]]["added"]) == (True, "2026-12-30")


def test_from_a_table_of_a_reader(tmp_path):
    base = {"vendor": "A", "product": "B", "list": "cisa", "added": "2026-02-01", "ransomware": True, "place": "free", "as_it_comes": "shut", "L1_state": "found", "lab": "httpd", "read": "record", "test": "none:fault", "decides": "set", "condition": "x is on"}
    table = [base | {"id": "CVE-2026-1001", "L3_stops": "nothing: recipe and facts are there", "L4_stops": "no harmless test: fault"},
             base | {"id": "CVE-2026-1002", "L3_stops": "recipe:jenkins, engine:config", "L4_stops": "recipe:jenkins, person:reads-the-page", "test": "page:x:the page answers: from here", "read": "reader, page to be found"},
             base | {"id": "CVE-2026-1003", "decides": "person", "condition": "", "L3_stops": "nothing to add: somebody has to open something", "L4_stops": "no harmless test: client"}]  # fmt: skip
    (tmp_path / "t.json").write_text("".join(json.dumps(one) + "\n" for one in table))
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"dateReleased": "2026-12-31T00:00:00Z", "vulnerabilities": [{"cveID": one["id"], "dateAdded": one["added"], "knownRansomwareCampaignUse": "Known", "vendorProject": " A ", "product": "B"} for one in table]}))
    backlog.build(tmp_path / "t.json", kev, DAY, tmp_path / "out.jsonl")
    _, (one, two), rest = backlog.read(tmp_path / "out.jsonl")
    assert (one["check"], one["test"], one["maker"]) == ([], None, "A") and "page" not in one and "door" not in one
    assert (two["check"], two["door"], two["page"]) == (["recipe:jenkins", "engine:config"], "the page answers: from here", "to be found")
    assert rest == {"somebody has to open something": ["CVE-2026-1003"]}


# --- what the lane takes ----------------------------------------------------------------------------------


def test_the_lane_leaves_to_the_daily_agent_what_is_on_its_list(content, listed):  # noqa: F811
    path = listed(flaw("CVE-2021-0001"), flaw("CVE-2021-0002"), flaw("CVE-2021-0003", program="mongod", condition="zlib is on"))
    ask = asking([("CVE-2021-0001", "2021-01-01"), ("CVE-2021-0002", "2021-01-01"), ("CVE-2021-0003", "2021-01-01")], {"apache2": ["CVE-2021-0001"]})
    got = backlog.make(content, DAY, ask, path=path)
    assert ids(got) == ["CVE-2021-0002", "CVE-2021-0003"] and got["left"]["on the list of the daily agent"] == 1
    assert set(ask.asked) == {worklist.KEV, worklist.DEBIAN_TRACKER_DATA_URL}, "nobody is asked about single flaws that are not for this lane"
    assert got["work"][1]["lab"] == ["mongod"] and "a setting decides: zlib is on. It comes shut" in got["work"][1]["why"] and got["work"][1]["source"] == "attacked"
    assert "2. CVE-2021-0003 (attacked)" in backlog.text(got)


def test_a_flaw_that_is_settled_or_claimed_is_not_taken(content, listed):  # noqa: F811
    path = listed(*(flaw(f"CVE-2021-000{n}") for n in range(1, 8)))
    for name, exposure, names in (("CVE-2021-0001", {"any": []}, []), ("CVE-2021-0002", None, []), ("CVE-2021-0003", None, ["A Person"])):
        (content / f"detections/{name}.json").write_text(json.dumps({"id": name, "exposure": exposure, "provenance": {"reviewed_by": names}}))
    (content / "added/detections/CVE-2021-0004.json").write_text("{}")
    ledger.add(line("CVE-2021-0005", again="2027-03-01", needs=["another-machine"], run="backlog", **{"from": "attacked"}), content / "ledger.jsonl")
    claimed = {"id": "CVE-2021-0006", "day": "2027-01-02", "run": "daily", "from": "attacked", "state": "put_off", "claimed": True, "why": "The run works on it.", "again": "2027-01-09"}
    got = backlog.make(content, DAY, asking([], {}), more=[claimed], path=path)
    assert ids(got) == ["CVE-2021-0002", "CVE-2021-0007"], "a check that looks at the version alone and that nobody has read is no answer about the setting"
    assert "A check is there that looks at the version alone" in got["work"][0]["why"] and "A check is there" not in got["work"][1]["why"]
    later = date(2027, 3, 1)
    assert ids(backlog.make(content, later, asking([], {}), path=path))[1] == "CVE-2021-0005", "its day has come"
    assert "CVE-2021-0005" not in worklist.make(content, later, asking([], {}))["own"], "what the lane has put off comes back to the lane"


def test_what_waits_for_something_is_taken_when_it_is_there(content, listed, monkeypatch):  # noqa: F811
    path = listed(flaw("CVE-2021-0001", program="jenkins", check=["recipe:jenkins", "engine:config"]), flaw("CVE-2021-0002", check=["no:device"]), flaw("CVE-2021-0003", check=["never:database"], test=["recipe:jenkins"], door="a page"))
    got = backlog.make(content, DAY, asking([], {}), path=path)
    assert got["work"] == [] and [(one["program"], one["missing"]) for one in got["waits"]] == [("httpd", ["recipe:jenkins"]), ("jenkins", ["engine:config", "recipe:jenkins"])]
    assert got["left"]["no device or program to be had"] == 1 and "engine:config, recipe:jenkins" in backlog.text(got)
    monkeypatch.setitem(worklist.SOURCES, "jenkins", "jenkins")
    assert backlog.make(content, DAY, asking([], {}), path=path)["waits"][0]["missing"] == ["engine:config"]
    monkeypatch.setattr(backlog, "OPEN", frozenset({"engine:config"}))
    got = backlog.make(content, DAY, asking([], {}), path=path)
    assert sorted(ids(got)) == ["CVE-2021-0001", "CVE-2021-0003"] and {one["id"]: one["source"] for one in got["work"]}["CVE-2021-0003"] == "test"


def test_every_word_for_what_is_open_is_one_that_a_flaw_waits_for():
    _, flaws, _ = backlog.read()
    assert backlog.OPEN <= {need for one in flaws for needs in (one["check"], one["test"]) if isinstance(needs, list) for need in needs}


def test_the_score(content, listed):  # noqa: F811
    """Section 2 of docs/BACKLOG.md. A batch is a program and a condition, and each flaw behind it counts."""
    one = flaw("CVE-2021-0001", ransomware=True, added="2026-05-01")
    assert [backlog.points(x) for x in (one, one | {"row": False}, one | {"comes": "open"}, one | {"ransomware": False}, one | {"added": "2025-12-31"})] == [60, 50, 50, 40, 50]
    some, _ = backlog.batches(content, DAY, path=listed(one, flaw("CVE-2021-0002"), flaw("CVE-2021-0003", condition="mod_y is on"), flaw("CVE-2021-0004", program="mongod", condition="zlib is on")))
    assert [(b["program"], b["condition"], len(b["flaws"]), b["score"]) for b in some] == [("httpd", "mod_x is on", 2, round((60 + 30) * 1.5 / 3 / 1.55, 1)), ("httpd", "mod_y is on", 1, round(30 * 1.5 / 3 / 1.55, 1)), ("mongod", "zlib is on", 1, round(30 / 3 / 1.55, 1))]


def test_six_places_stay_with_the_daily_agent(content, listed):  # noqa: F811
    path = listed(*(flaw(f"CVE-2021-{n}") for n in range(1000, 1010)))
    assert len(backlog.make(content, DAY, asking([], {}), path=path)["work"]) == onlyadds.OF_LANES
    for number in range(4):
        ledger.add(made(f"CVE-2022-{number:04}", day="2027-01-02", run="backlog", **{"from": "attacked"}), content / "ledger.jsonl")
    assert len(backlog.make(content, DAY, asking([], {}), path=path)["work"]) == 2
    for number in range(8):
        ledger.add(made(f"CVE-2023-{number:04}", day="2027-01-02"), content / "ledger.jsonl")
    got = backlog.make(content, DAY, asking([], {}), path=path)
    assert got["work"] == [] and "10 more can be built, and there is no place for them today" in backlog.text(got)


def test_the_daily_agent_takes_the_rest_when_its_own_list_is_at_its_end(origin, clone, monkeypatch, capsys):  # noqa: F811
    here = clone("one", "daily/2027-01-02")
    lists = {worklist.KEV: {"vulnerabilities": [{"cveID": "CVE-2020-1000", "dateAdded": "2020-01-01"}]}, worklist.DEBIAN_TRACKER_DATA_URL: {"nginx": {"CVE-2020-1000": {}}}}
    monkeypatch.setattr(worklist, "online", lambda work: lists.get)
    monkeypatch.setattr(worklist, "of_doors", lambda *a, **k: [])
    monkeypatch.setattr(worklist, "of_conditions", lambda *a, **k: [])
    monkeypatch.setattr(cli, "_hub", lambda args: object())
    monkeypatch.setattr(cli.readings, "of_build", lambda work, hub: None)
    assert cli.main(["worklist", "--run", "daily", "--day", "2027-01-02", "--content", str(here / "content"), "--work", str(here / "work"), "--out", str(here / "list.json")]) == 0
    got = json.loads((here / "list.json").read_text())
    assert ids(got)[0] == "CVE-2020-1000" and len(got["work"]) == worklist.MOST and "Here a setting decides" in got["work"][1]["why"]


def test_every_program_that_the_list_calls_buildable_has_its_machines():
    _, flaws, _ = backlog.read()
    assert {one["program"] for one in flaws if one["check"] == []} <= worklist.SOURCES.keys()


# --- the page ----------------------------------------------------------------------------------------------


def published(tmp_path, *, signed: bool = True, until: str = "2027-01-10T00:00:00Z"):
    """What scanners pull, with one check that reads a setting, a real test and answers about one system."""
    home = tmp_path / "live"
    (home / "detections").mkdir(parents=True)
    (home / "added/detections").mkdir(parents=True)
    _, flaws, _ = backlog.read()
    name, door = next(one["id"] for one in flaws if one["check"] == []), next(one["id"] for one in flaws if one["test"] == "there")
    answers = [{"kind": "applies", "conditions": 2}, {"condition": "a", "shape": "person"}, {"condition": "n", "shape": "not-read-yet"}, {"package": "x", "ids": ["2099-0001", "2099-0002"], "all": ["a", "n"], "checked_by": ["checker"]},
               {"package": "x", "ids": ["2099-0003"], "all": ["a"], "checked_by": []}, {"package": "x", "ids": ["2099-0004"], "all": ["n"], "checked_by": []}]  # fmt: skip
    (home / "a.gz").write_bytes(gzip.compress("\n".join(map(json.dumps, answers)).encode()))
    (home / f"added/detections/{name}.json").write_text(json.dumps({"id": name, "exposure": {"any": []}, "applicability": {"rows": [{"ecosystem": "deb"}]}}))
    index = {"expires_at": until, "entries": []}
    (home / "index.json").write_text(json.dumps(index | {"bundles": [{"kind": "rows", "distro": "debian", "release": "13", "path": "r"}, {"kind": "applies", "distro": "debian", "release": "13", "path": "a.gz"}]}))
    (home / "added/index.json").write_text(json.dumps(index | {"entries": [{"id": name, "path": f"detections/{name}.json"}]}))
    (home / "added" / realtests.FILE).write_text(json.dumps({"tests": [{"id": "x", "flaws": [{"id": door}]}]}))
    for place in ("", "added/"):
        if signed:
            (home / f"{place}index.json.sig").write_text("{}")
    (home / "added" / realtests.SIGNATURE).write_text("{}")
    return home


def test_what_scanners_get_is_what_was_signed(tmp_path):
    now = datetime(2027, 1, 2, tzinfo=timezone.utc)
    read = lambda home: (lambda path: (home / path).read_bytes() if (home / path).is_file() else None)  # noqa: E731
    got = progress.live(read(published(tmp_path / "a")), now, set())
    assert got.why == "" and list(got.checks.values()) == [True] and len(got.tested()) == 1 and got.systems == ["debian 13"]
    assert got.answers == {"debian 13": {"CVE-2099-0001": True, "CVE-2099-0002": True, "CVE-2099-0003": False}}, "a flaw of which nobody knows what it takes has no answer"
    for home, why in ((published(tmp_path / "b", signed=False), "it has no signature"), (published(tmp_path / "c", until="2027-01-01T00:00:00Z"), "it was good until 2027-01-01"), (tmp_path / "none", "nothing is there")):
        got = progress.live(read(home), now, set())
        assert not got.checks and not got.answers and got.why == f"the release: {why}; the daily checks: {why}", "every scanner refuses it"


def test_a_check_about_another_program_is_no_answer(content):  # noqa: F811
    """CVE-2020-1472 is about Samba in our check, and about Windows on CISA's list. It counted as the first answer about a setting."""
    check = {"id": "CVE-2020-1472", "exposure": {"any": []}, "applicability": {"rows": [{"ecosystem": "deb", "package": "samba"}]}}
    assert progress._asks(check, {"CVE-2020-1472"}) is None and progress._asks(check, set()) is True and progress._asks(check | {"applicability": {"rows": [{"ecosystem": "product"}]}}, {"CVE-2020-1472"}) is True
    here = progress.waiting(tree.CODE / "content", {one["id"] for one in backlog.read()[1] if one["place"] == "win"})
    assert here.checks["CVE-2020-1472"] is None and here.answered({"CVE-2020-1472"}) == set()


def test_the_page(origin, clone, tmp_path):  # noqa: F811
    here = clone("one", "daily/2027-01-02")
    for one in (made("CVE-2026-0001", day="2027-01-02"), made("CVE-2026-0002", day="2026-12-01", run="backlog", check={"sha256": "0" * 64, "says": "version"}), line("CVE-2026-0003", needs=["a-product-for-the-lab"])):
        ledger.add(one, here / "content/ledger.jsonl")
    cost = tmp_path / "cost.jsonl"
    packet = {"packet": "openssh-1", "day": "2027-01-02", "system": "debian 13", "flaws": 56, "dollars": 14.0, "agreed": 50, "accepted": 48, "known": 5, "known_wrong": 1, "found_wrong": 2, "again": 3}
    cost.write_text(json.dumps(packet) + "\n" + json.dumps(packet | {"packet": "openssh-2", "flaws": 44, "dollars": 11.0}) + "\n")
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"generated_at": "2027-01-02T10:00:00Z", "targets": [{"transport": "ssh", "facts_summary": {"os": {"pretty_name": "Debian 13"}}, "findings": [{"applies": {"answer": "yes"}}, {"applies": {"answer": "not_checked"}}, {}]}]}))
    page = progress.page(here / "content", DAY, published=published(tmp_path), readings=cost, scans=[scan])
    assert "| Attacked flaws where a setting decides, with an answer | 1 | 0 | 389 |" in page and "| Attacked flaws whose door can be tried without harm, with a test | 1 | 0 | 130 |" in page
    assert "| daily | all | 1 | 1 | 0 | 0 | 0 | 0 | 1 |" in page and "| backlog | the last 7 days | 0 | 0 | 0 | 0 | 0 | 0 | 0 |" in page and "Last line: daily 2027-01-02, backlog 2026-12-01." in page
    assert "| debian 13 | 2 | 100 | 25.00 dollars | 25 cents | 100 | 96 | 2 of 10 | 4 | 6 |" in page
    assert "| Debian 13 | 2027-01-02 | 3 | 1 | 0 | 0 | 0 | 2 | 67% |" in page, "a finding without an answer was not checked"
    assert "\u2014" not in page
    cost.write_text(json.dumps({"packet": "x", "system": "debian 13"}))
    with pytest.raises(PipelineError, match="the line about x lacks day, flaws"):
        progress.page(here / "content", DAY, published=tmp_path, readings=cost)


def test_what_code_has_settled_was_not_tried(content):  # noqa: F811
    """Whoever changes a sentence of worklist.make finds out here that the page counts with it."""
    ask = asking([("CVE-2026-0002", "2026-12-31"), ("CVE-2026-0005", "2026-12-28"), ("CVE-2026-0006", "2026-12-28"), ("CVE-2026-94182", "2026-12-28")], {"chromium": ["CVE-2026-0005"], "grafana": ["CVE-2026-0006"]})
    document = worklist.make(content, DAY, ask, most=1)
    assert worklist.put_off(document, "daily", content) == 4 and all(progress.by_code(one) for one in ledger.read(content / "ledger.jsonl"))
    assert not progress.by_code(line("CVE-2026-0003")) and not progress.by_code(made("CVE-2026-0003"))


def test_the_page_from_the_branch_of_scanners(origin, clone, tmp_path):  # noqa: F811
    here, home = clone("one", "daily/2027-01-02"), published(tmp_path)
    assert "nothing is there" in progress.page(here / "content", DAY)
    git(here, "switch", "--quiet", "--orphan", "content-live")
    home.rename(here / "content")
    git(here, "add", "-A")
    git(here, "commit", "--quiet", "-m", "live")
    git(here, "push", "--quiet", "origin", "content-live")
    git(here, "switch", "--quiet", "daily/2027-01-02")
    assert "| Attacked flaws where a setting decides, with an answer | 1 | 0 | 389 |" in progress.page(here / "content", DAY)
    assert git(here, "status", "--porcelain") == ""
