"""Who works on which flaw, with one origin and two clones: two runs that start in the same minute, a run that died, and a list that somebody has broken."""

import json
import threading
from datetime import datetime, timedelta, timezone

import pytest

from provaforge import ledger
from provaforge.daily import claims, cli, preflight, publish, tree, worklist
from provaforge.util import PipelineError

from .standin import StandIn
from .test_publish import DAY, clone, git, go, main_of, origin, put_off  # noqa: F401 - fixtures

NOW = datetime(2027, 1, 6, 9, 0, tzinfo=timezone.utc)
SOME = [("CVE-2026-0001", "kev"), ("CVE-2026-0002", "attacked")]


def names(at, run: str = "", now=NOW) -> set[str]:
    tree.fetch(at)
    return {one.id for one in claims.open_(at, run=run, now=now)}


def test_what_one_run_has_taken_no_other_one_takes(origin, clone):  # noqa: F811
    one, two = clone("one", "daily/2027-01-06"), clone("two", "backlog/2027-01-06")
    assert claims.take(SOME, "daily", one, now=NOW) == [] == claims.take(SOME, "daily", one, now=NOW), "its own claim stops no run"
    assert claims.take([*SOME[1:], ("CVE-2026-0003", "attacked")], "backlog", two, now=NOW) == ["CVE-2026-0002"]
    assert names(two) == {"CVE-2026-0001", "CVE-2026-0002"}, "all or nothing: the third one was not taken either"
    assert claims.take([("CVE-2026-0003", "attacked")], "backlog", two, now=NOW) == [] and len(names(one)) == 3
    (first, second) = claims.lines("backlog", two, now=NOW)
    assert (first["state"], first["again"], first["run"], first["why"]) == ("put_off", "2027-01-13", "daily", "The run on daily/2027-01-06 works on it since 2027-01-06T09:00:00Z.")
    assert git(origin, "log", "--format=%s", "claims").splitlines() == ["backlog/2027-01-06: CVE-2026-0003", "daily/2027-01-06: CVE-2026-0001, CVE-2026-0002"]
    assert git(two, "status", "--porcelain") == "" and git(two, "branch", "--show-current") == "backlog/2027-01-06", "the list is written beside the work, and not in it"


def test_many_that_start_in_the_same_moment_never_share_a_flaw(origin, clone):  # noqa: F811
    """Eight sessions want the same flaws at once. Before this each one pushed into its own branch and none saw another one."""
    here = [clone(f"s{n}", f"{'daily' if n % 2 else 'backlog'}/2027-01-06") for n in range(8)]
    wanted = [f"CVE-2026-{n}" for n in range(1000, 1024)]
    got: dict[int, list[str]] = {}
    trouble, start = [], threading.Barrier(8)

    def run(number: int) -> None:
        try:
            start.wait()
            while True:
                taken = names(here[number], now=claims._now())
                mine = [name for name in wanted if name not in taken][:2]
                if not claims.take([(name, "attacked") for name in mine], "daily" if number % 2 else "backlog", here[number]):
                    got[number] = mine
                    return
        except Exception as exc:  # noqa: BLE001
            trouble.append(exc)

    threads = [threading.Thread(target=run, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    everything = [name for some in got.values() for name in some]
    assert not trouble and len(everything) == 16 == len(set(everything)), (trouble, got)


def test_a_claim_ends_with_the_line_about_the_flaw(origin, clone):  # noqa: F811
    one, two = clone("one", "daily/2027-01-06"), clone("two", "backlog/2027-01-06")
    ledger.add(put_off("CVE-2026-0001", day="2026-10-01", again="2027-01-01"), one / "content/ledger.jsonl")
    tree.save(DAY, one)
    claims.take(SOME, "daily", one, now=NOW)
    assert names(two) == {"CVE-2026-0001", "CVE-2026-0002"}, "an older line is no answer: the flaw was due, and that is why it was taken"
    ledger.add(put_off("CVE-2026-0001"), one / "content/ledger.jsonl")
    assert names(two) == {"CVE-2026-0001", "CVE-2026-0002"}, "nobody else knows it before it is pushed"
    tree.save(DAY, one)
    assert names(two) == {"CVE-2026-0002"} and claims.take([("CVE-2026-0001", "attacked")], "backlog", two, now=NOW) == []


def test_a_claim_is_not_over_for_somebody_who_has_not_seen_the_newest_line(origin, clone):  # noqa: F811
    """The one who claims has seen a line that the other one does not know yet. Another line than the newest one that I know is no newer one."""
    one, two = clone("one", "daily/2027-01-06"), clone("two", "backlog/2027-01-06")
    ledger.add(put_off("CVE-2026-0001", day="2026-10-01", again="2027-01-01"), one / "content/ledger.jsonl")
    tree.save(DAY, one)
    ledger.add(put_off("CVE-2026-0001", day="2026-12-01", again="2027-01-02"), one / "content/ledger.jsonl")  # not pushed
    claims.take(SOME[:1], "daily", one, now=NOW)
    assert names(two) == {"CVE-2026-0001"}


def test_a_run_that_died_holds_nothing_up_for_ever(origin, clone):  # noqa: F811
    dead = clone("dead", "daily/2027-01-06")
    claims.take(SOME, "daily", dead, now=NOW)
    lane, morning = clone("lane", "backlog/2027-01-07"), clone("morning", "daily/2027-01-07")
    day = NOW + timedelta(hours=24)
    assert names(lane, "backlog", day) == {"CVE-2026-0001", "CVE-2026-0002"} and names(morning, "daily", day) == set(), "the next daily run takes what is attacked today"
    assert claims.take(SOME, "backlog", lane, now=day) and claims.take(SOME[:1], "daily", morning, now=day) == []
    assert [one.branch for one in claims.open_(morning, now=day) if one.id == "CVE-2026-0001"] == ["daily/2027-01-07"], "it does not stand there twice"
    later = NOW + timedelta(days=7, minutes=1)
    assert names(lane, "backlog", later) == {"CVE-2026-0001"} and claims.take(SOME[1:], "backlog", lane, now=later) == []
    assert b"dead" not in tree._blob("origin/claims", claims.FILE, lane) and len(claims.parse(claims._list(lane), later)) == 2, "what is over goes out of the list"


def test_two_sessions_on_one_branch_are_two(origin, clone):  # noqa: F811
    """A task that starts twice gives both the same name of a branch."""
    one, two = clone("one", "daily/2027-01-06"), clone("two", "daily/2027-01-06")
    claims.take(SOME[:1], "daily", one, now=claims._now())
    assert claims.take(SOME[:1], "daily", two) == ["CVE-2026-0001"]
    assert claims.end(two) == ["CVE-2026-0001"] and claims.take(SOME[:1], "daily", two) == [], "when somebody knows that the other one is over"


def test_an_answer_about_a_flaw_holds_up_no_check(origin, clone):  # noqa: F811
    reads, builds = clone("reads", "readings/openssh"), clone("builds", "daily/2027-01-06")
    assert claims.take([("openssh-1", "by-name"), SOME[0]], "readings", reads, now=NOW) == [] == claims.take(SOME, "daily", builds, now=NOW)
    assert claims.take([("openssh-1", "by-name")], "readings", clone("other", "readings/openssh"), now=NOW) == ["openssh-1"]
    tree.fetch(reads)
    assert claims.lines("daily", builds, now=NOW) == [] and len(claims.lines("backlog", reads, now=NOW)) == 2


def test_a_list_that_somebody_has_broken_stops_nobody(origin, clone):  # noqa: F811
    here = clone("one", "daily/2027-01-06")
    good = {"id": "CVE-2026-0001", "run": "backlog", "source": "attacked", "branch": "backlog/x", "by": "aa", "at": "2027-01-06T08:00:00Z", "last": ""}
    bad = [good | {"at": "2030-01-01T00:00:00Z"}, good | {"at": "soon"}, good | {"run": "king"}, good | {"id": "x; rm"}, {"id": 1}, good | {"more": "x"}, good | {"branch": "x" * 200}, *(good | {"id": f"CVE-2026-{n}", "by": "flood"} for n in range(1000, 1200))]
    raw = b"{broken\n" + b"".join(json.dumps(one).encode() + b"\n" for one in [*bad, good])
    found = claims.parse(raw, NOW)
    assert len(found) == claims.MOST + 1 and "CVE-2026-0001" in {one.id for one in found}, "one session cannot take everything, and nobody takes it from a day that has not come"
    tree.fetch(here)
    assert claims._write(found, "x", here) == (True, "") and claims.take(SOME, "daily", here, now=NOW) == ["CVE-2026-0001"]


def test_when_nobody_can_be_told(origin, clone, monkeypatch):  # noqa: F811
    here = clone("one", "daily/2027-01-06")
    hook = origin / "hooks/pre-receive"
    hook.write_text("#!/bin/sh\nexit 1\n")
    hook.chmod(0o755)
    with pytest.raises(claims.Unclaimed, match="cannot be written"):
        claims.take(SOME, "daily", here, sleep=lambda _: None)


# --- the steps of a run ------------------------------------------------------------------------------


@pytest.fixture
def lists(monkeypatch):
    """The public lists: eight attacked flaws in nginx."""
    flaws = [f"CVE-2020-{n}" for n in range(1000, 1008)]
    answers = {worklist.KEV: {"vulnerabilities": [{"cveID": name, "dateAdded": "2020-01-01"} for name in flaws]}, worklist.DEBIAN_TRACKER_DATA_URL: {"nginx": {name: {} for name in flaws}}}
    monkeypatch.setattr(worklist, "online", lambda work: answers.get)
    monkeypatch.setattr(cli, "_hub", lambda args: object())
    monkeypatch.setattr(cli.readings, "of_build", lambda work, hub: None)


def work_of(at, run: str, capsys, *more: str) -> tuple[list[str], str, int]:
    code = cli.main(["worklist", "--run", run, "--write", "--day", "2027-01-06", "--content", str(at / "content"), "--work", str(at / "work"), "--out", str(at / "work/list.json"), *more])
    said = capsys.readouterr()
    return [one["id"] for one in json.loads((at / "work/list.json").read_text())["work"]] if code == 0 else [], said.out + said.err, code


def test_the_list_of_the_day_is_claimed_by_itself(origin, clone, lists, capsys):  # noqa: F811
    """The texts of the daily run name no claim: the step that it has does it."""
    one = clone("one", "daily/2027-01-06")
    (first, said, _) = work_of(one, "daily", capsys)
    assert len(first) == 6 and "told" not in said and names(one, now=claims._now()) == set(first)
    two = clone("two", "daily/2027-01-06")
    (second, _, _) = work_of(two, "daily", capsys)
    assert second and not set(first) & set(second)
    assert ledger.read(one / "content/ledger.jsonl") == [], "what it takes is in the list of claims, and not in the ledger before it was looked at"


def test_a_daily_run_works_without_the_list_and_a_lane_does_not(origin, clone, lists, capsys, monkeypatch):  # noqa: F811
    monkeypatch.setattr(claims, "take", lambda *a, **k: (_ for _ in ()).throw(claims.Unclaimed("the list of claims cannot be written: 403")))
    (some, said, code) = work_of(clone("one", "daily/2027-01-06"), "daily", capsys)
    assert code == 0 and len(some) == 6 and "Nobody could be told what this run takes" in said and "403" in said
    (_, said, code) = work_of(clone("two", "backlog/2027-01-06"), "backlog", capsys)
    assert code == 1 and "a lane is the guest here. So nothing was taken" in said


def test_a_branch_that_is_none_of_a_run_claims_nothing(origin, clone, lists, capsys):  # noqa: F811
    here = clone("one", "my-work")
    (some, said, _) = work_of(here, "daily", capsys)
    assert some and "my-work is no branch of a run" in said and not git(origin, "branch", "--list", "claims")


def test_a_spare_flaw_that_somebody_else_has_is_not_taken(tmp_path, monkeypatch):
    document = {"day": "2027-01-06", "work": [{"id": "CVE-2026-1001", "source": "condition", "why": "A condition. B"}], "spare": [{"id": "CVE-2026-2", "source": "condition"}, {"id": "CVE-2026-3", "source": "condition"}]}
    monkeypatch.setattr(worklist, "conditions", lambda: [{"named": "nothing", "flaws": ["CVE-2026-1001"]}])
    monkeypatch.setattr("provaforge.forge.front.pages.load", lambda work, cve: (None, [{"text": "a page"}]))
    got, told = worklist.sift(document, tmp_path, tmp_path, "daily", lambda name, source: name == "CVE-2026-2")
    assert told == ["CVE-2026-1001"] and [one["id"] for one in got["work"]] == ["CVE-2026-3"] and got["spare"] == []


# --- the lane beside the daily agent ---------------------------------------------------------------------


def test_the_daily_run_leaves_the_branch_of_a_lane_at_work(origin, clone):  # noqa: F811
    """With backlog/ among the branches of the daily agent it took the one of a lane at work, and the next push of that lane was refused."""
    lane, line = clone("lane", "backlog/2027-01-06"), put_off("CVE-2026-0001", run="backlog", **{"from": "attacked"})
    ledger.add(line, lane / "content/ledger.jsonl")
    tree.save(DAY, lane)
    clone("daily", "daily/2027-01-06")
    tree.fetch()
    (left,) = tree.left()
    assert left.lane == "backlog" and [one["id"] for one in left.lines] == ["CVE-2026-0001"], "what the lane has settled counts for the daily agent"
    told = preflight.earlier(DAY)
    assert told.state == "ok" and "backlog/2027-01-06 (1 lines, 0 made). Leave it" in told.text and "git switch" not in told.text
    told = preflight.earlier(DAY, "backlog")
    assert told.state == "weak" and "git switch -C backlog/2027-01-06" in told.text, "the next run of the lane goes on with it"
    ledger.add(line | {"id": "CVE-2026-0002"}, lane / "content/ledger.jsonl")
    assert tree.save(DAY, lane) == "backlog/2027-01-06 is on GitHub"


def test_the_lane_brings_its_work_into_main_like_the_daily_run(origin, clone):  # noqa: F811
    lane, daily, hub = clone("lane", "backlog/2027-01-06"), clone("daily", "daily/2027-01-06"), StandIn(origin)
    ledger.add(put_off("CVE-2026-0001", run="backlog", **{"from": "attacked"}), lane / "content/ledger.jsonl")
    ledger.add(put_off("CVE-2026-0002"), daily / "content/ledger.jsonl")
    for here in (lane, daily):
        code, said = go(hub, here)
        assert code == 0, said
    assert {one["title"] for one in hub.state["pulls"]} == {"Checks of the backlog, 2027-01-06", "Checks of 2027-01-06"}
    assert "CVE-2026-0001" in main_of(origin) and "CVE-2026-0002" in main_of(origin)
    ledger.add(put_off("CVE-2026-0003"), lane / "content/ledger.jsonl")
    code, said = go(hub, lane)
    assert code == 1 and "says that the run was daily, and this is the branch backlog/2027-01-06" in said


def test_the_settings_of_the_repository_are_for_no_lane(clone, monkeypatch):  # noqa: F811
    for branch in ("backlog/1", "readings/1", "rows/1"):
        clone(branch.replace("/", "-"), branch)
        with pytest.raises(PipelineError, match="this is the branch of a run"):
            publish._person()
