"""The daily run and a new build of the kernel: two readers about what code could not carry, and a pull request that only the owner takes in."""

from __future__ import annotations

import copy
import json
import re
import subprocess
from pathlib import Path

import pytest
from test_applies import flaws, put
from test_applies_follow import FILE, NEW, NEWER, OLD, TREES, carried_of, offer, site, versions_of  # noqa: F401  (site is a fixture)
from test_applies_same import CODE, GATES

from provaforge import onlyadds
from provaforge.applies import carry, work
from provaforge.daily import cli, github, readings, tree, worklist
from provaforge.daily.tests.standin import StandIn
from provaforge.util import PipelineError, parse_json, read_json

NAME, BRANCH = f"{readings.WHERE}debian-13.jsonl", f"readings/{NEWER}"
LINE = "\treturn t->a + 1;"  # what NEWER has changed in the flaw


def git(at: Path, *argv: str) -> str:
    return subprocess.run(["git", *argv], cwd=at, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def origin(tmp_path, site, monkeypatch):  # noqa: F811
    """A repository whose main has answers for OLD, and a Debian that has NEWER."""
    offer(site, [OLD, NEW, NEWER])
    monkeypatch.setattr(work, "Downloads", lambda place, **_: site.downloads(place))
    monkeypatch.setattr(work.places, "records", lambda *_, **__: {})  # the texts of the kernel developers need git and the network
    first = tmp_path / "start"
    put(first / NAME, FILE)
    (first / "content").mkdir()
    (first / "content/ledger.jsonl").write_bytes(b"")
    (first / ".gitignore").write_text("work/\n")
    git(first, "init", "--quiet", "--initial-branch=main")
    for key, value in (("user.name", "Jane Example"), ("user.email", "jane@example.org")):
        git(first, "config", key, value)
    git(first, "add", "-A")
    git(first, "commit", "--quiet", "-m", "first")
    (tmp_path / "o").mkdir()
    git(tmp_path, "clone", "--quiet", "--bare", "start", "o/r.git")
    return tmp_path / "o/r.git"


@pytest.fixture
def session(origin, tmp_path, monkeypatch):
    """A fresh session: a clone on the branch of the day."""

    def make(name: str) -> Path:
        here = tmp_path / name
        git(tmp_path, "clone", "--quiet", str(origin), name)
        git(here, "config", "user.name", "Jane Example")
        git(here, "config", "user.email", "jane@example.org")
        git(here, "switch", "--quiet", "-c", "daily/2027-01-06", "origin/main")
        monkeypatch.setattr(tree, "CLONE", here)
        return here

    return make


def step(here: Path, **more) -> tuple[int, str]:
    said: list[str] = []
    return readings.go_on(here / "work", say=lambda text: said.append(str(text)), **more), "\n".join(said)


def answer(here: Path, who: str, holds: str = "yes", line: str = LINE, cve: str = "CVE-2099-0001", why: str = "The function returns another number and asks nobody.") -> None:
    folder = here / "work/readings" / NEWER / cve / who
    (folder / "answer.json").write_text(json.dumps({"flaws": [{"flaw": cve, "holds": holds, "why": why, "line": line}]}))


def lines(here: Path, ref: str = "") -> list[dict]:
    raw = git(here, "show", f"{ref}:{NAME}") if ref else (here / NAME).read_text()
    return [parse_json(line) for line in raw.splitlines()]


def test_two_readers_and_the_owner(session, origin, capsys):
    here, hub = session("one"), StandIn(origin)
    code, said = step(here)
    assert code == 3 and git(here, "branch", "--show-current") == BRANCH, said
    folders = [Path(line.split(" in ")[1]) for line in said.splitlines() if line.startswith("waiting")]
    assert [f.name for f in folders] == ["first", "second"]
    given = [{p.name: p.read_text() for p in sorted(f.iterdir())} for f in folders]
    assert given[0] == given[1] and set(given[0]) == {"README.md", "packet.json", "CVE-2099-0001.md", "CVE-2099-0001.code.txt", "CVE-2099-0001.1.diff"}
    about = given[0]["CVE-2099-0001.md"]
    assert "It is open. When it is so: It is open. When it is not: It is shut." in about and "net/thing.c: flawed changed" in about and f"What was read for {NEW}" in about
    shown = given[0]["CVE-2099-0001.code.txt"]
    assert LINE in shown and "static long thing_ioctl" in shown and "thing_start" in shown and "may_use(struct thing" not in shown, "the flaw and what leads to it, and nothing else"
    assert f"+{LINE}" in given[0]["CVE-2099-0001.1.diff"] and f"Debian has {NEWER} now" in given[0]["README.md"]
    # What code could carry is on GitHub already, so a session that ends here loses nothing.
    assert versions_of(lines(here, f"origin/{BRANCH}"))["2099-0002"] == [OLD, NEW, NEWER]

    answer(here, "first")
    assert step(here)[0] == 3 and versions_of(lines(here))["2099-0001"] == [OLD, NEW], "one reader is none"
    answer(here, "second", line="+" + LINE)
    code, said = step(here)
    assert code == 0 and "CVE-2099-0001: yes and yes. Written down" in said, said
    assert versions_of(lines(here))["2099-0001"] == [OLD, NEW, NEWER] and carried_of(lines(here))["2099-0001"] == [NEW], "it was read, and not carried"
    assert lines(here)[0]["feed_time"] > FILE[0]["feed_time"] and lines(here)[1:3] == FILE[1:3], "no condition changes"
    assert work.job(here / NAME, here / "work/applies") is None

    git(here, "switch", "--quiet", BRANCH)
    assert readings.publish(github.GitHub("o/r", hub), here / "work", say=print) == 0
    pull = hub.state["pulls"][0]
    assert (pull["branch"], pull["title"], pull["state"]) == (BRANCH, f"Readings for the kernel {NEWER}", "open") and pull["body"].endswith(readings.LAST_LINE)
    assert "| CVE-2099-0001 | yes: The function returns another number" in pull["body"] and "is red here, and that is right" in pull["body"] and f"origin/{BRANCH}:refs/heads/kernel-{NEWER}" in pull["body"]
    assert not any("merge" in line or line.startswith("PUT") for line in hub.state["asked"]) and versions_of(lines(here, "origin/main"))["2099-0001"] == [OLD]
    assert git(here, "branch", "--show-current") == "daily/2027-01-06", "the digest reads the ledger of the day"
    assert "has the answers of two readers about 1 flaws" in (here / tree.FOR_THE_OWNER).read_text()
    # The rule for pull requests lets nothing of it through.
    git(here, "switch", "--quiet", BRANCH)
    names = git(here, "diff", "--name-only", "origin/main...HEAD").split()
    assert names == [NAME, readings.WHERE + readings.TOLD] and all(onlyadds.file_problems(name, "modified", b"{}", b"{}") == ["a run without a person may not touch this file"] for name in names)
    with pytest.raises(PipelineError, match="a run works on daily/ or weekly/"):
        tree.save(onlyadds._today())


@pytest.mark.parametrize("first, second, said", [
    ({}, {"holds": "no", "why": "The number can be any now \u2014 see `t->a` | @somebody."}, "yes and no"),
    ({"holds": "cannot_tell"}, {}, "cannot tell and yes"),
    ({}, {"line": "return t->a + 2;"}, "yes and cannot tell"),  # a line that stands nowhere
    ({}, {"line": ""}, "yes and cannot tell"),
    ({}, {"line": "+++ 6.12.3-1/net/thing.c"}, "yes and cannot tell"),  # not one of the code
])
def test_anything_but_two_times_yes_leaves_the_flaw(session, origin, first, second, said):
    here, hub = session("one"), StandIn(origin)
    step(here)
    answer(here, "first", **first)
    answer(here, "second", **second)
    code, text = step(here)
    assert code == 0 and f'{said}. It stays "Not checked"' in text and versions_of(lines(here))["2099-0001"] == [OLD, NEW], text
    told = [parse_json(line) for line in (here / readings.WHERE / readings.TOLD).read_text().splitlines()]
    assert [(one["id"], one["build"], " and ".join(w.replace("_", " ") for w in one["holds"])) for one in told] == [("CVE-2099-0001", NEWER, said)]
    assert not re.search("[\u2014`|@]", " ".join(told[0]["why"]))
    # The next day nobody asks about it again. What the day before has written is taken up.
    later = session("two")
    code, text = step(later)
    assert code == 0 and "two readers of a run did not both say yes: 1 (CVE-2099-0001)" in text and git(later, "log", "-1", "--format=%s") == f"Readings for the kernel {NEWER}", text
    assert readings.publish(github.GitHub("o/r", hub), later / "work", say=print) == 0 and "1 flaws stay \"Not checked\"" in hub.state["pulls"][0]["body"]


def test_an_answer_without_its_form_is_none(session):
    here = session("one")
    step(here)
    answer(here, "first")
    (here / "work/readings" / NEWER / "CVE-2099-0001/second/answer.json").write_text('{"flaws": [{"flaw": "CVE-2099-0009", "holds": "yes"}]}')
    code, said = step(here)
    assert code == 0 and "yes and cannot tell" in said and versions_of(lines(here))["2099-0001"] == [OLD, NEW]


def test_what_somebody_has_taken_back_is_not_asked(session, origin, tmp_path):
    """The one who took it back reads it again. Two readers who see only the change cannot know what he has found."""
    now = copy.deepcopy(FILE)
    now[3] = {**FILE[3], "ids": ["2099-0002", "2099-0003"]}
    now.insert(3, {**FILE[3], "ids": ["2099-0001"], "not": [NEW]})
    now[0]["schema_version"] = "1.1"
    start = tmp_path / "start"
    put(start / NAME, now)
    git(start, "commit", "--quiet", "-am", "Take an answer back")
    git(start, "push", "--quiet", str(origin), "main")
    here = session("one")
    code, said = step(here)
    assert code == 0 and "somebody has taken the answer back: 1 (CVE-2099-0001)" in said, said
    with pytest.raises(PipelineError, match="somebody has taken it back"):
        carry.with_read(lines(here), "linux", {"2099-0001"}, NEWER)
    # And nobody takes that sentence out.
    text = (here / NAME).read_text()
    (here / NAME).write_text(text.replace(f'"not":["{NEW}"],', ""))
    assert any("taken back the answers of 2099-0001, and that is gone" in one for one in readings.problems())


def test_a_gate_that_changed_is_looked_at_once(session, site, monkeypatch):  # noqa: F811
    monkeypatch.setitem(TREES, NEWER, {**TREES[NEW], "kernel/gate.c": TREES[NEW]["kernel/gate.c"].replace("return sysctl_gate;", "return sysctl_gate && 1;")})
    offer(site, [OLD, NEW, NEWER])
    here = session("one")
    code, said = step(here)
    assert code == 0 and "FIRST: the gate of the-gate changed: kernel/gate.c, ask_gate. 2 flaws wait for it" in said and "waiting" not in said, said
    # Somebody has read the gate and tried it in the new build. The same command carries them all then.
    gates = copy.deepcopy(GATES)
    gates["gates"]["the-gate"]["read_again"] = [NEWER]
    monkeypatch.setattr(carry, "load", lambda old=carry.load(): {**old, "gates": gates})
    assert any("has changed since, such as a gate" in one for one in readings.problems()), "the digests are those of before"
    code, said = step(here)
    assert code == 0 and carried_of(lines(here))["2099-0001"] == [NEW, NEWER] == carried_of(lines(here))["2099-0002"] and not readings.problems(), said


def test_this_branch_has_answers_and_nothing_else(session, origin):
    here, hub = session("one"), github.GitHub("o/r", StandIn(origin))
    (here / "content/ledger.jsonl").write_text("{}\n")
    with pytest.raises(PipelineError, match="Save the checks of the day first"):
        step(here)
    git(here, "checkout", "--", "content/ledger.jsonl")
    with pytest.raises(PipelineError, match="this is the branch daily/2027-01-06"):
        readings.publish(hub, here / "work")
    step(here)
    (here / "CLAUDE.md").write_text("Another contract.\n")
    for go in (lambda: step(here), lambda: readings.publish(hub, here / "work")):
        with pytest.raises(PipelineError, match="CLAUDE.md"):
            go()
    (here / "CLAUDE.md").unlink()
    text = (here / NAME).read_text()
    (here / NAME).write_text(text.replace('"approved_by":null', '"approved_by":"Jane Example"', 1))
    with pytest.raises(PipelineError, match="the-gate names somebody who approved it"):
        readings.publish(hub, here / "work")
    (here / NAME).write_text(text.replace('"checked_by":["checker"],', "", 1))
    with pytest.raises(PipelineError, match="nothing was published"):
        readings.publish(hub, here / "work")
    # Nobody has read anything, and what code carries needs no pull request.
    (here / NAME).write_text(text)
    assert readings.publish(hub, here / "work") == 0 and git(here, "branch", "--show-current") == "daily/2027-01-06"


def test_twelve_a_day_and_those_that_can_protect_first():
    def one(number: int, *files: str, gate: str = "", code: str = "code", cut: bool = False) -> dict:
        return {"cve": f"CVE-2099-{number:04}", "read_for": OLD, "build": NEW, "why": [f"the gate of {gate} changed: kernel/gate.c"] if gate else ["x changed"], "difference": {f: "text" + (work.CUT if cut else "") for f in files}, "code": code}

    body = [flaws([f"2099-{n:04}" for n in range(1, 8)], ["the-gate"], versions=[OLD], checked=()), flaws(["2099-0008", "2099-0009"], ["the-gate"], versions=[OLD]), flaws(["2099-0010"], ["the-gate"], versions=[OLD, NEW])]
    left = [one(1, "b.c"), one(2, "a.c"), one(3, "b.c"), one(4, "a.c", gate="the-gate"), one(5), one(6, "a.c", code=""), one(7, "a.c", cut=True), one(8, "z.c"), one(9, "y.c"), one(10, "a.c")]
    some, gates, person = readings.sort_out([FILE[0], *FILE[1:3], *body], left, NEW, {"CVE-2099-0003"})
    assert [x["cve"][-4:] for x in some] == ["0009", "0008", "0002", "0001"], "two have read 8 and 9, so they can be Protected. 10 has an answer already"
    assert list(gates.values()) == [["CVE-2099-0004"]] and {why: len(v) for why, v in person.items()} == {"two readers of a run did not both say yes": 1, "nobody knows where its code is": 2, "its code is too long to show": 1}
    assert [len(group) for group in readings.groups([one(n, "a.c") for n in range(5)] + [one(9, "b.c")])] == [3, 2, 1]


def test_no_more_than_there_is_room_for(session):
    here = session("one")
    code, said = step(here, most=0)
    assert code == 0 and "0 flaws were read in this run, and the rest waits for another day" in said


def test_the_list_of_the_day_names_one_job(session, monkeypatch, tmp_path):
    here = session("one")
    job = readings.of_build(here / "work")
    document = {"day": "2027-01-06", "since": "2027-01-05", "work": [], "spare": [], "by_code": [], "later": 0, "build": job}
    assert job["build"] == NEWER and f"one job beside them (step 8a): {NEWER} is new, and no answer was carried to it yet" in worklist.text(document)

    def away(*_):
        raise readings.FeedError("the server answers 503")

    monkeypatch.setattr(work, "job", away)
    assert "nobody could look whether a build waits for a reader (the server answers 503)" in worklist.text(document | {"build": readings.of_build(here / "work")})
    monkeypatch.setattr(work, "job", lambda *_: None)
    assert readings.of_build(here / "work") is None and "The kernel" not in worklist.text(document | {"build": None})
    assert step(here) == (0, "No build of the kernel waits for a reader") and git(here, "branch", "--show-current") == "daily/2027-01-06"
    monkeypatch.setattr(worklist, "make", lambda *_, **__: {**document})
    monkeypatch.setattr(worklist, "online", lambda *_: None)
    out = tmp_path / "list.json"
    assert cli.main(["worklist", "--run", "daily", "--content", str(here / "content"), "--work", str(here / "work"), "--out", str(out)]) == 0 and read_json(out)["build"] is None


def test_the_code_of_a_flaw_for_a_reader():
    """The functions of the flaw as they stand in the source, and everything in the file that leads to them."""
    from test_applies_same import PLACE, TREE, source

    from provaforge.applies import same

    both = same.Compared(source("6.12.1-1", TREE), source("6.12.2-1", TREE), gates=GATES, rules={})
    text = carry.code_around(both, PLACE)
    first = CODE.splitlines().index("static int flawed(struct thing *t)") + 1
    assert text.startswith(f"=== net/thing.c, lines {first} to {first + 3}\nstatic int flawed(struct thing *t)\n{{\n\treturn t->a;\n}}\n") and "thing_fops" in text and "may_use(struct" not in text
    assert carry.code_around(both, None) == "" == carry.code_around(both, same.Place("0" * 40, {"net/thing.c": None}))
