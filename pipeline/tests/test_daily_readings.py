"""The daily run and a new build of the kernel: two readers about what code could not carry, and a pull request that only the owner takes in."""

from __future__ import annotations

import copy
import json
import re
import subprocess
from pathlib import Path

import pytest
from test_applies import flaws, put
from test_applies_follow import FILE, NEW, NEWER, OLD, PLACES, TREES, carried_of, offer, site, versions_of  # noqa: F401  (site is a fixture)
from test_applies_same import CODE, GATES

from provaforge import onlyadds
from provaforge.applies import carry, work
from provaforge.daily import cli, gates, github, readings, tree, worklist
from provaforge.daily.tests.standin import StandIn
from provaforge.util import PipelineError, parse_json, read_json

NAME, GATE_FILE, BRANCH = f"{readings.WHERE}debian-13.jsonl", f"{readings.WHERE}linux/gates.json", f"readings/{NEWER}"
LINE = "\treturn t->a + 1;"  # what NEWER has changed in the flaw


def git(at: Path, *argv: str) -> str:
    return subprocess.run(["git", *argv], cwd=at, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def origin(tmp_path, site, monkeypatch):  # noqa: F811
    """A repository whose main has answers for OLD, and a Debian that has NEWER."""
    offer(site, [OLD, NEW, NEWER])
    monkeypatch.setattr(work, "Downloads", lambda place, **_: site.downloads(place))
    monkeypatch.setattr(work.places, "records", lambda *_, **__: {})  # the texts of the kernel developers need git and the network
    monkeypatch.setattr(carry, "load", lambda: {"places": PLACES, "gates": parse_json((tree.CLONE / GATE_FILE).read_bytes()), "rules": {}})  # a branch has gates of its own
    first = tmp_path / "start"
    put(first / NAME, FILE)
    (first / GATE_FILE).parent.mkdir()
    (first / GATE_FILE).write_text(json.dumps({"about": "x", "gates": {name: {"asks": f"what {name} asks for", **gate} for name, gate in GATES["gates"].items()}}, indent=1) + "\n")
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


def told_of(here: Path) -> tuple[dict, list[dict]]:
    """(what nobody of a run can read, what two readers have said)"""
    about, *told = [parse_json(line) for line in (here / readings.WHERE / readings.TOLD).read_text().splitlines()]
    return about, told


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
    assert "has the answers of two readers about 1 flaw of" in (here / tree.FOR_THE_OWNER).read_text()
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
    told = told_of(here)[1]
    assert [(one["id"], one["build"], " and ".join(w.replace("_", " ") for w in one["holds"])) for one in told] == [("CVE-2099-0001", NEWER, said)]
    assert not re.search("[\u2014`|@]", " ".join(told[0]["why"]))
    # The next day nobody asks about it again. What the day before has written is taken up.
    later = session("two")
    code, text = step(later)
    assert code == 0 and "two readers of a run did not both say yes: 1 (CVE-2099-0001)" in text and git(later, "log", "-1", "--format=%s") == f"Readings for the kernel {NEWER}", text
    assert readings.publish(github.GitHub("o/r", hub), later / "work", say=print) == 0 and "1 flaw stays \"Not checked\"" in hub.state["pulls"][0]["body"]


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


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """The answers of the lab for NEW in the repository, and those of another build where somebody has put them."""
    there = tmp_path / "lab"
    (there / "results" / NEW).mkdir(parents=True)
    (there / "compare.py").write_bytes((gates.tree.CODE / "lab/conditions/compare.py").read_bytes())
    monkeypatch.setattr(gates, "LAB", there)

    def answers(build: str, folder: Path, door: str = "no|EPERM", parts: tuple[str, ...] = ("base", "doors")) -> Path:
        for part in parts:
            (folder / f"answers-{part}").mkdir(parents=True, exist_ok=True)
            (folder / f"answers-{part}" / f"{part}.txt").write_text(f"BEGIN|6.12.3|#1 SMP Debian {build} (2027-01-05)|x86_64\n@@|the-gate|default|shut|nothing changed\nA|plain|gate|{door}\nEND|5.00\n")
        return folder

    for path in answers(NEW, tmp_path / "before").rglob("*.txt"):
        (there / "results" / NEW / path.name).write_bytes(path.read_bytes())
    return answers


WHY = "The function has one more question now, and it still asks for the setting first."


def other_gate(monkeypatch, site):  # noqa: F811
    monkeypatch.setitem(TREES, NEWER, {**TREES[NEW], "kernel/gate.c": TREES[NEW]["kernel/gate.c"].replace("return sysctl_gate;", "return sysctl_gate && 1;")})
    offer(site, [OLD, NEW, NEWER])


def test_a_gate_that_changed_is_looked_at_once_and_stands_first_in_the_pull_request(session, origin, site, monkeypatch, lab, tmp_path):  # noqa: F811
    other_gate(monkeypatch, site)
    here, hub = session("one"), StandIn(origin)
    code, said = step(here)
    assert code == 0 and "FIRST: the gate of the-gate changed: kernel/gate.c, ask_gate. 2 flaws wait for it" in said and "waiting" not in said, said
    assert "readings --gate the-gate --lab DIR" in said and f"lab-conditions -f build={NEWER}" in said
    assert readings.publish(github.GitHub("o/r", hub), here / "work") == 0 and not hub.state["pulls"], "a gate that nobody has read is no answer"
    git(here, "switch", "--quiet", BRANCH)
    there = lambda name, **more: readings.read_gate(here / "work", "the-gate", lab(more.pop("build", NEWER), tmp_path / name, **more), WHY)  # noqa: E731
    with pytest.raises(PipelineError, match="did not answer for the part doors"):
        there("a", parts=("base",))
    with pytest.raises(PipelineError, match=f"is no whole answer of a machine with the kernel {NEWER}"):
        there("b", build=NEW)
    with pytest.raises(PipelineError, match="say with --why"):
        readings.read_gate(here / "work", "the-gate", lab(NEWER, tmp_path / "c"), "It is fine.")
    with pytest.raises(PipelineError, match="no flaw waits because the gate of a-card changed in 6.12.3-1. These did: the-gate"):
        readings.read_gate(here / "work", "a-card", lab(NEWER, tmp_path / "c"), WHY)
    assert git(here, "status", "--porcelain") == ""
    # The run has read the gate and tried it in the new build. The same command carries them all then.
    assert cli.main(["readings", "--work", str(here / "work"), "--gate", "the-gate", "--lab", str(lab(NEWER, tmp_path / "d", door="in|")), "--why", WHY]) == 0
    assert any("has changed since, such as a gate" in one for one in readings.problems()), "the digests are those of before"
    code, said = step(here)
    assert code == 0 and carried_of(lines(here))["2099-0001"] == [NEW, NEWER] == carried_of(lines(here))["2099-0002"] and not readings.problems(), said
    assert told_of(here)[0]["waits"] == {}
    assert readings.publish(github.GitHub("o/r", hub), here / "work") == 0
    text = hub.state["pulls"][0]["body"]
    first, second = text.split("\n\n")[:2]
    assert first.startswith("**Look at this first: a run has read 1 gate of the kernel again, and no person has.**") and second == f"### The gate of the-gate: 2 flaws count as read for {NEWER} because of it"
    for line in ("- What it asks for: what the-gate asks for", "- What changed there: kernel/gate.c, ask_gate", f"- Why it still asks for the same, in the words of the run: {WHY}",
                 f"- The lab with {NEWER}, 2 parts with 2 states: 2 answers are others than with {NEW}", "  - base: the-gate | default | plain | gate: in, and it was: no", "- The flaws: CVE-2099-0001, CVE-2099-0002"):  # fmt: skip
        assert line in text, text
    assert "and 1 gate that a run has read again" in (here / tree.FOR_THE_OWNER).read_text()
    # The next day it waits for the owner, and for nobody else.
    later = session("two")
    job = readings.of_build(later / "work", github.GitHub("o/r", hub))
    assert job == {"build": NEWER, "what": f"{NEWER}: nothing for a run; pull request 1 waits for the owner", "open": False}


def rewrite(path: Path, change) -> None:
    document = parse_json(path.read_bytes())
    change(document)
    path.write_text(json.dumps(document, indent=1) + "\n")


@pytest.mark.parametrize("change, said", [
    (lambda gates: gates["the-gate"].update(read_again=[NEWER]), "the gate of the-gate is called read again for 6.12.3-1, and nobody wrote down"),
    (lambda gates: gates["the-gate"].update(read_again=[NEWER], tried={NEWER: {"why": "I say so", "changed": ["x"]}}), "what the lab answered"),
    (lambda gates: gates["the-gate"].update(read_again=["6.12.9-1"]), "the gate of the-gate is another one than in main"),
    (lambda gates: gates["the-gate"].update(files={}), "the gate of the-gate is another one than in main"),
    (lambda gates: gates.pop("the-gate"), "the gate of the-gate is another one than in main"),
    (lambda gates: gates.update(mine={"asks": "nothing", "files": {}}), "the gate of mine is another one than in main"),
])
def test_a_gate_that_was_written_by_hand(session, origin, change, said):
    here = session("one")
    step(here)
    rewrite(here / GATE_FILE, lambda document: change(document["gates"]))
    for go in (lambda: step(here), lambda: readings.publish(github.GitHub("o/r", StandIn(origin)), here / "work")):
        with pytest.raises(PipelineError, match=re.escape(said)):
            go()


def with_line(here: Path, cve: str, change) -> None:
    """Somebody writes into the line of one flaw, in the form that the file has to have."""
    found = lines(here)
    n = 1 + found[0]["conditions"]
    out = found[:n]
    for line in found[n:]:
        rest = [one for one in line["ids"] if one != cve]
        out += [{**line, "ids": rest}] if rest else []
        if cve in line["ids"]:
            mine = {**line, "ids": [cve]}
            change(mine)
            out.append(mine)
    out = carry.with_carried([{**out[0], "schema_version": "1.1"}, *out[1:]], "linux", {one: set(line.get("carried", ())) for one, line in carry.flaws_of(out, "linux").items()})
    put(here / NAME, out)


def both_say(here: Path, second: str = "yes") -> None:
    step(here)
    answer(here, "first")
    answer(here, "second", holds=second)
    assert step(here)[0] == 0


@pytest.mark.parametrize("cve, change, said", [
    ("2099-0001", lambda line: line.update(versions=[OLD, NEW, NEWER]), f"{NEWER} stands in the line of CVE-2099-0001, and no two readers said so"),
    ("2099-0001", lambda line: line.pop("carried"), f"{NEW} stands in the line of CVE-2099-0001, and no two readers said so"),
    ("2099-0001", lambda line: line.update(checked_by=["reader", "checker"]), "the line of CVE-2099-0001 says something else than in main"),
    ("2099-0004", lambda line: line.update(all=["the-gate", "unread"]), "the line of CVE-2099-0004 says something else than in main"),
    ("2099-0002", lambda line: line.update({"not": ["6.12.9-1"]}), "the line of CVE-2099-0002 says something else than in main"),
])
def test_what_no_reader_said_never_reaches_the_owner_as_theirs(session, origin, cve, change, said):
    """One of two readers said no, and the run writes the build into the line all the same. Or it writes anything else there."""
    here, hub = session("one"), StandIn(origin)
    both_say(here, "no")
    with_line(here, cve, change)
    for go in (lambda: step(here), lambda: readings.publish(github.GitHub("o/r", hub), here / "work")):
        with pytest.raises(PipelineError, match=re.escape(said)):
            go()
    assert not hub.state["pulls"]
    # Put back as it says, the file is made again, and the text is about that one.
    git(here, "checkout", "origin/main", "--", NAME)
    assert step(here)[0] == 0 and versions_of(lines(here))["2099-0001"] == [OLD, NEW]
    assert readings.publish(github.GitHub("o/r", hub), here / "work") == 0 and "**1 flaw stays" in hub.state["pulls"][0]["body"] and "For 0 flaws" in hub.state["pulls"][0]["body"]


@pytest.mark.parametrize("name, value", [("proven", None), ("open", ["0", "1"]), ("shut", []), ("approved_by", "Jane Example")])
def test_a_run_changes_no_condition(session, origin, name, value):
    here = session("one")
    step(here)
    found = lines(here)
    put(here / NAME, [found[0], {**found[1], name: value}, *found[2:]])
    with pytest.raises(PipelineError, match="the condition the-gate is another one than in main"):
        step(here)
    with pytest.raises(PipelineError, match="nothing was published"):
        readings.publish(github.GitHub("o/r", StandIn(origin)), here / "work")


def test_what_code_did_not_carry(session, origin):
    """The digest of a pair of builds is about all flaws. Whoever writes one more flaw behind it has shown nothing."""
    here, hub = session("one"), StandIn(origin)
    both_say(here, "no")
    with_line(here, "2099-0001", lambda line: line.update(versions=[OLD, NEW, NEWER], carried=[NEW, NEWER]))
    assert not readings.problems(), "only the two sources show it"
    with pytest.raises(PipelineError, match="made again from main, from the two sources and from what the readers said: CVE-2099-0001"):
        readings.publish(github.GitHub("o/r", hub), here / "work")
    assert step(here)[0] == 0 and versions_of(lines(here))["2099-0001"] == [OLD, NEW] and readings.publish(github.GitHub("o/r", hub), here / "work") == 0


def test_a_yes_that_is_not_in_the_file_is_not_told_to_the_owner(session, origin):
    here, hub = session("one"), StandIn(origin)
    both_say(here)
    git(here, "checkout", "origin/main", "--", NAME)
    with pytest.raises(PipelineError, match=f"two readers said yes about CVE-2099-0001, and debian-13.jsonl does not have {NEWER} there"):
        readings.publish(github.GitHub("o/r", hub), here / "work")
    assert not hub.state["pulls"]
    assert step(here)[0] == 0 and versions_of(lines(here))["2099-0001"] == [OLD, NEW, NEWER], "what the readers said is not lost"
    assert readings.publish(github.GitHub("o/r", hub), here / "work") == 0 and "**For 1 flaw two readers say" in hub.state["pulls"][0]["body"]


def test_on_this_branch_nobody_saves_the_checks_of_the_day(session, capsys):
    """save would call the answers a change of the engine, and tell the run to take them away."""
    here = session("one")
    step(here)
    for command in (["save"], ["publish"], ["digest"], ["place", "CVE-2099-0001", "--run", "daily", "--from", "kev"]):
        assert cli.main(command) == 1
        said = capsys.readouterr().err
        assert f"{BRANCH} is the branch about the kernel, and {command[0]} is for the checks of the day" in said and "git switch daily/2027-01-06" in said and "git checkout" not in said
    assert git(here, "branch", "--show-current") == BRANCH and not (here / "work/gate").exists()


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
    (here / "work/readings" / NEWER / "done.json").write_text('["CVE-2099-0009"]')  # one of an earlier step
    assert "1 flaw was read in this run, and the rest waits for another day" in step(here, most=1)[1]


def test_the_list_of_the_day_names_one_job(session, monkeypatch, tmp_path):
    here = session("one")
    job = readings.of_build(here / "work")
    document = {"day": "2027-01-06", "since": "2027-01-05", "work": [], "spare": [], "by_code": [], "later": 0, "own": [], "build": job}
    assert job["build"] == NEWER and job["open"] and f"one job beside them (step 8a): {NEWER} is new, and no answer was carried to it yet" in worklist.text(document)

    def away(*_):
        raise readings.FeedError("the server answers 503")

    look = work.look
    monkeypatch.setattr(work, "look", away)
    assert "nobody could look whether a build waits for a reader (the server answers 503)" in worklist.text(document | {"build": readings.of_build(here / "work")})
    monkeypatch.setattr(work, "look", lambda *argv: (*look(*argv)[:3], {}))  # every flaw is repaired
    assert readings.of_build(here / "work") is None and "The kernel" not in worklist.text(document | {"build": None})
    assert step(here) == (0, "No build of the kernel waits for a reader") and git(here, "branch", "--show-current") == "daily/2027-01-06"
    monkeypatch.setattr(worklist, "make", lambda *_, **__: {**document})
    monkeypatch.setattr(worklist, "online", lambda *_: None)
    out = tmp_path / "list.json"
    assert cli.main(["worklist", "--run", "daily", "--content", str(here / "content"), "--work", str(here / "work"), "--out", str(out)]) == 0 and read_json(out)["build"] is None


def sources(site, since: int) -> int:  # noqa: F811
    return sum("linux-source" in str(request.url) for request in site.log[since:])


def merged(hub: StandIn, here: Path) -> None:
    """The owner takes the pull request in."""
    git(here, "fetch", "--quiet", "origin")
    git(here, "switch", "--quiet", "--detach", "origin/main")
    git(here, "merge", "--quiet", "--no-edit", f"origin/{BRANCH}")
    git(here, "push", "--quiet", "origin", "HEAD:main")
    hub.state["pulls"][0]["state"] = "closed"


@pytest.mark.parametrize("taken_in", [False, True])
def test_a_build_about_which_no_run_can_do_anything_costs_nothing(session, origin, site, taken_in, monkeypatch):  # noqa: F811
    """One flaw has its two answers, and nobody knows where the code of another one is. The sources are not read again every day for that."""
    places = {**PLACES}
    del places["2099-0002"]
    load = carry.load
    monkeypatch.setattr(carry, "load", lambda: {**load(), "places": places})
    here, hub = session("one"), StandIn(origin)
    both_say(here, "no")
    about, told = told_of(here)
    assert about["build"] == NEWER and about["waits"] == {"nobody knows where its code is": ["CVE-2099-0002"]} and [one["id"] for one in told] == ["CVE-2099-0001"]
    gh = github.GitHub("o/r", hub)

    # A session that was cut off before it opened the pull request leaves that to the next one.
    job = readings.of_build(session("cut") / "work", gh)
    assert job["open"] and "what was read stands in no pull request yet" in job["what"]
    monkeypatch.setattr(tree, "CLONE", here)
    assert readings.publish(gh, here / "work") == 0
    assert "- nobody knows where its code is: CVE-2099-0002" in hub.state["pulls"][0]["body"] and git(origin, "rev-parse", BRANCH) in hub.state["pulls"][0]["body"]
    if taken_in:
        merged(hub, here)

    later, before = session("two"), len(site.log)
    job = readings.of_build(later / "work", gh)
    assert not job["open"] and job["what"].startswith(f"{NEWER}: nothing for a run; 1 flaw waits for a person, nobody knows where its code is; 1 flaw waits for a person, two readers of a run did not both say yes"), job
    assert job["what"].endswith("; pull request 1 waits for the owner") is not taken_in
    assert "The kernel: 6.12.3-1: nothing for a run" in worklist.text({"day": "2027-01-06", "since": "2027-01-05", "work": [], "spare": [], "by_code": [], "later": 0, "build": job})
    assert step(later, hub=gh) == (0, job["what"]) and git(later, "branch", "--show-current") == "daily/2027-01-06" and sources(site, before) == 0
    assert step(later, hub=gh)[0] == 0 and len(hub.state["pulls"]) == 1

    # Somebody has written down where the code is. Then a reader can look at it.
    places["2099-0002"] = PLACES["2099-0002"]
    job = readings.of_build(later / "work", gh)
    assert job["open"] and sources(site, before) == 0


def test_what_two_readers_confirmed_is_no_answer_about_another_condition(session, origin, tmp_path):
    """Somebody finds a second way in and writes it into main, while the pull request with the first condition waits."""
    here, hub = session("one"), StandIn(origin)
    both_say(here)
    assert readings.publish(github.GitHub("o/r", hub), here / "work") == 0
    start, now = tmp_path / "start", copy.deepcopy(FILE)
    now[1]["asks"], now[1]["true"] = "It is open, or somebody has loaded it", "It is open or loaded."
    put(start / NAME, now)
    git(start, "commit", "--quiet", "-am", "Another way in")
    git(start, "push", "--quiet", str(origin), "main")
    later = session("two")
    assert readings.of_build(later / "work", github.GitHub("o/r", hub))["open"]
    code, said = step(later)
    assert code == 3 and versions_of(lines(later))["2099-0001"] == [OLD, NEW] and told_of(later)[1] == [], said
    assert "or somebody has loaded it" in (later / "work/readings" / NEWER / "CVE-2099-0001/first/CVE-2099-0001.md").read_text()


def test_a_note_about_a_flaw_that_nobody_was_asked_about_is_none(session):
    here = session("one")
    step(here)
    notes = here / readings.WHERE / readings.TOLD
    for cve in ("CVE-2099-0001", "CVE-2099-0999"):
        notes.write_text(notes.read_text() + json.dumps({"id": cve, "build": NEWER, "read_for": NEW, "holds": ["yes", "yes"], "why": ["x", "x"]}) + "\n")
    assert step(here)[0] == 3 and versions_of(lines(here))["2099-0001"] == [OLD, NEW] and told_of(here)[1] == []


def test_an_owner_who_says_no_is_not_asked_every_day(session, origin):
    here, hub = session("one"), StandIn(origin)
    both_say(here)
    gh = github.GitHub("o/r", hub)
    assert readings.publish(gh, here / "work") == 0
    hub.state["pulls"][0]["state"] = "closed"
    job = readings.of_build(session("two") / "work", gh)
    assert job == {"build": NEWER, "what": f"{NEWER}: nothing for a run. The owner has closed pull request 1 with the answers of the readers", "open": False}


def test_a_source_that_did_not_come_is_no_answer_about_a_flaw(session, site):  # noqa: F811
    """Otherwise every flaw would wait for a person because of one bad hour of Debian's server."""
    here = session("one")
    gone = {url: site.bodies.pop(url) for url in [*site.bodies] if f"linux-source-6.12_{NEWER}" in url}
    assert gone
    with pytest.raises(PipelineError, match=f"{NEWER} could not be compared"):
        step(here)
    assert not (here / readings.WHERE / readings.TOLD).exists()
    site.bodies.update(gone)
    assert step(here)[0] == 3


def test_the_code_of_a_flaw_for_a_reader():
    """The functions of the flaw as they stand in the source, and everything in the file that leads to them."""
    from test_applies_same import PLACE, TREE, source

    from provaforge.applies import same

    both = same.Compared(source("6.12.1-1", TREE), source("6.12.2-1", TREE), gates=GATES, rules={})
    text = carry.code_around(both, PLACE)
    first = CODE.splitlines().index("static int flawed(struct thing *t)") + 1
    assert text.startswith(f"=== net/thing.c, lines {first} to {first + 3}\nstatic int flawed(struct thing *t)\n{{\n\treturn t->a;\n}}\n") and "thing_fops" in text and "may_use(struct" not in text
    assert carry.code_around(both, None) == "" == carry.code_around(both, same.Place("0" * 40, {"net/thing.c": None}))
