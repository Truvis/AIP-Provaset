"""What the readers of a packet said: when two answers are the same, which one counts, and what never gets through."""

from __future__ import annotations

import itertools
import json
from datetime import datetime, timezone

import pytest

from provaforge.applies import answers, join, known, lot, packets, rules, whole, write
from provaforge.bundles.model import FeedError
from provaforge.util import PipelineError, read_json, write_json, write_text

NOW = datetime(2099, 1, 2, tzinfo=timezone.utc)
SOURCE = [{"url": "https://example.com/", "says": "it is so"}]
PROOF = {"how": "lab", "where": "a container", "on": "2098-12-20", "states": ["yes: it was let in", "no: it was refused"]}
LINE = "if (options.relp == 0) return -1;"


def condition(name, shape="server-setting", word="protected", proven=PROOF, **more):
    asks = {"fact": {"fact": "instances", "name": "sshd", "key": name.replace("-", "")}, "open": ["yes"], "shut": ["no", "no server"], "shown": "`x {value}`"} if shape == "server-setting" else {}
    return {"condition": name, "shape": shape, **asks, "asks": f"{name} is so", "true": "It is so.", "false": "It is not so.", "unread": "Nobody could look.", "word": word if asks else "only_if", "sources": SOURCE, "read_by": ["reader"], "checked_by": ["checker"] if asks else [], "proven": proven if asks else None, "approved_by": None, **more}


KNOWN = {c["condition"]: c for c in (
    condition("door-one"), condition("door-two"), condition("door-three", proven=None), condition("somebody-opens-it", "person"), condition("somebody-asks-for-it", "person"), condition("what-else-it-takes", "not-read-yet"),
    {**condition("account-here"), "shape": "accounts", "fact": {"fact": "accounts"}, "open": ["some"], "shut": ["none"], "word": "only_if", "proven": None},
)}


# --- what an answer does ------------------------------------------------------------------------------


def test_two_names_for_a_person_are_one_thing():
    assert answers.same([["somebody-opens-it"]], [["somebody-asks-for-it"]], KNOWN)
    assert not answers.same([["somebody-opens-it"]], [["door-one"]], KNOWN) and not answers.same([], None, KNOWN)
    new = {"other-name": {**KNOWN["door-one"], "condition": "other-name"}}
    assert answers.same([["door-one"]], [["other-name"]], KNOWN | new), "the same question with the same open values"


def test_a_group_that_another_one_needs_anyway():
    assert answers.same([["door-one"], ["door-one", "door-two"]], [["door-one"]], KNOWN)


def opens(groups, there):
    """Whether a machine lets a flaw in: there are the conditions that are so on it."""
    return groups is not None and all(any(name in there for name in group) for group in groups)


def test_the_more_open_answer_lets_in_what_any_of_them_lets_in():
    """Every pair of small answers on every machine, by trying it."""
    doors = ["door-one", "door-two", "door-three"]
    groups = [[a] for a in doors] + [list(p) for p in itertools.combinations(doors, 2)]
    some = [[]] + [[g] for g in groups] + [[a, b] for a, b in itertools.combinations(groups, 2)]
    machines = [set(c) for n in range(4) for c in itertools.combinations(doors, n)]
    for a, b in itertools.combinations(some, 2):
        both = answers.more_open([a, b], KNOWN)
        for machine in machines:
            assert opens(both, machine) == (opens(a, machine) or opens(b, machine)), (a, b, both, machine)
        assert answers.lets_in_as_much(both, a, KNOWN) and answers.lets_in_as_much(both, b, KNOWN)
        assert answers.lets_in_as_much(a, b, KNOWN) == all(opens(a, m) for m in machines if opens(b, m))


def test_a_door_or_a_person_is_nothing_that_a_machine_can_show():
    assert answers.more_open([[["door-one"]], [["somebody-opens-it"]]], KNOWN) == [["what-else-it-takes"]]
    assert answers.more_open([[["door-one"], ["door-two"]], [["door-one"], ["somebody-opens-it"]]], KNOWN) == [["door-one"], ["what-else-it-takes"]]


@pytest.mark.parametrize(("said", "takes"), [
    ([None, None], [["what-else-it-takes"]]),
    ([[["door-one"]], None], [["what-else-it-takes"]]),  # nothing calm is left when one could not tell
    ([[["door-one"]], [["door-one"]], None], [["what-else-it-takes"]]),
    ([[["somebody-opens-it"]], None], [["somebody-opens-it"]]),
    ([[], None], [["what-else-it-takes"]]),
    ([[["door-one"]], []], []),
    ([[["door-one"]], [["door-one"]], [["door-two"]]], [["door-one", "door-two"]]),  # two against one: the one counts too
])
def test_what_counts(said, takes):
    assert answers.more_open(said, KNOWN) == takes


# --- what a reader writes ----------------------------------------------------------------------------------


def folder(path, said, line=LINE):
    path.mkdir(parents=True, exist_ok=True)
    write_text(path / "part-1.md", f"```c\n  {line}\n```\n")
    (path / "answer.json").write_text(said if isinstance(said, str) else json.dumps(said))
    return path


def answer(all_, line=LINE, flaw="CVE-2099-0001", **more):
    return {"flaws": [{"flaw": flaw, "all": all_, "way": "x", "needs": "y", "line": line, **more}]}


def hear(path, said, letters=("A",), **more):
    return answers.hear(folder(path, said, **more), {"CVE-2099-0001": list(letters)}, KNOWN, {}, "2099-01-02")


def test_what_has_its_form(tmp_path):
    one = hear(tmp_path, answer({"A": ["door-one", ["door-two", "door-three"]], "B": [], "C": "A", "D": None}), "ABCD").flaws["CVE-2099-0001"]
    assert one.takes == {"A": [["door-one"], ["door-two", "door-three"]], "B": [], "C": [["door-one"], ["door-two", "door-three"]], "D": None} and not one.wrong


@pytest.mark.parametrize(("said", "why"), [
    (answer({"A": ["door-one"]}, line="if (something else) return;"), "stands nowhere"),
    (answer({"A": []}, line=""), "stands nowhere"),  # a way that is free has to be shown too
    (answer({"A": ["door-four"]}), "nobody knows the condition door-four"),
    (answer({"A": [[]]}), "a list without a condition"),
    (answer({"A": [["door-one", "somebody-opens-it"]]}), "one of several"),
    (answer({"B": []}), "no answer for A"),
    (answer("door-one"), ""),
    (answer({"A": ["door-one"]}, flaw="CVE-2099-0009"), "no answer about it"),
    ("{", "no answer about it"),
    ('{"flaws": {}}', "no answer about it"),
])
def test_what_has_not_its_form_is_cannot_tell_and_never_an_answer(tmp_path, said, why):
    one = hear(tmp_path, said).flaws["CVE-2099-0001"]
    assert one.takes == {"A": None} and one.wrong and why in one.wrong


def test_a_new_condition_has_no_proof_and_no_checker(tmp_path):
    new = {"relp-is-on": {"asks": "sshd takes messages with RELP", "false": "It takes none.", "shape": "server-setting", "fact": {"fact": "instances", "name": "sshd", "key": "relp"}, "open": ["yes"], "shut": ["no", "no server"], "proven": PROOF, "checked_by": ["checker"]}}
    said = hear(tmp_path, {**answer({"A": ["relp-is-on"]}), "new": new})
    made = said.new["relp-is-on"]
    assert made["proven"] is None and made["checked_by"] == [] and made["approved_by"] is None and not rules.condition_errors(made)
    assert said.flaws["CVE-2099-0001"].takes == {"A": [["relp-is-on"]]}


@pytest.mark.parametrize("change", [{"fact": {"fact": "command", "name": "id"}}, {"fact": {"fact": "instances", "name": "nobody", "key": "x"}}, {"open": []}, {"open": ["yes"], "shut": ["yes"]}, {"shape": "kernel-part"}, {"shape": "not-read-yet"}, {"asks": ""}])
def test_a_new_condition_that_breaks_a_rule_is_none(tmp_path, change):
    new = {"relp-is-on": {"asks": "sshd takes RELP", "false": "No.", "shape": "server-setting", "fact": {"fact": "instances", "name": "sshd", "key": "relp"}, "open": ["yes"], "shut": ["no"], **change}}
    said = hear(tmp_path, {**answer({"A": ["relp-is-on"]}), "new": new})
    assert said.new == {} and said.wrong and said.flaws["CVE-2099-0001"].takes == {"A": None}


def test_a_name_that_exists_cannot_become_something_else(tmp_path):
    new = {"door-one": {"asks": "x is so", "false": "No.", "shape": "person"}}
    said = hear(tmp_path, {**answer({"A": ["door-one"]}), "new": new})
    assert "exists and is something else" in said.wrong[0] and said.flaws["CVE-2099-0001"].takes == {"A": [["door-one"]]}


# --- a whole packet -----------------------------------------------------------------------------------------


FLAWS = [f"CVE-2099-{n:04}" for n in range(1, 7)]
SECRET = [f"CVE-2099-{n}" for n in range(9001, 9006)]


@pytest.fixture
def place(tmp_path, monkeypatch):
    """A packet of six flaws with five known ones in it, and the file of a release beside it."""
    data, work = tmp_path / "data", tmp_path / "work"
    base = rules.in_form([{"kind": "applies", "schema_version": "1.0", "distro": "debian", "release": "13", "architectures": ["amd64"], "feed": "provaset-readers", "feed_time": "2098-12-22T00:00:00Z", "url": write.URLS["debian"], "licence": write.LICENCE, "conditions": len(KNOWN)},
                          *[KNOWN[n] for n in sorted(KNOWN)], *[{"package": "other", "versions": ["1"], "ids": [f"2098-{2000 + n}"], "all": [name], "read_by": ["reader"], "checked_by": ["checker"]} for n, name in enumerate(sorted(KNOWN))]])
    data.mkdir()
    (data / "debian-13.jsonl").write_bytes(b"".join(json.dumps(line).encode() + b"\n" for line in base))
    shelf = tmp_path / "secret" / "known.jsonl"
    shelf.parent.mkdir()
    shelf.write_text("".join(json.dumps({"package": "openssh", "cve": cve[4:], "system": "debian-13", "version": "1", "all": ["door-one"] if n > 1 else [], "open": n < 2, "proof": "tried"}) + "\n" for n, cve in enumerate(SECRET)))
    monkeypatch.setenv(known.VARIABLE, str(shelf))
    make(work)
    return data, work


def make(work, name="openssh-1", flaws=FLAWS, groups=(["debian-13", "debian-12"],), within=None):
    every = [*flaws, *SECRET]
    texts = {cve: {"text": f"### {cve} (openssh), in A", "code": f"```c\n{LINE} // {cve}\n{LINE}\n```"} for cve in every}
    words = {"what": "openssh", "versions": "- A: Debian 13", "conditions": "-", "questions": "-"}
    readers = {}
    for who in packets.READERS:
        given = packets.again(words, texts, every)
        for file, text in given.items():
            write_text(work / "packets" / name / who / file, text)
        readers[who] = packets.key_of(given)
    place = work / "packets" / name
    write_json(place / "cases.json", texts)
    write_json(place / "readme.json", words)
    write_json(place / "packet.json", {
        "name": name, "programs": ["openssh"], "guarded": True, "tokens": 1, "letters": {"debian-13": "A", "debian-12": "B"}, "readers": readers,
        "versions": {"openssh/debian-13": {"package": "openssh", "version": "1:10"}, "openssh/debian-12": {"package": "openssh", "version": "1:9"}},
        "flaws": {cve: {"program": "openssh", "groups": [list(g) for g in groups], "code": {}, "files": ["sshd.c"], "in": within or {}, "repair": [["patch", "x"]]} for cve in every},
    })
    known.shelf().note(name, known.shelf().all)
    return place


def says(place, who, takes, secret=None):
    """One reader: takes for each of our flaws, and the right answer for the known ones unless secret says another one."""
    right = {cve: [] if n < 2 else ["door-one"] for n, cve in enumerate(SECRET)} | (secret or {})
    some = [{"flaw": cve, "all": takes[cve] if isinstance(takes.get(cve), dict) else {"A": takes.get(cve, ["door-one"])}, "way": f"{who} saw it", "needs": "Somebody needs it.", "line": LINE} for cve in FLAWS] + [{"flaw": cve, "all": {"A": one}, "way": "", "needs": "", "line": LINE} for cve, one in right.items()]
    asked = {line.split()[1] for p in (place / who).glob("part-*.md") for line in p.read_text().splitlines() if line.startswith("### ")}
    (place / who / "answer.json").write_text(json.dumps({"flaws": [one for one in some if one["flaw"] in asked]}))


def answered(data, release="debian-13"):
    lines = whole.lines_of(release, data)
    return {cve: line for line in lines[1 + lines[0]["conditions"] :] if line["package"] == "openssh" for cve in line["ids"]}


def test_from_two_readers_to_the_file(place, capsys):
    data, work = place
    packet = work / "packets" / "openssh-1"
    assert join.join("openssh-1", work, NOW, data=data) == join.WAITS and capsys.readouterr().out.count("waiting for an answer") == 2
    says(packet, "first", {FLAWS[1]: ["somebody-opens-it"], FLAWS[2]: [], FLAWS[3]: None, FLAWS[4]: ["somebody-opens-it"]})
    says(packet, "second", {FLAWS[1]: ["somebody-asks-for-it"], FLAWS[2]: [], FLAWS[3]: None, FLAWS[4]: ["account-here"]})
    assert join.join("openssh-1", work, NOW, data=data) == join.WAITS
    third = {line.split()[1] for p in (packet / "third").glob("part-*.md") for line in p.read_text().splitlines() if line.startswith("### ")}
    assert third == {FLAWS[0], FLAWS[5], FLAWS[4], *SECRET}, "every answer that can be calm, every difference, and the known ones again"
    says(packet, "third", {FLAWS[0]: ["door-one"], FLAWS[5]: ["door-one", "door-two"], FLAWS[4]: ["somebody-opens-it"]})
    assert join.join("openssh-1", work, NOW, data=data) == join.DONE
    for release, version in (("debian-13", "1:10"), ("debian-12", "1:9")):
        mine = answered(data, release)
        assert {cve: line["all"] for cve, line in mine.items()} == {"2099-0001": ["door-one"], "2099-0002": ["somebody-asks-for-it"], "2099-0003": ["the-version-alone"], "2099-0004": ["what-else-it-takes"], "2099-0005": ["what-else-it-takes"], "2099-0006": ["door-one"]}
        assert all(line["checked_by"] == [] and line["versions"] == [version] for line in mine.values())
        assert rules.errors(whole.lines_of(release, data)) == []
    text = (data / "packets" / "openssh-1.jsonl").read_text()
    assert not any(cve[4:] in text for cve in SECRET) and "checked_by\":[\"checker" not in text.replace(" ", ""), "nobody learns which the known ones were"


def test_a_release_that_has_packets_alone_is_packed_too(place, tmp_path, monkeypatch):
    data, work = place
    for who in packets.READERS:
        says(work / "packets" / "openssh-1", who, {cve: ["somebody-opens-it"] for cve in FLAWS})
    assert join.join("openssh-1", work, NOW, data=data) == join.DONE
    monkeypatch.setattr(write, "DATA", data)
    assert [path.name for path in write.sources()] == ["debian-12.jsonl", "debian-13.jsonl"] and not (data / "debian-12.jsonl").exists()
    entries = write.write(write.sources(), tmp_path / "out")
    assert [(one["distro"], one["release"]) for one in entries] == [("debian", "12"), ("debian", "13")] and sorted(p.name for p in (tmp_path / "out" / "applies").iterdir()) == ["debian-12.jsonl.gz", "debian-13.jsonl.gz"]
    contents, _ = write.check(data / "debian-12.jsonl")
    assert len(contents) == 6 and not contents.proven()


def test_what_a_packet_cost(place):
    data, work = place
    for who in packets.READERS:
        says(work / "packets" / "openssh-1", who, {**{cve: ["somebody-opens-it"] for cve in FLAWS}, FLAWS[0]: None})
    assert join.join("openssh-1", work, NOW, dollars=3.0, data=data) == join.DONE == join.join("openssh-1", work, NOW, dollars=3.0, data=data)
    lines = [json.loads(line) for line in (data / "packets" / "cost.jsonl").read_text().splitlines()]
    assert [line["system"] for line in lines] == ["debian 12", "debian 13"], "once, also when the command is started again"
    assert lines[0] == {"packet": "openssh-1", "day": "2099-01-02", "system": "debian 12", "flaws": 6, "dollars": 1.5, "agreed": 6, "accepted": 5, "known": 10, "known_wrong": 0, "found_wrong": 0, "again": 0}


def test_the_questions_are_those_of_the_program():
    some = answers.questions(["openssh"])
    assert "sshd with every keyword" in some and '"applets"' not in some and "kernel_part" not in some
    assert '"fact": "instances"' not in answers.questions(["tar"]), "no server of this program can be asked"
    for fact in {f for facts in rules.SHAPES.values() for f in facts}:
        assert fact in answers.QUESTIONS or fact in answers.OF_KERNEL, f"no reader learns that {fact} can be asked"


def test_a_proof_on_one_system_is_none_for_another(place):
    data, work = place
    for who in packets.READERS:
        says(work / "packets" / "openssh-1", who, {})
    join.join("openssh-1", work, NOW, data=data)
    says(work / "packets" / "openssh-1", "third", {})
    assert join.join("openssh-1", work, NOW, data=data) == join.DONE
    doors = {release: next(line for line in whole.lines_of(release, data) if line.get("condition") == "door-one") for release in ("debian-12", "debian-13")}
    assert doors["debian-13"]["proven"] and doors["debian-12"]["proven"] is None and doors["debian-12"]["checked_by"] == []
    (data / "proofs.jsonl").write_text(json.dumps({"system": "debian-12", "condition": "door-one", "proven": PROOF}) + "\n")
    assert next(line for line in whole.lines_of("debian-12", data) if line.get("condition") == "door-one")["proven"] == PROOF


@pytest.mark.parametrize(("secret", "thrown"), [
    ({SECRET[0]: ["door-one"]}, True),  # an open flaw called shut
    ({SECRET[1]: ["somebody-opens-it"]}, True),  # open for everybody, called "Only if"
    ({SECRET[2]: ["door-one", "door-two"]}, False),  # one condition too many for a flaw that is shut: once is no habit
    ({SECRET[2]: ["door-one", "door-two"], SECRET[3]: ["door-two"]}, True),
    ({SECRET[2]: [], SECRET[3]: None}, False),  # more careful than it has to be
])
def test_known_answers(place, secret, thrown, capsys):
    data, work = place
    packet = work / "packets" / "openssh-1"
    says(packet, "first", {})
    says(packet, "second", {}, secret)
    code = join.join("openssh-1", work, NOW, data=data)
    assert (code == join.THROWN) is thrown and packet.exists() is not thrown and not (data / "packets").exists()
    said = capsys.readouterr().out
    assert not any(cve in said for cve in SECRET), "the screen does not say which it was"


def test_a_known_flaw_is_judged_where_it_was_proven():
    one = known.Known("openssh", "2099-9001", "debian-13", "1", [], True)
    groups, names = {"CVE-2099-9001": [["ubuntu-24.04", "debian-12"], ["debian-13"]]}, {"CVE-2099-9001": {"debian-12": "A", "debian-13": "B", "ubuntu-24.04": "D"}}
    where = known.letters([one], groups, names)
    assert where == {"2099-9001": "B"}
    said = lambda d, b: {"CVE-2099-9001": answers.Reading({"D": d, "B": b})}  # noqa: E731
    assert known.judge([one], said([["door-one"]], []), KNOWN, where).right == 1 and known.judge([one], said([], [["door-one"]]), KNOWN, where).shut == 1


def test_the_third_reader_is_held_against_them_too(place):
    data, work = place
    packet = work / "packets" / "openssh-1"
    for who in packets.READERS:
        says(packet, who, {})
    join.join("openssh-1", work, NOW, data=data)
    says(packet, "third", {}, {SECRET[0]: ["door-one"]})
    assert join.join("openssh-1", work, NOW, data=data) == join.THROWN and not (data / "packets").exists()


def test_without_the_file_of_known_answers_nothing_is_joined(place, monkeypatch):
    data, work = place
    monkeypatch.delenv(known.VARIABLE)
    with pytest.raises(PipelineError, match="names no file"):
        join.join("openssh-1", work, NOW, data=data)


def test_a_folder_that_somebody_has_changed_counts_for_nothing(place):
    data, work = place
    packet = work / "packets" / "openssh-1"
    for who in packets.READERS:
        says(packet, who, {})
    (packet / "first" / "part-1.md").write_text("another text")
    with pytest.raises(PipelineError, match="other files"):
        join.join("openssh-1", work, NOW, data=data)


def test_two_answers_for_one_version_are_an_error(place):
    data, work = place
    for who in packets.READERS:
        says(work / "packets" / "openssh-1", who, {cve: [] for cve in FLAWS})
    assert join.join("openssh-1", work, NOW, data=data) == join.DONE
    (data / "packets" / "openssh-2.jsonl").write_bytes((data / "packets" / "openssh-1.jsonl").read_bytes())
    with pytest.raises(FeedError, match="has an answer"):
        whole.check(data)


def test_the_package_with_the_file_is_a_condition_of_code(place):
    data, work = place
    packet = make(work, "openssh-3", within={"debian-13": ["openssh-server"]})
    for who in packets.READERS:
        says(packet, who, {cve: ["somebody-opens-it"] for cve in FLAWS})
    assert join.join("openssh-3", work, NOW, data=data) == join.DONE, "nobody has to read a third time what code has added"
    assert answered(data)["2099-0001"]["all"] == ["somebody-opens-it", "in-openssh-server"] and answered(data, "debian-12")["2099-0001"]["all"] == ["somebody-opens-it"]
    assert next(line for line in whole.lines_of("debian-13", data) if line.get("condition") == "in-openssh-server")["proven"]["how"] == "code"


# --- the known answers themselves ------------------------------------------------------------------------------


def test_five_known_ones_with_two_open_or_none(tmp_path, monkeypatch):
    path = tmp_path / "known.jsonl"
    line = lambda n, opened, package="openssh": json.dumps({"package": package, "cve": f"2099-{n}", "system": "debian-13", "version": "1", "all": ["door-one"], "open": opened, "proof": "tried"}) + "\n"  # noqa: E731
    path.write_text("".join(line(7000 + n, n < 1) for n in range(8)))
    monkeypatch.setenv(known.VARIABLE, str(path))
    assert known.shelf().pick("openssh-1", ["openssh"], set()) == [], "one open flaw is too few: whoever calls everything shut would pass"
    path.write_text("".join(line(7000 + n, n < 3) for n in range(8)))
    some = known.shelf().pick("openssh-1", ["openssh"], {"2099-7000"})
    assert len(some) == 5 and sum(k.open for k in some) >= 2 and "2099-7000" not in {k.cve for k in some}
    assert known.shelf().pick("openssh-1", ["rsyslog"], set()) == [] and len(known.shelf().pick("many-1", None, set())) == 5
    assert known.shelf().pick("openssh-1", ["openssh"], set()) == known.shelf().pick("openssh-1", ["openssh"], set()) != known.shelf().pick("openssh-2", ["openssh"], set())


def test_a_known_answer_needs_a_proof(tmp_path, monkeypatch):
    path = tmp_path / "known.jsonl"
    path.write_text(json.dumps({"package": "openssh", "cve": "2099-7000", "system": "debian-13", "version": "1", "all": ["door-one"], "open": False, "proof": " "}) + "\n")
    monkeypatch.setenv(known.VARIABLE, str(path))
    with pytest.raises(PipelineError, match="line 1"):
        known.shelf()


# --- the lot ---------------------------------------------------------------------------------------------------


@pytest.fixture
def joined(place):
    """The packet with six calm answers in the file."""
    data, work = place
    packet = work / "packets" / "openssh-1"
    for who in packets.READERS:
        says(packet, who, {})
    join.join("openssh-1", work, NOW, data=data)
    says(packet, "third", {})
    assert join.join("openssh-1", work, NOW, data=data) == join.DONE
    return data, work


def fresh(work, number, takes=None, secret=None):
    folder = work / "lots" / str(number) / "part-1"
    asked = {line.split()[1] for p in folder.glob("part-*.md") for line in p.read_text().splitlines() if line.startswith("### ")}
    right = {cve: [] if n < 2 else ["door-one"] for n, cve in enumerate(SECRET)} | (secret or {})
    (folder / "answer.json").write_text(json.dumps({"flaws": [{"flaw": cve, "all": {"A": {**right, **(takes or {})}.get(cve, ["door-one"])}, "way": "w", "needs": "n", "line": LINE} for cve in asked]}))


def test_a_clean_lot_gives_the_checkers(joined):
    data, work = joined
    assert lot.start("debian-13", work, NOW, data=data, say=print) == 3
    readme = (work / "lots" / "1" / "part-1" / "README.md").read_text()
    assert "lot" not in readme.lower().replace("slot", ""), "the reader does not learn that these are calm answers"
    assert all(line["checked_by"] == [] for line in answered(data).values())
    fresh(work, 1)
    assert lot.hear(1, work, NOW, data=data) == 0 and lot.record(data).lots[0].state == "clean"
    assert all(line["checked_by"] == ["checker"] for line in answered(data).values())
    assert all(line["checked_by"] == [] for line in answered(data, "debian-12").values()), "each system has a lot of its own"
    whole.check(data)
    assert lot.start("debian-13", work, NOW, data=data) == 0, "nothing waits any more"


def test_a_packet_that_changed_since_has_no_checker(joined):
    data, work = joined
    lot.start("debian-13", work, NOW, data=data)
    fresh(work, 1)
    lot.hear(1, work, NOW, data=data)
    path = data / "packets" / "openssh-1.jsonl"
    path.write_text(path.read_text().replace("Somebody needs it.", "Somebody needs that.", 1))
    assert all(line["checked_by"] == [] for line in answered(data).values())


def test_nobody_draws_again_until_it_fits(joined):
    data, work = joined
    lot.start("debian-13", work, NOW, data=data)
    with pytest.raises(PipelineError, match="is not read"):
        lot.start("debian-13", work, NOW, data=data)
    fresh(work, 1, {FLAWS[2]: []})
    lot.hear(1, work, NOW, data=data)
    assert lot.record(data).lots[0].state == "not settled" and all(line["checked_by"] == [] for line in answered(data).values())
    with pytest.raises(PipelineError, match="read already"):
        lot.hear(1, work, NOW, data=data)
    with pytest.raises(PipelineError, match="not settled"):
        lot.start("debian-12", work, NOW, data=data)
    with pytest.raises(PipelineError, match="which line"):
        lot.settle(1, FLAWS[2], "ours", "short", NOW, data=data)
    lot.settle(1, FLAWS[2], "ours", "The timer in sshd.c line 10 reaches it without this setting.", NOW, data=data)
    assert lot.record(data).lots[0].state == "failed" and all(line["checked_by"] == [] for line in answered(data).values())
    with pytest.raises(PipelineError, match="wrong answer"):
        lot.start("debian-13", work, NOW, data=data)
    lot.cause(1, "test_the_timer", NOW, after=False, data=data)
    with pytest.raises(PipelineError, match="read again"):
        lot.start("debian-13", work, NOW, data=data)
    path = data / "packets" / "openssh-1.jsonl"
    path.write_text(path.read_text().replace("Somebody needs it.", "Somebody has to be there."))  # as if it had been read again
    assert lot.start("debian-13", work, NOW, data=data) == 3 and [one.number for one in lot.record(data).lots] == [1, 2]


def test_a_fresh_reader_who_was_wrong(joined):
    data, work = joined
    lot.start("debian-13", work, NOW, data=data)
    fresh(work, 1, {FLAWS[2]: []})
    lot.hear(1, work, NOW, data=data)
    lot.settle(1, FLAWS[2], "fresh", "Line 12 of sshd.c asks for the setting before the timer starts.", NOW, data=data)
    assert lot.record(data).lots[0].state == "clean" and all(line["checked_by"] == ["checker"] for line in answered(data).values())


def test_a_fresh_reader_who_calls_an_open_flaw_shut_is_not_believed(joined):
    data, work = joined
    lot.start("debian-13", work, NOW, data=data)
    fresh(work, 1, secret={SECRET[0]: ["door-one"]})
    assert lot.hear(1, work, NOW, data=data) == 3 and not lot.record(data).lots[0].read


@pytest.mark.parametrize("change", ["a line taken out", "another seed", "other flaws"])
def test_a_record_that_somebody_has_changed(joined, change):
    data, work = joined
    lot.start("debian-13", work, NOW, data=data)
    fresh(work, 1, {FLAWS[2]: []})
    lot.hear(1, work, NOW, data=data)
    path = data / lot.FILE
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    if change == "a line taken out":
        lines = lines[1:]
    elif change == "another seed":
        lines = [{**lines[0], "seed": "0" * 64}]
    else:
        lines = [{**lines[0], "drawn": lines[0]["drawn"][:3]}]
    path.write_text("".join(json.dumps(line) + "\n" for line in lines))
    with pytest.raises(PipelineError):
        whole.check(data)


def test_the_draw_rests_on_the_seed_and_on_nothing_else():
    keys = [f"p/{n}" for n in range(1000)]
    one = lot.draw(keys, "a")
    assert len(one) == lot.SIZE == 300 and one == lot.draw(keys[::-1], "a") != lot.draw(keys, "b")


def test_two_wrong_answers_after_a_release_stop_everything(joined):
    data, work = joined
    lot.start("debian-13", work, NOW, data=data)
    fresh(work, 1)
    lot.hear(1, work, NOW, data=data)
    lot.found("debian-13", "openssh-1", FLAWS[0], "An account reaches it through the socket.", NOW, data=data)
    mine = answered(data)
    assert mine["2099-0001"]["checked_by"] == [] and mine["2099-0002"]["checked_by"] == ["checker"], "one wrong: this answer loses it at once"
    lot.found("debian-13", "openssh-1", FLAWS[1], "An account reaches it through the socket.", NOW, data=data)
    assert all(line["checked_by"] == [] for line in answered(data).values())
    for step in (lambda: join.join("openssh-1", work, NOW, data=data), lambda: lot.start("debian-12", work, NOW, data=data)):
        with pytest.raises(PipelineError, match="Nothing is read and nothing is joined"):
            step()
    number = lot.record(data).after[0]["number"]
    lot.cause(number, "test_the_socket", NOW, after=True, data=data)
    mine = answered(data)
    assert mine["2099-0003"]["checked_by"] == ["checker"] and mine["2099-0001"]["checked_by"] == [], "what was wrong stays without a checker"


def test_a_packet_without_known_answers_is_never_in_a_lot(joined):
    data, work = joined
    path = data / "packets" / "openssh-1.jsonl"
    path.write_text(path.read_text().replace('"guarded":true', '"guarded":false').replace('"guarded": true', '"guarded": false'))
    assert lot.start("debian-13", work, NOW, data=data) == 0


def test_ten_for_a_person(joined):
    data, work = joined
    lot.start("debian-13", work, NOW, data=data)
    one = lot.record(data).lots[0]
    assert set(lot.for_a_person(one)) <= set(one.drawn) and lot.for_a_person(one) == lot.for_a_person(one)
    assert read_json(work / "packets" / "openssh-1" / "packet.json")["guarded"]
