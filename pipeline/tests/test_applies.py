"""What the flaws of a release take: the rules of the file, the way into a signed index, and the next build of a package."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
from conftest import NOW, fake_provaset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from provaforge import approval
from provaforge.applies import __main__ as command
from provaforge.applies import carry, rules, write
from provaforge.bundles import files
from provaforge.bundles.build import build
from provaforge.bundles.download import Downloads
from provaforge.bundles.model import FeedError
from provaforge.release import release
from provaforge.signing import SigningError, SigningKey, sign_index
from provaforge.util import PipelineError, pretty_json, read_json

ROOT = Path(__file__).resolve().parents[2]
DEV = SigningKey("dev-applies", Ed25519PrivateKey.from_private_bytes(bytes(range(7, 39))))
PROOF = {"how": "lab", "where": "a virtual machine", "on": "2026-12-20", "states": ["0: an account was let in", "1: it was refused"]}


def condition(name, *, proven=None, **more):
    return {
        "condition": name, "shape": "kernel-setting", "fact": {"fact": "sysctl", "key": "kernel." + name.replace("-", "_")}, "open": ["0"], "shut": ["1"], "asks": "It is open", "shown": "`x {value}`",
        "true": "It is open.", "false": "It is shut.", "unread": "Nobody could look.", "word": "protected", "sources": [{"url": "https://example.com/a", "says": "it is so"}],
        "read_by": ["reader"], "checked_by": ["checker"], "proven": proven, "approved_by": None, **more,
    }


def flaws(ids, takes, package="linux", versions=("6.12.122-1",), checked=("checker",)):
    return {"package": package, "versions": list(versions), "ids": ids, "all": takes, "read_by": ["reader"], "checked_by": list(checked)}


def lines(conditions, body, time="2026-12-22T00:00:00Z", builds=()):
    head = {"kind": "applies", "schema_version": "1.0", "distro": "debian", "release": "13", "architectures": ["amd64"], "feed": "provaset-readers", "feed_time": time, "url": write.URLS["debian"], "licence": write.LICENCE, "conditions": len(conditions), **({"builds": builds} if builds else {})}
    return rules.in_form([head, *conditions, *body])


def put(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(files.dump(line) + b"\n" for line in content))
    return path


GOOD = lines([condition("aaa"), condition("bbb", proven=PROOF)], [flaws(["2099-0001", "2099-0002"], ["aaa"]), flaws(["2099-0003"], [["aaa", "bbb"]])])


@pytest.mark.parametrize(("where", "change", "why"), [
    (1, {"shape": "mount"}, "does not ask the fact"),
    (1, {"fact": {"fact": "command"}}, "command"),
    (1, {"fact": {"fact": "sysctl", "name": "x"}}, "takes key and has name"),
    (1, {"fact": {"fact": "sysctl", "key": "kernel.a", "name": "x"}}, "takes key and has key, name"),
    (1, {"shape": "device", "fact": {"fact": "devices", "name": "teapot"}}, "does not know 'teapot'"),
    (1, {"shut": ["0"]}, "stands in two lists"),
    (1, {"shut": ["<1"]}, "stands in two lists"),
    (1, {"loose": ["1"]}, "stands in two lists"),
    (1, {"shape": "kernel-part", "fact": {"fact": "kernel_config", "name": "RUST"}, "shut": ["not set", "not named"]}, "Kconfig"),
    (1, {"condition": "zzz"}, "order"),
    (1, {"proven": {**PROOF, "how": "a guess"}}, "proven"),
    (1, {"read_by": []}, "read_by"),
    (1, {"read_by": ["Jane Doe"]}, "read_by"),
    (1, {"sources": []}, "sources"),
    (1, {"false": "It is \u2014 shut."}, "false"),
    (3, {"all": ["nobody"]}, "there is no condition nobody"),
    (3, {"ids": ["2099-0003"]}, "stands twice"),
    (4, {"all": ["aaa"]}, "no flaw takes the condition bbb"),
])
def test_rules_refuse(where, change, why):
    bad = copy.deepcopy(GOOD)
    bad[where].update(change)
    found = rules.errors(bad)
    assert found and any(why in text for text in found), found
    assert rules.errors(GOOD) == []


def test_a_flaw_can_take_something_else_in_a_later_version():
    """One line for each, each about its own versions, and the newest one last: the scanner names that one where nobody has read a version."""
    def file(*more):
        return rules.in_form([*GOOD, *(flaws(["2099-0001"], ["bbb"], versions=v) for v in more)])

    assert rules.errors(file(["6.12.123-1", "6.12.124-1"])) == [] and rules.errors(file(["6.12.123-1"], ["6.12.124-1"])) == []
    for versions in (["6.12.122-1"], ["6.12.122-1", "6.12.124-1"]):
        assert any("stands twice" in e for e in rules.errors(file(versions)))
    assert any("read for a newer version" in e for e in rules.errors(file(["6.12.99-1"])))
    takes = write.read(b"".join(files.dump(line) + b"\n" for line in file(["6.12.123-1"])), "a file").takes
    assert json.loads(takes["linux", "2099-0001"]) == [[["6.12.122-1"], ["aaa"], True], [["6.12.123-1"], ["bbb"], True]] and len(takes) == 3


def test_a_person_has_no_fact_and_no_proof():
    person = {k: v for k, v in condition("ppp", shape="person", word="only_if").items() if k not in ("fact", "open", "shut", "shown")}
    good = lines([person], [flaws(["2099-0001"], ["ppp"])])
    assert rules.errors(good) == []
    for change in ({"proven": PROOF}, {"word": "protected"}, {"open": ["0"]}):
        assert rules.errors(lines([{**person, **change}], [flaws(["2099-0001"], ["ppp"])]))
    assert any("cannot be one of several" in e for e in rules.errors(lines([condition("aaa"), person], [flaws(["2099-0001"], [["aaa", "ppp"]])])))


def test_the_lists_are_those_of_the_scanner():
    """facts.go and parse.go have the same words, and neither side can get a new one alone."""
    go = (ROOT / "internal/applies/facts.go").read_text(encoding="utf-8")
    names = dict(re.findall(r'\b(Fact[A-Za-z]+)\s+= "([a-z_]+)"', go))
    table = go[go.index("var words = map"):go.index("// more are the settings")]
    for fact, words in re.findall(r"(Fact[A-Za-z]+):\s*\{([^}]*)\}", table):
        assert tuple(re.findall(r'"([^"]+)"', words)) == rules.WORDS[names[fact]], fact
    servers = (ROOT / "internal/applies/servers.go").read_text(encoding="utf-8")
    called = dict(re.findall(r'\b(Server[A-Za-z]+)\s+= "([a-z-]+)"', servers))
    table = servers[servers.index("var serverKeys = map"):servers.index("// Servers returns")]
    found = {called[name]: tuple(re.findall(r'"([^"]+)"', keys)) for name, keys in re.findall(r"(Server[A-Za-z]+): \{\n(.*?)\n\t\},", re.sub(r"//.*", "", table), re.S)}
    assert found == rules.SERVERS
    assert rules.WORDS["instances"] == ("sshd", *sorted(rules.SERVERS))
    parse = (ROOT / "internal/applies/parse.go").read_text(encoding="utf-8")
    shapes = dict(re.findall(r'\b(Shape[A-Za-z]+)\s+= "([a-z-]+)"', parse)) | {"ShapePerson": "person", "ShapeNotReadYet": "not-read-yet"}
    table = parse[parse.index("var shapes = map"):parse.index("// Words that a condition can give")]
    found = {shapes[s]: tuple(names[f] for f in re.findall(r"Fact[A-Za-z]+", facts or "")) for s, facts in re.findall(r"(Shape[A-Za-z]+):\s*(?:\{([^}]*)\}|nil)", table)}
    assert found == rules.SHAPES
    assert set(rules.TAKES) == set(names.values())


def test_the_files_that_come_with_the_pipeline():
    found = sorted(write.DATA.glob("*.jsonl"))
    assert found
    for path in found:
        contents, _ = write.check(path)
        assert len(contents) > 1000
        for name, c in contents.conditions.items():
            assert c["approved_by"] is None, f"{name}: no agent fills in the name of a person"
            if c["proven"]:
                assert c["checked_by"], name
                if c["proven"]["how"] == "lab":
                    assert len(c["proven"]["states"]) >= 2, f"{name}: a proof in the lab has the door open and shut"


def test_pack_and_read(tmp_path, capsys):
    source = put(tmp_path / "debian-13.jsonl", GOOD)
    assert command.main(["check", str(source)]) == 0 and "2 conditions, 1 of them proven, 3 flaws" in capsys.readouterr().out
    assert command.main(["write", "--out", str(tmp_path / "out"), "--time", "2026-12-23T00:00:00Z", str(source)]) == 0
    entry = json.loads(capsys.readouterr().out)[0]
    assert (entry["path"], entry["kind"], entry["records"], entry["distro"], entry["release"], entry["feed_time"]) == ("applies/debian-13.jsonl.gz", "applies", 4, "debian", "13", "2026-12-23T00:00:00Z")
    back = write.read(files.raw_of(tmp_path / "out", entry), entry["path"])
    assert back.proven() == {"bbb"} and len(back) == 3
    with pytest.raises(FeedError, match="cut off"):
        write.read(files.raw_of(tmp_path / "out", entry)[:-5], "x")
    assert command.main(["check", str(put(tmp_path / "debian-12.jsonl", GOOD))]) == 2, "the name of the file is another release"


def test_into_a_signed_index(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    content, work = tmp_path / "content", tmp_path / "work"
    (content / "detections").mkdir(parents=True)

    def bundle(conditions, body, time, **options):
        write.write([put(tmp_path / "debian-13.jsonl", lines(conditions, body, time))], work)
        downloads = Downloads(tmp_path / "feeds", offline=True)
        try:
            summary = build(tmp_path / "bundles", downloads=downloads, content=content, only=(), prepared=[work], now=NOW, **options)
        finally:
            downloads.close()
        return summary, (tmp_path / "bundles" / "report.md").read_text(encoding="utf-8")

    many = [flaws([f"2099-{n:04}" for n in range(1, 31)], ["aaa", "bbb"])]
    first, report = bundle([condition("aaa"), condition("bbb", proven=PROOF)], many, "2026-12-21T00:00:00Z")
    assert first["gate"] == "passed" and "30 flaws, 2 conditions, 1 of them proven. There is no earlier file." in report and "- proven now: bbb" in report
    page = report.partition("\n---\n")[0]
    assert '**30 flaws can be called "Protected" or "Not in use" now**' in page, "the first page says what makes flaws less urgent"
    approval.record(content, (tmp_path / "bundles" / "report.md").read_bytes(), "Jane Example", NOW.date(), [], approval.version_in_use(content))
    release(content, key=DEV, bundles=tmp_path / "bundles", now=NOW)
    index = read_json(content / "index.json")
    assert index["schema_version"] == "1.6" and [b["path"] for b in index["bundles"]] == ["applies/debian-13.jsonl.gz"] and (content / "applies/debian-13.jsonl.gz").is_file()
    # An engine of before these files looks at this number first and says that it needs an update. Two of them called themselves 0.5.0.
    assert index["min_engine"] == "0.6.0"

    # A proof more is what a person has to look at.
    second, report = bundle([condition("aaa", proven=PROOF), condition("bbb", proven=PROOF)], [*many, flaws(["2099-0100"], ["aaa"])], "2026-12-22T00:00:00Z")
    assert "- proven now: aaa" in report and "- 1 flaws are new" in report and second["gate"] == "passed"
    page = report.partition("\n---\n")[0]
    assert '**31 flaws can be called "Protected" or "Not in use" now** where a machine does not have what the flaw takes, and could not before.' in page
    assert "| Flaws that a setting or a missing part can put behind the others now | 31 |" in page and "without one of these conditions: aaa |" in page
    # The same file again makes nothing less urgent, and neither does one reader alone.
    for body in (many, [*many, {**flaws(["2099-0100"], ["bbb"]), "checked_by": []}]):
        _, report = bundle([condition("aaa"), condition("bbb", proven=PROOF)], body, "2026-12-22T00:00:00Z")
        assert "Not in use\" now" not in report

    # An older file and one that lost much do not replace the one in use.
    for body, time in ((many, "2026-12-20T00:00:00Z"), ([flaws(["2099-0001"], ["aaa", "bbb"])], "2026-12-22T00:00:00Z")):
        kept, report = bundle([condition("aaa"), condition("bbb")], body, time)
        assert "30 flaws, 2 conditions, 1 of them proven." in report and any("stays" not in v and "kept" in str(v) or v != "new" for v in kept["feeds"].values())


LATER = ("6.12.122-1", "6.12.123-1")


@pytest.mark.parametrize(("body", "builds", "engine"), [
    ([flaws(["2099-0001"], ["aaa", "bbb"])], [], "0.6.0"),
    ([flaws(["2099-0001"], ["aaa", "bbb"], versions=LATER)], [], "0.6.0"),
    ([flaws(["2099-0001"], ["aaa", "bbb"])], [{"package": "linux", "version": "6.12.122-1"}], "0.7.0"),
    ([{**flaws(["2099-0001"], ["aaa", "bbb"], versions=LATER), "carried": ["6.12.123-1"]}], [], "0.7.0"),
    ([{**flaws(["2099-0001"], ["aaa", "bbb"]), "not": ["6.12.123-1"]}], [], "0.7.0"),
    ([flaws(["2099-0001"], ["aaa"]), flaws(["2099-0001"], ["bbb"], versions=["6.12.123-1"])], [], "0.7.0"),
], ids=["plain", "two versions", "builds", "carried", "taken back", "two lines"])
def test_which_engine_the_index_asks_for(tmp_path, monkeypatch, body, builds, engine):
    """Engine 0.6.0 takes a file with what only 0.7.0 reads for a broken one. With the number it says that it needs an update, and
    content that it can read goes on coming to it."""
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    content, work, out, unsigned = (tmp_path / name for name in ("content", "work", "bundles", "unsigned.json"))
    (content / "detections").mkdir(parents=True)
    (content / "keys").mkdir()
    (content / "keys" / f"{DEV.key_id}.json").write_bytes(pretty_json(DEV.public_document()))
    write.write([put(tmp_path / "debian-13.jsonl", lines([condition("aaa"), condition("bbb")], body, builds=builds))], work)
    downloads = Downloads(tmp_path / "feeds", offline=True)
    try:
        build(out, downloads=downloads, content=content, only=(), prepared=[work], now=NOW)
    finally:
        downloads.close()
    approval.record(content, (out / "report.md").read_bytes(), "Jane Example", NOW.date(), [], approval.version_in_use(content))
    release(content, key=None, bundles=out, index_out=unsigned, now=NOW)
    index = read_json(unsigned)
    assert (index["schema_version"], index["min_engine"]) == ("1.6", engine)
    # The step that signs reads the file itself, and not what the index says about it.
    below = {"0.7.0": "0.6.0", "0.6.0": "0.5.0"}[engine]
    unsigned.write_bytes(pretty_json({**index, "min_engine": below}))
    with pytest.raises(SigningError, match=f"min_engine {below} is too low. The index has parts that need {engine}"):
        sign_index(unsigned, content, DEV, bundles=out, now=NOW)
    unsigned.write_bytes(pretty_json(index))
    assert sign_index(unsigned, content, DEV, bundles=out, now=NOW)["content_version"] == 1


@pytest.mark.parametrize("more", [{"carried": ["6.12.123-1"], "versions": list(LATER)}, {"not": ["6.12.123-1"]}])
def test_a_file_says_which_form_it_has(more):
    """Somebody writes "not" into a line by hand. The file then has another form, and the message says which."""
    plain = lines([condition("aaa")], [flaws(["2099-0001"], ["aaa"])])
    assert plain[0]["schema_version"] == rules.FORMAT and rules.errors(plain) == []
    changed = [*plain[:2], {**plain[2], **more}]
    assert rules.errors(changed) == ["line 1: the file calls itself 1.0, and what it says is version 1.1: a build, a version that was carried or taken back, a second line for a flaw, or a setting of a server beside sshd"]
    assert rules.errors(rules.in_form(changed)) == []
    assert rules.errors([{**plain[0], "schema_version": rules.BUILDS}, *plain[1:]]) == ["line 1: the file calls itself 1.1, and what it says is version 1.0"]


def test_a_question_to_a_server():
    """The questions and the values are closed lists, and the file asks for the engine that knows them."""
    def asking(key, name="dnsmasq", **change):
        c = condition("aaa", shape="server-setting", fact={"fact": "instances", "name": name, "key": key}, open=["used"], shut=["not used", "no server"])
        return rules.in_form(lines([{**c, **change}], [flaws(["2099-0001"], ["aaa"])]))

    good = asking("dnssec")
    assert good[0]["schema_version"] == rules.BUILDS and rules.errors(good) == []
    assert rules.errors([{**good[0], "schema_version": rules.FORMAT}, *good[1:]])
    assert rules.errors(asking("dns", open=["network"], shut=["this machine", "network, dropped"])) == []
    assert asking("permittunnel", name="sshd", open=["yes"], shut=["no"])[0]["schema_version"] == rules.FORMAT
    for key, change in (("dnsec", {}), ("dnssec", {"shut": ["off"]}), ("dns", {}), ("dnssec", {"shut": ["not used", "another server"]}), ("dnssec", {"name": "named"})):
        assert rules.errors(asking(key, **change)), (key, change)


def source(top, files):
    for name, text in files.items():
        path = top / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return top


# A tunnel needs a key. The flaw is in a.c, and the file gate.c asks for the key.
SSH = {"a.c": "int a;\n", "b.c": "int b;\n", "gate.c": "return options.permit_tun;\n", "debian/changelog": "one\n", "debian/rules": "build: a\n"}
PACKAGE = lines([condition("aaa", proven=PROOF), condition("bbb", proven=PROOF)], [flaws(["2099-0001", "2099-0002"], ["aaa"], "openssh", ["1.0-1"]), flaws(["2099-0003"], [["aaa", "bbb"]], "openssh", ["1.0-1"])])
NAMES = {"CVE-2099-0001": ["a.c"], "CVE-2099-0002": ["a.c", "b.c"], "CVE-2099-0003": ["a.c"]}


def carried(tmp_path, change, names=NAMES, gates={"aaa": ["gate.c"]}, file=PACKAGE):  # noqa: B006
    old, new = source(tmp_path / "old", SSH), source(tmp_path / "new", {**SSH, **change})
    result = carry.carry(file, "openssh", "1.0-1", "1.0-2", old, new, names, gates)
    assert rules.errors(result.lines) == []
    return result


def test_another_package_with_the_same_source(tmp_path):
    result = carried(tmp_path, {"debian/changelog": "two\n"}, None, None)
    assert not result.again and [line["versions"] for line in result.lines[3:]] == [["1.0-1", "1.0-2"]] * 2 and all(line["checked_by"] for line in result.lines[3:])


def test_another_package_with_one_other_file(tmp_path):
    result = carried(tmp_path, {"b.c": "int c;\n", "c.c": "int d;\n"})
    assert result.again == {"CVE-2099-0002": "b.c changed", "CVE-2099-0003": "nobody named the files that ask for bbb"}
    mine = [(line["versions"], line["checked_by"]) for line in result.lines[3:] if "2099-0001" in line["ids"]]
    assert mine == [(["1.0-1"], ["checker"]), (["1.0-2"], [])], "the second reader has not seen the new one, so it is never Protected there"
    assert result.not_looked_at == ["c.c"], "another file can let somebody in, and somebody has to look"
    assert all(line["versions"] == ["1.0-1"] for line in result.lines[3:] if "2099-0002" in line["ids"])


@pytest.mark.parametrize(("what", "change", "names", "gates"), [
    ("the file that asks for the condition lets everybody in", {"gate.c": "return 1;\n"}, NAMES, {"aaa": ["gate.c"]}),
    ("nobody named the file that asks", {"gate.c": "return 1;\n"}, NAMES, None),
    ("nobody named the file of the flaw", {"b.c": "int c;\n"}, None, None),
    ("another way to build it", {"debian/rules": "build: all\n"}, None, None),
    ("a file that one of them does not have", {"b.c": "int c;\n"}, {"CVE-2099-0001": ["a.c", "z.c"]}, {"aaa": ["gate.c"]}),
])
def test_another_package_where_nothing_is_shown(tmp_path, what, change, names, gates):
    result = carried(tmp_path, change, names, gates)
    assert "CVE-2099-0001" in result.again and all(line["versions"] == ["1.0-1"] for line in result.lines[3:] if "2099-0001" in line["ids"]), what


def test_a_source_that_hides_its_repair(tmp_path):
    with pytest.raises(PipelineError, match="not applied"):
        carried(tmp_path, {"debian/patches/series": "CVE-2099-0001.patch\n", "debian/patches/CVE-2099-0001.patch": "-int a;\n"})
    assert carry.changed_files(source(tmp_path / "a", SSH), source(tmp_path / "b", {**SSH, "debian/patches/series": "x\n", ".pc/applied-patches": "x\n"})) == {"debian/patches/series"}
    (tmp_path / "b" / "a.c").unlink()
    (tmp_path / "b" / "a.c").symlink_to("/etc/passwd")
    assert "a.c" in carry.changed_files(tmp_path / "a", tmp_path / "b"), "a link is no file with the same bytes"
    with pytest.raises(PipelineError, match="no file of a source"):
        carried(tmp_path / "c", {"b.c": ""}, {"CVE-2099-0001": ["../a.c"]})


def test_what_somebody_took_back_is_not_carried_by_hand(tmp_path):
    file = [*PACKAGE[:3], {**PACKAGE[3], "not": ["1.0-2"]}, PACKAGE[4]]
    assert set(carried(tmp_path, {"b.c": "int c;\n"}, file=file).again) >= {"CVE-2099-0001"}


@pytest.mark.parametrize(("more", "why"), [
    ({"versions": ["1", "2"], "carried": ["3"]}, "3 was carried, and is none of the versions"),
    ({"versions": ["1", "2"], "carried": ["1", "2"]}, "somebody has to have read one"),
    ({"versions": ["2", "1"]}, "do not stand in their order"),
    ({"versions": ["1", "2"], "not": ["2"]}, "2 is one of the versions, and the line says that it does not hold there"),
])
def test_who_has_read_a_version(more, why):
    line = {**flaws(["2099-0001"], ["aaa"]), **more}
    assert any(why in text for text in rules.errors(lines([condition("aaa")], [line])))
    build = {"package": "linux", "version": "1"}
    assert any("stands twice" in text for text in rules.errors([{**GOOD[0], "builds": [build, build]}, *GOOD[1:]]))
    assert rules.errors([{**GOOD[0], "schema_version": rules.BUILDS, "builds": [{**build, "settings": {"amd64": "0" * 64}, "shown": {"0": "1" * 64}, "source": "2" * 64, "rules_of": "0"}]}, *GOOD[1:]]) == []
    assert rules.errors([{**GOOD[0], "schema_version": rules.BUILDS, "builds": [{**build, "settings": {"amd64": "short"}}]}, *GOOD[1:]])
    assert any("with which settings 6.12.122-1 of linux was built" in text for text in rules.warnings(GOOD))


def test_the_doors_of_real_tests_are_known_to_the_conditions():
    """A test that got in makes its condition "there" by its name. Two names for one thing would say nothing, and nobody would notice."""
    conditions, flaws = {}, {}
    for file in sorted((ROOT / "pipeline/provaforge/data/applies").glob("*.jsonl")):
        for line in file.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            if "condition" in entry:
                conditions[entry["condition"]] = {entry["condition"], *entry.get("doors", [])}
            for cve in entry.get("ids", []):
                flaws.setdefault(f"CVE-{cve}", []).append({name for group in entry["all"] for name in ([group] if isinstance(group, str) else group)})
    tests = {t["id"]: t for t in (json.loads(p.read_bytes()) for p in (ROOT / "content/tests").glob("*.json") if not p.name.endswith(".proof.json"))}
    assert tests and flaws
    for test in tests.values():
        for flaw in test["flaws"]:
            for takes in flaws.get(flaw["id"], []):
                if takes == {"kernel-source-has-the-code"}:  # a later build that has the repair: nothing there can answer
                    continue
                assert any(test["door"] in conditions[name] for name in takes), f"{test['id']} tries a door for {flaw['id']} that none of its conditions names"
    for name, doors in conditions.items():
        for door in doors - {name}:
            assert door in {t["door"] for t in tests.values()}, f"{name} names the door {door}, and no test tries it"
