"""Packets about the kernel: which flaws are worth a reading, what a reader sees, and that the answers are joined like all others."""

from __future__ import annotations

import gzip
import json
import shutil
from dataclasses import replace
from datetime import datetime, timezone

import pytest
from test_applies_same import CODE, TREE
from test_applies_ubuntu import V1, V2, V3, V4, offer, whole_difference
from test_applies_ubuntu import site as site  # noqa: PLC0414

from provaforge.applies import answers, carry, join, kernelpackets, known, packets, patched, places, repair, rules, same, ubuntu, whole
from provaforge.applies.debian import Source
from provaforge.util import PipelineError, parse_json, read_json

NOW = datetime(2099, 1, 2, tzinfo=timezone.utc)
COMMIT = "1" * 40
DIFF = "diff --git a/net/thing.c b/net/thing.c\n--- a/net/thing.c\n+++ b/net/thing.c\n@@ -6,4 +6,6 @@ static int flawed(struct thing *t)\n static int flawed(struct thing *t)\n {\n+\tif (!t)\n+\t\treturn 0;\n \treturn t->a;\n }\n"


def record(cve="2099-0001", files=("net/thing.c",), **more):
    return places.Record(f"net: a repair for {cve}", "In the Linux kernel, the following vulnerability has been resolved:\n\nA thing can be used after it is gone.", COMMIT, files, (), ("AV:L - It takes an account.", "PR:L - Any account."), **more)


def test_what_is_worth_a_reading():
    told = {f"CVE-2099-{n:04}": record(f"2099-{n:04}", files) for n, files in {
        1: ("net/core/a.c",), 2: ("net/core/b.c",), 3: ("net/core/c.c",), 4: ("arch/arm64/kernel/a.c",), 5: ("drivers/net/thing/a.c",), 6: ("mm/a.c", "mm/b.c", "include/linux/mm.h"), 7: ("mm/c.c",), 9: ("mm/d.c",), 10: ("fs/a.c",)}.items()}
    rules = {"2099-0005": {"6.8": [{"needs": ["NET", "THING"], "part": "thing"}]}, "2099-0006": {"6.8": [{"needs": ["NET"]}, {"needs": ["THING"]}]}}
    fresh = [f"2099-{n:04}" for n in range(1, 11)]
    options = {"rules": rules, "series": "6.8", "settings": {"NET": "y", "THING": "not set"}, "coming": {"2099-0002", "2099-0010"}, "young": {"2099-0003", "2099-0007"}, "attacked": {"2099-0007", "2099-0010"}, "others": [{"2099-0006", "2099-0009"}, {"2099-0009"}]}
    found = kernelpackets.choose(fresh, told, **options, most=10)
    assert found.flaws == ["2099-0007", "2099-0009", "2099-0006", "2099-0001"], "an attacked one first, then the folder that most systems wait for"
    assert found.folders == {"attacked": 1, "mm": 2, "net/core": 1}
    assert found.left_out == {"repaired in the build that comes next": 2, f"younger than {kernelpackets.DAYS} days": 1, "for another processor alone": 1, "a part that this kernel does not have": 1, "no record of the developers, so nobody knows its repair": 1}
    fewer = kernelpackets.choose(fresh, told, **options, most=2)
    assert fewer.flaws == ["2099-0007", "2099-0009"] and fewer.left_out["for a later packet"] == 2
    assert "2099-0005" in kernelpackets.choose(fresh, told, **{**options, "settings": None}, most=10).flaws, "nobody knows the settings"


@pytest.mark.parametrize(("rules", "there"), [
    ([], True), ([{"needs": ["A"]}], True), ([{"needs": ["A", "B"]}], False), ([{"needs": ["C"]}], False), ([{"needs": ["B"]}, {"needs": ["A"]}], True), ([{"needs": ["B"], "unsure": True}], True), ([{"part": "x"}], True),
])
def test_what_this_kernel_does_not_have(rules, there):
    assert kernelpackets.built(rules, {"A": "m", "B": "not set"}) is there


def test_the_folder_of_a_flaw():
    assert kernelpackets.folder(["net/core/a.c", "include/net/a.h", "include/linux/b.h"]) == "net/core"
    assert kernelpackets.folder(["drivers/net/wireless/x/a.c"]) == "drivers/net/wireless" and kernelpackets.folder(["mm/a.c"]) == "mm" and kernelpackets.folder(["include/net/a.h"]) == "include/net" and kernelpackets.folder([]) == ""


def test_what_the_next_build_repairs():
    log = "linux (6.8.0-5.5) noble; urgency=medium\n\n  * CVE-2099-0001\n    - net: one\n  * many // CVE-2099-0002 //\n    CVE-2099-0003\n\nlinux (6.8.0-4.4) noble; urgency=medium\n\n  * CVE-2099-0004\n"
    hunk = f"@@ -0,0 +1,{log.count(chr(10))} @@\n" + "".join(f"+{line}\n" for line in log.splitlines())
    one = patched.read(f"--- a/debian.master/changelog\n+++ b/debian.master/changelog\n{hunk}".encode())
    assert ubuntu.repaired(one, V4) == {"2099-0001", "2099-0002", "2099-0003"} and ubuntu.repaired(one, "6.8.0-5.5") == set() and len(ubuntu.repaired(one, V3)) == 4


def reads(tree):
    """A source that is read as often as somebody asks."""
    asked = []

    def read(keep):
        asked.append(1)
        source = Source("6.8.0-1.1", dict.fromkeys(tree, "0"))
        source.raw = {path: text.encode() for path, text in tree.items() if keep(path, "0", text.encode())}
        return source

    return read, asked


def test_what_leads_to_a_flaw_from_other_files():
    tree = {**TREE, "net/caller.c": "int somebody(struct thing *t)\n{\n\treturn thing_start(t);\n}\n", "net/far.c": "int from_far(void)\n{\n\treturn somebody(NULL);\n}\n", "net/another.c": "int nothing(void)\n{\n\treturn 0;\n}\n",
            "arch/arm64/x.c": "int other(void)\n{\n\treturn thing_start(NULL);\n}\n"}
    read, asked = reads(tree)
    sight, source, names = kernelpackets.sight_of(read, {"2099-0001": repair.touched(DIFF)})
    assert set(source.raw) == {"net/thing.c", "net/caller.c"} and len(asked) == 2 and "thing_start" in names and "flawed" not in names
    case = kernelpackets.case_of("2099-0001", "ubuntu-24.04", record(), DIFF, [{"needs": ["NET", "THING"], "part": "thing"}], {"NET": "y", "THING": "m"}, sight, names)
    way = [(step, block.name) for step, block in case.places["ubuntu-24.04"].way]
    assert {(1, "thing_ioctl"), (1, "thing_start"), (2, "somebody")} <= set(way)
    assert not case.places["ubuntu-24.04"].whole, "nobody has looked for who calls somebody"
    assert case.page.notes == ["The developers about AV:L - It takes an account.", "The developers about PR:L - Any account.", "Its file is in `thing`, a part that is loaded when something asks for it (NET=y, THING=m)"]
    assert kernelpackets._notes(record(), [{"needs": ["NET"], "part": "core"}], {"NET": "y"})[2:] == ["Its file is in the kernel itself (NET=y)"]
    assert case.page.text.startswith("net: a repair for 2099-0001\nA thing can be used") and "has been resolved" not in case.page.text


@pytest.fixture
def data(tmp_path):
    """The answers of Debian 13 as they are, and nothing else."""
    place = tmp_path / "data"
    place.mkdir()
    for name in ("debian-13.jsonl",):
        shutil.copy(whole.DATA / name, place / name)
    return place


def rows(folder, release, **statuses):
    folder.mkdir(exist_ok=True)
    head = {"distro": release.split("-")[0], "release": release.split("-")[1], "package_kind": "source"}
    (folder / f"{release}.jsonl.gz").write_bytes(gzip.compress(b"".join(json.dumps(one).encode() + b"\n" for one in (head, {"package": "linux", **statuses}))))


def test_from_the_lists_to_an_answer(site, tmp_path, data, monkeypatch):
    """One flaw goes the whole way: it is chosen, two readers get folders, and what they write becomes a line."""
    offer(site, [V1, V2], proposed=[V4], differences={V4: whole_difference(V4, log=f"linux ({V4}) noble; urgency=medium\n\n  * CVE-2099-0005\n")})
    rows(tmp_path / "rows", "ubuntu-24.04", unfixed=["2099-0001", "2099-0002", "2099-0005", "2099-0006"], fixed={V3: ["2099-0003"], V1: ["2099-0004"]})
    rows(tmp_path / "rows", "debian-12", unfixed=["2099-0001"])
    told = {f"CVE-2099-{n:04}": record(f"2099-{n:04}") for n in (1, 2, 3, 4, 5)} | {"CVE-2099-0006": replace(record("2099-0006"), repair="f" * 40)}
    monkeypatch.setattr(kernelpackets, "Downloads", lambda place, **_: site.downloads(place))
    monkeypatch.setattr(places, "records", lambda work, cves, kernel, **_: {cve: told[cve] for cve in cves})
    monkeypatch.setattr(places, "younger_than", lambda *_: {"2099-0002"})
    monkeypatch.setattr(places, "diff", lambda work, downloads, repair: DIFF if repair == COMMIT else DIFF.replace("net/thing.c", "net/elsewhere.c"))
    monkeypatch.setattr(same, "read_rules", lambda: {"2099-0001": {"6.8": [{"needs": ["THING"], "part": "thing"}]}})
    told_ = []
    made = kernelpackets.make("ubuntu-24.04", V2, tmp_path / "work", tmp_path / "rows", NOW, data=data, say=told_.append)
    assert [case.cve for case in made[0].cases] == ["2099-0001", "2099-0003"] and len(made) == 1
    assert f"{V4} is on its way and repairs 1 of them" in told_ and any("1 younger than 15 days" in line for line in told_) and any("without hidden known answers" in line for line in told_)
    assert f"  left out: 1 whose code nobody finds in {V2} (2099-0006)" in told_, "a reader would have its description alone"
    place = tmp_path / "work" / "packets" / "kernel-ubuntu-24.04-1"
    about = read_json(place / "packet.json")
    assert about["versions"] == {"linux/ubuntu-24.04": {"package": "linux", "version": V2}} and about["letters"] == {"ubuntu-24.04": "A"} and not about["guarded"]
    for who in packets.READERS:
        readme, part = (place / who / name for name in ("README.md", "part-1.md"))
        text = readme.read_text()
        assert f"- A: Ubuntu 24.04, linux {V2}" in text and "every account can attach one" in text and "`own-networks-for-accounts`: " in text and '"kernel_config"' in text and "`ssh-" not in text
        code = part.read_text()
        assert "static int flawed(struct thing *t)" in code and "thing_ioctl uses flawed" in code and "The developers about PR:L" in code and "```diff" in code
        answer = {"flaws": [{"flaw": f"CVE-{cve}", "all": {"A": ["kernel-has-the-part", "account-here"]}, "way": "ioctl", "needs": "An account.", "line": "return flawed(file->private_data);"} for cve in ("2099-0001", "2099-0003")]}
        (place / who / "answer.json").write_text(json.dumps(answer))
    assert join.join("kernel-ubuntu-24.04-1", tmp_path / "work", NOW, data=data, say=told_.append) == join.WAITS, "what can be calm needs a third reader"
    (place / join.THIRD / "answer.json").write_text(json.dumps(answer))
    assert join.join("kernel-ubuntu-24.04-1", tmp_path / "work", NOW, data=data, say=told_.append) == join.DONE
    lines = whole.lines_of("ubuntu-24.04", data)
    flaws = [line for line in lines if line.get("package") == "linux"]
    assert {cve for line in flaws for cve in line["ids"]} == {"2099-0001", "2099-0003"} and all(line["versions"] == [V2] and line["checked_by"] == [] for line in flaws)
    assert all(c["proven"] is None for c in lines if "condition" in c), "what was proven for Debian is not proven here"
    with pytest.raises(PipelineError, match="says nothing about the kernel of ubuntu-22.04"):
        kernelpackets.make("ubuntu-22.04", V2, tmp_path / "work", _without(tmp_path), NOW, data=data)


def test_known_answers_hide_in_a_packet_of_the_kernel(site, tmp_path, data, monkeypatch):
    offer(site, [V1, V2], proposed=[V3])
    rows(tmp_path / "rows", "ubuntu-24.04", unfixed=["2099-0001"])
    told = {f"CVE-2099-{n:04}": record(f"2099-{n:04}") for n in range(1, 20)}
    for name, value in (("records", lambda work, cves, kernel, **_: {cve: told[cve] for cve in cves}), ("younger_than", lambda *_: set()), ("diff", lambda *_: DIFF)):
        monkeypatch.setattr(places, name, value)
    monkeypatch.setattr(kernelpackets, "Downloads", lambda place, **_: site.downloads(place))
    shelf = tmp_path / "secret" / "known.jsonl"
    shelf.parent.mkdir()
    shelf.write_text("".join(json.dumps({"package": "linux", "cve": f"2099-{n:04}", "system": "ubuntu-24.04", "version": V2 if n < 16 else V1, "all": ["account-here"], "open": n % 2 == 0, "proof": "tried"}) + "\n" for n in range(10, 19)))
    monkeypatch.setenv(known.VARIABLE, str(shelf))
    said = []
    made = kernelpackets.make("ubuntu-24.04", V2, tmp_path / "work", tmp_path / "rows", NOW, data=data, say=said.append)
    about = read_json(tmp_path / "work" / "packets" / made[0].name / "packet.json")
    assert about["guarded"] and len(about["flaws"]) == 6 and not {"CVE-2099-0016", "CVE-2099-0017"} & about["flaws"].keys(), "an answer for another build is none for this one"
    assert said[-1].endswith("1 flaws, " + said[-1].split("1 flaws, ")[1]) and "hidden" not in said[-1] and "2099-001" not in " ".join(said)


def _without(tmp_path):
    rows(tmp_path / "other", "ubuntu-22.04", unfixed=["2099-0001"])
    (tmp_path / "other" / "ubuntu-22.04.jsonl.gz").write_bytes(gzip.compress(b'{"distro":"ubuntu"}\n{"package":"bash","unfixed":["2099-0001"]}\n'))
    return tmp_path / "other"


def test_a_reader_of_the_kernel_can_ask_for_its_settings():
    said = {"asks": "This kernel has core scheduling", "false": "It has none.", "shape": "kernel-part", "fact": {"fact": "kernel_config", "name": "SCHED_CORE"}, "open": ["y", "m"], "shut": ["not set"]}
    made = answers.condition("kernel-has-cores", said, "https://example.com/", "2099-01-02")
    assert made["word"] == "not_in_use" and made["proven"] is None
    assert "kernel_config" in answers.questions(["linux"]) and "kernel_config" not in answers.questions(["openssh"]) and "`kernel-part`" in answers.questions(["linux"])
    with pytest.raises(ValueError, match="kernel-has-cores"):
        answers.condition("kernel-has-cores", {**said, "fact": {"fact": "kernel_part"}}, "https://example.com/", "2099-01-02")


def test_young_flaws_and_what_the_developers_say(tmp_path, monkeypatch):
    asked = []

    def git(place, *args, **_):
        asked.append(args)
        return b"cve/published/2099/CVE-2099-0001.json\ncve/published/2099/CVE-2099-0001.dyad\ncve/rejected/2099/CVE-2099-0005.json\n" if args[0] == "log" else b""

    monkeypatch.setattr(places, "_git", git)
    assert places.younger_than(tmp_path, 15, NOW) == {"2099-0001"} and "--shallow-since=2098-12-18" in asked[0]
    cna = parse_json(b'{"metrics": [{"scenarios": [{"value": "AV:L - It takes\\n an account.\\nAC:L - no race\\nC:H - much"}]}]}')
    assert places._reasons(cna) == ("AV:L - It takes", "AC:L - no race") and places._reasons({}) == ()
    assert CODE


# --- what Debian says and Ubuntu does not ------------------------------------------------------------------


def test_a_value_that_shuts_on_debian_and_not_on_ubuntu():
    """kernel.perf_event_paranoid 3 keeps accounts out on Debian alone. Taken over as it is, the condition would call an open door of Ubuntu shut."""
    conditions = whole.known_conditions()
    of_debian, of_ubuntu = conditions["perf-for-accounts"], conditions["perf-for-accounts-on-ubuntu"]
    assert not rules.wrong_on("debian", of_debian) and "3 lets accounts use perf on ubuntu" in rules.wrong_on("ubuntu", of_debian) and "2 lets accounts" not in rules.wrong_on("rhel", of_debian)
    assert not rules.wrong_on("ubuntu", of_ubuntu) and rules.wrong_on("rhel", of_ubuntu) and not rules.wrong_on("ubuntu", conditions["account-here"])
    assert of_ubuntu["proven"] is None and not rules.condition_errors(of_ubuntu)
    users = whole.packages_of_conditions()
    offered = {distro: kernelpackets.conditions_of(conditions, users, distro).keys() & {"perf-for-accounts", "perf-for-accounts-on-ubuntu"} for distro in ("debian", "ubuntu", "rhel")}
    assert offered == {"debian": {"perf-for-accounts"}, "ubuntu": {"perf-for-accounts-on-ubuntu"}, "rhel": set()}
    file = [{"kind": "applies", "schema_version": "1.0", "distro": "ubuntu", "release": "24.04", "architectures": ["amd64"], "feed": "provaset-readers", "feed_time": "2027-01-02T00:00:00Z", "url": "https://ubuntu.com/security/", "licence": "LicenseRef-Provaset", "conditions": 1},
            of_debian, {"package": "linux", "versions": ["6.8.0-163.163"], "ids": ["2099-0001"], "all": ["perf-for-accounts"], "read_by": ["reader"], "checked_by": []}]
    assert rules.errors(file) == ["line 2: perf-for-accounts: kernel.perf_event_paranoid 3 lets accounts use perf on ubuntu, and the condition calls it shut"]
    assert rules.errors([{**file[0], "distro": "debian", "release": "13"}, *file[1:]]) == []


def test_the_gates_of_another_kernel_have_the_same_form():
    of_debian, conditions = same.read_gates(carry.LINUX / "gates.json")["gates"], whole.known_conditions()
    folders = [path.parent for path in carry.LINUX.glob("*/gates.json")]
    assert folders
    for folder in folders:
        gates = same.read_gates(folder / "gates.json")
        assert folder == carry.folder_of(dict(zip(("distro", "release"), folder.name.split("-"), strict=True))) and gates["about"]
        for name, gate in gates["gates"].items():
            assert conditions[name]["fact"] and gate["asks"] and set(gate) <= {"asks", "files", "gives", "without", "read_again"}, name
            assert not rules.wrong_on(folder.name.split("-")[0], conditions[name]), name
        assert gates["gates"].keys() - {"perf-for-accounts-on-ubuntu"} <= of_debian.keys()
