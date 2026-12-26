"""The machines of the lab: complete, pinned, without a way out, and compared with themselves."""

import io
import re
import signal
from pathlib import Path

import pytest

from provaforge.forge import library
from provaforge.forge.back.scanner import REPO
from provaforge.forge.safe import carry, lab

RECIPES = lab.recipes()
STATES = {s["id"] for s in library.state_templates("safe-test")}


@pytest.mark.parametrize("cve", list(RECIPES["flaws"]))
def test_every_state_has_a_machine_or_a_reason(cve):
    recipe = RECIPES["flaws"][cve]
    built = {m["state"] for m in recipe["machines"]}
    assert built | set(recipe.get("cannot_build", {})) == STATES and not built & set(recipe.get("cannot_build", {}))
    assert {"flawed", "repaired-and-else-the-same", "another-program"} <= built
    names = [m["name"] for m in recipe["machines"]]
    assert len(names) == len(set(names))
    for machine in recipe["machines"]:
        assert machine["truth"], f"{machine['name']}: nobody says what is true on it"
        assert machine["image"] in RECIPES["images"], machine["name"]
        assert set(machine.get("programs", [])) <= set(RECIPES["programs"])
        run = machine.get("run", "")
        assert not re.search(r"\b(?:curl|wget|git|pip|nc|ncat)\b|docker\.sock|https?://", run), "a machine fetches nothing"


def test_programs_come_from_their_projects_with_a_hash():
    for name, entry in RECIPES["programs"].items():
        for part in entry.get("files", [entry]):
            assert re.fullmatch(r"[0-9a-f]{64}", part["sha256"]), name
            assert re.match(r"https://(?:archive\.apache\.org|fastdl\.mongodb\.org|snapshot\.debian\.org|github\.com/FerretDB)/", part["url"]), name
    for name, entry in RECIPES["images"].items():
        assert (REPO / entry["dockerfile"]).is_file() if entry else "@sha256:" in name


def test_a_wrong_file_is_not_used(tmp_path, monkeypatch):
    monkeypatch.setitem(RECIPES["programs"], "x", {"url": "https://archive.apache.org/x.tar.gz", "sha256": "0" * 64})
    (tmp_path / "x.tar.gz").write_bytes(b"something else")
    with pytest.raises(lab.LabError, match="not the file"):
        lab.program("x", tmp_path)


def test_a_program_with_another_hash_is_not_even_stored(tmp_path, monkeypatch):
    monkeypatch.setitem(RECIPES["programs"], "x", {"url": "https://archive.apache.org/x.tar.gz", "sha256": "0" * 64})
    monkeypatch.setattr(lab.urllib.request, "urlopen", lambda *_, **__: io.BytesIO(b"something else"))
    with pytest.raises(lab.LabError, match="does not give the file"):
        lab.program("x", tmp_path)
    assert list(tmp_path.iterdir()) == []


def look(**more):
    return {"started": "t0 0", "processes": ["1 sshd"], "files": ["C /var"], "connections": []} | more


@pytest.mark.parametrize("after, own_log, found", [
    (look(), [], 0),
    (look(started="t1 1"), [], 1),
    (look(processes=["2 sshd"]), [], 2),
    (look(files=["C /var", "A /tmp/x"]), [], 1),
    (look(files=["C /var", "A /var/log/x"]), ["^/var/log"], 0),
    (look(connections=["ESTAB 10.0.0.1:22"]), [], 1),
])
def test_what_counts_as_a_trace(after, own_log, found):
    assert len(lab.changes(look(), after, own_log)) == found


def test_a_worker_that_changes_by_itself_is_no_trace_and_the_server_is():
    before = look(processes=["1 Sat Dec 26 04:17:11 2026 master -i", "2 Sat Dec 26 04:17:30 2026 pickup -l"])
    after = look(processes=["1 Sat Dec 26 04:17:11 2026 master -i", "9 Sat Dec 26 04:19:30 2026 pickup -l"])
    assert len(lab.changes(before, after, [])) == 2 and lab.changes(before, after, [], {"pickup -l"}) == []
    crashed = look(processes=["7 Sat Dec 26 04:19:00 2026 master -i", "2 Sat Dec 26 04:17:30 2026 pickup -l"])
    assert len(lab.changes(before, crashed, [], {"pickup -l"})) == 2


def test_the_process_that_serves_is_never_excused(monkeypatch):
    """A worker with the command of the server came and went while nobody asked. A server that falls over at the question still counts."""
    at = "Sat Dec 26 04:17:11 2026"
    phases = [[f"1 {at} nginx: worker", f"2 {at} pickup -l"], [f"1 {at} nginx: worker", f"3 {at} nginx: worker", f"4 {at} pickup -l"], [f"1 {at} nginx: worker", f"4 {at} pickup -l"]]
    machine = lab.Machine("CVE-2099-0001", {"name": "x", "port": 80, "idle_s": 3 * lab.SETTLE_S - 1}, Path("work/programs"))
    assert machine.programs.is_absolute()  # as the command gives it when nobody says anything else
    clock = [0.0]
    monkeypatch.setattr(lab.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr(lab.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(machine, "look", lambda: look(processes=phases[min(int(clock[0] / lab.SETTLE_S), 2)]))
    quiet = machine.quiet()
    assert machine.restless == {"pickup -l"}
    fallen = look(processes=[f"9 {at} nginx: worker", f"4 {at} pickup -l"])
    assert len(lab.changes(quiet, fallen, [], machine.restless)) == 2


def test_a_whole_run_and_one_that_is_ended_take_everything_away(monkeypatch, tmp_path):
    """The lab with a stand-in for Docker: handlers of signals are as before, and the network goes away also when somebody ends the lab."""
    said = []
    monkeypatch.setattr(lab, "_docker", lambda *args, **_: said.append(args) or {"inspect": "true"}.get(args[1], ""))
    monkeypatch.setattr(lab, "image", lambda name: None)
    quiet = look()
    for name, answer in (("__enter__", lambda self: self), ("true_as_built", lambda self: (True, [{"command": "x", "said": "y"}])), ("quiet", lambda self: quiet), ("log", lambda self: []),
                         ("address", lambda self: "10.99.77.2"), ("rests", lambda self, before, own_log: [])):
        monkeypatch.setattr(lab.Machine, name, answer)
    monkeypatch.setattr(lab, "ask", lambda *_: {"safe_tests": [{"outcome": "not_seen", "reason": "r", "answers": []}], "findings": []})
    handlers = [signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP)]
    runs, reasons = lab.run("CVE-2023-48795", {"id": "x"}, "scanner", programs=tmp_path)
    assert len(runs) == len(RECIPES["flaws"]["CVE-2023-48795"]["machines"]) and reasons and handlers == [signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP)]
    said.clear()
    monkeypatch.setattr(lab, "ask", lambda *_: signal.raise_signal(signal.SIGTERM))
    with pytest.raises(SystemExit):
        lab.run("CVE-2023-48795", {"id": "x"}, "scanner", programs=tmp_path)
    assert [a[:2] for a in said][-2:] == [("rm", "-f"), ("network", "rm")] and handlers == [signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP)]


def test_the_network_has_no_route(monkeypatch):
    said = []

    def docker(*args, **_):
        said.append(args)
        return {"ls": "", "inspect": "false"}.get(args[1], "")

    monkeypatch.setattr(lab, "_docker", docker)
    with pytest.raises(lab.LabError, match="has a route"):
        lab._network()
    assert "--internal" in next(a for a in said if a[1] == "create")


def test_the_carrier_is_never_released():
    rows = [{"id": "debian-12", "ecosystem": "deb", "distro": "debian", "release": "12", "package": "x", "package_kind": "source", "introduced": None, "fixed": "1.2-3", "status": "fixed",
             "source": {"name": "s", "url": "https://x.example/", "licence": "unstated"}}]
    out = carry.plain("CVE-2099-0001", rows)
    assert out["validation"]["tier"] == "draft" and out["provenance"]["reviewed_by"] == []
