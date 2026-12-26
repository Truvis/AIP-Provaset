"""The machines of the lab: complete, pinned, without a way out, and compared with themselves."""

import re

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
