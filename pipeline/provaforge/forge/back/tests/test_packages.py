"""The states about packages: what counts as fixed, and shell that changes one entry of a package database and no other."""

import subprocess

import pytest

from provaforge.forge.back import on_demand, packages, prove_states
from provaforge.forge.bench import known

from .helpers import row

STATUS = """Package: openssh-client
Status: install ok installed
Source: openssh
Version: 1:9.2p1-2+deb12u2
Description: secure shell client
 with a second line, Version: 7

Package: zlib1g
Status: install ok installed
Source: zlib
Version: 1:1.2.13

Package: openssh-server
Status: install ok installed
Source: openssh (1:9.2p1-2)
Version: 1:9.2p1-2+deb12u2
"""


def kit(cve="CVE-2024-6387"):
    return known.kits(cve)[0]


def _here(script, folder, **more):
    """Runs a script of the lab on this machine, with its files in the folder of the test. It must not reach the packages of this machine."""
    script = script.replace("/tmp/forge-", f"{folder}/forge-")
    assert "/var/lib" not in script and "/lib/apk" not in script
    return subprocess.run(["sh"], input=script, **({"capture_output": True, "text": True, "check": False} | more))


ROWS = [row("12", "1:9.2p1-2+deb12u3", package="openssh"), row("13", "1:10.0p1-1", package="openssh")]


@pytest.mark.parametrize("shown,version,why", [
    ("openssh-server\t1:9.2p1-2+deb12u3\topenssh", "9.2", None),
    ("openssh-server\t1:9.2p1-2+deb12u2\topenssh", "9.2", "is older than"),
    ("openssh-client\t1:9.2p1-2+deb12u3\topenssh", "9.2", "no row says"),  # the row names a source, and the form knows which package has the flaw
    ("nginx\t1.0\tnginx", "1.0", "no row says"),
])
def test_what_counts_as_fixed(shown, version, why):
    found = packages.not_fixed(kit(), ROWS, ("openssh-server",), shown, version)
    assert found is None if why is None else why in found


def test_the_row_of_the_project_decides_only_when_no_other_does():
    product = {"id": "p", "ecosystem": "product", "distro": None, "release": None, "package": "nginx", "package_kind": None, "binaries": None, "introduced": "0.6.18", "fixed": "1.20.1", "status": "fixed"}
    one = kit("CVE-2021-23017")
    assert packages.not_fixed(one, [product], ("nginx",), "nginx\t1.20.1-1~buster\tnginx", "1.20.1") is None
    assert "older" in packages.not_fixed(one, [product], ("nginx",), "nginx\t1.20.0-1~buster\tnginx", "1.20.0")


def test_the_entry_of_one_source_changes_and_no_other(tmp_path, monkeypatch):
    path = tmp_path / "status"
    path.write_text(STATUS)
    monkeypatch.setitem(packages.DATABASE, "dpkg", (str(path), *packages.DATABASE["dpkg"][1:]))
    _here(packages._entry(kit(), ("openssh-server",), "openssh", "1:9.2p1-2+deb12u3"), tmp_path, check=True)
    assert path.read_text().split() == STATUS.replace("Version: 1:9.2p1-2+deb12u2", "Version: 1:9.2p1-2+deb12u3").split()


@pytest.mark.parametrize("cve", [c for c in known.flaws() if known.kits(c)])
def test_every_way_is_valid_shell_and_says_when_it_is_not_the_real_thing(cve):
    import json

    from provaforge.forge.back.scanner import REPO

    rows = json.loads((REPO / "content/detections" / f"{cve}.json").read_text())["applicability"]["rows"]
    script, by_hand = "", set()
    for one in known.kits(cve):
        for state in packages.STATES:
            for built, note, (_, _, case) in prove_states.ways(one, state, rows, ["openssh-server", "nginx", "samba", "webmin"]):
                script += f"\nif false; then\n{built.base('unset', 'stopped')}\n{case.make}\n{case.look}\n( {case.up} )\nfi\n"
                assert case.truth in ("not_affected", "absent", "exposed") and case.holds
                if "written by hand" in note or "names the fixed version" in note:
                    by_hand.add(state)
    done = subprocess.run(["sh", "-n"], input=script, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    assert "package-removed" not in by_hand


def test_an_image_without_an_affected_build_is_not_used():
    names = ("openssh-server",)
    assert packages.affected(kit(), ROWS, names, "openssh-server\t1:9.2p1-2+deb12u2\topenssh", "9.2")
    assert not packages.affected(kit(), ROWS, names, "openssh-server\t1:9.2p1-2+deb12u3\topenssh", "9.2")
    assert not packages.affected(kit(), [row("12", "1:9.2p1-2+deb12u3", package="openssh") | {"introduced": "1:9.2p1-3"}], names, "openssh-server\t1:9.2p1-2+deb12u2\topenssh", "9.2")
    assert not packages.affected(kit(), ROWS, names, "nginx\t1.0\tnginx", "1.0")


def test_every_image_of_a_recipe_can_be_built():
    import yaml

    from provaforge.forge.back import kits
    from provaforge.forge.back.scanner import REPO

    folder = REPO / "lab" / "fixtures"
    there = {f["name"]: f for f in yaml.safe_load((folder / "fixtures.yaml").read_text())["fixtures"]}
    assert not set(there) & set(kits.images())
    for name, entry in kits.recipes().items():
        for image in [entry["image"], *entry.get("fixed", [])]:
            assert image in there or image in kits.images() or not entry.get("release") and image in on_demand.recipes(), (name, image)
    assert all((folder / entry["dockerfile"]).is_file() for entry in kits.images().values())


def test_a_finished_machine_is_not_built_again_and_a_slow_one_is(tmp_path, monkeypatch):
    from provaforge.forge.back import container
    from provaforge.forge.back.attacks import Case

    lab = container.Lab.__new__(container.Lab)
    lab.kept, lab.images, lab.image_prefix, lab.scanner = tmp_path / "lab", {}, "x", type("S", (), {"version": lambda self: "scanner 1"})()
    check = tmp_path / "CVE-2099-0001.json"
    check.write_text("{}")
    case = Case("second-instance", "s", "b", "make", "look")
    good = {check.stem: container.Outcome(case, True, "exposed", [], {"live_root": "exposed"})}
    lab._keep(kit(), "base", case, [check], good)
    assert lab._kept(kit(), "base", case, [check]) == good
    assert lab._kept(kit(), "another base", case, [check]) is None
    check.write_text('{"title": "another"}')
    assert lab._kept(kit(), "base", case, [check]) == good
    check.write_text('{"requires": ["another"]}')
    assert lab._kept(kit(), "base", case, [check]) is None
    lab._keep(kit(), "base", case, [check], {check.stem: container.Outcome(case, False, None, [], why_not=f"{container.BUSY} timeout")})
    assert lab._kept(kit(), "base", case, [check]) is None


def test_a_program_that_cannot_run_has_no_old_process():
    from dataclasses import replace

    running = kit()
    assert packages.machines(running, "old-process-of-a-listed-server", ROWS, ["openssh-server"])
    assert packages.machines(replace(running, runs=False), "old-process-of-a-listed-server", ROWS, ["openssh-server"]) == []
    assert packages.machines(replace(running, runs=False), "fixed-package", ROWS, ["openssh-server"])


def test_a_step_that_fails_comes_back_as_failed(tmp_path):
    """The status of "the program runs" was once that of an echo, and every machine counted as running."""
    from provaforge.forge.back import container

    def run(*steps):
        return container.answers(_here(container.one_script(list(steps)), tmp_path).stdout)

    made, shown, version, up = run("true", "printf 'key\\tvalue\\n'", "echo 1.2.3", "false")
    assert (made[1], shown[0].strip("\n"), version[0].strip(), up[1]) == (0, "key\tvalue", "1.2.3", 1)
    assert [status for _, status in run("exit 3", "exit 4", "printf no-line-end", "exit 5")] == [3, 4, 0, 5]
    assert run("true", "true", "true", "pgrep -x no-such-program-here >/dev/null")[3][1] != 0
    assert run("true", "true", "true", "exit 0")[3][1] == 0
    assert len(run("true", "true", "true", "true")) == 4
