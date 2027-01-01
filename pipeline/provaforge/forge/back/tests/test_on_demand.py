"""The images that are made for one flaw, and the disk that the lab may use. Nothing here asks the network or starts a container."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from provaforge.forge import library
from provaforge.forge.back import kits, on_demand, space, vm
from provaforge.util import PipelineError


def row(package: str, fixed: str | None, release: str = "12", introduced: str | None = None) -> dict:
    return {"id": f"debian-{release}", "ecosystem": "deb", "distro": "debian", "release": release, "package": package, "package_kind": "source", "introduced": introduced, "fixed": fixed,
            "status": "fixed" if fixed else "unfixed"}


@pytest.mark.parametrize(("versions", "release", "fixed", "wanted"), [
    (["3.7.5-2", "3.7.6-0+deb12u2", "3.7.9-0+deb12u1", "3.8.1-1"], "debian 12", "3.7.9-0+deb12u1", "3.7.6-0+deb12u2"),
    (["2.4.59-1~deb12u1", "2.4.60-1", "2.4.61-1~deb12u1", "2.4.59-1"], "debian 12", "2.4.61-1~deb12u1", "2.4.59-1~deb12u1"),  # 2.4.60-1 is newer and was never in the release
    (["6.1.164-1", "6.1.170-1", "6.1.164-1~deb11u1", "6.0.12-1", "5.10.251-1"], "debian 12", "6.1.170-1", "6.1.164-1"),
    (["6.0.12-1", "6.1.170-1"], "debian 12", "6.1.170-1", None),
    (["1.0-1"], "debian 12", "1.0-1", None),
    (["not a version", "1.0-1"], "debian 13", "1.0-2", "1.0-1"),
])
def test_the_last_build_without_the_fix(versions, release, fixed, wanted):
    assert on_demand.last_without(versions, release, fixed) == wanted


def archive(names: dict[str, list[str]], asked: list[str]):
    def fetch(url: str, most: int) -> bytes:
        asked.append(url)
        version = url.split("/")[6]
        return json.dumps({"result": {"binaries": [{"name": n, "files": [{"architecture": "amd64", "hash": f"{abs(hash((n, version))):040x}"[:40]}]} for n in names[version]]}}).encode()

    return fetch


def test_one_image_without_the_fix_and_one_with_it():
    asked: list[str] = []
    fetch = archive({"3.7.6-0%2Bdeb12u2": ["postfix", "postfix-doc"], "3.7.9-0%2Bdeb12u1": ["postfix"]}, asked)
    got = on_demand.plan("postfix", [row("postfix", "3.7.9-0+deb12u1")], lambda _: ["3.7.6-0+deb12u2", "3.7.9-0+deb12u1"], fetch)
    assert [(p.name, p.version, [f["name"] for f in p.files]) for p in got] == [("postfix-debian", "3.7.6-0+deb12u2", ["postfix.deb"]), ("postfix-debian-fixed", "3.7.9-0+deb12u1", ["postfix.deb"])]
    assert all(url.startswith("https://snapshot.debian.org/") for url in asked)


def test_a_fix_that_the_update_leaves_off_needs_the_updated_build():
    fetch = archive({"3.7.9-0%2Bdeb12u1": ["postfix"]}, [])
    got = on_demand.plan("postfix", [row("postfix", "3.7.9-0+deb12u1")], lambda _: ["3.7.6-0+deb12u2", "3.7.9-0+deb12u1"], fetch, left_open=True)
    assert [(p.name, p.version) for p in got] == [("postfix-debian", "3.7.9-0+deb12u1")]


def test_a_signed_kernel_has_a_version_of_its_own_and_the_old_one_stays():
    asked: list[str] = []
    fetch = archive({"6.1.164%2B1": ["linux-image-6.1.0-44-cloud-amd64", "linux-image-cloud-amd64"], "6.1.170%2B1": ["linux-image-6.1.0-45-cloud-amd64"]}, asked)
    old, new = on_demand.plan("kernel", [row("linux", "6.1.170-1")], lambda _: ["6.1.164-1", "6.1.170-1"], fetch)
    assert "linux-signed-amd64/6.1.164%2B1" in asked[0]
    assert [f["name"] for f in old.files] == ["linux-image-6.1.0-44-cloud-amd64.deb"]
    assert [f["name"] for f in new.files] == ["linux-image-6.1.0-44-cloud-amd64.deb", "linux-image-6.1.0-45-cloud-amd64.deb"]


def test_no_image_without_every_package():
    with pytest.raises(PipelineError, match="does not have every package"):
        on_demand.plan("httpd", [row("apache2", "2.4.61-1~deb12u1")], lambda _: ["2.4.59-1~deb12u1", "2.4.61-1~deb12u1"], archive({"2.4.59-1~deb12u1": ["apache2"], "2.4.61-1~deb12u1": []}, []))


def test_a_package_that_is_not_the_listed_one_is_refused(monkeypatch):
    monkeypatch.setattr(space, "need", lambda *a: None)
    monkeypatch.setattr(on_demand, "_docker", lambda *a: pytest.fail("nothing may start"))
    picture = on_demand.Picture("x", "debian 12", "1", [{"url": "https://snapshot.debian.org/file/00", "name": "x.deb", "sha1": "0" * 40}])
    with pytest.raises(PipelineError, match="is not the file that the archive lists"):
        on_demand.build(picture, "forge-test", lambda url, most: b"another file", cve="CVE-2026-1", name_prefix="forge-test")


def test_every_recipe_on_demand_has_a_kit_or_a_machine():
    made = set(on_demand.recipes())
    used = {entry["image"] for entry in kits.recipes().values() if not entry.get("release")}
    assert used == made - {vm.KERNEL}


def test_nothing_is_made_on_a_full_disk(monkeypatch):
    done = []
    monkeypatch.setattr(space, "free", lambda: 3.0)
    monkeypatch.setattr(space, "tidy", lambda name: done.append("tidy") or 0)
    monkeypatch.setattr(space, "remove", lambda prefix, cve=None, keep=(): done.append(keep) or 0)
    space.need("forge-test", "forge-test", "CVE-2026-1", 0.5)
    assert done == []
    with pytest.raises(PipelineError, match="3.0 GB free"):
        space.need("forge-test", "forge-test", "CVE-2026-1", 0.8)
    assert done == ["tidy", ("CVE-2026-1",)]


def test_only_remains_of_dead_runs_go(monkeypatch, tmp_path):
    dead = subprocess.Popen(["true"])
    dead.wait()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    for name in (f"own-{dead.pid}-vm-a", f"own-{os.getpid()}-vm-b", f"other-{dead.pid}-vm-c", "own-scan-d", f"own-{dead.pid}x-e"):
        (tmp_path / name).mkdir()
    (tmp_path / "victim").mkdir()
    (tmp_path / f"own-{dead.pid}-link").symlink_to(tmp_path / "victim")
    removed = []
    names = f"own-{dead.pid}-3\nown-{dead.pid}-vm-1\nown-{os.getpid()}-4\nother-{dead.pid}-5\nown-more\n"
    monkeypatch.setattr(space, "_docker", lambda *a: names if a[0] == "ps" else removed.append(a[-1]) or "")
    assert space.leftovers("own")["containers"] == [f"own-{dead.pid}-3", f"own-{dead.pid}-vm-1"]
    space.tidy("own")
    assert sorted(removed) == [f"own-{dead.pid}-3", f"own-{dead.pid}-vm-1"]
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted([f"own-{os.getpid()}-vm-b", f"other-{dead.pid}-vm-c", "own-scan-d", f"own-{dead.pid}x-e", f"own-{dead.pid}-link", "victim"])


def test_only_own_images_with_the_mark_go(monkeypatch):
    gone = []

    def docker(*argv: str) -> str:
        if argv[0] == "images":
            assert f"label={space.LABEL}" in argv
            return "own/a:1\nown/b:1\nowner/c:1\nforeign/d:1"
        if argv[0] == "image":
            return {"own/a:1": "CVE-2026-1 1048576", "own/b:1": "CVE-2026-2 1048576"}[argv[-1]]
        gone.append(argv)
        return ""

    monkeypatch.setattr(space, "_docker", docker)
    assert space.remove("own", "CVE-2026-1") == 1 and gone == [("rmi", "own/a:1")]
    gone.clear()
    assert space.remove("own", keep=("CVE-2026-1",)) == 1 and gone == [("rmi", "own/b:1")]


def test_the_guest_goes_through_every_state_that_a_machine_can_show():
    todo = vm.steps(["algif_aead", "nf-tables"])
    script = vm._guest(todo, ["algif_aead", "nf-tables"])
    assert subprocess.run(["sh", "-n"], input=script, text=True, check=False).returncode == 0
    assert "grep -q '^nf_tables '" in script
    assert script.count("setpriv --reuid 65534") == len(todo)
    shape = {s["id"] for s in library.shape("kernel-module")["states"]["extra"]}
    assert {s.state for s in todo if not s.only_attack} <= shape


@pytest.mark.parametrize(("said", "build"), [
    ("#1 SMP PREEMPT_DYNAMIC Debian 6.1.170-1 (2026-04-25)", "6.1.170-1"), ("#1 SMP Debian 5.10.251-1 (2026-03-01)", "5.10.251-1"), ("#1 SMP PREEMPT_DYNAMIC Fri Jan 1", ""), ("", "")])
def test_the_build_comes_from_the_kernel_itself(said, build):
    assert vm._build(said) == build


def test_the_second_file_of_a_program_can_need_other_words():
    made = kits.recipes()
    for name in ("apache-none", "apache-systemd", "postfix-none", "mongod-none"):
        assert "by-hand" in made[name]["others"], name
    assert Path(on_demand.INSTALL).is_file()
