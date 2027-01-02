"""The images that are made for one flaw, and the disk that the lab may use. Nothing here asks the network or starts a container."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from provaforge.forge import library
from provaforge.forge.back import kits, on_demand, packages, prove_states, space, states, vm
from provaforge.forge.back.container import NOBODY_KNOWS, Outcome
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
    got = next(on_demand.plan("postfix", [row("postfix", "3.7.9-0+deb12u1")], lambda _: ["3.7.6-0+deb12u2", "3.7.9-0+deb12u1"], fetch))
    assert [(p.name, p.version, [f["name"] for f in p.files]) for p in got] == [("postfix-debian", "3.7.6-0+deb12u2", ["postfix.deb"]), ("postfix-debian-fixed", "3.7.9-0+deb12u1", ["postfix.deb"])]
    assert all(url.startswith("https://snapshot.debian.org/") for url in asked)


def test_a_fix_that_the_update_leaves_off_needs_the_updated_build():
    fetch = archive({"3.7.9-0%2Bdeb12u1": ["postfix"]}, [])
    got = next(on_demand.plan("postfix", [row("postfix", "3.7.9-0+deb12u1")], lambda _: ["3.7.6-0+deb12u2", "3.7.9-0+deb12u1"], fetch, left_open=True))
    assert [(p.name, p.version) for p in got] == [("postfix-debian", "3.7.9-0+deb12u1")]


def test_a_signed_kernel_has_a_version_of_its_own_and_the_old_one_stays():
    asked: list[str] = []
    fetch = archive({"6.1.164%2B1": ["linux-image-6.1.0-44-cloud-amd64", "linux-image-cloud-amd64"], "6.1.170%2B1": ["linux-image-6.1.0-45-cloud-amd64"]}, asked)
    old, new = next(on_demand.plan("kernel", [row("linux", "6.1.170-1")], lambda _: ["6.1.164-1", "6.1.170-1"], fetch))
    assert "linux-signed-amd64/6.1.164%2B1" in asked[0]
    assert [f["name"] for f in old.files] == ["linux-image-6.1.0-44-cloud-amd64.deb"]
    assert [f["name"] for f in new.files] == ["linux-image-6.1.0-44-cloud-amd64.deb", "linux-image-6.1.0-45-cloud-amd64.deb"]


def test_a_machine_sees_the_range_of_its_own_branch():
    rows = [row("mongodb-org-server", "7.0.28", introduced="7.0") | {"id": "debian-12-vendor"}, row("mongodb-org-server", "8.0.17", introduced="8.0") | {"id": "debian-12-vendor-2"}, row("other", "1.0")]
    got = packages.of_branch(rows, "debian 12", "8.0.16")
    assert [(r["package"], r["introduced"], r["fixed"]) for r in got] == [("mongodb-org-server", None, "8.0.17"), ("other", None, "1.0")]
    assert packages.of_branch(rows, "debian 13", "8.0.16") == rows


def test_no_image_without_every_package():
    with pytest.raises(PipelineError, match="does not have every package"):
        next(on_demand.plan("httpd", [row("apache2", "2.4.61-1~deb12u1")], lambda _: ["2.4.59-1~deb12u1", "2.4.61-1~deb12u1"], archive({"2.4.59-1~deb12u1": ["apache2"], "2.4.61-1~deb12u1": []}, [])))


def test_the_next_release_when_an_old_build_does_not_fit(monkeypatch, tmp_path):
    made, tried = [], []

    def build(picture, *_, **__):
        tried.append(picture.tag)
        if "debian-12" in picture.tag:
            raise on_demand.NotInstalled("held broken packages")
        made.append(picture.tag)

    monkeypatch.setattr(on_demand, "online", lambda: archive({"3.5.6-1%2Bb1": ["postfix"], "3.5.25-0%2Bdeb11u1": ["postfix"], "3.7.0-1": ["postfix"], "3.7.9-0%2Bdeb12u1": ["postfix"]}, []))
    monkeypatch.setattr(on_demand, "_docker", lambda *a: subprocess.CompletedProcess(a, 1, "", ""))
    monkeypatch.setattr(on_demand, "build", build)
    monkeypatch.setattr(space, "remove", lambda *a, **k: 0)
    (tmp_path / "snapshot-postfix.json").write_text(json.dumps({"result": [{"version": v} for v in ("3.5.6-1+b1", "3.5.25-0+deb11u1", "3.7.0-1", "3.7.9-0+deb12u1")]}))
    (tmp_path / "rows.json").write_text(json.dumps({"rows": [row("postfix", "3.7.9-0+deb12u1"), row("postfix", "3.5.25-0+deb11u1", "11")]}))
    where = type("Where", (), {"rows": tmp_path / "rows.json", "root": tmp_path})
    form = {"cve": "CVE-2026-1", "shape": {"id": "server-setting"}, "slots": [{"slot": "program", "value": "postfix"}]}
    assert on_demand.ready(where, form, tmp_path, "forge-test", "forge-test", make=True) == []
    assert len(tried) == 3 and made == ["postfix-debian:debian-11-3.5.6-1_b1", "postfix-debian-fixed:debian-11-3.5.25-0_deb11u1"]
    assert json.loads((tmp_path / "images.json").read_text())["postfix-debian"]["release"] == "debian 11"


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
    plan = vm.of_modules(["algif_aead", "nf-tables"])
    todo = plan.steps
    script = vm._guest(todo, plan)
    assert subprocess.run(["sh", "-n"], input=script, text=True, check=False).returncode == 0
    assert "grep -q '^nf_tables '" in script
    assert script.count("setpriv --reuid 65534") == len(todo)
    shape = {s["id"] for s in library.shape("kernel-module")["states"]["extra"]}
    assert {s.state for s in todo if not s.only_attack} <= shape


def test_the_guest_for_a_kernel_setting():
    plan = vm.of_setting("kernel.unprivileged_bpf_disabled", ["0"])
    script = vm._guest(plan.steps, plan)
    assert subprocess.run(["sh", "-n"], input=script, text=True, check=False).returncode == 0
    assert "/proc/sys/kernel/unprivileged_bpf_disabled" in script and "sysctl -q -w \"kernel.unprivileged_bpf_disabled=0\"" in script and "in 0) S=1;;" in script
    shape = {s["id"] for s in library.shape("kernel-setting")["states"]["extra"]}
    assert {s.state for s in plan.steps if not s.only_attack} <= shape


@pytest.mark.parametrize(("said", "build"), [
    ("#1 SMP PREEMPT_DYNAMIC Debian 6.1.170-1 (2026-04-25)", "6.1.170-1"), ("#1 SMP Debian 5.10.251-1 (2026-03-01)", "5.10.251-1"), ("#1 SMP PREEMPT_DYNAMIC Fri Jan 1", ""), ("", "")])
def test_the_build_comes_from_the_kernel_itself(said, build):
    assert vm._build(said) == build


def test_the_second_file_of_a_program_can_need_other_words():
    made = kits.recipes()
    for name in ("apache-none", "apache-systemd", "postfix-none", "mongod-none"):
        assert "by-hand" in made[name]["others"], name
    assert Path(on_demand.INSTALL).is_file()


def test_a_module_of_apache_is_a_line_of_its_file():
    form = {"shape": {"id": "program-module"}, "slots": [{"slot": "module_of", "value": "httpd"}, {"slot": "modules", "value": ["rewrite_module"]}, {"slot": "used_with", "value": [{"key": "rewriterule", "match": []}]}]}
    assert kits.for_form(form) == []  # no image was made
    plain, systemd = kits.for_form(form, {"apache-debian": {"tag": "x", "release": "debian 12", "version": "2.4.59-1~deb12u1"}})
    assert plain.open_text() == "LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so\nrewriterule ^/lab/(.*)$ /forge/$1\n"
    assert plain.safe_text("safe") == "LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so\n"
    assert "for m in rewrite_module" in plain.prepare and systemd.adds
    on = plain.settings("rewrite_module\ton\nRewriteRule\t^/a$ /b\n")
    assert plain.material.means(on, "2.4.59", "deb") == "open"
    assert plain.material.means(plain.settings("rewrite_module\ton\n"), "2.4.59", "deb") == "safe"
    assert plain.material.means(plain.settings(""), "2.4.59", "deb") == "safe"
    wanted = {s: [(b[2].step, b[2].wants) for _, _, b in prove_states.ways(plain, s, [], [])] for s in ("module-loaded", "module-loaded-and-not-used", "module-not-loaded", "load-line-twice")}
    assert wanted == {"module-loaded": [("module-loaded", "open")], "module-loaded-and-not-used": [("module-loaded-and-not-used", "safe")], "module-not-loaded": [("module-not-loaded", "safe")], "load-line-twice": [("load-line-twice", "")]}


@pytest.mark.parametrize(("answer", "proven", "outcome"), [("affected_exposure_unknown", "no", "not_known"), ("exposed", "no", "not_known"), ("affected_not_exposed", "no", "wrong_safe"), ("not_affected", "no", "wrong_safe")])
def test_a_machine_about_which_nobody_knows_proves_nothing(tmp_path, answer, proven, outcome):
    """Nobody says what holds there. "Unknown" is the honest answer, and it is no proof: the machine can be open. A safe word is a wrong one."""

    class NoLab:
        def wait(self): ...
        def has(self, kit): return True  # noqa: E704

        def run(self, kit, base, cases, detections):
            return {detections[0].stem: [Outcome(cases[0], False, None, [], {"live_root": answer, "offline": "affected_exposure_unknown"}, why_not=NOBODY_KNOWS)]}

    form = {"shape": {"id": "server-setting"}, "slots": [{"slot": "program", "value": "smbd"}, {"slot": "check", "value": {
        "key": "global/check password script", "op": "contains", "values": ["%u"], "safe_values": [], "default": [{"from": None, "before": None, "value": "Disabled"}]}}]}
    plain = kits.for_form(form, {"samba-debian": {"tag": "x", "release": "debian 12", "version": "1"}})[0]
    state = {"id": "not-set", "level": "container", "answers": {"live_root": ["E", "U"], "offline": ["U"]}, "limit": False, "never": []}
    results = [{"state": "not-set", "proven": "not_run", "proof": [], "runs": [], "outcome": "not_run", "why_not": None}]
    got = prove_states.on_machines(NoLab(), [plain], {"states": [state]}, results, tmp_path / "CVE-2026-1.json")[0]
    assert (got["proven"], got["outcome"]) == (proven, outcome)
    assert "truth" not in got


def test_the_states_of_a_kernel_setting_are_those_that_a_kernel_can_be_in():
    slots = [{"slot": "key", "value": "kernel.unprivileged_bpf_disabled"}, {"slot": "open_values", "value": ["0"]}]
    of = lambda package: {t["id"] for t in states.templates_of({"shape": {"id": "kernel-setting"}, "slots": [*slots, {"slot": "carriers", "value": [{"package": package, "manager": "dpkg", "epoch": None}]}]})}  # noqa: E731
    assert of("procps") - of("linux") == set(states.NOT_OF_A_KERNEL)
    assert {"fixed-package", "fixed-package-old-process", "value-open"} <= of("linux")


def test_without_a_safe_value_the_attack_starts_from_a_machine_on_which_nothing_was_set(tmp_path):
    form = {"shape": {"id": "server-setting"}, "slots": [{"slot": "program", "value": "smbd"}, {"slot": "check", "value": {
        "key": "global/check password script", "op": "contains", "values": ["%u"], "safe_values": [], "default": [{"from": None, "before": None, "value": None}]}}]}
    plain = kits.for_form(form, {"samba-debian": {"tag": "x", "release": "debian 12", "version": "1"}})[0]
    assert plain.quiet_word() == "unset"
    assert "/bin/true '%u'" in plain.open_text()
    assert [word for word, _, _ in prove_states.machine_for(plain, "safe-in-main-vulnerable-in-include")] == ["unset"]

    class NoLab:
        def wait(self): ...
        def has(self, kit): return True  # noqa: E704

    state = {"id": "safe-then-vulnerable", "level": "container", "answers": {"live_root": ["E"]}, "limit": False, "never": []}
    results = [{"state": "safe-then-vulnerable", "proven": "not_run", "proof": [], "runs": [], "outcome": "not_run", "why_not": None}]
    got = prove_states.on_machines(NoLab(), [plain], {"states": [state]}, results, tmp_path / "CVE-2026-1.json")[0]
    # Such machines exist. Nobody can build one, and that is what the proof says.
    assert got["not_tried"] and "cannot_exist" not in got and "nobody named a safe value" in got["why_not"]


def test_the_machine_is_asked_which_kernel_runs():
    """Without that fact the old kernel, which an update leaves installed, would speak for the one that runs."""
    check = {"requires": [{"fact": "kmod", "name": "algif_aead"}]}
    assert vm.with_the_kernel(check)["requires"] == [{"fact": "kmod", "name": "algif_aead"}, {"fact": "kernel"}] and len(check["requires"]) == 1
    assert vm.with_the_kernel({"requires": [{"fact": "kernel"}]})["requires"] == [{"fact": "kernel"}]
