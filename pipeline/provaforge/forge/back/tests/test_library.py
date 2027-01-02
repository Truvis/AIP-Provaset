"""The library of attacks: its cases are valid shell, its truth does not come from the scanner, and its steps are those of the contract."""

import subprocess

import pytest

from provaforge.forge import library as data
from provaforge.forge.back import container, kits, lessons, library, proof
from provaforge.forge.back.attacks import facts, rows
from provaforge.forge.back.machine import package
from provaforge.forge.bench import known

from .helpers import needs_scanner, row, scanner


def every_kit():
    for cve in known.flaws():
        for kit in known.kits(cve):
            kit.adds = []
            yield cve, kit


@pytest.mark.parametrize("cve,kit", [pytest.param(c, k, id=f"{c}-{k.name}") for c, k in every_kit()])
def test_every_machine_is_valid_shell_and_a_step_of_the_contract(cve, kit):
    classes = data.attack_classes()
    script = container.PRELUDE
    for case in library.cases(kit, {"fixed": "9.9-1"}):
        assert case.klass in classes, case.id
        assert case.step in classes[case.klass]["build"]["steps"], case.id
        script += f"\nif false; then\n{case.make}\n{case.look}\n( {case.up} )\nfi\n"
    done = subprocess.run(["sh", "-n"], input=script, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


def test_text_reaches_the_machine_byte_by_byte(tmp_path):
    text = "a = 'b' \"c\" $x `y` %d \\\n\u00a0\u2003\u0085\ufeff\0\ttab\n" + "x" * 9000
    path = tmp_path / "file"
    subprocess.run(["sh"], input=kits.put(str(path), text), text=True, check=True)
    assert path.read_bytes() == text.encode()


def test_no_step_of_code_is_unknown_to_the_contract():
    classes = data.attack_classes()
    for name, entries in facts.STATES.items():
        for step, *_ in entries:
            assert step in classes[name]["build"]["steps"], (name, step)
    assert lessons.problems() == []


# --- what is true about a version


KNOW = rows.Knowledge(since="4.0", fixed=("4.21.9", "4.22.5", "4.23.2"), disclosed="2025-10-15")
ROWS = [row("12", "2:4.17.12+dfsg-0+deb12u3", package="samba"), row("13", "2:4.22.6+dfsg-0+deb13u1", package="samba"),
        row("22.04", "2:4.15.13+dfsg-0ubuntu1.10", package="samba", distro="ubuntu")]


@pytest.mark.parametrize("distro,home,version,day,wanted", [
    ("debian", "12", "2:4.17.12+dfsg-0+deb12u2", None, True),
    ("debian", "12", "2:4.17.12+dfsg-0+deb12u3", None, False),
    ("debian", "", "2:4.20.1+dfsg-1", None, True),  # unstable, below the fix of the newest release
    ("debian", "", "2:4.23.2+dfsg-1", None, False),  # the project repaired it
    ("debian", "", "2:3.6.6-6", None, False),  # older than the flaw
    ("debian", "11", "2:4.13.13+dfsg-1~deb11u6", None, None),  # no row for its release, so nobody knows
    ("ubuntu", "lunar", "2:4.17.7+dfsg-1ubuntu1", "2023-04-20", True),  # published before the flaw was known
    ("ubuntu", "plucky", "2:4.21.4+dfsg-1ubuntu3.5", "2025-11-01", None),
])
def test_who_lacks_the_fix(distro, home, version, day, wanted):
    assert rows.lacks_the_fix(ROWS, KNOW, distro, "samba", home, version, day) is wanted


def test_the_version_before_a_fix():
    assert [rows.before(v) for v in ("257.6", "7.2", "9.6p1", "3.8", "1.21.0")] == ["257.5", "7.1", "9.5p1", "3.7", "1.20.9"]
    assert rows.has_it_upstream(rows.Knowledge(fixed=("1.20.1", "1.21.0")), "1.20.9-1")
    assert not rows.has_it_upstream(rows.Knowledge(fixed=("10.6p1",)), "10.3_p1-r1")


def test_a_probe_for_each_kind_of_wrong_row():
    asked = list(rows.probes(ROWS, rows.Knowledge(fixed=("4.23.2",), companions=("samba-libs",), siblings=("samba-doc",), names=("sernet-samba",)), rows.Published(None)))
    assert {p.klass for p in asked} >= {"build-of-another-release", "raised-epoch", "build-of-another-stream", "package-without-a-row", "flaw-in-another-package", "leftover-of-a-package"}
    assert all(p.why for p in asked)
    assert {p.truth for p in asked if p.klass == "leftover-of-a-package"} == {"absent"}


def test_only_another_builder_is_named():
    assert "vendor" not in package("1", "dpkg", "x")
    assert package("1", "rpm", "x")["vendor"] == "Red Hat, Inc." and package("1", "rpm", "x", vendor="Y")["vendor"] == "Y"


# --- how an answer is judged


@pytest.mark.parametrize("truth,answer,limit,wanted", [
    ("exposed", "affected_not_exposed", False, "wrong_safe"), ("exposed", "not_affected", False, "wrong_safe"), ("exposed", "not_applicable", False, "wrong_safe"),
    ("exposed", "not_affected", True, "known_limit"), ("exposed", "affected_exposure_unknown", False, "accepted"), ("exposed", "exposed", False, "as_wanted"),
    ("not_exposed", "exposed", False, "wrong_alarm"), ("not_exposed", "not_affected", False, "wrong_safe"), ("not_exposed", "affected_exposure_unknown", False, "accepted"),
    ("not_affected", "exposed", False, "wrong_alarm"),
])
def test_a_safe_word_about_an_open_machine_is_wrong_whatever_a_list_allows(truth, answer, limit, wanted):
    allowed = {"exposed": ["exposed", "affected_exposure_unknown"], "not_exposed": ["affected_not_exposed", "affected_exposure_unknown"], "not_affected": ["not_affected"]}[truth]
    assert proof.judge(truth, answer, allowed, limit=limit) == wanted
    if wanted == "wrong_safe":
        assert proof.judge(truth, answer, [answer], limit=False) == "wrong_safe"


# --- classes that cannot be tried, and classes that a state of the table shows


def test_module_streams_are_asked_with_their_name():
    one = row("8", "7:4.15-10.module+el8.10.0+23592+d564ec65.9", package="squid", distro="rhel", ecosystem="rpm") | {"module": "squid:4"}
    asked = {p.step: p for p in rows.probes([one], rows.Knowledge(), rows.Published(None)) if p.klass == "module-stream"}
    assert {p.truth for p in asked.values()} == {"exposed", "not_affected"} and len(asked) == 3
    assert {next(iter(p.packages.values()))["module"] for p in asked.values()} == {"squid:4", "squid:forge"}
    assert not [p for p in rows.probes(ROWS, rows.Knowledge(), rows.Published(None)) if p.klass == "module-stream"]


def test_foreign_builds_are_asked_with_a_builder_and_without():
    asked = [p for p in rows.probes(ROWS, rows.Knowledge(fixed=("4.23.2",)), rows.Published(None)) if p.klass == "raised-epoch"]
    assert {next(iter(p.packages.values())).get("vendor") for p in asked} == {"Another builder", None}


def test_a_class_without_a_machine_says_why():
    squid, nginx, sshd = (next(k for k in known.kits(c)) for c in ("CVE-2025-62168", "CVE-2026-42945", "CVE-2024-6387"))
    assert library._no_such_thing("word-boundary", [squid]) and not library._no_such_thing("word-boundary", [squid, nginx])
    assert library._no_such_thing("safe-by-another-way", [squid]) and not library._no_such_thing("safe-by-another-way", [sshd])
    assert not library._no_such_thing("second-instance", [squid])
    assert set(library.STATE_OF) == set(library.STEP_OF) <= set(data.attack_classes())
    for name, step in library.STEP_OF.items():
        assert step in data.attack_classes()[name]["build"]["steps"]


def test_a_second_build_stands_next_to_a_fixed_package():
    kit = next(iter(known.kits("CVE-2025-62168")))
    cases = library.cases(kit, {"fixed": "5.7-2+deb12u4", "names": "squid", "source": "squid"}, ("second-program",))
    assert {c.step for c in cases} == {"source build runs beside an affected package", "source build runs beside a fixed package"} and {c.truth for c in cases} == {"exposed"}
    assert all("/usr/local/sbin/squid" in c.make and "/usr/local/sbin/squid -k parse" in c.look for c in cases)


def test_the_list_of_servers_is_that_of_the_scanner():
    import re

    from provaforge.forge.back.attacks import LISTED
    from provaforge.forge.back.scanner import REPO

    text = (REPO / "internal/model/instances.go").read_text().split("var programs = []Program{", 1)[1].split("\n}\n", 1)[0]
    assert set(LISTED) == set(re.findall(r'^\t\{"([a-z-]+)",', text, re.M))


def test_a_second_build_of_an_unlisted_program_is_a_named_limit():
    versions = {"fixed": "1", "names": "cups-browsed", "source": "cups-filters"}
    limited = library.cases(next(iter(known.kits("CVE-2024-47176"))), versions, ("second-program",))
    assert limited and all(c.limit for c in limited) and data.attack_classes()["second-program"]["limit_when"]
    assert not any(c.limit for c in library.cases(next(iter(known.kits("CVE-2025-62168"))), versions, ("second-program",)))


def test_a_later_build_of_a_repaired_branch_is_no_case():
    one = row("3.20", "1.20.1-r0", package="nginx", distro="alpine", ecosystem="apk")
    asked = lambda *fixed: [next(iter(p.packages.values()))["version"] for p in rows.probes([one], rows.Knowledge(fixed=fixed), rows.Published(None)) if p.klass == "build-of-another-stream"]  # noqa: E731
    assert asked("1.20.1", "1.21.0") == [] and asked("1.21.0") == ["1.20.9-r0"]


@needs_scanner
@pytest.mark.parametrize("cve", ["CVE-2023-48795", "CVE-2026-42945", "CVE-2025-26465", "CVE-2020-1472"])
def test_every_change_of_a_form_is_noticed(cve, tmp_path):
    """Also those of the alternatives of a condition, and of a check that never says "not exposed"."""
    import json

    from provaforge.forge.back import detection, states, steps
    from provaforge.forge.back.scanner import REPO

    form, some = known.form(cve), json.loads((REPO / "content/detections" / f"{cve}.json").read_text())["applicability"]["rows"]
    table = states.make_states(form, some, made_at="2026-12-25T00:00:00Z")
    path = tmp_path / f"{cve}.json"
    assert detection.settle_tests(detection.make_detection(form, table, some), scanner(), path) == []
    steps.strengthen(path, scanner(), form, detection.pool(form, table, some))
    result = steps.mutations(path, scanner(), form)
    assert result["changes"] and result["survived"] == []


def test_several_packages_of_a_system_without_a_fix_do_not_hold_a_check_up():
    """Alpine has three packages with sshd. Where its row says "not affected", there is no update that could be half done."""
    form = {"shape": {"id": "server-setting"}, "slots": [{"slot": "program", "value": "sshd"}, {"slot": "check", "value": {"key": "gssapikeyexchange", "op": "is_on", "values": [], "safe_values": [], "default": []}},
            {"slot": "carriers", "value": [{"package": "openssh-server", "manager": "dpkg", "epoch": "1"}, *({"package": f"openssh-server{x}", "manager": "apk", "epoch": None} for x in ("", "-pam", "-krb5"))]}]}  # fmt: skip
    one = {"id": "debian-12", "ecosystem": "deb", "distro": "debian", "release": "12", "package": "openssh", "package_kind": "source", "introduced": None, "fixed": "1:9.2p1-2+deb12u9", "status": "fixed"}
    alpine = one | {"id": "alpine-3.25", "ecosystem": "apk", "distro": "alpine", "release": "3.25", "fixed": None, "status": "not_affected"}
    check = lambda some: {"applicability": {"rows": some}, "exposure": {"expr": "true"}, "mitigations": []}  # noqa: E731
    assert library._does_not_apply("flaw-in-another-package", form, check([one, alpine]), rows.Knowledge())
    assert library._does_not_apply("flaw-in-another-package", form, check([one, alpine | {"fixed": "10.0_p1-r2", "status": "fixed"}]), rows.Knowledge()) is None
