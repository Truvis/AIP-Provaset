"""What the first blind trial showed (docs/research/engine-trial-1.md), one test for each cause that lies in the back half."""

import copy

from provaforge.forge import contracts
from provaforge.forge.back import detection, engine, machine, states
from provaforge.forge.back.attacks import rows
from provaforge.forge.back.attacks.rows import Published

from .helpers import NOW, form_of, needs_scanner, row, rows_for, scanner

NOTHING = Published(None)


def _claim(kind, version, platform=None, **about):
    return {"id": "c01", "kind": kind, "state": "agreed", "versions": {"from": version, "before": None, "through": None}, "about": {"platform": platform, **about}}


def test_a_build_of_a_distribution_is_no_version_of_the_project():
    """Cause 2: 2.4.41-4ubuntu3.5 went into the version of an rpm, and nine flaws ended there."""
    claims = {"claims": [_claim("fixed_version", "2.4.41-4ubuntu3.5", "Ubuntu 20.04"), _claim("fixed_version", "2.4.49"), _claim("fixed_version", "0:2.4.37-39.el8"),
                         _claim("fixed_version", "2.4.51", "Debian 12"), _claim("affected_range", "v2.4.17")]}
    know = engine.knowledge_of(claims, form_of("package-only"))
    assert know.fixed == ("2.4.49",) and know.since == "2.4.17"


@needs_scanner
def test_one_version_that_is_none_does_not_end_the_attack(tmp_path):
    form = form_of("package-only")
    table = states.make_states(form, rows_for(form), made_at=NOW)
    check = detection.make_detection(form, table, rows_for(form))
    detection.settle_tests(check, scanner(), tmp_path / "check.json")
    know = rows.Knowledge(fixed=("9.8p1", "9-6-7 x"), names=("other-ssh",), program="sshd")
    probes = list(rows.probes(rows_for(form), know, NOTHING))
    assert probes and all(p.comparable for p in probes)
    rows.ask(scanner(), tmp_path / "check.json", probes)


def test_no_build_of_a_repaired_version_is_called_open():
    """Cause 17: 1:1.28.3-1~0 was made up for Debian 14 and called open, and 1.28.3 is the fix."""
    given = [row("13", "1.26.3-3+deb13u3", package="nginx"), row("14", "1.28.3-1", package="nginx")]
    made = [p for p in rows.probes(given, rows.Knowledge(), NOTHING) if p.truth == "exposed"]
    builds = {v["version"] for p in made for v in p.packages.values()}
    assert not [b for b in builds if "1.28.3" in b]
    assert "1.28.2-1" in builds and "1:1.28.2-1" in builds
    assert rows._last_without("deb", "1.26.3-3+deb13u3") == machine.right_below("deb", "1.26.3-3+deb13u3")


def test_a_package_gets_the_version_of_its_own_source():
    """Cause 15: libtomcat9-java stood on Debian 12 with the fixed version of tomcat10."""
    form = form_of("package-only")
    slots = machine.slots_of(form) | {"carriers": [{"package": p, "manager": "dpkg", "epoch": None} for p in ("libtomcat9-java", "libtomcat10-java")]}
    given = [row("12", "10.1.34-0+deb12u2", package="tomcat10"), row("12", "9.0.70-2", package="tomcat9")]
    base = machine.pick_base(given)
    installed, _ = machine.packages(base, given, slots, "fixed")
    assert installed["libtomcat10-java"]["version"] == "10.1.34-0+deb12u2" and "libtomcat9-java" not in installed
    assert rows.Knowledge(carriers=(("dpkg", ("libtomcat9-java", "libtomcat10-java")),)).holds(given[1]) == ["libtomcat9-java"]


@needs_scanner
def test_a_form_without_a_known_safe_value_still_has_tests(tmp_path):
    """Cause 9: nobody named a safe value for MongoDB, and then not even a machine with the open one was written."""
    form = copy.deepcopy(form_of("server-setting", complete=False))
    slot = next(s for s in form["slots"] if s["slot"] == "check")
    slot["value"] |= {"op": "contains", "values": ["zlib"], "safe_values": [], "default": [{"from": None, "before": None, "value": None}]}
    contracts.require("form", form)
    given = rows_for(form)
    table = states.make_states(form, given, made_at=NOW)
    check = detection.make_detection(form, table, given)
    wanted = {t["name"]: t["expect"]["verdict"] for t in check["tests"]}
    assert wanted["set-to-vulnerable"] == "exposed" and "not-set" in wanted and "set-to-safe" not in wanted
    assert detection.settle_tests(check, scanner(), tmp_path / "check.json") == []
