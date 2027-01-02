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


def test_the_states_are_shown_on_a_release_that_has_its_support():
    """The rows of Debian 9 to 11 come from Extended LTS and stand first in a check. The machines of the table are of today all the same."""
    old = row("9", "2.4.25-3+deb9u11", package="apache2") | {"source": {"name": "debian-elts"}}
    assert machine.pick_base([old, row("12", "2.4.49-1", package="apache2")]).release == "12"
    assert machine.pick_base([old]).release == "9"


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


def test_the_update_of_a_distribution_ends_nothing_when_a_setting_has_to_be_made():
    """Cause 1, the worst mistake of the trial: 13 updated and open machines with Postfix were called "not affected"."""
    given = [row("12", "3.7.9-0+deb12u1", package="postfix"), row("22.04", "3.6.4-1ubuntu1.3", package="postfix", distro="ubuntu"),
             row("12", "3.8.4-1", package="postfix", id="debian-12-other-build", introduced="3.8.0-1", package_kind="binary")]
    form = form_of("package-only")
    assert machine.rows_of_form(form, given) == given
    form["slots"].append({"slot": "open_after_update", "value": [{"from": None, "before": "3.9"}], "claims": [], "by": "code"})
    contracts.require("form", form)
    assert [(r["id"], r["fixed"]) for r in machine.rows_of_form(form, given)] == [("debian-12", "3.9"), ("ubuntu-22.04", "3.9")]
    form["slots"][-1]["value"][0]["before"] = None
    assert {r["status"] for r in machine.rows_of_form(form, given)} == {"unfixed"}


@needs_scanner
def test_the_gate_refuses_the_rows_of_the_feeds_for_such_a_flaw(tmp_path):
    """A check that ends its rows at the update is refused, whatever its form says, as soon as one reader says that the update is not enough."""
    from provaforge.forge.back import library

    form, given = form_of("package-only"), [row("12", "3.7.9-0+deb12u1", package="exampled"), row("13", "3.9.1-1", package="exampled")]
    table = states.make_states(form, given, made_at=NOW)
    check = detection.make_detection(form, table, given)
    detection.settle_tests(check, scanner(), tmp_path / "check.json")
    claims = {"readings": [{"reader": "a", "shape": "package-only"}, {"reader": "b", "shape": "fix-by-setting"}],
              "claims": [_claim("default", "3.9")]}
    know = engine.knowledge_of(claims, form)
    assert know.left_open and [next(iter(p.packages.values()))["version"] for p in rows.after_the_update(given, know)] == ["3.7.9-0+deb12u1"]
    found = library.attack(tmp_path / "check.json", form, given, scanner(), know=know, lists=NOTHING, made_at=NOW)
    broken = next(c for c in found["classes"] if c["class"] == "fix-is-a-setting")
    assert broken["status"] == "broken" and broken["cases"][0]["runs"][0]["answer"] == "not_affected"
    assert not engine.knowledge_of({"readings": [{"reader": "a", "shape": "package-only"}], "claims": []}, form).left_open


def test_a_module_that_is_loaded_and_not_used():
    form = form_of("program-module")
    form["slots"].append({"slot": "used_with", "value": [{"key": "proxypass", "match": []}], "claims": [], "by": "code"})
    contracts.require("form", form)
    maker = machine.Maker(form, machine.slots_of(form), rows_for(form), machine.pick_base(rows_for(form)))
    assert maker.build({}, "live_root", state="module-loaded").means == "open"
    assert maker.build({}, "live_root", state="module-loaded-and-not-used").means == "safe"


@needs_scanner
def test_a_package_of_another_product_of_red_hat(tmp_path):
    """tomcat6 6.0.41-17_patch_03.ep6.el6 of JBoss Web Server was called clean, because it sorts above the row of RHEL 6."""
    from provaforge.forge.front import other_builds
    from provaforge.util import write_json

    given = [row("6", "0:6.0.24-111.el6_9", package="tomcat6", distro="rhel", ecosystem="rpm"), row("9", "0:9.0.87-1.el9", package="tomcat", distro="rhel", ecosystem="rpm")]
    write_json(tmp_path / "check.json", other_builds._version_only(given))
    asked = [p for p in rows.probes(given, rows.Knowledge(), NOTHING) if p.step == "another product of the same vendor"]
    assert [p.packages["tomcat6"]["version"] for p in asked] == ["0:6.0.24-112_patch_01.ep7.el6"]  # none for 9.0.87-1, where the project has the fix itself
    assert rows.ask(scanner(), tmp_path / "check.json", asked) == ["version_unknown"]
