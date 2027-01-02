"""Builds between two minor releases of Red Hat, from the change log of CentOS Stream. The numbers are those of httpd and CVE-2023-25690."""

import pytest

from provaforge.forge import stream
from provaforge.forge.back.attacks import rows
from provaforge.forge.back.attacks.rows import Published
from provaforge.forge.back.tests.helpers import needs_scanner, row, scanner
from provaforge.forge.front import other_builds
from provaforge.util import write_json

CVE = "CVE-2023-25690"
LOG = """Name: httpd
%changelog
* Tue Jun 06 2023 A Person <a@example.org> - 2.4.57-2
- something else

* Tue Apr 11 2023 A Person <a@example.org> - 2.4.57-1
- new version 2.4.57
- Resolves: #2177753 - CVE-2023-25690 httpd: HTTP request splitting

* Tue Jan 31 2023 A Person <a@example.org> - 2.4.53-11
- a feature
* Mon Jan 30 2023 A Person <a@example.org> [2.4.53-8.el9]
- another one, CVE-2006-20001

* Fri Jul 22 2022 A Person <a@example.org> - 2.4.53-7
- the build that RHEL 9.1 came with
"""
ROW = row("9", "0:2.4.53-7.el9_1.5", package="httpd", distro="rhel", ecosystem="rpm")
FEED = [ROW, row("12", "2.4.56-1", package="apache2")]


class Lists:
    sources: list = []

    def __init__(self, log=LOG):
        self.log = log

    def builds(self, distro, package):
        return []

    def stream(self, package, major):
        return stream.parse(self.log) if (package, major) == ("httpd", "9") else []


def test_the_change_log():
    builds = stream.parse(LOG)
    assert [b.version for b in builds] == ["2.4.57-2", "2.4.57-1", "2.4.53-11", "2.4.53-8", "2.4.53-7"]
    found = stream.gap(builds, CVE, ROW["fixed"], "9")
    assert found == stream.Gap(("0:2.4.53-8.el9", "0:2.4.53-11.el9"), "0:2.4.57-1.el9", True)
    assert stream.gap(builds, "CVE-2020-1", ROW["fixed"], "9") == stream.Gap()  # a flaw that nobody names says nothing about any build


@pytest.mark.parametrize("change,wanted", [({}, True), ({"release": "9.2"}, False), ({"module": "httpd:2.4"}, False), ({"status": "unfixed", "fixed": None}, False), ({"distro": "centos"}, False),
                                           ({"package": "kpatch-patch-5_14_0-611_9_1"}, False)])
def test_which_rows_it_can_speak_about(change, wanted):
    assert stream.has_one(ROW | change) is wanted


def test_each_such_build_gets_a_row():
    found = other_builds.second_ranges(FEED, Lists(), cve=CVE)
    assert [(r["id"], r["introduced"], r["fixed"]) for r in found.rows] == [("rhel-9-other-build", "0:2.4.53-8.el9", "0:2.4.53-8.el9_0"), ("rhel-9-other-build-2", "0:2.4.53-11.el9", "0:2.4.53-11.el9_0")]
    assert any("from 0:2.4.57-1.el9 on" in note for note in found.notes)
    silent = other_builds.second_ranges(FEED, Lists(LOG.replace("CVE-2023-25690", "a flaw")), cve=CVE)
    assert silent.rows == [] and any("does not name the flaw" in note for note in silent.notes)


@needs_scanner
def test_a_repaired_build_that_sorts_between_them_stays_clean(tmp_path):
    """glibc of RHEL 9.3 has the fix in 2.34-83.el9_3.7, made from 2.34-83.el9. CentOS Stream went on with 2.34-83.1 to 2.34-83.5 without it."""
    log = "%changelog\n" + "\n".join(f"* Tue Sep 19 2023 A Person <a@example.org> - 2.34-{n}\n- {'CVE-2023-4911' if n == '83.6' else 'work'}" for n in ("83.6", "83.5", "83.1", "83", "61", "60"))
    main = row("9", "2.34-60.el9_2.7", package="glibc", distro="rhel", ecosystem="rpm")

    class Glibc(Lists):
        def stream(self, package, major):
            return stream.parse(log)

    found = other_builds.second_ranges([main], Glibc(), cve="CVE-2023-4911")
    assert len(found.rows) == 4
    write_json(tmp_path / "CVE-2023-4911.json", other_builds._version_only(other_builds.add([main], found)) | {"id": "CVE-2023-4911"})
    answers = {}
    for version in ("2.34-60.el9_2.7", "2.34-61.el9", "2.34-83.el9", "2.34-83.el9_3.7", "2.34-83.5.el9", "2.34-83.6.el9", "2.34-100.el9_4.2"):
        facts = {"os": {"id": "rhel", "version_id": "9.4", "family": "rhel"}, "product": {}, "unknown": [],
                 "pkg": {"glibc": {"version": f"0:{version}", "source": "glibc", "manager": "rpm", "arch": "x86_64", "vendor": "Red Hat, Inc."}}}
        answers[version] = scanner().ask_one(tmp_path / "CVE-2023-4911.json", facts)
    assert [v for v, a in answers.items() if a == "exposed"] == ["2.34-61.el9", "2.34-83.el9", "2.34-83.5.el9"]
    assert {a for a in answers.values()} == {"exposed", "not_affected"}


@needs_scanner
def test_the_attack_breaks_the_rows_of_the_feed_and_not_the_repaired_ones(tmp_path):
    """Cause 6: found by hand in the first blind trial, for a check that the gate had accepted."""
    (tmp_path / "lists").mkdir()
    (tmp_path / "lists" / stream.file_name("httpd", "9")).write_text(LOG)
    know, lists = rows.Knowledge(cve=CVE, carriers=(("rpm", ("httpd-core",)),)), Published(tmp_path / "lists")

    def answers(given):
        write_json(tmp_path / f"{CVE}.json", other_builds._version_only(given) | {"id": CVE})
        asked = [p for p in rows.probes(given, know, lists) if p.klass == "build-between-minor-releases"]
        return [(p.truth, a) for p, a in zip(asked, rows.ask(scanner(), tmp_path / f"{CVE}.json", asked))]

    assert answers(FEED) == [("exposed", "not_affected"), ("exposed", "not_affected"), ("not_affected", "not_affected")]
    whole = other_builds.add(FEED, other_builds.second_ranges(FEED, Lists(), cve=CVE))
    assert answers(whole) == [("exposed", "exposed"), ("exposed", "exposed"), ("not_affected", "not_affected")]
    # The build of RHEL 9.2 that Red Hat repaired is made from 2.4.53-11 and stays clean.
    facts = {"os": {"id": "rhel", "version_id": "9.2", "family": "rhel"}, "product": {}, "unknown": [],
             "pkg": {"httpd-core": {"version": "0:2.4.53-11.el9_2.4", "source": "httpd", "manager": "rpm", "arch": "x86_64", "vendor": "Red Hat, Inc."}}}
    assert scanner().ask_one(tmp_path / f"{CVE}.json", facts) == "not_affected"


def test_a_check_that_exists_gets_the_rows_and_keeps_its_text():
    """Six of the nineteen checks of 2026-12-26 called such a build clean."""
    import json

    facts = {"os": {"id": "debian", "version_id": "12", "family": "debian"}, "pkg": {}}
    old = {"id": CVE, "applicability": {"rows": [ROW, FEED[1], ROW | {"id": "rhel-9-other-build", "introduced": "0:2.5-1.el9", "fixed": "0:2.5-2.el9"}]},
           "tests": [{"name": "open", "facts": facts, "expect": {"verdict": "exposed"}}]}
    new, _ = other_builds.widen(old, Lists())
    assert {r["id"] for r in new["applicability"]["rows"]} == {"rhel-9", "rhel-9-other-build", "rhel-9-other-build-2", "rhel-9-other-build-3", "debian-12"}
    assert [t["name"] for t in new["tests"]][1:] == ["between two minor releases, 0:2.4.53-8.el9", "between two minor releases, 0:2.4.53-11.el9"]
    assert other_builds.widen(new, Lists())[0] == new
    raw = json.dumps(old, indent=2).replace('"binaries": null', '"binaries":   null') + "\n"
    text = other_builds.inserted(raw, old, new)
    assert json.loads(text) == new and set(raw.splitlines()) - {"      }", "    }"} <= set(text.splitlines()) | {"      }", "    }"}


# CentOS Stream 9 took 2.4.62 of Apache and named none of the flaws that had ended with 2.4.60. Shortened from its change log of January 2027.
REBASED = """%changelog
* Tue Sep 10 2024 A Name <a@example.org> - 2.4.62-4
- Resolves: RHEL-52724 - Regression introduced by CVE-2024-38474 fix

* Wed Aug 07 2024 A Name <a@example.org> - 2.4.62-1
- new version 2.4.62

* Wed May 22 2024 A Name <a@example.org> - 2.4.59-1
- new version 2.4.59

* Thu Mar 07 2024 A Name <a@example.org> - 2.4.57-8
- mod_ssl: another thing
"""


def test_a_build_with_the_version_of_the_project_has_its_fix_when_no_entry_names_the_flaw():
    """Without this nobody could say anything about these builds, and no check of such a flaw passed the gate."""
    builds, row = stream.parse(REBASED), "0:2.4.57-11.el9_4"
    assert stream.gap(builds, "CVE-2024-38475", row, "9") == stream.Gap()
    found = stream.gap(builds, "CVE-2024-38475", row, "9", "2.4.60")
    assert (found.lacking, found.first, found.named, found.project) == (("0:2.4.59-1.el9",), "0:2.4.62-1.el9", True, "2.4.60")
    assert stream.gap(builds, "CVE-2024-38475", row, "9", "2.4.63") == stream.Gap(), "no build has this version"
    # The entry that names the flaw again is about what its repair broke. 2.4.62-1 had the repair before.
    again = stream.gap(builds, "CVE-2024-38474", row, "9", "2.4.60")
    assert (again.lacking, again.first) == (("0:2.4.59-1.el9",), "0:2.4.62-1.el9")
    assert stream.gap(builds, "CVE-2024-38474", row, "9").first == "0:2.4.62-4.el9"


def test_only_one_version_of_the_project_that_two_readings_name_counts():
    def claim(version, state="agreed", platform=None, kind="fixed_version"):
        return {"kind": kind, "state": state, "versions": {"from": version}, "about": {"platform": platform}}

    from provaforge.forge import upstream

    assert upstream.the_fixed_one([claim("2.4.60"), claim("2.4.60"), claim("2.4.61-1~deb12u1", platform="Debian 12"), claim("2.4.1", kind="affected_range")]) == "2.4.60"
    assert upstream.the_fixed_one([claim("7.0.25"), claim("6.0.20")]) is None and upstream.the_fixed_one([claim("2.4.60", state="one_reader")]) is None
