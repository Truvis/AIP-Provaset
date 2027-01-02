"""Rows for builds of other releases. The versions are real ones of OpenSSH and cups-filters, the lists are cut."""

import json
import os
import shutil

import pytest

from provaforge.forge.front import other_builds, published
from provaforge import schemas
from provaforge.feeds.debian import OLDER_NAME
from provaforge.rows import ROW_REF
from provaforge.util import write_json
from provaforge.versions import compare


def row(distro, release, fixed, status="fixed", package="openssh", **more):
    return {"id": f"{distro}-{release}", "ecosystem": "deb", "distro": distro, "release": release, "package": package, "package_kind": "source", "introduced": None,
            "fixed": fixed, "status": status, "source": {"name": f"{distro}-feed", "url": f"https://example.org/{distro}", "licence": "unstated"}} | more


# CVE-2024-6387: Debian 11 and Ubuntu 20.04 never had it.
ROWS = [
    row("debian", "11", None, "not_affected"), row("debian", "12", "1:9.2p1-2+deb12u3"), row("debian", "13", "1:9.7p1-7"),
    row("ubuntu", "20.04", None, "not_affected"), row("ubuntu", "22.04", "1:8.9p1-3ubuntu0.10"), row("ubuntu", "24.04", "1:9.6p1-3ubuntu13.3"),
]
DEBIAN = [("", "1:8.4p1-5"), ("11", "1:8.4p1-5+deb11u3"), ("", "1:8.5p1-1"), ("", "1:9.2p1-2"), ("12", "1:9.2p1-2+deb12u2"), ("12", "1:9.2p1-2+deb12u3"),
          ("", "1:9.4p1-1"), ("", "1:9.7p1-6"), ("", "1:9.7p1-7"), ("", "1:9.8p1-1")]
UBUNTU = [("20.04", "1:8.2p1-4"), ("20.04", "1:8.2p1-4ubuntu0.11"), ("22.04", "1:8.9p1-3"), ("22.04", "1:8.9p1-3ubuntu0.7"), ("22.04", "1:8.9p1-3ubuntu0.10"),
          ("23.04", "1:9.0p1-1ubuntu8"), ("24.04", "1:9.6p1-3ubuntu13"), ("24.04", "1:9.6p1-3ubuntu13.3"), ("24.10", "1:9.7p1-7ubuntu4")]


class Fixed:
    def __init__(self, **lists):
        self.lists, self.sources = lists, []

    def builds(self, distro, package):
        return self.lists.get(distro, [])


def ranges(found):
    return {r["id"]: (r["package"], r["introduced"], r["fixed"]) for r in found.rows}


def test_a_release_that_never_had_the_flaw_gets_a_range():
    found = other_builds.second_ranges(ROWS, Fixed(debian=DEBIAN, ubuntu=UBUNTU), packages=["openssh-server"])
    assert ranges(found) == {
        "debian-11-other-build": ("openssh-server", "1:8.5p1-1", "1:9.2p1-2+deb12u3"),
        "debian-11-other-build-2": ("openssh-server", "1:9.4p1-1", "1:9.7p1-7"),
        "ubuntu-20.04-other-build": ("openssh-server", "1:8.9p1-3", "1:8.9p1-3ubuntu0.10"),
        "ubuntu-20.04-other-build-2": ("openssh-server", "1:9.0p1-1ubuntu8", "1:9.6p1-3ubuntu13.3"),
    }
    rows = other_builds.add(ROWS, found)
    assert [r["id"] for r in rows][:4] == ["debian-11", "debian-11-other-build", "debian-11-other-build-2", "debian-12"]
    assert all(schemas.schema_errors(ROW_REF, r) == [] for r in rows)
    assert all(other_builds.is_second(r) == ("other-build" in r["id"]) for r in rows)
    # The row names the feed that its upper end comes from.
    assert rows[1]["source"] == ROWS[2]["source"] and ROWS[0] == row("debian", "11", None, "not_affected")


def test_the_line_of_debian_holds_for_ubuntu_too():
    found = other_builds.second_ranges(ROWS, Fixed(debian=DEBIAN, ubuntu=[*UBUNTU, ("24.10", "1:9.7p1-4ubuntu1")]), packages=["openssh-server"], line={"debian": "1:9.7p1-7"})
    assert ranges(found)["ubuntu-20.04-other-build-3"] == ("openssh-server", "1:9.7p1-4ubuntu1", "1:9.7p1-7") and not any("nobody says" in n for n in found.notes)


class ByNumber:
    """A scanner that compares numbers and nothing else."""

    def ask(self, path, documents):
        rows = json.loads(path.read_text())["applicability"]["rows"]
        out = []
        for facts in documents:
            (version,) = {p["version"] for p in facts["pkg"].values()}
            mine = [r for r in rows if r["release"] == facts["os"]["version_id"] and (r["introduced"] is None or compare("deb", version, r["introduced"]) >= 0) and compare("deb", version, r["fixed"]) < 0]
            out.append("exposed" if mine else "not_affected")
        return out


def test_an_update_of_an_old_release_says_nothing_about_the_line():
    """Apache and CVE-2021-40438. The update of Debian 11 took 2.4.51 with it, and 2.4.49-1 had the repair. Its own builds are judged by its own row."""
    builds = [("", "2.4.48-4"), ("", "2.4.49-1"), ("", "2.4.50-1"), ("11", "2.4.48-3.1+deb11u1"), ("11", "2.4.51-1~deb11u1"), ("", "2.4.51-1")]
    old = row("debian", "11", "2.4.51-1~deb11u1", package="apache2")
    rows = [old | {"source": {"name": OLDER_NAME, "url": "https://example.org/", "licence": "unstated"}}, row("debian", "12", "2.4.49-1", package="apache2")]
    ask = dict(packages=["apache2-bin"], scanner=ByNumber())
    assert ranges(other_builds.second_ranges(rows, Fixed(debian=builds), line={"debian": "2.4.49-1"}, **ask)) == {}
    # A release that Debian still looks after counts as before, and so does an old one when nobody knows the line.
    wanted = {"debian-12-other-build": ("apache2-bin", "2.4.49-1", "2.4.51-1~deb11u1")}
    assert ranges(other_builds.second_ranges([old, rows[1]], Fixed(debian=builds), line={"debian": "2.4.49-1"}, **ask)) == wanted
    assert ranges(other_builds.second_ranges(rows, Fixed(debian=builds), **ask)) == wanted


def test_a_flawed_build_between_repaired_ones_ends_the_gap():
    """23.04 has no row. Its build sorts between the repaired ones of 22.04 and is not hidden by them."""
    builds = [*UBUNTU, ("23.04", "1:8.9p1-3ubuntu0.11"), ("22.04", "1:8.9p1-3ubuntu0.12")]
    found = other_builds.second_ranges(ROWS, Fixed(debian=DEBIAN, ubuntu=builds), packages=["openssh-server"])
    assert ranges(found)["ubuntu-20.04-other-build-2"][1] == "1:8.9p1-3ubuntu0.11"


def test_too_many_ranges_become_one():
    releases = [("24.04", "9.1"), ("24.10", "9.2"), ("25.04", "9.3"), ("25.10", "9.4"), ("26.04", "9.5"), ("26.10", "9.6")]
    rows = [row("ubuntu", "20.04", None, "not_affected"), *(row("ubuntu", release, f"1:{upstream}-1ubuntu2.1") for release, upstream in releases)]
    builds = [("20.04", "1:8.2-1"), *((release, f"1:{upstream}-1ubuntu{n}") for release, upstream in releases for n in ("1", "2.1"))]
    found = other_builds.second_ranges(rows, Fixed(ubuntu=builds), packages=["openssh-server"])
    assert ranges(found) == {"ubuntu-20.04-other-build": ("openssh-server", "1:9.1-1ubuntu1", "1:9.6-1ubuntu2.1")}


def test_a_bound_that_is_an_update_of_a_release_closes_nothing_for_later_ones():
    builds = [*UBUNTU, ("24.10", "1:9.7p1-4ubuntu1")]
    found = other_builds.second_ranges(ROWS[3:], Fixed(ubuntu=builds), packages=["openssh-server"])
    (note,) = [n for n in found.notes if "nobody says" in n]
    assert "1:9.7p1-4ubuntu1" in note


def test_making_the_rows_again_gives_the_same_rows():
    lists = Fixed(debian=DEBIAN, ubuntu=UBUNTU)
    once = other_builds.add(ROWS, other_builds.second_ranges(ROWS, lists, packages=["openssh-server"]))
    assert other_builds.add(once, other_builds.second_ranges(once, lists, packages=["openssh-server"])) == once


def test_without_a_fix_the_range_stays_open():
    rows = [row("debian", "11", None, "not_affected"), row("debian", "12", None, "unfixed")]
    found = other_builds.second_ranges(rows, Fixed(debian=DEBIAN), packages=["openssh-server"])
    (new,) = found.rows
    assert (new["introduced"], new["fixed"], new["status"]) == ("1:8.5p1-1", None, "unfixed") and schemas.schema_errors(ROW_REF, new) == []


def test_no_build_of_the_release_itself_falls_into_a_range():
    builds = [*DEBIAN, ("11", "1:9.0p1-1+deb11u9")]  # an update of Debian 11 to a newer upstream version
    rows = [row("debian", "11", None, "not_affected"), row("debian", "12", "1:8.9p1-2+deb12u3"), row("debian", "13", "1:9.7p1-7")]
    found = other_builds.second_ranges(rows, Fixed(debian=[("12", "1:8.9p1-2+deb12u2"), *builds]), packages=["openssh-server"])
    own = "1:9.0p1-1+deb11u9"
    assert not [r for r in found.rows if compare("deb", r["introduced"], own) <= 0 and compare("deb", own, r["fixed"]) < 0]


def test_lists_that_are_missing_are_said():
    found = other_builds.second_ranges(ROWS[:3], Fixed(), packages=["openssh-server"])
    assert found.rows == [] and found.notes == ["No list of published versions for openssh in debian."]


def test_the_two_lists_as_their_servers_give_them(tmp_path):
    assert published.from_snapshot({"result": [{"version": "1:9.2p1-2+deb12u3"}, {"version": "1:9.7p1-7"}, {"version": "3.7-3~deb12u1"}]}) == [
        ("", "1:9.7p1-7"), ("12", "1:9.2p1-2+deb12u3"), ("12", "3.7-3~deb12u1")]
    entry = {"distro_series_link": "https://api.launchpad.net/1.0/ubuntu/jammy", "source_package_version": "1:8.9p1-3"}
    assert published.from_launchpad({"entries": [entry, entry]}) == [("22.04", "1:8.9p1-3")]


# --- with the scanner

BINARY = os.environ.get("PROVASET_BIN", "").strip()


@pytest.mark.skipif(not BINARY or not shutil.which("go"), reason="PROVASET_BIN names no scanner")
def test_the_scanner_calls_none_of_them_clean_any_more(tmp_path):
    from provaforge.forge.back.scanner import Scanner

    scanner = Scanner(BINARY)
    scanner.build_evaluator()
    found = other_builds.second_ranges(ROWS, Fixed(debian=DEBIAN, ubuntu=UBUNTU), packages=["openssh-server"], line={"debian": "1:9.7p1-7"}, scanner=scanner)
    assert found.called_clean > 0 and found.still_clean == [] and {i.split("-other")[0] for i in ranges(found)} == {"debian-11", "ubuntu-20.04"}
    # The repaired builds of the newer releases are left out of the ranges.
    rows = other_builds.add(ROWS, found)
    repaired = [("debian", "11", "1:9.2p1-2+deb12u3"), ("debian", "11", "1:9.7p1-7"), ("ubuntu", "20.04", "1:8.9p1-3ubuntu0.10"), ("ubuntu", "20.04", "1:9.6p1-3ubuntu13.3")]
    path = tmp_path / "CVE-2099-0001.json"
    write_json(path, other_builds._version_only(rows))
    answers = scanner.ask(path, [other_builds.facts(distro, release, ("openssh", version), ["openssh-server"]) for distro, release, version in repaired])
    assert "affected" not in answers and "exposed" not in answers, answers
