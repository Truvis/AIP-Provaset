"""Versions that a release has published and its feed does not name: the table, what the bundles make of it, and the tool that makes it."""

from __future__ import annotations

import gzip
import importlib.util
import io
import json
import tarfile
from pathlib import Path

import pytest
from feedsite import FEEDS, tar, ubuntu_files

from provaforge import config, versions
from provaforge.bundles import published, readers
from provaforge.bundles.model import ALL, FIXED, LATEST, NOT_AFFECTED, ReleaseRows
from provaforge.util import parse_json

TOOL = Path(__file__).resolve().parents[2] / "lab" / "tools" / "release_versions.py"


@pytest.fixture(scope="module")
def tool():
    spec = importlib.util.spec_from_file_location("release_versions", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rows(how, **listed):
    out = ReleaseRows("debian", "12")
    out.how, out.published = how, listed
    return out


# --- the table ---------------------------------------------------------------------------------


@pytest.mark.parametrize("distro", ["debian", "ubuntu"])
def test_every_release_with_rows_is_in_the_table(distro):
    """Whoever adds a release to BUNDLE_RELEASES runs lab/tools/release_versions.py for it. Else its first versions are called unknown."""
    assert set(config.BUNDLE_RELEASES[distro]) <= set(published.load(distro))


def test_the_table_is_what_its_tool_writes():
    raw = published.TABLE.read_text(encoding="utf-8")
    table = parse_json(raw)
    assert raw == published.dump(table)
    for distro, releases in table.items():
        for release, entry in releases.items():
            assert entry["versions"], f"{distro} {release}"
            for package, listed in entry["versions"].items():
                each = listed.split()
                assert each == sorted(set(each)) and all(versions.usable(versions.DEB, v) for v in each) and listed == " ".join(each), f"{distro} {release} {package}"


def test_the_versions_that_gave_the_table_its_reason():
    debian, ubuntu = published.load("debian"), published.load("ubuntu")
    assert debian["12"]["xz-utils"] == ["5.4.1-0.2"] and debian["13"]["util-linux"] == ["2.41-5"]
    # The package tracker knows these. Unstable had 25.01+dfsg-1 when Debian 13 came out, and git went into testing directly.
    assert debian["13"]["7zip"] == ["24.09+dfsg-8"] and debian["13"]["git"] == ["1:2.47.2-0.2"]
    assert "1.1.2-2~ubuntu24.04.1" in ubuntu["24.04"]["netplan.io"]


# --- what the bundles make of it ---------------------------------------------------------------


@pytest.mark.parametrize("version, before", [
    ("5.4.1-1+deb12u2", "5.4.1-1"), ("3.6-4+deb12u10", "3.6-4"), ("1:2.0+ds-1.1+deb12u1", "1:2.0+ds-1.1"),
    # These brought a new version of the software, or are no update at all.
    ("17.12-0+deb13u1", "17.12-0+deb13u1"), ("3.0.17-1~deb12u3", "3.0.17-1~deb12u3"), ("5.4.1-0.2", "5.4.1-0.2"), ("2.0-1+deb12u1~bpo11+1", "2.0-1+deb12u1~bpo11+1"),
])
def test_what_an_update_carries_on_from(version, before):
    assert published.carried_on(version) == before


def test_a_version_is_added_where_the_list_does_not_show_it():
    known = {"xz-utils": ["5.4.1-0.2"], "openssh": ["1:9.2p1-2"], "same": ["1-1"], "gone": ["1-1"]}
    latest = rows(LATEST, **{"xz-utils": ["5.4.1-1+deb12u1", "5.4.1-1+deb12u2"], "openssh": ["1:9.2p1-2+deb12u7", "1:9.2p1-2+deb12u9"], "same": ["1-1"], "new": ["2-1"]})
    assert published.add(latest, known) == 1
    assert latest.published == {
        "xz-utils": ["5.4.1-0.2", "5.4.1-1+deb12u1", "5.4.1-1+deb12u2"], "openssh": ["1:9.2p1-2+deb12u7", "1:9.2p1-2+deb12u9"], "same": ["1-1"], "new": ["2-1"],
    }
    # A list that is complete stays complete: it gets every one, in the order of the format.
    everything = rows(ALL, tool=["1.0-1", "1.0-2+deb12u1"])
    assert published.add(everything, {"tool": ["1.0-2", "1.0-1", "1.10-1"]}) == 2
    assert everything.published == {"tool": ["1.0-1", "1.0-2", "1.0-2+deb12u1", "1.10-1"]}


def test_the_reader_of_debian_adds_them():
    path = FEEDS / "debian-tracker.json"
    plain = readers.read_debian(path, ["12", "13"], least=1)
    told = readers.read_debian(path, ["12", "13", "sid"], known={"12": {"openssh": ["1:9.2p1-1"]}}, least=1)
    assert "1:9.2p1-1" not in plain.rows[0].published["openssh"]
    assert set(told.rows[0].published["openssh"]) == {*plain.rows[0].published["openssh"], "1:9.2p1-1"}
    assert told.rows[1].published == plain.rows[1].published
    assert [list(r) for r in told.rows[:2]] == [list(r) for r in plain.rows]  # no row changes
    assert [n["examples"] for n in told.notes.as_list() if "from the table" in n["reason"]] == [["debian 12: 1"]]  # the change report has it
    missing = [n for n in told.notes.as_list() if "does not have the release" in n["reason"]]
    assert len(missing) == 1 and missing[0]["examples"] == ["debian 13"]  # and the line that Debian develops on needs none


def test_the_reader_of_ubuntu_adds_them(tmp_path):
    path = tmp_path / "osv.tar.xz"
    path.write_bytes(tar(ubuntu_files(), "xz"))
    plain = readers.read_ubuntu(path, ["22.04"], least=1)
    told = readers.read_ubuntu(path, ["22.04"], known={"22.04": {"openssh": ["1:8.9p1-3ubuntu0.99"]}}, least=1)
    assert set(told.rows[0].published["openssh"]) - set(plain.rows[0].published["openssh"]) == {"1:8.9p1-3ubuntu0.99"}


def test_an_epoch_that_the_tracker_forgot(tmp_path):
    """CVE-2025-13699 in mariadb of Debian 13: the tracker says 11.8.6-0+deb13u1, and every version of it is 1:11.8 or so.

    As it stands every flawed build of Debian 13 would sort above the fix.
    """
    def entry(**fixed):
        releases = {code: {"status": "resolved", "repositories": have, "fixed_version": version, "urgency": "not yet assigned"} for code, (version, have) in fixed.items()}
        return {"releases": releases, "description": "x"}

    now = {"trixie": "1:11.8.9+ds-0+deb13u1"}
    tracker = {
        "mariadb": {"CVE-2025-13699": entry(trixie=("11.8.6-0+deb13u1", now)), "CVE-2025-0001": entry(trixie=("1:11.8.6-0+deb13u1", now)), "CVE-2005-0001": entry(trixie=("10.0-1", now))},
        "other": {"CVE-2025-0002": entry(trixie=("2.0-1+deb12u1", {"trixie": "1:3.0-1"})), "CVE-2025-0003": entry(trixie=("0", {"trixie": "1:3.0-1"}))},
        "both": {"CVE-2025-0004": entry(trixie=("2.0-1+deb13u1", {"trixie": "2.0-1", "trixie-security": "1:2.0-1+deb13u1"}))},
        "none": {"CVE-2025-0005": entry(trixie=("2.0-1+deb13u1", {"trixie": "2.0-1+deb13u1"}))},
    }
    path = tmp_path / "tracker.json"
    path.write_text(json.dumps(tracker))
    data = readers.read_debian(path, ["13"], least=1)
    says = {(package, cve): statement for (package, _), cves in data.rows[0].packages.items() for cve, statement in cves.items()}
    assert says == {
        ("mariadb", "2025-13699"): (FIXED, "1:11.8.6-0+deb13u1"), ("mariadb", "2025-0001"): (FIXED, "1:11.8.6-0+deb13u1"),
        ("mariadb", "2005-0001"): (FIXED, "10.0-1"),  # from before the package had an epoch, which every build of today has passed
        ("other", "2025-0002"): (FIXED, "2.0-1+deb12u1"), ("other", "2025-0003"): (NOT_AFFECTED, ""),
        ("both", "2025-0004"): (FIXED, "2.0-1+deb13u1"), ("none", "2025-0005"): (FIXED, "2.0-1+deb13u1"),
    }
    note = next(n for n in data.notes.as_list() if "lacked the epoch" in n["reason"])
    assert note["count"] == 1 and note["examples"] == ["mariadb CVE-2025-13699 Debian 13 11.8.6-0+deb13u1"]


# --- the tool ----------------------------------------------------------------------------------


def test_a_package_that_was_never_updated(tool):
    changed = tool.updated("""========================================
Sat, 11 Jul 2026 - Debian 12.15 released
========================================
Removed the following packages from oldstable:

     smb4k |    3.1.7-1 | source, amd64
xz-utils (5.4.1-1+deb12u1) bookworm; urgency=medium
 .
   * Backport upstream security fix (see 1.2 (3))
xz-utils (5.4.1-1) bookworm-security; urgency=medium
""")
    assert changed == {("xz-utils", "5.4.1-1+deb12u1"), ("xz-utils", "5.4.1-1")}
    assert tool.never_updated("zlib", ["1:1.2.13.dfsg-1"], changed) == "1:1.2.13.dfsg-1"
    assert tool.never_updated("zlib", ["1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1+deb12u1"], changed) == "1:1.2.13.dfsg-1"  # an update in the security archive alone
    assert tool.never_updated("xz-utils", ["5.4.1-1"], changed) is None  # unmarked, and an update all the same
    assert tool.never_updated("needrestart", ["3.6-4+deb12u3"], changed) is None


def test_what_the_news_of_the_package_tracker_say(tool):
    def page(*news):
        return "".join(f'<li>[<span class="news-date">{day}</span>] <a href="/news/1/"><span class="news-title">\n {title}</span></a></li>' for day, title in news)

    seven = [page(("2025-09-01", "Accepted 7zip 25.01+dfsg-1~deb13u1 (source) into proposed-updates"), ("2025-08-12", "7zip 25.01+dfsg-1 MIGRATED to testing")),
             page(("2025-08-05", "Accepted 7zip 25.01+dfsg-1 (source) into unstable"), ("2025-06-11", "7zip 24.09+dfsg-8 MIGRATED to testing"), ("2025-01-02", "7zip 24.09+dfsg-4 MIGRATED to testing"))]
    assert tool.from_news("7zip", seven, "2025-08-09") == ["24.09+dfsg-8"]
    assert tool.from_news("7zip", seven, "2025-08-12") == ["25.01+dfsg-1"]
    git = [page(("2025-07-20", "Accepted git 1:2.47.2-0.2 (source) into testing-proposed-updates"), ("2025-07-10", "Accepted git 1:2.50.1-0.1 (source) into unstable"), ("2025-02-01", "git 1:2.47.2-0.1 MIGRATED to testing"))]
    assert tool.from_news("git", git, "2025-08-09") == ["1:2.47.2-0.2"]
    assert tool.from_news("git", [page(("2025-07-20", "Comments regarding git 1.0-1 MIGRATED to testing"), ("2025-02-01", "git-lfs 3.6.1-1 MIGRATED to testing"))], "2025-08-09") == []
    # On the day itself the archive still had the version before the update that came with 12.1.
    tools = [page(("2023-06-08", "Accepted guestfs-tools 1.48.2-1+deb12u1 (source) into testing-proposed-updates")), page(("2022-07-01", "guestfs-tools 1.48.2-1 MIGRATED to testing"), ("2022-05-01", "guestfs-tools 1.48.1-1 MIGRATED to testing"))]
    assert tool.from_news("guestfs-tools", tools, "2023-06-10") == ["1.48.2-1+deb12u1", "1.48.2-1"]


def test_a_gap_in_the_records_of_ubuntu(tool):
    raw = gzip.compress(b"Package: netplan.io\nBinary: netplan.io,\n libnetplan1\nVersion: 1.1.2-8ubuntu1~24.04.2\nMaintainer: x\n\nPackage: zlib\nVersion: 1:1.3-1\n\n")
    archive = [tool.sources(raw), {"netplan.io": {"1.0-2ubuntu1"}}]
    assert archive[0] == {"netplan.io": {"1.1.2-8ubuntu1~24.04.2"}, "zlib": {"1:1.3-1"}}
    assert tool.with_a_gap({"netplan.io": ["1.0-2ubuntu1"], "zlib": ["1:1.3-1", "1:1.2-1"], "none": ["1-1"]}, archive) == ["netplan.io"]
    entry = lambda version, pocket, day="2025-01-01": {"source_package_version": version, "pocket": pocket, "date_published": day}  # noqa: E731
    pages = [{"entries": [entry("1.1.2-2~ubuntu24.04.1", "Updates"), entry("1.1.3-1~ubuntu24.04.1", "Proposed"), entry("1.1.4-1", "Updates", None)]},
             {"entries": [entry("1.0-2ubuntu1", "Release"), entry("1.0-2ubuntu1.2", "Security"), entry("1.1.2-2~ubuntu24.04.1", "Security")]}]
    assert tool.every_version(pages) == ["1.0-2ubuntu1", "1.0-2ubuntu1.2", "1.1.2-2~ubuntu24.04.1"]


def test_an_update_that_lost_a_fix_is_not_taken(tool):
    """gupnp 1.2.4-0ubuntu1 for Ubuntu 20.04 was made of 1.2.3-0ubuntu0.20.04.1 and came after the security update .2, whose fix it does not have."""
    fixes = {"1.2.3-0ubuntu0.20.04.1": ["2020-12695"], "1.2.3-0ubuntu0.20.04.2": ["2021-33516"], "1.4.0-1": ["2099-0001"]}

    def log(*entries):
        return "\n".join(f"gupnp ({version}) focal; urgency=medium\n\n  * {text}\n\n -- A <a@example.org>  Fri, 23 Apr 2021 15:23:07 +0200\n" for version, text in entries)

    real = log(("1.2.4-0ubuntu1", "New stable update"), ("1.2.3-0ubuntu0.20.04.1", "SECURITY UPDATE: CVE-2020-12695"), ("1.2.2-1", "New upstream"))
    assert tool.lost("gupnp", "1.2.4-0ubuntu1", fixes, [real]) == ["1.2.3-0ubuntu0.20.04.2"]
    # The next update merges it again. That says nothing about the one before.
    later = log(("1.2.5-0ubuntu0.1", "Merge the fix for CVE-2021-33516"), ("1.2.4-0ubuntu1", "New stable update"), ("1.2.3-0ubuntu0.20.04.1", "CVE-2020-12695"))
    assert tool.lost("gupnp", "1.2.4-0ubuntu1", fixes, [later]) == ["1.2.3-0ubuntu0.20.04.2"] and tool.lost("gupnp", "1.2.5-0ubuntu0.1", fixes, [later]) == []
    # The entry of the fixed version is as good as the CVE, and a version that no changelog names shows nothing.
    assert tool.lost("gupnp", "1.2.4-0ubuntu1", fixes, [log(("1.2.4-0ubuntu1", "x"), ("1.2.3-0ubuntu0.20.04.2", "y"), ("1.2.3-0ubuntu0.20.04.1", "z"))]) == []
    assert tool.lost("gupnp", "1.2.2-1build1", {"1.2.0-1": ["2099-0002"]}, [real]) == ["1.2.0-1"] and tool.lost("gupnp", "1.2.2-1build1", {"1.2.0-1": ["2099-0002"]}, [real + log(("1.2.0-1", "x"))]) == []
    # Another update of the same software is made of the one before, and the scanner knows about fixes for subscribers.
    assert tool.lost("gupnp", "1.2.3-0ubuntu0.20.04.3", fixes, []) == [] and tool.lost("gupnp", "1.2.4-0ubuntu1", {"1.2.3-0ubuntu0.20.04.2+esm1": ["2099-0003"]}, []) == []
    assert tool.lost("gupnp", "1.2.4-0ubuntu0", fixes, [real]) == tool.lost("gupnp", "1.2.4-0ubuntu0", fixes, []) == ["1.2.3-0ubuntu0.20.04.1", "1.2.3-0ubuntu0.20.04.2"]
    assert tool.lost("barbican", "2:14.0.2-0ubuntu1", {"2:14.0.0-0ubuntu1.1": ["2022-3100"]}, []) == []  # somebody has read its source
    assert "gupnp" not in published.load("ubuntu")["20.04"]


def test_the_changelog_of_a_source_package(tool):
    sources = gzip.compress(b"""Package: gupnp
Version: 1.2.4-0ubuntu1
Directory: pool/main/g/gupnp
Files:
 7dbda1e8b9936064d565736872ee89c5 689355 gupnp_1.2.4.orig.tar.xz
 ed117daf37464e11ca99c945c4b58fc1 11836 gupnp_1.2.4-0ubuntu1.debian.tar.xz
 2c19cdee7371b11117068b6356039347 4384 gupnp_1.2.4-0ubuntu1.dsc
Checksums-Sha1:
 425a1939b3cd3e020a7d91ed9728338dfcff61aa 689355 gupnp_1.2.4.orig.tar.xz

Package: whoopsie
Version: 0.2.69ubuntu0.3
Directory: pool/main/w/whoopsie
Files:
 7dbda1e8b9936064d565736872ee89c5 689355 whoopsie_0.2.69ubuntu0.3.tar.xz

Package: old
Directory: pool/main/o/old
Files:
 7dbda1e8b9936064d565736872ee89c5 689355 old_1.0.orig.tar.gz
""")
    entries = tool.stanzas(sources)
    assert [tool.packaging(entries[p][0]) for p in ("gupnp", "whoopsie", "old")] == ["pool/main/g/gupnp/gupnp_1.2.4-0ubuntu1.debian.tar.xz", "pool/main/w/whoopsie/whoopsie_0.2.69ubuntu0.3.tar.xz", None]
    assert tool.sources(sources) == {"gupnp": {"1.2.4-0ubuntu1"}, "whoopsie": {"0.2.69ubuntu0.3"}, "old": set()}
    text = "old (1.0-1) focal; urgency=low\n"
    for name, member in (("a.debian.tar.xz", "debian/changelog"), ("a_1.tar.xz", "a-1/debian/changelog")):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:xz") as tar:
            for path, content in (("x/tests/debian/changelog", "no"), (member, text)):
                info = tarfile.TarInfo(path)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content.encode()))
        assert tool.changelog(raw.getvalue(), name) == text
    assert text.strip() in tool.changelog(gzip.compress(f"--- old-1.0.orig/debian/changelog\n+++ old-1.0/debian/changelog\n@@ -0,0 +1 @@\n+{text}".encode()), "old_1.0-1.diff.gz").splitlines()


def test_the_table_is_written_one_package_a_line():
    text = published.dump({"ubuntu": {"24.04": {"until": "2026-12-26", "versions": {"b": "1-1 1-2", "a": "2-1"}}}, "debian": {"13": {"until": "2025-08-09", "versions": {"x": "1-1"}}}})
    assert text == '{"debian":{\n"13":{"until":"2025-08-09","versions":{\n"x":"1-1"\n}}\n},\n"ubuntu":{\n"24.04":{"until":"2026-12-26","versions":{\n"a":"2-1",\n"b":"1-1 1-2"\n}}\n}}\n'
