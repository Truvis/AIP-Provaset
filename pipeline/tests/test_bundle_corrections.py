"""What the records of Ubuntu do not say about the archive for everybody, and the list of programs that went."""

from __future__ import annotations

import importlib.util
import io
import json
import lzma
import tarfile
from pathlib import Path

import pytest
from feedsite import RELEASES, Site, pages, tar, ubuntu_files

from provaforge import config, schemas, versions
from provaforge.bundles import corrections, files, readers
from provaforge.bundles.build import MANIFEST, build
from provaforge.bundles.model import ALL, FIXED, NOT_AFFECTED, SUBSCRIPTION, UNFIXED, FeedError, Notes, ReleaseRows
from provaforge.feeds import osv, ubuntu_vex
from provaforge.util import parse_json

ROOT = Path(__file__).resolve().parents[2]
CONTAINERD = "1.7.28-0ubuntu1~22.04.1+esm1"
LATER = "2.2.1-0ubuntu1~22.04.2"


def vex(*said: tuple[str, str, str]) -> dict:
    """An OpenVEX document: (status, source package@version, archive)."""
    return {"statements": [{"status": status, "products": [{"@id": f"pkg:deb/ubuntu/{what}?arch=source&distro={where}"}, {"@id": f"pkg:deb/ubuntu/lib{what}?arch=amd64&distro={where}"}]} for status, what, where in said]}


def ubuntu(release: str = "22.04") -> ReleaseRows:
    rows = ReleaseRows("ubuntu", release)
    rows.how = ALL
    rows.packages[("containerd-app", "")] = {"2024-25621": (SUBSCRIPTION, CONTAINERD), "2024-40635": (FIXED, "1.7.27-0ubuntu1~22.04.1"), "2099-0001": (UNFIXED, "")}
    rows.published["containerd-app"] = sorted(["1.7.27-0ubuntu1~22.04.1", "1.7.28-0ubuntu1~22.04.1", CONTAINERD, "1.7.28-0ubuntu1~22.04.2", "2.2.1-0ubuntu1~22.04.1", LATER])
    return rows


@pytest.mark.parametrize("document, before, expected", [
    (vex(("fixed", f"containerd-app@{LATER}", "esm-apps/jammy")), None, LATER),
    (vex(("not_affected", f"containerd-app@{LATER}", "jammy")), None, LATER),
    # The rows in use name an earlier one, and the archive has moved on.
    (vex(("fixed", f"containerd-app@{LATER}", "esm-apps/jammy")), "2.2.1-0ubuntu1~22.04.1", "2.2.1-0ubuntu1~22.04.1"),
    # A version of the same software is no answer: 1.7.28-0ubuntu1~22.04.2 came out for everybody without the fix.
    (vex(("fixed", "containerd-app@1.7.28-0ubuntu1~22.04.2", "esm-apps/jammy")), None, None),
    (vex(("fixed", f"containerd-app@{LATER}", "esm-apps/jammy")), "1.7.28-0ubuntu1~22.04.2", LATER),
    (vex(("affected", f"containerd-app@{LATER}", "esm-apps/jammy")), None, None),
    (vex(("under_investigation", f"containerd-app@{LATER}", "esm-apps/jammy")), None, None),
    (vex(("fixed", f"containerd-app@{LATER}", "esm-apps/noble")), None, None),
    (vex(("fixed", f"containerd@{LATER}", "esm-apps/jammy")), None, None),
    (vex(("fixed", "containerd-app@2.3.0-0ubuntu1~22.04.1", "esm-apps/jammy")), None, None),  # nobody has seen it in the release
    (vex(("fixed", f"containerd-app@{LATER}", "esm-apps/jammy"), ("affected", f"containerd-app@{LATER}", "jammy")), None, None),
    ({}, None, None),
    (None, None, None),
])
def test_a_later_version_for_everybody(document, before, expected):
    rows, notes, asked = ubuntu(), Notes(), []
    old = None
    if before:
        old = ReleaseRows("ubuntu", "22.04")
        old.packages[("containerd-app", "")] = {"2024-25621": (FIXED, before)}
    corrections.apply(rows, notes, vex=lambda cve: asked.append(cve) or document, before=old, by_hand=[])
    cves = rows.packages[("containerd-app", "")]
    assert asked == ["2024-25621"]  # and none of the CVEs that need no answer
    assert cves["2024-25621"] == ((FIXED, expected) if expected else (SUBSCRIPTION, CONTAINERD))
    assert rows.subscribers == ({"containerd-app": {"2024-25621": CONTAINERD}} if expected else {})
    assert cves["2024-40635"] == (FIXED, "1.7.27-0ubuntu1~22.04.1") and len(notes) == 1


def test_no_document_is_asked_for_without_a_later_version():
    rows = ubuntu()
    rows.published["containerd-app"] = ["1.7.28-0ubuntu1~22.04.1", CONTAINERD, "1.7.28-0ubuntu1~22.04.2"]
    corrections.apply(rows, Notes(), vex=lambda cve: pytest.fail(cve), by_hand=[])
    corrections.apply(ubuntu(), Notes(), vex=None, by_hand=[])


def test_after_the_end_a_version_without_a_mark_can_be_for_subscribers():
    """Ubuntu 20.04: OpenJDK 8u514 and google-guest-agent of 2026 have no mark, and only subscribers of Ubuntu Pro get them. The data said that everybody does."""
    rows, notes, asked = ReleaseRows("ubuntu", "20.04"), Notes(), []
    jdk, agent, lib = ("8u512-b09~us1-0ubuntu1~20.04.1", "8u514-b01~us1-0ubuntu1~20.04.1"), ("20250116.00-0ubuntu1~20.04.0+esm3", "20260819.00-0ubuntu2~20.04.0"), ("1.0-1ubuntu0.1~esm1", "1.2-1ubuntu0.20.04.1")
    for package, cve, (bound, later) in (("openjdk-8", "2026-91396", jdk), ("google-guest-agent", "2026-39830", agent), ("libx", "2023-0001", lib)):
        rows.packages[(package, "")] = {cve: (SUBSCRIPTION, bound)}
        rows.published[package] = [bound, later]
    documents = {"2026-39830": vex(("fixed", f"google-guest-agent@{agent[1]}", "esm-apps/focal")), "2023-0001": vex(("fixed", f"libx@{lib[1]}", "focal"))}
    corrections.apply(rows, notes, vex=lambda cve: asked.append(cve) or documents[cve], by_hand=[])
    assert asked == ["2026-39830", "2023-0001"], "where the fix for subscribers has no mark itself, no document can tell who gets the next one"
    assert rows.packages[("openjdk-8", "")]["2026-91396"] == (SUBSCRIPTION, jdk[0]) and rows.packages[("google-guest-agent", "")]["2026-39830"] == (SUBSCRIPTION, agent[0])
    assert rows.packages[("libx", "")]["2023-0001"] == (FIXED, lib[1]), "what stands in the archive for everybody is for everybody"
    assert rows.subscribers == {"libx": {"2023-0001": lib[0]}}


def test_the_version_in_a_document_is_encoded():
    document = vex(("fixed", "xrdp@1%3A0.9.24-4%2Bdfsg1", "noble"))
    assert ubuntu_vex.without_the_flaw(document, "24.04", "xrdp") == {"1:0.9.24-4+dfsg1"}
    assert ubuntu_vex.without_the_flaw(document, "14.04", "xrdp") == set()
    assert ubuntu_vex.without_the_flaw(vex(("fixed", "xrdp@1", "esm-apps/noble"), ("fixed", "xrdp@2", "noble")), "24.04", "xrdp", everybody=True) == {"2"}
    assert set(config.BUNDLE_RELEASES["ubuntu"]) <= set(ubuntu_vex.CODENAMES)


def test_what_the_tracker_says_counts_while_the_record_names_subscribers_only():
    by_hand = [{"release": "22.04", "package": "containerd-app", "cve": cve} for cve in ("2024-25621", "2024-40635", "2099-0001")] + [{"release": "24.04", "package": "containerd-app", "cve": "2024-25621"}]
    rows, notes = ubuntu(), Notes()
    corrections.apply(rows, notes, vex=None, by_hand=by_hand)
    assert rows.packages[("containerd-app", "")] == {"2024-25621": (NOT_AFFECTED, ""), "2024-40635": (FIXED, "1.7.27-0ubuntu1~22.04.1"), "2099-0001": (UNFIXED, "")}
    assert len(notes) == 3 and rows.subscribers == {}
    # The report names the entries that the records have overtaken.
    assert next(e for reason, e in notes.examples.items() if "can go" in reason) == ["containerd-app CVE-2024-40635 Ubuntu 22.04", "containerd-app CVE-2099-0001 Ubuntu 22.04"]


def test_every_entry_of_the_table_says_what_shows_it():
    listed = corrections.table()
    assert [(e["release"], e["package"], e["cve"]) for e in listed] == sorted({(e["release"], e["package"], e["cve"]) for e in listed})
    for entry in listed:
        assert set(entry) == {"release", "package", "cve", "answer", "tracker", "seen", "checked"} and entry["answer"] == NOT_AFFECTED and all(entry.values())
        assert "not-affected" in entry["tracker"] and entry["package"] in entry["tracker"] and entry["release"] in config.BUNDLE_RELEASES["ubuntu"]


# --- both versions in one row ------------------------------------------------------------------


def record(cve: str, package: str, **fixed: str) -> dict:
    """An OSV record: standard and pro name the fixed version in each archive of 24.04."""
    names = {"standard": "Ubuntu:24.04:LTS", "pro": "Ubuntu:Pro:24.04:LTS"}
    return {"id": f"UBUNTU-CVE-{cve}", "affected": [
        {"package": {"ecosystem": names[archive], "name": package}, "versions": ["10.1.16-1"], "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, *([{"fixed": version}] if version else [])]}]}
        for archive, version in fixed.items()
    ]}


@pytest.mark.parametrize("fixed, expected", [
    ({"standard": "10.1.61-1", "pro": "10.1.16-1ubuntu0.1~esm4"}, {("24.04", "tomcat10"): "10.1.16-1ubuntu0.1~esm4"}),
    ({"standard": "10.1.61-1", "pro": "10.1.61-1"}, {}),
    ({"standard": "10.1.61-1", "pro": "10.1.60-1"}, {}),  # not a build for subscribers by its version
    ({"standard": "10.1.61-1"}, {}),
    ({"standard": "", "pro": "10.1.16-1ubuntu0.1~esm4"}, {}),
    ({"pro": "10.1.16-1ubuntu0.1~esm4"}, {}),
])
def test_the_version_of_subscribers(fixed, expected):
    assert osv.subscribers(record("2026-41293", "tomcat10", **fixed), ("24.04",)) == expected
    assert osv.subscribers(record("2026-41293", "tomcat10", **fixed), ("22.04",)) == {}


HEADER = {"kind": "rows", "schema_version": "1.0", "distro": "ubuntu", "release": "22.04", "ecosystem": "deb", "package_kind": "source", "feed": "ubuntu-osv", "feed_time": "2026-12-21T10:00:00Z",
          "url": "https://ubuntu.com/security/{id}", "licence": "x", "subscription": "Ubuntu Pro"}


def written(directory: Path, rows: ReleaseRows) -> dict:
    raw, records = files.rows_raw(rows, HEADER)
    return files.write(directory, rows.path, raw, records, HEADER)


def test_a_file_with_both_versions(tmp_path):
    rows = ubuntu()
    assert files.format_of(tmp_path, written(tmp_path, rows)) == "1.1"
    corrections.apply(rows, Notes(), vex=lambda cve: vex(("fixed", f"containerd-app@{LATER}", "jammy")), by_hand=[])
    entry = written(tmp_path, rows)
    assert files.format_of(tmp_path, entry) == "1.2"
    raw, _ = files.rows_raw(rows, HEADER)
    header, line = map(json.loads, raw.splitlines())
    assert line["subscribers"] == {CONTAINERD: ["2024-25621"]} and "fixed_subscription" not in line and "2024-25621" in line["fixed"][LATER]
    schema = schemas.BUNDLE_REF + "#/$defs/"
    assert schemas.schema_errors(schema + "rows_header", header) == [] and schemas.schema_errors(schema + "rows_line", line) == []
    back = files.read_rows(tmp_path, entry)
    assert (back.packages, back.subscribers, back.published) == (rows.packages, rows.subscribers, rows.published)
    rows.subscribers["containerd-app"]["2099-0001"] = CONTAINERD  # no fix for everybody
    with pytest.raises(FeedError, match="no fix for everybody"):
        files.read_rows(tmp_path, written(tmp_path, rows))


def test_the_bundles_have_what_the_document_says(tmp_path, monkeypatch):
    for name in ("LEAST_DEBIAN", "LEAST_UBUNTU", "LEAST_REDHAT", "LEAST_ALPINE", "LEAST_KEV"):
        monkeypatch.setattr(readers, name, 1)
    osv_record = record("2024-25621", "containerd-app", pro="1.7.28-0ubuntu1~24.04.1+esm1")
    osv_record["affected"][0]["versions"] = ["1.7.12-0ubuntu4", "1.7.28-0ubuntu1~24.04.1"]
    later = record("2099-0009", "containerd-app", standard="")
    later["affected"][0]["versions"] = ["2.2.1-0ubuntu1~24.04.1"]
    records = {**ubuntu_files(), "osv/cve/2024/UBUNTU-CVE-2024-25621.json": json.dumps(osv_record).encode(), "osv/cve/2099/UBUNTU-CVE-2099-0009.json": json.dumps(later).encode()}
    site = Site({**pages(), config.UBUNTU_OSV_ARCHIVE_URL: tar(records, "xz")})
    address = config.UBUNTU_VEX_URL.format(year="2024", id="CVE-2024-25621")
    for number, body in enumerate((None, json.dumps(vex(("fixed", "containerd-app@2.2.1-0ubuntu1~24.04.1", "esm-apps/noble"))).encode(), b"no JSON")):
        if body:
            site.put(address, body)
        out = tmp_path / f"out{number}"
        build(out, downloads=site.downloads(tmp_path / f"feeds{number}"), content=tmp_path / "none", releases=RELEASES)
        manifest = parse_json((out / MANIFEST).read_bytes())
        rows = files.read_rows(out, next(e for e in manifest["bundles"] if e["path"] == "rows/ubuntu-24.04.jsonl.gz"))
        found = rows.packages[("containerd-app", "")]["2024-25621"]
        assert found == ((FIXED, "2.2.1-0ubuntu1~24.04.1") if number == 1 else (SUBSCRIPTION, "1.7.28-0ubuntu1~24.04.1+esm1"))
        assert next(f for f in manifest["feeds"] if f["name"] == "ubuntu")["status"] == "new"
    assert [str(r.url) for r in site.log if "ubuntu-security-notices" in str(r.url)] == [address] * 3


# --- programs that went ------------------------------------------------------------------------


@pytest.fixture(scope="module")
def tool():
    spec = importlib.util.spec_from_file_location("gone_packages", ROOT / "lab" / "tools" / "gone_packages.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_list_of_programs_that_went(tool):
    old = {("alpine", "3.21"): {"botan"}, ("debian", "10"): {"python2.7", "php7.3", "openssl"}, ("debian", "11"): {"python2.7", "php7.4", "openssl"}, ("ubuntu", "20.04"): {"php7.4", "radare2", "zabbix"}, ("ubuntu", "25.10"): {"zabbix"}}
    living = {
        ("alpine", "3.22"): {"curl": "8.14.0-r2", "erlang26": "", "harmless": "1-r0"},
        ("alpine", "3.23"): {"curl": "8.17.0-r1", "harmless": "1-r0"},
        ("debian", "12"): dict.fromkeys(["openssl", "python3.11", "harmless"], "1-1"),
        ("debian", "13"): dict.fromkeys(["openssl", "python3.13"], "1-1"),
        ("ubuntu", "22.04"): {"php8.1": "8.1.2-1", "zabbix": "1:5.0.17-1", "driver": "340-1", "kept": "1-1", "new": "1-1"},
        ("ubuntu", "24.04"): {"php7.4": "7.4-1", "radare2": "5.5-1", "kept": "2-1", "new": "1-1"},
        ("ubuntu", "26.04"): {"php7.4": "7.4-1", "radare2": "5.5-1", "zabbix": "1:7.0-1", "kept": "3-1", "new": "1-1"},
    }
    named = {("alpine", "3.22"): {"erlang26"}, ("alpine", "3.23"): {"curl"}, ("debian", "12"): {"openssl", "python3.11"}, ("debian", "13"): {"openssl", "python3.13"}, ("ubuntu", "22.04"): {"php8.1", "zabbix", "kept", "new"}, ("ubuntu", "24.04"): {"radare2", "new"}, ("ubuntu", "26.04"): {"driver", "new"}}
    text = tool.listing(old, living, named)
    # harmless never had a known flaw. php7.4, radare2 and zabbix came back, and the release between has an entry.
    # Nothing tells a kept build of kept from the one of the release but the version that it came out with.
    assert text == tool.HEAD + "".join(
        line + "\n"
        for line in (
            "alpine * 3.22 3.23", "alpine botan 3.21", "alpine curl 3.22=8.14.0-r2 3.23=8.17.0-r1", "alpine erlang26 3.22",
            "debian * 12 13", "debian php7.3 10", "debian php7.4 11", "debian python2.7 11", "debian python3.11 12",
            "ubuntu * 22.04 24.04 26.04", "ubuntu driver 22.04=340-1", "ubuntu kept 22.04 24.04=2-1 26.04=3-1", "ubuntu php7.4 20.04 24.04=7.4-1 26.04=7.4-1", "ubuntu php8.1 22.04", "ubuntu radare2 20.04 24.04 26.04=5.5-1", "ubuntu zabbix 22.04 26.04=1:7.0-1",
        )
    )  # fmt: skip


def test_a_release_with_rows_that_nobody_upgrades_to_is_no_living_one(tool, tmp_path, monkeypatch):
    # Extended LTS has rows about Debian 9 to 11, and nobody has an index of them.
    entries = [{"kind": "rows", "distro": d, "release": r, "path": f"{d}-{r}"} for d, r in (("debian", "11"), ("debian", "12"), ("debian", "sid"), ("ubuntu", "20.04"), ("ubuntu", "24.04"), ("alpine", "3.23"), ("fortios", "all"))]
    (tmp_path / "manifest.json").write_text(json.dumps({"bundles": entries}))
    monkeypatch.setattr(tool, "read_rows", lambda bundles, entry: ReleaseRows(entry["distro"], entry["release"]))
    monkeypatch.setattr(tool, "alive", lambda cache, distro, release: {"curl": "1"})
    living, named = tool.of_bundles(tmp_path, tmp_path)
    assert sorted(living) == [("alpine", "3.23"), ("debian", "12"), ("ubuntu", "24.04")] and sorted(named) == [("alpine", "3.23"), ("debian", "12"), ("debian", "sid"), ("ubuntu", "24.04")]


def test_an_index_of_an_archive(tool):
    build = "pkgname=curl\npkgver=8.23.0 # x\npkgrel=0\n"
    aports = io.BytesIO()
    with tarfile.open(fileobj=aports, mode="w:gz") as archive:
        for name, text in {"main/curl": build, "testing/x": build, "main/y": "pkgver=$_v\npkgrel=1\n"}.items():
            member = tarfile.TarInfo(f"aports-3.25.0/{name}/APKBUILD")
            member.size = len(text)
            archive.addfile(member, io.BytesIO(text.encode()))
    assert tool.tree(aports.getvalue()) == {"curl": "8.23.0-r0"}
    index = "Package: a\nPackage-List:\n a deb x optional\nVersion: 1.10-1\n\nPackage: a\nVersion: 1.9-1\n\nPackage: b\nFormat: 1.0\nVersion: 2:1-1\n"
    assert tool.sources(lzma.compress(index.encode())) == {"a": "1.9-1", "b": "2:1-1"}


def test_the_list_in_the_scanner(tool):
    text = tool.OUT.read_text(encoding="utf-8")
    listed = [line.split() for line in text.splitlines() if not line.startswith("#")]
    assert text.startswith(tool.HEAD) and [(d, n) for d, n, *_ in listed] == sorted({(d, n) for d, n, *_ in listed})
    has = {(d, n): [r.partition("=")[0] for r in releases] for d, n, *releases in listed}
    # Whoever changes the releases with version data makes the list again.
    for distro in tool.DISTROS:
        # One that its distribution has given up is no release that an upgrade leads to, also when it has rows.
        assert has.pop((distro, "*")) == sorted((r for r in config.BUNDLE_RELEASES[distro] if r[0].isdigit() and (distro, r) not in config.ROWS_AFTER_THE_END), key=tool.order)
    assert (has["debian", "python2.7"], has["ubuntu", "php7.4"], has["alpine", "openssl1.1-compat"]) == (["11"], ["20.04"], ["3.18"])
    # One that a release does not have and the next one has again.
    # What a release of Alpine came out with, which its data does not say.
    assert "alpine opennebula 3.22=6.10.2-r0 3.23=6.10.2-r0 3.24=6.10.2-r0 3.25=7.4.1-r0\n" in text
    assert "24.04" not in has["ubuntu", "zabbix"] and {"22.04", "26.04"} < set(has["ubuntu", "zabbix"])
    # What every release has is not in it, unless the data of Ubuntu names no flaw there.
    assert not {("ubuntu", "openssl"), ("debian", "openssl")} & set(has)
    assert {r for r in config.BUNDLE_RELEASES["ubuntu"] if ("ubuntu", r) not in config.ROWS_AFTER_THE_END} <= set(has["ubuntu", "postgresql-common"])
