"""What the records of Ubuntu do not say about the archive for everybody, and the list of programs that went."""

from __future__ import annotations

import importlib.util
import json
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


def test_the_version_in_a_document_is_encoded():
    document = vex(("fixed", "xrdp@1%3A0.9.24-4%2Bdfsg1", "noble"))
    assert ubuntu_vex.without_the_flaw(document, "24.04", "xrdp") == {"1:0.9.24-4+dfsg1"}
    assert ubuntu_vex.without_the_flaw(document, "14.04", "xrdp") == set()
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
    old = {("debian", "10"): {"python2.7", "php7.3", "openssl"}, ("debian", "11"): {"python2.7", "php7.4", "openssl"}, ("ubuntu", "20.04"): {"php7.4"}}
    living = {("debian", "12"): {"openssl", "python3.11", "harmless"}, ("debian", "13"): {"openssl", "python3.13"}, ("ubuntu", "22.04"): {"php8.1"}, ("ubuntu", "24.04"): {"php7.4"}}
    text = tool.listing(old, living, {"debian": {"openssl", "python3.11", "python3.13"}, "ubuntu": {"php8.1"}})
    # harmless never had a known flaw, and php7.4 came back.
    assert text == tool.HEAD + "debian 10 php7.3\ndebian 11 php7.4\ndebian 11 python2.7\ndebian 12 python3.11\nubuntu 22.04 php8.1\n"


def test_the_list_in_the_scanner(tool):
    listed = [line.split() for line in tool.OUT.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    assert tool.OUT.read_text(encoding="utf-8").startswith(tool.HEAD) and [(d, n) for d, _, n in listed] == sorted({(d, n) for d, _, n in listed})
    last = {(d, n): r for d, r, n in listed}
    assert (last["debian", "python2.7"], last["ubuntu", "php7.4"], last["alpine", "openssl1.1-compat"]) == ("11", "20.04", "3.18")
    # What every release has is not in it, with or without a flaw.
    assert not {("ubuntu", "postgresql-common"), ("debian", "openssl"), ("alpine", "busybox")} & set(last)
    newest = {"debian": config.BUNDLE_RELEASES["debian"], "ubuntu": config.BUNDLE_RELEASES["ubuntu"], "alpine": config.BUNDLE_RELEASES["alpine"]}
    for distro, release, _ in listed:
        assert versions.compare(versions.DEB, release, max(newest[distro], key=lambda r: [int(n) for n in r.split(".")])) < 0
