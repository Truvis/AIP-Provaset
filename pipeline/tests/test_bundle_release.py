"""Signing an index with bundles: the approval, the report hash, the gate, the development key, and what carries over."""

from __future__ import annotations

import json
import re
import subprocess
from datetime import timedelta

import pytest
from conftest import NOW, REPO_ROOT, fake_provaset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from feedsite import RELEASES, Site, pages

from provaforge import cli, platforms, schemas
from provaforge.bundles.build import MANIFEST, REPORT, build
from provaforge.release import SigningKey, check_index, release
from provaforge.signing import SigningError, sign_index
from provaforge.util import PipelineError, pretty_json, read_json, sha256_hex

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
PROD = SigningKey("release-2026", Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))
TABLE = {"platforms": [{"distro": "debian", "release": "11", "end_of_support": "2026-08-31", "url": "https://www.debian.org/releases/"}]}


@pytest.fixture
def made(tmp_path, monkeypatch):
    """(content directory, directory of new bundles, sha256 of their report)."""
    from provaforge.bundles import readers

    for name in ("LEAST_DEBIAN", "LEAST_UBUNTU", "LEAST_REDHAT", "LEAST_ALPINE", "LEAST_KEV"):
        monkeypatch.setattr(readers, name, 1)
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    content, out = tmp_path / "content", tmp_path / "bundles"
    content.mkdir()
    summary = build(out, downloads=Site(pages()).downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    return content, out, summary["report_sha256"]


def sign(made, key=DEV, **options):
    content, out, digest = made
    return release(content, key=key, **{"bundles": out, "batch_approved_by": "Jane Example", "batch_report": digest, "now": NOW, **options})


def tree(directory):
    return {str(p.relative_to(directory)): p.read_bytes() for p in sorted(directory.rglob("*")) if p.is_file()}


def index_of(content):
    return read_json(content / "index.json")


def refuse(made, message, **options):
    before = tree(made[0])
    with pytest.raises(PipelineError, match=message):
        sign(made, **options)
    assert tree(made[0]) == before


# --- what gets signed ---------------------------------------------------------------------


def test_the_index_names_the_approver_and_the_report(made, capsys):
    content, out, digest = made
    summary = sign(made)
    index = index_of(content)
    assert (index["schema_version"], index["min_engine"], summary["bundles"]) == ("1.1", "0.4.0", len(index["bundles"]))
    assert all(b["batch"] == {"approved_by": "Jane Example", "report_sha256": digest} for b in index["bundles"])
    for bundle in index["bundles"]:
        assert sha256_hex((content / bundle["path"]).read_bytes()) == bundle["sha256"]
    assert schemas.schema_errors(schemas.INDEX_REF, index) == []
    assert check_index((content / "index.json").read_bytes(), (content / "index.json.sig").read_bytes(), [DEV.public_document()]) == "ok"
    warning = capsys.readouterr().err
    assert "batch review by Jane Example" in warning and "Nobody reviewed their rows one by one" in warning and "own lab" in warning
    assert MANIFEST not in tree(content) and REPORT not in tree(content)


def test_the_scanner_pulls_what_was_signed(made, tmp_path, engine_tool, monkeypatch):
    monkeypatch.setenv("PROVASET_BIN", engine_tool)
    content = made[0]
    (content / "platforms.json").write_text(json.dumps(TABLE))
    sign(made)
    trust = tmp_path / "trust"
    trust.mkdir()
    (trust / "k.json").write_bytes(pretty_json(DEV.public_document()))
    done = subprocess.run([engine_tool, "content", "pull", "--source", str(content), "--trust", str(trust), "--state", str(tmp_path / "state")],
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr


# --- the approval -----------------------------------------------------------------------------


def test_a_release_key_does_not_sign_bundles(made, tmp_path):
    """The product owner has not decided whether a batch review is enough for a real release."""
    refuse(made, "development key only: key id 'release-2026'", key=PROD)
    refuse(made, "no key id yet", key=None, index_out=tmp_path / "unsigned.json")
    for name in ("dev", "Dev-1", "my-dev-1"):
        refuse(made, "open decision of the product owner", key=SigningKey(name, Ed25519PrivateKey.generate()))
    assert not (tmp_path / "unsigned.json").exists()


def test_the_separate_signing_step_refuses_them_too(made, tmp_path):
    """signing.py runs alone in the job that holds the release key, so it has the rule itself."""
    content = made[0]
    sign(made)
    unsigned = tmp_path / "unsigned.json"
    unsigned.write_bytes(pretty_json({**index_of(content), "content_version": 2}))
    (content / "keys" / "release-2026.json").write_bytes(pretty_json(PROD.public_document()))
    before = tree(content)
    with pytest.raises(SigningError, match="signed with a key whose id starts with 'dev-' only"):
        sign_index(unsigned, content, PROD, now=NOW)
    assert tree(content) == before
    assert sign_index(unsigned, content, DEV, now=NOW)["content_version"] == 2


@pytest.mark.parametrize("change, message", [
    (lambda i: i["bundles"][0].update(sha256="0" * 64), "is not the file in"),
    (lambda i: i["bundles"][0].update(path="../../etc/passwd"), "unusable path"),
    (lambda i: i["bundles"][0].update(path="rows/../../x-1.jsonl.gz", distro="../../x", release="1"), "unusable path"),
    (lambda i: i["bundles"][0].pop("batch"), "names nobody who approved"),
    (lambda i: i["bundles"][0]["batch"].update(approved_by=" "), "names nobody who approved"),
    (lambda i: i.update(platforms=[]), "platform table is not the one"),
    (lambda i: i.pop("revoked_rows"), "the row CVE-2024-6387/debian/12/openssh is revoked today"),
    (lambda i: i["revoked_rows"].append({"id": "CVE-2024-6387", "distro": "debian", "release": "13", "package": "openssh"}),
     "the row CVE-2024-6387/debian/13/openssh is newly revoked, and --revoke-row does not name it"),
    (lambda i: i["bundles"][0].update(feed_time="2026-12-25T12:00:01Z"), "has data from 2026-12-25T12:00:01Z, after the index was made"),
])
def test_the_signing_step_checks_the_new_parts_of_the_index(made, tmp_path, change, message):
    content = made[0]
    (content / "platforms.json").write_text(json.dumps(TABLE))
    sign(made, revoke_rows=["CVE-2024-6387/debian/12/openssh"])
    index = {**index_of(content), "content_version": 2}
    change(index)
    (tmp_path / "unsigned.json").write_bytes(pretty_json(index))
    with pytest.raises(SigningError, match=message):
        sign_index(tmp_path / "unsigned.json", content, DEV, now=NOW)


def test_the_signing_step_takes_the_rows_that_are_named(made, tmp_path):
    content = made[0]
    sign(made)
    row = "CVE-2019-11043/rhel/8/php/php:7.2"
    unsigned = tmp_path / "unsigned.json"
    unsigned.write_bytes(pretty_json({**index_of(content), "content_version": 2, "revoked_rows": [
        {"id": "CVE-2019-11043", "distro": "rhel", "release": "8", "package": "php", "module": "php:7.2"}]}))
    with pytest.raises(SigningError, match="php:7.2 is newly revoked"):
        sign_index(unsigned, content, DEV, now=NOW, revoke_rows=["CVE-2019-11043/rhel/8/php"])
    assert sign_index(unsigned, content, DEV, now=NOW, revoke_rows=[row])["content_version"] == 2


def test_data_from_the_future_is_not_released(made, tmp_path):
    """The clock went back after the bundles were made. Scanners would refuse the bundle, or everything after it."""
    before = tree(made[0])
    with pytest.raises(PipelineError, match="is from the future"):
        sign(made, now=NOW - timedelta(days=30))
    assert tree(made[0]) == before


def test_the_platform_table_of_the_repository_has_no_gaps():
    """A host of a release that is left out hears that there are no rows for it, and not that its support has ended."""
    listed = platforms.load(REPO_ROOT / "content")
    of = {distro: [p["release"] for p in listed if p["distro"] == distro] for distro in ("alpine", "debian", "rhel", "ubuntu")}
    assert of["alpine"] == [f"3.{n}" for n in range(len(of["alpine"]))] and len(of["alpine"]) >= 26
    assert of["debian"] == [str(n) for n in range(7, 7 + len(of["debian"]))] and "13" in of["debian"]
    assert of["rhel"] == ["6", "7", "8", "9", "10"]
    years = [f"{year}.{month}" for year in range(12, 27) for month in ("04", "10")]
    assert of["ubuntu"][: len(years)] == years
    ends = {(p["distro"], p["release"]): p["end_of_support"] for p in listed}
    assert ends[("ubuntu", "24.10")] == "2025-07-10" and ends[("debian", "8")] == "2020-06-30" and ends[("alpine", "3.16")] == "2024-05-23"


@pytest.mark.parametrize("path", ["../victim.txt", "/victim.txt", "index.json", "meta/1999.jsonl.gz", "rows/debian-99.jsonl.gz"])
def test_an_edited_previous_index_is_not_taken_with_other_paths(made, tmp_path, path):
    """--accept-unverified-previous stands in for the signature and not for the form: the release deletes what the old index lists."""
    content = made[0]
    sign(made)
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"precious")
    index = index_of(content)
    path = str(victim) if path.startswith("/") else path
    # The schema knows the form of a path. Only the entry says which one it is.
    kind = "rows" if path.startswith("rows/") else "signals"
    index["bundles"].append({**next(b for b in index["bundles"] if b["kind"] == kind), "path": path, "sha256": sha256_hex(b"precious"), "size": 8})
    (content / "index.json").write_bytes(pretty_json(index))
    before = tree(content)
    for options in ({"drop_bundles": [path]}, {}):
        with pytest.raises(PipelineError, match="invalid index"):
            release(content, key=DEV, now=NOW, accept_unverified_previous=True, **options)
    refuse(made, "invalid index", accept_unverified_previous=True)
    assert victim.read_bytes() == b"precious" and tree(content) == before


def test_an_approval_needs_a_name_and_the_report_that_was_read(made):
    refuse(made, "with the name of the person", batch_approved_by="  ")
    refuse(made, "with the name of the person", batch_approved_by="Jane\u202e Example")
    for digest in ("", "0" * 64, sha256_hex(b"another report")):
        refuse(made, "is not the report that was approved", batch_report=digest)
    refuse(made, "belong to --bundles", bundles=None)


def test_a_lab_may_use_a_batch_that_nobody_has_approved(made):
    """The index then names nobody. Nothing pretends that a person has read the report."""
    nobody = {"batch_approved_by": "", "batch_report": ""}
    refuse(made, "with the name of the person", **nobody)
    refuse(made, "development", key=PROD, allow_unreviewed=True, **nobody)
    refuse(made, "with the name of the person", allow_unreviewed=True, batch_approved_by="")
    refuse(made, "is not the report that was approved", allow_unreviewed=True, batch_report="")
    sign(made, allow_unreviewed=True, **nobody)
    assert [b for b in index_of(made[0])["bundles"] if "batch" in b] == []
    # The same files, and now somebody has read the report.
    content, out, _ = made
    from provaforge.bundles.build import build as again
    summary = again(out, downloads=Site(pages()).downloads(out.parent / "downloads"), content=content, releases=RELEASES, now=NOW)
    sign((content, out, summary["report_sha256"]))
    assert {b["batch"]["approved_by"] for b in index_of(content)["bundles"]} == {"Jane Example"}


def test_nothing_may_change_after_the_report(made):
    """The report is made again from the files. Any other file, entry or text gives another report."""
    content, out, digest = made
    good = tree(out)

    def damaged(name, data, message):
        (out / name).write_bytes(data)
        refuse(made, message)
        (out / name).write_bytes(good[name])

    manifest = json.loads(good[MANIFEST])
    damaged(REPORT, good[REPORT] + b" ", "is not the report that was approved")
    damaged("rows/debian-12.jsonl.gz", good["rows/debian-13.jsonl.gz"], "is not the file that its entry describes")
    damaged(MANIFEST, pretty_json({**manifest, "accepted_moves": ["rows/debian-12.jsonl.gz"], "bundles": manifest["bundles"][1:]}), "Something changed after")
    damaged(MANIFEST, pretty_json({**manifest, "feeds": []}), "Something changed after")
    swapped = json.loads(good[MANIFEST])
    entry = next(e for e in swapped["bundles"] if e["path"] == "rows/debian-12.jsonl.gz")
    entry["licence"] = "MIT"
    damaged(MANIFEST, pretty_json(swapped), "header is not the one of its entry")
    sign(made)


def test_another_file_with_its_own_digest_is_noticed(made):
    """Somebody replaces a rows file and its entry. The files fit together, and the report is no longer the approved one."""
    from provaforge.bundles import files

    content, out, _ = made
    manifest = read_json(out / MANIFEST)
    entry = next(e for e in manifest["bundles"] if e["path"] == "rows/debian-12.jsonl.gz")
    rows = files.read_rows(out, entry)
    del rows.packages[("rubygems", "")]
    head = json.loads(files.unpack((out / entry["path"]).read_bytes(), entry["raw_size"]).splitlines()[0])
    raw, records = files.rows_raw(rows, head)
    entry.update(files.write(out, entry["path"], raw, records, head, complete=True))
    (out / MANIFEST).write_bytes(pretty_json(manifest))
    refuse(made, "Something changed after the report was made")


def test_a_report_about_another_release_is_refused(made, tmp_path):
    sign(made)
    refuse(made, "compares with another index")


def test_a_report_with_another_past_is_refused(made, tmp_path):
    """The report says what was removed. A manifest that leaves a file of the release in use out would hide that, also with a report made to fit."""
    from provaforge.bundles import report

    content, out, _ = made
    sign(made)
    build(out, downloads=Site(pages()).downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    manifest = read_json(out / MANIFEST)
    manifest["previous"]["bundles"] = [b for b in manifest["previous"]["bundles"] if b["path"] != "rows/debian-12.jsonl.gz"]
    manifest["accepted_moves"] = ["rows/debian-12.jsonl.gz"]
    text, stops = report.make(manifest, out, content)
    assert stops == []
    (out / MANIFEST).write_bytes(pretty_json(manifest))
    (out / REPORT).write_bytes(text)
    refuse((content, out, sha256_hex(text)), "lists other bundles in use than the index")


def test_a_directory_that_is_no_batch_is_refused(made, tmp_path):
    (tmp_path / "empty").mkdir()
    refuse(made, "was not made by provaforge bundle", bundles=tmp_path / "empty")


# --- what carries over -----------------------------------------------------------------------------


def test_a_release_without_new_bundles_keeps_the_ones_in_use(made):
    content = made[0]
    sign(made)
    before = index_of(content)["bundles"]
    summary = release(content, key=DEV, now=NOW)
    assert summary["content_version"] == 2 and index_of(content)["bundles"] == before
    path = content / "rows/debian-12.jsonl.gz"
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(PipelineError, match="is not the bundle that the index in use lists"):
        release(content, key=DEV, now=NOW)
    summary = release(content, key=DEV, now=NOW, drop_bundles=["rows/debian-12.jsonl.gz"])
    assert summary["bundles"] == len(before) - 1 and not path.exists()
    with pytest.raises(PipelineError, match="is not in the index in use"):
        release(content, key=DEV, now=NOW, drop_bundles=["rows/debian-12.jsonl.gz"])


def test_an_unchanged_file_keeps_its_approval(made, tmp_path):
    """A second batch by somebody else: only what changed gets the new name."""
    content, out, first = made
    sign(made)
    site = Site(pages())
    site.put(next(u for u in site.bodies if u.endswith("exploited_vulnerabilities.json")), json.dumps(
        {**json.loads(site.bodies[next(u for u in site.bodies if u.endswith("exploited_vulnerabilities.json"))]), "dateReleased": "2026-12-24T00:00:00Z"}).encode())
    summary = build(out, downloads=site.downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    release(content, key=DEV, bundles=out, batch_approved_by="John Other", batch_report=summary["report_sha256"], now=NOW)
    by_path = {b["path"]: b["batch"]["approved_by"] for b in index_of(content)["bundles"]}
    assert by_path.pop("signals.json.gz") == "John Other" and set(by_path.values()) == {"Jane Example"}


def test_single_rows_can_be_taken_back(made, tmp_path):
    content = made[0]
    row, module = "CVE-2024-6387/debian/12/openssh", "CVE-2019-11043/rhel/8/php/php:7.2"
    assert sign(made, revoke_rows=[row, module, row])["revoked_rows"] == 2
    assert index_of(content)["revoked_rows"] == [
        {"id": "CVE-2019-11043", "distro": "rhel", "release": "8", "package": "php", "module": "php:7.2"},
        {"id": "CVE-2024-6387", "distro": "debian", "release": "12", "package": "openssh"}]
    assert release(content, key=DEV, now=NOW)["revoked_rows"] == 2  # the list carries over
    assert release(content, key=DEV, now=NOW, unrevoke_rows=[row])["revoked_rows"] == 1
    for bad, message in ((row, "not on the list"), ("CVE-2024-6387/debian/12", "is not a row"), ("CVE-2024-6387/debian/12/a b", "is not a row"), ("x/debian/12/openssh", "is not a row")):
        with pytest.raises(PipelineError, match=message):
            release(content, key=DEV, now=NOW, unrevoke_rows=[bad])


def test_rows_revoked_in_a_pending_release_stay_revoked(made, tmp_path):
    content = made[0]
    sign(made)
    main = tree(content)
    release(content, key=DEV, now=NOW, revoke_rows=["CVE-2024-6387/debian/12/openssh"])
    pending = tmp_path / "pending"
    pending.mkdir()
    for name in ("index.json", "index.json.sig"):
        (pending / name).write_bytes((content / name).read_bytes())
        (content / name).write_bytes(main[name])
    summary = release(content, key=DEV, now=NOW, pending=pending)
    assert summary["content_version"] == 3 and summary["revoked_rows"] == 1


# --- the platform table ---------------------------------------------------------------------------------


def test_the_platform_table_goes_into_the_index_with_any_key(made):
    """It holds dates that a person took from the pages of the distributions. It is no feed data."""
    content = made[0]
    release(content, key=PROD, now=NOW)
    assert index_of(content)["schema_version"] == "1.0" and "platforms" not in index_of(content)
    (content / "platforms.json").write_text(json.dumps(TABLE))
    release(content, key=PROD, now=NOW, min_engine="0.1.0")
    index = index_of(content)
    assert (index["schema_version"], index["min_engine"], index["platforms"]) == ("1.1", "0.2.0", TABLE["platforms"])
    release(content, key=PROD, now=NOW, min_engine="0.10.0")
    assert index_of(content)["min_engine"] == "0.10.0"
    with pytest.raises(PipelineError, match="major.minor.patch"):
        release(content, key=PROD, now=NOW, min_engine="latest")


@pytest.mark.parametrize("document, message", [
    ("{", "not JSON"), ("[]", "no list of platforms"), ('{"platforms": []}', "no list of platforms"),
    ({"platforms": [{**TABLE["platforms"][0], "end_of_support": "2026-02-30"}]}, "is no day"),
    ({"platforms": [{**TABLE["platforms"][0], "end_of_support": "soon"}]}, "entry 1"),
    ({"platforms": [{**TABLE["platforms"][0], "url": "ftp://x"}]}, "entry 1"),
    ({"platforms": TABLE["platforms"] * 2}, "names a release twice"),
])
def test_a_wrong_platform_table_stops_the_release(made, document, message):
    content = made[0]
    (content / "platforms.json").write_text(document if isinstance(document, str) else json.dumps(document))
    with pytest.raises(PipelineError, match=message):
        release(content, key=DEV, now=NOW)


def test_the_table_of_this_repository():
    from conftest import REPO_ROOT

    from provaforge import config

    table = platforms.load(REPO_ROOT / "content")
    assert platforms.out_of_step(table, config.BUNDLE_RELEASES, NOW.date()) == []
    ends = {(p["distro"], p["release"]): p["end_of_support"] for p in table}
    assert ends[("debian", "11")] == "2026-08-31" and ends[("alpine", "3.21")] == "2026-11-01" and ends[("rhel", "9")] == "2032-05-31"
    assert all(p["url"].startswith("https://") for p in table)
    # "10-1607", "10-1607-enterprise", "10-22h2", and "R81.20" of Gaia
    order = [(p["distro"], [(int(x), "") if x.isdigit() else (0, x) for x in re.findall("[0-9]+|[a-z]+", p["release"])]) for p in table]
    assert order == sorted(order)
    # An edition with a longer support has a line of its own, and its day is not the earlier one.
    assert all(ends[("windows-client", r)] <= day for (d, name), day in ends.items() if d == "windows-client" for r, _, more in [name.partition("-enterprise")] if name != r)
    # Devices. The days of 10.2 and 13.1 were read on the pages of the makers.
    assert ends[("panos", "10.2")] == "2027-03-31" and ends[("netscaler", "13.1")] == "2027-09-15" and ends[("gaia", "R81.10")] == "2026-03-31"


def test_the_retired_things_of_this_repository():
    from provaforge import retired

    table = retired.load(REPO_ROOT / "content")
    assert [e["id"] for e in table] == sorted({e["id"] for e in table}) and all(e["url"].startswith("https://") for e in table)
    models, programs = ([e for e in table if e["kind"] == kind] for kind in ("model", "program"))
    assert len(models) >= 55 and len(programs) >= 26 and len(models) + len(programs) == len(table)
    by_name = {name: e for e in models for name in e["matches"]}
    assert by_name["DIR-859"]["end_of_support"] == "2020-12-10" and by_name["DIR-859"]["attacked"] == ["2019-17621", "2024-0769"]
    assert by_name["DNS-320L"]["attacked"] == ["2024-3272", "2024-3273"]
    # Only one revision of the hardware is retired, nobody knows how the device writes its name, or the name says too little.
    assert not {"TL-WR841N", "Archer C7", "DIR-825", "DIR-860L", "NVRmini 2", "C1 Pro"} & set(by_name)


def test_the_table_and_the_releases_with_rows_are_compared():
    from datetime import date

    table = [{"distro": "debian", "release": "12", "end_of_support": "2026-01-01"}, {"distro": "debian", "release": "14", "end_of_support": "2032-01-01"}]
    lines = platforms.out_of_step(table, {"debian": ("12", "13")}, date(2026, 12, 25))
    assert len(lines) == 3
    assert "debian 12 gets rows and its support ended" in lines[0] and "debian 13 gets rows and is not in" in lines[1] and "debian 14 is supported until" in lines[2]
    assert platforms.out_of_step([], {}, date(2026, 12, 25))


# --- the command line --------------------------------------------------------------------------------------


def test_release_from_the_command_line(made, tmp_path, monkeypatch, capsys):
    content, out, digest = made
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", json.dumps(DEV.private_document()))
    base = ["release", "--content", str(content), "--bundles", str(out)]
    assert cli.main(base) == 2 and "--batch-approved-by" in capsys.readouterr().err
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", json.dumps(DEV.private_document()))
    assert cli.main([*base, "--batch-approved-by", "Jane Example", "--batch-report", digest, "--revoke-row", "CVE-2024-6387/debian/12/openssh"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["bundles"] > 10 and printed["revoked_rows"] == 1
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", json.dumps(DEV.private_document()))
    assert cli.main(["release", "--content", str(content), "--drop-bundle", "signals.json.gz", "--unrevoke-row", "CVE-2024-6387/debian/12/openssh"]) == 0
    assert "signals.json.gz" not in tree(content)


# --- detections against the feeds of the same index ---------------------------------------


def with_detection(made, change):
    """The detection for CVE-2024-6387 of the repository, with its row for Debian 12 changed."""
    document = read_json(REPO_ROOT / "content/detections/CVE-2024-6387.json")
    row = next(r for r in document["applicability"]["rows"] if r["distro"] == "debian" and r["release"] == "12")
    change(row)
    path = made[0] / "detections/CVE-2024-6387.json"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(pretty_json(document))
    return row


def test_a_detection_whose_row_is_older_than_the_feed_is_not_released(made):
    row = with_detection(made, lambda row: None)
    assert sign(made, allow_unreviewed=True)["entries"] == 1
    right = row["fixed"]  # what the feed of the stand-in site says too
    assert right == "1:9.2p1-2+deb12u3"
    build(made[1], downloads=Site(pages()).downloads(made[1].parent / "again"), content=made[0], releases=RELEASES, now=NOW)
    again = (made[0], made[1], sha256_hex((made[1] / REPORT).read_bytes()))
    with_detection(again, lambda row: row.update(fixed="1:9.2p1-2+deb12u2"))
    refuse(again, r"CVE-2024-6387: row \S+ says that openssh is fixed in 1:9.2p1-2\+deb12u2, and in rows/debian-12.jsonl.gz CVE-2024-6387 is fixed in 1:9.2p1-2\+deb12u3", allow_unreviewed=True)
    # A later version than that of the feed calls nothing clean that the feed calls affected.
    with_detection(again, lambda row: row.update(fixed="1:9.2p1-2+deb12u4"))
    assert sign(again, allow_unreviewed=True, bundles=None, batch_approved_by="", batch_report="")["entries"] == 1
    # The row of the feed can be the wrong one. It is then taken back by name.
    with_detection(again, lambda row: row.update(fixed="1:9.2p1-2+deb12u2"))
    assert sign(again, allow_unreviewed=True, bundles=None, batch_approved_by="", batch_report="", revoke_rows=["CVE-2024-6387/debian/12/openssh"])["revoked_rows"] == 1


def test_a_detection_with_a_fix_that_the_feed_does_not_have_is_not_released(made, monkeypatch):
    from provaforge import release as module
    from provaforge.bundles.model import UNFIXED

    with_detection(made, lambda row: None)
    read = module.bundle_files.read_rows

    def without_fix(directory, entry):
        rows = read(directory, entry)
        rows.packages.get(("openssh", ""), {})["2024-6387"] = (UNFIXED, "")
        return rows

    monkeypatch.setattr(module.bundle_files, "read_rows", without_fix)
    entries, listed = [{"path": "detections/CVE-2024-6387.json"}], read_json(made[1] / MANIFEST)["bundles"]
    said = module._outdated(made[0], entries, made[1], listed, set())
    assert any("rows/debian-12.jsonl.gz CVE-2024-6387 has no fix" in text for text in said)
