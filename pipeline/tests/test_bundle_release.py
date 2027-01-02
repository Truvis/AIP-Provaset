"""Signing an index with bundles: whose approval counts, what may not change after it, and what carries over."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import timedelta

import pytest
from conftest import NOW, REPO_ROOT, fake_provaset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from feedsite import KEV as KEV_
from feedsite import RELEASES, Site, few_are_enough, pages

from provaforge import cli, platforms, schemas
from provaforge.approval import record, version_in_use
from provaforge.bundles.build import MANIFEST, REPORT, build
from provaforge.bundles.model import FeedError
from provaforge.release import SigningKey, check_index, release
from provaforge.signing import SigningError, passed_by, sign_index, waiting
from provaforge.util import PipelineError, pretty_json, read_json, sha256_hex

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
PROD = SigningKey("release-2026", Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))
TABLE = {"platforms": [{"distro": "debian", "release": "11", "end_of_support": "2026-08-31", "url": "https://www.debian.org/releases/"}]}


@pytest.fixture
def made(tmp_path, monkeypatch):
    """(content directory, directory of new bundles, sha256 of their report)."""
    few_are_enough(monkeypatch)
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    content, out = tmp_path / "content", tmp_path / "bundles"
    content.mkdir()
    summary = build(out, downloads=Site(pages()).downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    return content, out, summary["report_sha256"]


def approve(made, name="Jane Example", accepted=()):
    """What "provaforge approve" writes after a person said yes."""
    return record(made[0], (made[1] / REPORT).read_bytes(), name, NOW.date(), list(accepted), version_in_use(made[0]))


def sign(made, key=DEV, by="Jane Example", **options):
    if by:
        approve(made, by)
    return release(made[0], key=key, **{"bundles": made[1], "now": NOW, **options})


def tree(directory):
    return {str(p.relative_to(directory)): p.read_bytes() for p in sorted(directory.rglob("*")) if p.is_file()}


def index_of(content):
    return read_json(content / "index.json")


def of(index, path):
    return next(b for b in index["bundles"] if b["path"] == path)


def refuse(made, message, **options):
    """A release that is refused, with an approval that was there before, and that changes nothing."""
    before = tree(made[0])
    with pytest.raises(PipelineError, match=message):
        sign(made, by=None, **options)
    assert tree(made[0]) == before


def unsigned(tmp_path, index):
    path = tmp_path / "unsigned.json"
    path.write_bytes(pretty_json(index))
    return path


# --- what gets signed ---------------------------------------------------------------------


def test_the_index_names_the_approver_and_the_report(made, capsys):
    content, out, digest = made
    summary = sign(made)
    index = index_of(content)
    assert (index["schema_version"], index["min_engine"], summary["bundles"]) == ("1.3", "0.5.0", len(index["bundles"]))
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


def test_a_release_key_signs_what_a_person_approved_and_nothing_else(made, tmp_path):
    """One person's look at the summary is enough (decision of the product owner, 26 December 2026)."""
    content, _, digest = made
    refuse(made, "nobody has approved the change report", key=PROD)
    refuse(made, "nobody has approved the change report", key=None, index_out=tmp_path / "out" / "index.json")
    refuse(made, "development keys only", key=PROD, allow_unreviewed=True)
    for name in ("dev", "Dev-1", "my-dev-1"):  # not development keys, whatever they sound like
        refuse(made, "nobody has approved", key=SigningKey(name, Ed25519PrivateKey.generate()))
    assert not (tmp_path / "out").exists()
    approve(made)
    assert sign(made, key=PROD, by=None)["bundles"] > 10
    assert {b["batch"]["report_sha256"] for b in index_of(content)["bundles"]} == {digest}


def test_the_signing_step_reads_the_approval_itself(made, tmp_path):
    """The index comes from a job that ran foreign code. Only the reviewed checkout says who approved what."""
    content = made[0]
    (content / "keys").mkdir()
    (content / "keys" / "release-2026.json").write_bytes(pretty_json(PROD.public_document()))
    approve(made)
    out = tmp_path / "built"
    release(content, key=None, bundles=made[1], index_out=out / "index.json", now=NOW)
    assert not (content / "rows").exists() and not (content / "index.json").exists()
    folder = next((content / "approvals").iterdir())
    kept = tmp_path / "kept"
    folder.rename(kept)
    with pytest.raises(SigningError, match=r"the approval of rows/\S+ is missing: there is no .*approval.json. One person reads the change report"):
        sign_index(out / "index.json", content, PROD, bundles=out, now=NOW)
    kept.rename(folder)
    # The bundle files lie elsewhere. An approval that lies with them does not count.
    assert sign_index(out / "index.json", content, PROD, bundles=out, now=NOW)["batches_approved_by"] == ["Jane Example"]
    assert check_index((content / "index.json").read_bytes(), (content / "index.json.sig").read_bytes(), [PROD.public_document()]) == "ok"


def test_the_signing_step_takes_a_batch_without_a_name_with_a_development_key_only(made, tmp_path):
    content = made[0]
    sign(made, by=None, allow_unreviewed=True)
    path = unsigned(tmp_path, {**index_of(content), "content_version": 2})
    (content / "keys" / "release-2026.json").write_bytes(pretty_json(PROD.public_document()))
    before = tree(content)
    with pytest.raises(SigningError, match="nobody has approved rows/"):
        sign_index(path, content, PROD, now=NOW)
    assert tree(content) == before
    assert sign_index(path, content, DEV, now=NOW)["batches_approved_by"] == []


@pytest.mark.parametrize("change, message", [
    (lambda i: i["bundles"][0].update(sha256="0" * 64), "is not the file in"),
    (lambda i: i["bundles"][0].update(path="../../etc/passwd"), "entry 0, path does not have the form"),
    (lambda i: i["bundles"][0].update(path="rows/../../x-1.jsonl.gz", distro="../../x", release="1"), "entry 0, path does not have the form"),
    (lambda i: i["bundles"][0].update(path="rows/debian-99.jsonl.gz"), "unusable path"),
    (lambda i: i["bundles"][0]["batch"].update(approved_by=" "), "approved_by does not have the form"),
    # The whole digest counts, and not only its start, which is the name of the folder.
    (lambda i: [b["batch"].update(report_sha256=b["batch"]["report_sha256"][:16] + "f" * 48) for b in i["bundles"]], "the approval of rows/.* is missing"),
    (lambda i: i["bundles"][0]["batch"].update(approved_by="John Other"), "the index says that John Other approved rows/.* is by Jane Example"),
    (lambda i: i["bundles"][0]["batch"].update(report_sha256="0" * 64), "A file that stays from an earlier release keeps its approval. Restore that folder"),
    (lambda i: i["bundles"][0].update(records=i["bundles"][0]["records"] + 1), "another size or number of records"),
    (lambda i: of(i, "rows/debian-12.jsonl.gz").update(complete=False), "is called not complete in the index, and that is wrong"),
    # Alpine names only flaws with an update. A flaw without a row would count as "not affected".
    (lambda i: of(i, "rows/alpine-3.25.jsonl.gz").update(complete=True), "rows/alpine-3.25.jsonl.gz is called complete in the index, and that is wrong"),
    (lambda i: i["bundles"][0].update(licence="MIT", feed="another"), "says something else about feed, licence than the index"),
    (lambda i: of(i, "signals.json.gz").update(url="https://example.org"), "bundle signals.json.gz says something else about url"),
    (lambda i: of(i, "attacks/cisa-kev.jsonl.gz").update(url="https://example.org"), "bundle attacks/cisa-kev.jsonl.gz says something else about url"),
    (lambda i: i["bundles"].append(i["bundles"][0]), "lists one bundle twice"),
    (lambda i: i["bundles"].pop(0), "is in use and not in the new index, and no approved report says so. Name it with --drop-bundle"),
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
    with pytest.raises(SigningError, match=message):
        sign_index(unsigned(tmp_path, index), content, DEV, now=NOW)


def test_the_signing_step_takes_the_rows_that_are_named(made, tmp_path):
    content = made[0]
    sign(made)
    row = "CVE-2019-11043/rhel/8/php/php:7.2"
    path = unsigned(tmp_path, {**index_of(content), "content_version": 2, "revoked_rows": [
        {"id": "CVE-2019-11043", "distro": "rhel", "release": "8", "package": "php", "module": "php:7.2"}]})
    with pytest.raises(SigningError, match="php:7.2 is newly revoked"):
        sign_index(path, content, DEV, now=NOW, revoke_rows=["CVE-2019-11043/rhel/8/php"])
    assert sign_index(path, content, DEV, now=NOW, revoke_rows=[row])["content_version"] == 2


def test_data_from_the_future_is_not_released(made, tmp_path):
    """The clock went back after the bundles were made. Scanners would refuse the bundle, or everything after it."""
    refuse(made, "it was made on 2026-12-25, and that is in the future", now=NOW - timedelta(days=30), allow_unreviewed=True)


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


def test_a_lab_may_use_a_batch_that_nobody_has_approved(made):
    """The index then names nobody. Nothing pretends that a person has read the report."""
    refuse(made, "nobody has approved the change report")
    sign(made, by=None, allow_unreviewed=True)
    assert [b for b in index_of(made[0])["bundles"] if "batch" in b] == []
    # The same files, and now somebody has read the report.
    content, out, _ = made
    from provaforge.bundles.build import build as again
    summary = again(out, downloads=Site(pages()).downloads(out.parent / "downloads"), content=content, releases=RELEASES, now=NOW)
    sign((content, out, summary["report_sha256"]), allow_unreviewed=True)
    assert {b["batch"]["approved_by"] for b in index_of(content)["bundles"]} == {"Jane Example"}


def test_a_calm_report_on_top_of_data_that_nobody_approved_is_not_enough(made, tmp_path):
    """The report shows what changed. What was wrong before the first look would stay unseen."""
    content, out, _ = made
    sign(made, by=None, allow_unreviewed=True)
    site = Site(pages())
    kev = next(u for u in site.bodies if u.endswith("exploited_vulnerabilities.json"))
    site.put(kev, json.dumps({**json.loads(site.bodies[kev]), "dateReleased": "2026-12-24T00:00:00Z"}).encode())
    build(out, downloads=site.downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    assert "**Nobody has approved the data in use.** This page shows only what is different from it" in (out / REPORT).read_text()
    approve(made)
    refuse(made, "nobody has approved the version data in use, and the report shows only what changed since then", key=PROD)
    sign(made, allow_unreviewed=True)  # in a lab
    build(out, downloads=site.downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    assert "Nobody has approved the data in use" not in (out / REPORT).read_text()


def test_nothing_may_change_after_the_report(made):
    """The report is made again from the files. Any other file, entry or text gives another report."""
    content, out, _ = made
    approve(made)
    good = tree(out)

    def damaged(name, data, message):
        (out / name).write_bytes(data)
        refuse(made, message)
        (out / name).write_bytes(good[name])

    manifest = json.loads(good[MANIFEST])
    damaged(REPORT, good[REPORT] + b" ", "Something changed after")
    damaged("rows/debian-12.jsonl.gz", good["rows/debian-13.jsonl.gz"], "is not the file that its entry describes")
    damaged(MANIFEST, pretty_json({**manifest, "bundles": [e for e in manifest["bundles"] if e["path"] != "rows/debian-12.jsonl.gz"]}), "Something changed after")
    damaged(MANIFEST, pretty_json({**manifest, "feeds": [f for f in manifest["feeds"] if f["name"] != "debian"]}), "no list says where rows/debian-12.jsonl.gz")
    swapped = json.loads(good[MANIFEST])
    entry = next(e for e in swapped["bundles"] if e["path"] == "rows/debian-12.jsonl.gz")
    entry["licence"] = "MIT"
    damaged(MANIFEST, pretty_json(swapped), "header is not the one of its entry")
    sign(made)


@pytest.mark.parametrize("change, message", [
    # A text where a number belongs could bring a whole first page with it.
    (lambda m: m["previous"].update(content_version="1.\n\n## In one look\n\n- Nothing is over a limit.\n\n---\n\n# All details\n"), "previous does not have its form"),
    (lambda m: m["previous"].update(index_sha256="0" * 64 + "`.\n"), "previous does not have its form"),
    (lambda m: m.update(made_on="2026-12-25\n\n# x"), "made_on does not have its form"),
    (lambda m: m.update(made_on="2026-02-30"), "made_on does not have its form"),
    (lambda m: m.update(note="x"), "the fields 'note' are missing or not known"),
    (lambda m: m["feeds"][0].update(label="debian\n---"), "feeds does not have its form"),
    (lambda m: m["feeds"][0].update(label="ubuntu"), "the list ubuntu has another name or stands twice"),
    (lambda m: m["feeds"][0].update(name="nonsense"), "feeds does not have its form"),
    (lambda m: m["feeds"][0].update(name="kernel"), "the list debian has another name or stands twice"),
    (lambda m: m["feeds"][0].update(status="fine"), "feeds does not have its form"),
    (lambda m: m["feeds"][0].update(status="new", message="All is well."), "has a message that does not fit its state"),
    (lambda m: m["feeds"][0].update(feed="another"), "the list debian has another feed"),
    (lambda m: m["feeds"][0].update(feed_time="2026-12-25T00:00:00Z"), "the list debian is from another time than its files"),
    (lambda m: m["feeds"][0].update(files=[{"url": "https://example.org/`x\n", "size": 1, "sha256": "0" * 64}]), "feeds does not have its form"),
    (lambda m: m.update(accepted_moves=["rows/debian-12.jsonl.gz\n"]), "accepted_moves does not have its form"),
    # The number of another release, with its right form.
    (lambda m: m["previous"].update(content_version=9), "it compares with content version 9, and version 1 is in use"),
    (lambda m: m["previous"].update(index_sha256="0" * 64), "it gives another sha256 for the index of content version 1"),
    (lambda m: m.update(made_on="2027-01-25"), "it was made on 2027-01-25, and that is in the future"),
])
def test_the_manifest_brings_no_words_into_the_report(made, tmp_path, change, message):
    """The job that reads the lists writes it. The report was made to fit, as that job could do it too."""
    from provaforge.bundles import report

    content, out, _ = made
    sign(made)
    site = Site(pages())
    site.put(KEV_, json.dumps({**json.loads(site.bodies[KEV_]), "dateReleased": "2026-12-24T00:00:00Z"}).encode())
    build(out, downloads=site.downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    manifest = read_json(out / MANIFEST)
    change(manifest)
    (out / MANIFEST).write_bytes(pretty_json(manifest))
    try:
        (out / REPORT).write_bytes(report.make(manifest, out, content)[0])
    except (FeedError, ValueError, TypeError, KeyError):
        pass  # not even that
    refuse(made, re.escape(message), allow_unreviewed=True)


def test_a_page_that_got_into_the_report_is_noticed(made):
    """Behind the check of the manifest stands one more: a report has one first page, and the line that ends it once."""
    from provaforge.bundles import summary

    good = (made[1] / REPORT).read_bytes()
    assert summary.of_report(good).startswith("# Version data of 2026-12-25")
    for bad in (good.replace(b"## In one look", b"## In one look\n\n- All is well.\n\n## In one look", 1), good.replace(b"\n---\n\n# All details\n", b"\n---\n\n# All details\n\n---\n\n# All details\n", 1),
                good.replace(b"\n---\n\n# All details\n", b"\n", 1), good.replace(b"\n## Gate\n", b"\n## In one look\n\n## Gate\n", 1), good.replace(b"## Open these rows", b"## Nothing to open", 1)):
        assert bad != good
        with pytest.raises(FeedError, match="does not have the one first page"):
            summary.of_report(bad)


@pytest.mark.parametrize("path, old, new", [
    ("rows/debian-12.jsonl.gz", b'{"package":"openssh"', b'{"package":"openssh","package":"openssh"'),  # the scanner skips the line, and no row is missing here
    ("rows/debian-12.jsonl.gz", b'"unfixed":[', b'"unfixed": ['),
    ("meta/2024.jsonl.gz", b'{"id":"2024-6387"', b'{"id":"2024-6387","id":"2024-6387"'),
    ("signals.json.gz", b'"ransomware":true', b'"ransomware":false,"ransomware":true'),
])
def test_a_file_has_to_be_written_the_way_this_program_writes_it(made, path, old, new):
    """The job that reads the lists could write a line in which a person and the scanner see two things."""
    from provaforge.bundles import files, report

    content, out, _ = made
    manifest = read_json(out / MANIFEST)
    entry = next(e for e in manifest["bundles"] if e["path"] == path)
    raw = files.unpack((out / path).read_bytes(), entry["raw_size"])
    changed = raw.replace(old, new, 1)
    assert changed != raw
    packed = files.pack(changed)
    (out / path).write_bytes(packed)
    entry.update(sha256=sha256_hex(packed), size=len(packed), raw_size=len(changed))
    (out / MANIFEST).write_bytes(pretty_json(manifest))
    with pytest.raises(FeedError, match="it is not written the way that this program writes it"):
        report.make(manifest, out, None)
    refuse(made, "it is not written the way that this program writes it", allow_unreviewed=True)


@pytest.mark.parametrize("change", [{"url": "https://example.org/{id}"}, {"licence": "none"}, {"feed": "another-tracker"}, {"ecosystem": "rpm"}, {"subscription": "x"}])
def test_the_head_of_a_file_is_the_one_this_program_writes(made, change):
    """The address in it is the page that the person opens to check a row. Another address would confirm every lie."""
    from provaforge.bundles import files, report

    content, out, _ = made
    manifest = read_json(out / MANIFEST)
    entry = next(e for e in manifest["bundles"] if e["path"] == "rows/debian-12.jsonl.gz")
    raw = files.unpack((out / entry["path"]).read_bytes(), entry["raw_size"])
    first, _, rest = raw.partition(b"\n")
    changed = files.dump({**json.loads(first), **change}) + b"\n" + rest
    packed = files.pack(changed)
    (out / entry["path"]).write_bytes(packed)
    entry.update(sha256=sha256_hex(packed), size=len(packed), raw_size=len(changed), **{k: v for k, v in change.items() if k in entry})
    (out / MANIFEST).write_bytes(pretty_json(manifest))
    try:
        (out / REPORT).write_bytes(report.make(manifest, out, None)[0])
    except (FeedError, ValueError):
        pass
    refuse(made, "the head of rows/debian-12.jsonl.gz is not the one that this program writes|no list says where rows/debian-12.jsonl.gz comes from", allow_unreviewed=True)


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
    approve(made)
    refuse(made, "Something changed after the report was made")
    # With a new report that fits, everything is consistent. But that is not the report that Jane Example read.
    from provaforge.bundles import report
    text, _ = report.make(manifest, out, None)
    (out / REPORT).write_bytes(text)
    refuse(made, "nobody has approved the change report .* There is an approval by Jane Example on 2026-12-25 for another report")


def test_a_report_about_another_release_is_refused(made, tmp_path):
    sign(made)
    refuse(made, "compares with other version data than the one in")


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
    approve(made, accepted=["rows/debian-12.jsonl.gz"])
    refuse(made, "compares with other version data than the one in")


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
    build(out, downloads=site.downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    sign(made, key=PROD, by="John Other")
    by_path = {b["path"]: b["batch"]["approved_by"] for b in index_of(content)["bundles"]}
    assert by_path.pop("signals.json.gz") == by_path.pop("attacks/cisa-kev.jsonl.gz") == "John Other" and set(by_path.values()) == {"Jane Example"}
    # Both approvals have to stay in the repository as long as a file of theirs is in use.
    shutil.rmtree(content / "approvals" / first[:16])
    with pytest.raises(PipelineError, match=r"the approval of rows/\S+ is missing: .* A file that stays from an earlier release keeps its approval"):
        release(content, key=PROD, now=NOW)


def test_a_part_of_a_batch_is_not_released(made, tmp_path):
    """Whoever builds the index could leave out the one file that would show a flaw."""
    content = made[0]
    approve(made)
    out = tmp_path / "built"
    release(content, key=None, bundles=made[1], index_out=out / "index.json", now=NOW)
    (content / "keys").mkdir()
    (content / "keys" / "release-2026.json").write_bytes(pretty_json(PROD.public_document()))
    index = read_json(out / "index.json")
    index["bundles"] = [b for b in index["bundles"] if b["path"] != "rows/debian-12.jsonl.gz"]
    with pytest.raises(SigningError, match="does not hold exactly the files of the approved report. These differ: rows/debian-12.jsonl.gz"):
        sign_index(unsigned(tmp_path, index), content, PROD, bundles=out, now=NOW)


def test_an_old_approval_does_not_bring_old_data_back(made, tmp_path):
    """Its files and its report are genuine. But the report compares with what was in use then."""
    content, out, _ = made
    sign(made, key=PROD)
    first = tmp_path / "first"
    shutil.copytree(out, first)
    old = index_of(content)
    site = Site(pages())
    kev = next(u for u in site.bodies if u.endswith("exploited_vulnerabilities.json"))
    site.put(kev, json.dumps({**json.loads(site.bodies[kev]), "dateReleased": "2026-12-24T00:00:00Z"}).encode())
    build(out, downloads=site.downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    sign(made, key=PROD, by="John Other")
    refuse((content, first, ""), "compares with other version data than the one in", key=PROD)
    with pytest.raises(SigningError) as caught:
        sign_index(unsigned(tmp_path, {**old, "content_version": 3}), content, PROD, bundles=first, now=NOW)
    assert "compares with other version data than the one in use, so it does not show what this release changes" in str(caught.value)
    assert "bundle signals.json.gz has data from 2026-12-23T17:48:01Z, and the one in use is from 2026-12-24T00:00:00Z. Data must not go back" in str(caught.value)


def test_the_approval_of_a_first_batch_does_not_wake_up_again(made, tmp_path):
    """All version data was taken out, because it was wrong. The approval of the first batch compares with nothing, and nothing is in use again."""
    content, out, _ = made
    sign(made, key=PROD)
    first = index_of(content)
    paths = [b["path"] for b in first["bundles"]]
    release(content, key=PROD, drop_bundles=paths, now=NOW)
    assert "bundles" not in index_of(content) and waiting(content, [], 2, NOW) == []
    refuse(made, "Jane Example approved this batch on 2026-12-25 while content version 0 was in use, and version 2 is in use now. An approval holds for the next release only", key=PROD)
    # The job that builds the index says that it is fine.
    with pytest.raises(SigningError, match="while content version 0 was in use, and version 2 is in use now"):
        sign_index(unsigned(tmp_path, {**first, "content_version": 3}), content, PROD, bundles=out, now=NOW)
    # Somebody who has looked again can bring the same files back.
    build(out, downloads=Site(pages()).downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    sign(made, key=PROD, by="John Other")
    assert index_of(content)["content_version"] == 3 and {b["batch"]["approved_by"] for b in index_of(content)["bundles"]} == {"John Other"}


def test_an_approval_does_not_outlive_the_release_that_left_it_out(made, tmp_path):
    content = made[0]
    release(content, key=PROD, now=NOW)
    approve(made)  # while version 1 is in use
    assert [a["content_version"] for a in waiting(content, [], 1, NOW)] == [1]
    release(content, key=PROD, now=NOW)
    assert waiting(content, [], 2, NOW) == [] and [a["approved_by"] for a in passed_by(content, [], 2, NOW)] == ["Jane Example"]


def test_the_signer_does_not_leave_an_approved_batch_out(made, tmp_path):
    """The job that builds the index could forget it. The person who approved would not notice."""
    content = made[0]
    release(content, key=PROD, now=NOW)
    out = tmp_path / "built"
    approve(made)
    release(content, key=None, index_out=out / "index.json", now=NOW)
    with pytest.raises(SigningError, match="the version data that Jane Example approved on 2026-12-25 is not in this index. It belongs in the next release"):
        sign_index(out / "index.json", content, PROD, now=NOW)
    assert sign_index(out / "index.json", content, PROD, now=NOW, skip_version_data=True)["bundles"] == 0


def test_the_time_of_an_index_does_not_go_back(made, tmp_path):
    """A scanner drops a file that is newer than the index. Under the time of an older index it would take older data for new."""
    content = made[0]
    sign(made, key=PROD)
    index = {**index_of(content), "content_version": 2, "generated_at": "2026-12-25T11:59:59Z"}
    with pytest.raises(SigningError, match="generated_at 2026-12-25T11:59:59Z is before 2026-12-25T12:00:00Z, when an index before this one was made"):
        sign_index(unsigned(tmp_path, index), content, PROD, now=NOW)
    with pytest.raises(PipelineError, match="the clock of this machine"):
        release(content, key=PROD, now=NOW - timedelta(seconds=1))


def test_a_bundle_can_be_taken_out_by_name(made, tmp_path):
    content = made[0]
    sign(made, key=PROD)
    out = tmp_path / "built"
    release(content, key=None, index_out=out / "index.json", drop_bundles=["rows/debian-12.jsonl.gz"], now=NOW)
    with pytest.raises(SigningError, match="rows/debian-12.jsonl.gz is in use and not in the new index"):
        sign_index(out / "index.json", content, PROD, now=NOW)
    assert sign_index(out / "index.json", content, PROD, now=NOW, drop_bundles=["rows/debian-12.jsonl.gz"])["content_version"] == 2


def test_an_expired_index_is_not_signed(made, tmp_path):
    content = made[0]
    sign(made, key=PROD)
    out = tmp_path / "built"
    release(content, key=None, index_out=out / "index.json", now=NOW)
    with pytest.raises(SigningError, match="expires_at 2027-01-08T12:00:00Z has passed. Build the index again"):
        sign_index(out / "index.json", content, PROD, now=NOW + timedelta(days=14))


def test_an_approved_batch_that_was_left_out_is_named(made, capsys):
    """A release for a detection goes out without the batch that a person approved. Somebody has to hear that."""
    approve(made)
    release(made[0], key=PROD, now=NOW)
    assert "the version data that Jane Example approved on 2026-12-25 is NOT in this release" in capsys.readouterr().err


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
    content, out, _ = made
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", json.dumps(DEV.private_document()))
    base = ["release", "--content", str(content), "--bundles", str(out)]
    assert cli.main(base) == 2 and "runs provaforge approve" in capsys.readouterr().err
    with pytest.raises(SystemExit):  # the option of before, with which a program could name somebody
        cli.main([*base, "--batch-approved-by", "Jane Example"])
    approve(made)
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", json.dumps(DEV.private_document()))
    assert cli.main([*base, "--revoke-row", "CVE-2024-6387/debian/12/openssh"]) == 0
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
    approve(again)
    with_detection(again, lambda row: row.update(fixed="1:9.2p1-2+deb12u2"))
    refuse(again, r"CVE-2024-6387: row \S+ says that openssh is fixed in 1:9.2p1-2\+deb12u2, and in rows/debian-12.jsonl.gz CVE-2024-6387 is fixed in 1:9.2p1-2\+deb12u3", allow_unreviewed=True)
    # A later version than that of the feed calls nothing clean that the feed calls affected.
    with_detection(again, lambda row: row.update(fixed="1:9.2p1-2+deb12u4"))
    assert sign(again, by=None, allow_unreviewed=True, bundles=None)["entries"] == 1
    # The row of the feed can be the wrong one. It is then taken back by name.
    with_detection(again, lambda row: row.update(fixed="1:9.2p1-2+deb12u2"))
    assert sign(again, by=None, allow_unreviewed=True, bundles=None, revoke_rows=["CVE-2024-6387/debian/12/openssh"])["revoked_rows"] == 1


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
