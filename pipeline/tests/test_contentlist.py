"""The searchable catalogue: its content, its bytes, its signature, and the readable coverage list."""

from __future__ import annotations

import gzip
import json
import os
import shutil

import pytest
from conftest import NOW, fake_provaset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator
from feedsite import RELEASES, Site, pages
from test_bundle_build import small_feeds  # noqa: F401
from test_bundle_release import approve
from test_taxonomy import CUPS, MP4, NGINX, SSH, SSHD, SUDO, content, edit, move, replace, second, withdraw  # noqa: F401, F811

from provaforge import cli, schemas
from provaforge.bundles.build import build as make_batch
from provaforge.contentlist import build, coverage_list, make, verify
from provaforge.release import check_index, keygen, release
from provaforge.signing import SigningKey, signature_document
from provaforge.taxonomy import check
from provaforge.util import PipelineError, pretty_json, read_json, sha256_hex

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
OTHER = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(2, 34))))
PROD = SigningKey("release-2026", Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))


def catalogue_of(root, **options):
    return json.loads(make(check(root), **options))


def by_id(catalogue):
    return {entry["id"]: entry for entry in catalogue["entries"]}


@pytest.fixture
def released(content, tmp_path, monkeypatch):  # noqa: F811
    """The same content with a reviewer in each file and an index that PROD has signed."""
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    for path in (content / "detections").glob("*.json"):
        edit(content, path.stem, lambda d: d["provenance"].update(reviewed_by=["reviewer-one"]))
    release(content, key=PROD, now=NOW)
    return content


def test_the_schema_is_a_schema():
    Draft202012Validator.check_schema(schemas.load_schema("catalogue.schema.json"))


# --- entries -----------------------------------------------------------------------------------------


def test_an_entry_says_what_the_detection_says(content):  # noqa: F811
    entry = by_id(catalogue_of(content))[NGINX]
    raw = (content / "detections" / f"{NGINX}.json").read_bytes()
    assert entry["state"] == "proposed" and entry["sha256"] == sha256_hex(raw) and entry["title"] == json.loads(raw)["title"]
    assert (entry["type"], entry["products"], entry["subsystems"]) == ("configuration", ["nginx"], ["nginx/resolver"])
    assert entry["tags"] == ["code-execution", "denial-of-service"] and entry["severity"] == "high" and entry["cvss_v3"] == 7.7
    assert entry["without_login"] is True and entry["lab_tested"] is True and entry["reviewed"] is False
    assert entry["platforms"][:2] == ["alpine-3.18", "alpine-3.19"] and "ubuntu-22.04" in entry["platforms"] and "any" in entry["platforms"]


def test_a_search_for_a_second_cve_or_a_nickname_finds_the_entry(content):  # noqa: F811
    entries = by_id(catalogue_of(content))
    assert entries[MP4]["cves"] == ["CVE-2022-41741", "CVE-2022-41742"] and entries[MP4]["names"] == []
    assert entries[SSHD]["cves"] == [SSHD] and entries[SSHD]["names"] == ["regreSSHion"]


def test_known_exploited_is_not_copied(content):  # noqa: F811
    """It changes on many days. The console joins it from the signals file."""
    assert "kev" not in make(check(content)).decode().lower()


def test_an_unsorted_detection_is_listed_and_marked(content):  # noqa: F811
    edit(content, CUPS, lambda d: d.pop("taxonomy"))
    raw = make(check(content))
    entry = by_id(json.loads(raw))[CUPS]
    assert entry["type"] is None and entry["products"] == [] and "debian-12" in entry["platforms"]
    page = coverage_list(raw)
    assert "### Not sorted yet" in page and CUPS in page.split("### Not sorted yet")[1]


def test_nothing_is_built_from_content_with_errors(content, tmp_path):  # noqa: F811
    edit(content, SSHD, lambda d: d["taxonomy"].update(tags=["critical"]))
    with pytest.raises(PipelineError, match="nothing was written.*\n.*critical"):
        build(content, tmp_path / "out", key=DEV)
    assert not (tmp_path / "out").exists()


# --- the same content gives the same bytes ----------------------------------------------------------------


def test_the_bytes_do_not_depend_on_time_order_or_place(content, tmp_path):  # noqa: F811
    first = make(check(content))
    copy = tmp_path / "elsewhere"
    shutil.copytree(content, copy)
    for number, path in enumerate(sorted((copy / "detections").iterdir(), reverse=True)):
        os.utime(path, (number, number))
    assert make(check(copy)) == first
    move(copy, *[path.stem for path in list((copy / "detections").glob("*.json"))])
    assert make(check(copy)) == first
    for text in (str(tmp_path), "T0", "2026-12-25"):
        assert text not in first.decode()


def test_one_entry_stands_on_one_line(content):  # noqa: F811
    before = make(check(content)).splitlines()
    edit(content, SUDO, lambda d: d.update(title="Another title"))
    after = make(check(content)).splitlines()
    assert len(before) == len(after) and sum(a != b for a, b in zip(before, after)) == 1


def test_another_group_for_a_product_changes_no_entry(content):  # noqa: F811
    before = catalogue_of(content)
    replace(content / "taxonomy.yaml", "label: OpenSSH\n    group: remote-access", "label: OpenSSH\n    group: base-system")
    after = catalogue_of(content)
    assert after["entries"] == before["entries"] and after["words"] != before["words"]


# --- the signature --------------------------------------------------------------------------------------------


def test_signed_like_the_index(content, tmp_path):  # noqa: F811
    out = tmp_path / "out"
    summary = build(content, out, key=DEV)
    raw, signature = (out / "catalogue.json").read_bytes(), (out / "catalogue.json.sig").read_bytes()
    assert set(json.loads(signature)) == {"key_id", "algorithm", "signature"}
    assert summary["key_id"] == "dev-test" and summary["proposed"] == 6 and summary["sha256"] == sha256_hex(raw)
    trusted = [DEV.public_document()]
    assert len(verify(raw, signature, trusted)["entries"]) == 6
    for bad_raw, bad_signature, keys in (
        (raw.replace(b"proposed", b"released", 1), signature, trusted),
        (raw + b"\n", signature, trusted),
        (raw, signature, []),
        (raw, signature, [OTHER.public_document()]),
        (raw, b"", trusted),
        (raw, b"{}", trusted),
        (raw, pretty_json(signature_document(OTHER, raw)), trusted),
    ):
        with pytest.raises(PipelineError, match="signature"):
            verify(bad_raw, bad_signature, keys)


def test_an_index_is_no_catalogue_and_a_catalogue_is_no_index(released, tmp_path):
    """One key signs both, so each reader has to tell them apart by itself."""
    index, signature = (released / "index.json").read_bytes(), (released / "index.json.sig").read_bytes()
    with pytest.raises(PipelineError, match="this is not a catalogue"):
        verify(index, signature, [PROD.public_document()])
    build(released, tmp_path / "out", key=PROD, index_dir=released)
    raw, signature = ((tmp_path / "out" / name).read_bytes() for name in ("catalogue.json", "catalogue.json.sig"))
    assert check_index(raw, signature, [PROD.public_document()]) == "invalid_index"


def test_without_a_key_an_old_signature_goes_away(content, tmp_path, capsys):  # noqa: F811
    out = tmp_path / "out"
    build(content, out, key=DEV)
    assert build(content, out)["key_id"] is None
    assert sorted(p.name for p in out.iterdir()) == ["catalogue.json", "coverage.md"]
    assert "NOT signed" in capsys.readouterr().err


@pytest.mark.parametrize("place", [".", "detections", "catalogue"])
def test_the_source_directory_takes_nothing_that_is_built(content, place):  # noqa: F811
    with pytest.raises(PipelineError, match="inside the source directory"):
        build(content, content / place, key=DEV)


# --- the catalogue of a release -------------------------------------------------------------------------------------


def test_the_catalogue_of_a_release_belongs_to_its_index(released, tmp_path):
    index = (released / "index.json").read_bytes()
    second(released, SUDO, "CHK-2026-0001", aliases=[])  # merged after the release
    summary = build(released, tmp_path / "out", key=PROD, index_dir=released)
    raw, signature = ((tmp_path / "out" / name).read_bytes() for name in ("catalogue.json", "catalogue.json.sig"))
    catalogue = verify(raw, signature, [PROD.public_document()], index)
    assert summary["released"] == 6 and summary["proposed"] == 0 and "CHK-2026-0001" not in by_id(catalogue)
    assert catalogue["content_version"] == 1 and catalogue["generated_at"] == "2026-12-25T12:00:00Z" and catalogue["index_sha256"] == sha256_hex(index)
    with pytest.raises(PipelineError, match="belongs to another index"):
        verify(raw, signature, [PROD.public_document()], index + b" ")
    page = (tmp_path / "out" / "coverage.md").read_text()
    assert "Content version 1, made on 2026-12-25." in page and "All of them were reviewed" in page and "Work in progress" not in page


def test_the_index_has_to_fit_the_source(released, tmp_path):
    edit(released, SUDO, lambda d: d.update(title="Changed after the release"))
    (released / "detections" / f"{SSH}.json").unlink()
    withdraw(released, {"id": SSHD})
    with pytest.raises(PipelineError) as caught:
        build(released, tmp_path / "out", key=PROD, index_dir=released)
    text = str(caught.value)
    assert f"{SUDO} is another file than the one in the index" in text
    assert f"{SSH} is in the index and not in the content directory" in text
    assert f"{SSHD} is in the index, and content/withdrawn.yaml takes it back" in text


def test_a_revocation_needs_a_reason(released, tmp_path):
    release(released, key=PROD, now=NOW, revoke=[SSHD])
    with pytest.raises(PipelineError, match=f"{SSHD} is revoked in the index, and content/withdrawn.yaml gives no reason"):
        build(released, tmp_path / "out", key=PROD, index_dir=released)
    withdraw(released, {"id": SSHD, "takes_back": "id", "note": "It named hosts that were *not* affected."})
    summary = build(released, tmp_path / "out", key=PROD, index_dir=released)
    assert summary["released"] == 5 and summary["withdrawn"] == 1
    catalogue = read_json(tmp_path / "out" / "catalogue.json")
    assert by_id(catalogue)[SSHD]["state"] == "withdrawn" and catalogue["taken_back"][0]["note"].startswith("It named hosts")
    page = (tmp_path / "out" / "coverage.md").read_text()
    assert SSHD not in page.split("## Taken back")[0]
    assert "The check gave wrong answers. It named hosts that were \\*not\\* affected." in page.split("## Taken back")[1]


@pytest.mark.parametrize("damage", ["index.json", "index.json.sig", "keys/release-2026.json"])
def test_an_index_that_does_not_verify_is_not_used(released, tmp_path, damage):
    path = released / damage
    path.write_bytes(path.read_bytes().replace(b"release-2026", b"release-2027") if damage != "index.json" else path.read_bytes() + b" ")
    with pytest.raises(PipelineError, match="cannot be used"):
        build(released, tmp_path / "out", key=PROD, index_dir=released)


def test_a_release_key_signs_only_the_catalogue_of_its_own_index(released, content, tmp_path):  # noqa: F811
    with pytest.raises(PipelineError, match="signs only the catalogue of an index"):
        build(released, tmp_path / "out", key=PROD)
    other = SigningKey("release-2027", Ed25519PrivateKey.from_private_bytes(bytes(range(3, 35))))
    with pytest.raises(PipelineError, match="signs only the catalogue of an index"):
        build(released, tmp_path / "out", key=other, index_dir=released)
    with pytest.raises(PipelineError, match="the numbers of version data are not signed:\n  the index lists none"):
        build(released, tmp_path / "out", key=PROD, index_dir=released, bundles=tmp_path)


def test_a_release_key_signs_the_numbers_of_an_approved_batch(released, tmp_path):
    """The catalogue follows the rule of the index: one person has approved every file that is counted."""
    batch = tmp_path / "batch"
    make_batch(batch, downloads=Site(pages()).downloads(tmp_path / "downloads"), content=released, releases=RELEASES, now=NOW)
    approve((released, batch))
    release(released, key=PROD, bundles=batch, now=NOW)
    summary = build(released, tmp_path / "out", key=PROD, index_dir=released, bundles=released)
    assert summary["feed_cves"] > 20 and summary["key_id"] == "release-2026"
    page = (tmp_path / "out" / "coverage.md").read_text()
    assert "CVEs from the data of the distributions.** They are decided by the installed version alone." in page
    # What is counted is what the index lists, whatever a manifest beside the files says.
    (batch / "manifest.json").write_text('{"bundles": []}')
    assert build(released, tmp_path / "same", key=PROD, index_dir=released, bundles=batch)["feed_cves"] == summary["feed_cves"]
    path = batch / "rows" / "debian-12.jsonl.gz"
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(PipelineError, match="debian-12.jsonl.gz cannot be used: it is not the file that is listed"):
        build(released, tmp_path / "other", key=PROD, index_dir=released, bundles=batch)
    shutil.rmtree(released / "approvals")
    with pytest.raises(PipelineError, match="the numbers of version data are not signed:\n  the approval of rows/"):
        build(released, tmp_path / "other", key=PROD, index_dir=released, bundles=released)
    assert not (tmp_path / "other").exists()


# --- the numbers of the feeds --------------------------------------------------------------------------------------------


@pytest.fixture
def bundles(tmp_path):
    root = tmp_path / "bundles"
    (root / "rows").mkdir(parents=True)
    listed = []
    for release_name, lines in {
        "12": [
            {"package": "linux", "fixed": {"6.1.1-1": ["2099-0001", "2099-0002"]}, "not_affected": ["2099-0009"]},
            {"package": "openssh", "unfixed": ["2099-0003"], "undetermined": ["2099-0008"]},
            {"package": "strange", "ranges": [{"introduced": "1", "fixed": "2", "ids": ["2099-0003", "2099-0004"]}]},
        ],
        "sid": [{"package": "zlib", "unfixed": ["2099-0010"]}],  # the development line is no platform
        "13": [{"package": "linux-aws", "fixed_subscription": {"6.12-1": ["2099-0002"]}}, {"package": "zlib", "not_affected": ["2099-0007"]}],
    }.items():
        raw = "".join(json.dumps(line) + "\n" for line in [{"kind": "rows"}, *lines]).encode()
        path = root / "rows" / f"debian-{release_name}.jsonl.gz"
        path.write_bytes(gzip.compress(raw, mtime=0))
        listed.append(
            {
                "path": f"rows/{path.name}", "kind": "rows", "distro": "debian", "release": release_name, "sha256": sha256_hex(path.read_bytes()), "raw_size": len(raw),
                "feed": "example-feed", "feed_time": "2026-12-24T00:00:00Z", "url": "https://example.com/{id}", "licence": "CC0-1.0",
            }
        )
    (root / "manifest.json").write_text(json.dumps({"bundles": [*reversed(listed), {"kind": "signals", "path": "signals.json.gz"}]}))
    return root


def test_the_feeds_are_counted_and_not_copied(content, bundles):  # noqa: F811
    raw = make(check(content), bundles=bundles)
    feeds = json.loads(raw)["feeds"]
    assert feeds["cves"] == 4 and feeds["by_product"] == {"linux": 2, "openssh": 1} and feeds["in_no_product"] == 1
    assert [(f["platform"], f["cves"], f["licence"]) for f in feeds["files"]] == [("debian-12", 4, "CC0-1.0"), ("debian-13", 1, "CC0-1.0")]
    assert "2099-000" not in raw.decode()
    page = coverage_list(raw)
    assert "**4 CVEs from the data of the distributions.**" in page and "| Operating system kernels | Linux kernel | 0 | Linux kernel 2 |" in page
    assert "| Debian 12 | 4 | example-feed | 2026-12-24 | CC0-1.0 |" in page


def test_a_changed_bundle_is_not_counted(content, bundles):  # noqa: F811
    path = bundles / "rows" / "debian-12.jsonl.gz"
    path.write_bytes(path.read_bytes() + b"\0")
    with pytest.raises(PipelineError, match="debian-12.jsonl.gz cannot be used: it is not the file that is listed"):
        make(check(content), bundles=bundles)
    (bundles / "manifest.json").write_text("[]")
    with pytest.raises(PipelineError, match="is not the manifest of row bundles"):
        make(check(content), bundles=bundles)


# --- the page ----------------------------------------------------------------------------------------------------------------


def test_the_page_is_sorted_by_product_group(content):  # noqa: F811
    page = coverage_list(make(check(content)))
    assert [line for line in page.splitlines() if line.startswith("### ")] == ["### Base system", "### Printing", "### Remote access", "### Web servers and proxies"]
    assert "**Work in progress. These checks are not released.**" in page and "**6 of them were not yet reviewed by a person.**" in page
    row = next(line for line in page.splitlines() if line.startswith(f"| {MP4}"))
    assert row.startswith("| CVE-2022-41741, CVE-2022-41742 | nginx |") and "Debian 10, 11, 12, 13; Ubuntu 18.04" in row


def test_a_title_cannot_become_markup(content):  # noqa: F811
    edit(content, SUDO, lambda d: d.update(title="a | b <script> [x](y) `c`\n# d"))
    page = coverage_list(make(check(content)))
    assert "| a \\| b \\<script\\> \\[x\\](y) \\`c\\` \\# d |" in page


# --- the command ----------------------------------------------------------------------------------------------------------------


def test_the_command_signs_with_a_key_file(content, tmp_path, capsys):  # noqa: F811
    keys = keygen(tmp_path / "keys", "dev-1")
    arguments = ["catalogue", "--content", str(content), "--out", str(tmp_path / "out")]
    assert cli.main([*arguments, "--key-file", keys["private"]]) == 0
    assert json.loads(capsys.readouterr().out)["key_id"] == "dev-1"
    raw, signature = ((tmp_path / "out" / name).read_bytes() for name in ("catalogue.json", "catalogue.json.sig"))
    verify(raw, signature, [read_json(tmp_path / "keys" / "dev-1.public.json")])
    assert cli.main(arguments) == 2
    assert "no signing key" in capsys.readouterr().err
    assert cli.main([*arguments, "--unsigned"]) == 0


# --- threat reports ------------------------------------------------------------------------------------------------------------


def put_links(root, *cves):  # noqa: F811
    from provaforge import config
    from provaforge.intel import links

    listed = [
        {
            "id": cve, "report": "TT-20261201-1", "title": "A | report", "url": f"{config.TTI_URL}reports/TT-20261201-1-first.html", "activity": "exploited in the wild",
            "as_of": "2026-12-24", "proofs": ["https://example.org/proof"], "made_by": "rule", "read_at": "2026-12-25T10:00:00Z",
        }
        for cve in cves
    ]
    (root / "intel").mkdir(exist_ok=True)
    (root / "intel" / "tti-review.yaml").write_text("format: provaset-intel-review/1\nconfirmed: []\nrefused: []\n")
    (root / "intel" / "tti.json").write_bytes(pretty_json(links.document("2026-12-25T00:00:00Z", 3, listed)))


def test_the_catalogue_says_who_answers_for_an_exploited_cve(content, bundles):  # noqa: F811
    assert "threat_reports" not in catalogue_of(content, content=content)
    put_links(content, SSH, "CVE-2099-0001", "CVE-2099-0007")
    raw = make(check(content), bundles=bundles, content=content)
    threats = json.loads(raw)["threat_reports"]
    assert {c["id"]: (c["checks"], c["in_feeds"]) for c in threats["cves"]} == {SSH: ([SSH], False), "CVE-2099-0001": ([], True), "CVE-2099-0007": ([], False)}
    assert threats["publisher"] == "TRUV.IS" and "kev" not in raw.decode().lower() and "A | report" not in raw.decode()
    assert schemas.schema_errors(schemas.BASE_URL + "catalogue.schema.json", json.loads(raw)) == []
    page = coverage_list(raw)
    assert "**3 CVEs that a report of TRUV.IS proves to be exploited**" in page and "1 of them have an own check" in page
    assert "| CVE-2099-0001 | [TT-20261201-1](https://tti.truv.is/reports/TT-20261201-1-first.html) | exploited in the wild, date of the last activity not given, as of 2026-12-24 | no | yes |" in page
    assert make(check(content), bundles=bundles, content=content) == raw
    assert catalogue_of(content, content=content)["threat_reports"]["cves"][0]["in_feeds"] is None


def test_the_catalogue_of_a_release_has_the_links_of_its_index(released, tmp_path):
    put_links(released, "CVE-2099-0001")
    release(released, key=PROD, now=NOW)
    copy = shutil.copytree(released, tmp_path / "copy")
    put_links(released, "CVE-2099-0001", "CVE-2099-0002")  # work in progress
    assert [c["id"] for c in catalogue_of(released, content=released, index_dir=copy)["threat_reports"]["cves"]] == ["CVE-2099-0001"]
    assert build(released, tmp_path / "out", key=PROD, index_dir=copy)["exploited_cves"] == 1
    put_links(copy, "CVE-2099-0003")
    with pytest.raises(PipelineError, match="is not the file that the index lists"):
        make(check(released), content=released, index_dir=copy)
