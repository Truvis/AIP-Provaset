"""Signing and shipping the links to threat reports together with the other content (SPEC section 7.3)."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import timedelta

import pytest
from conftest import NOW, fake_provaset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from feedsite import RELEASES, Site, few_are_enough, pages

from provaforge import config, schemas
from provaforge.approval import record, version_in_use
from provaforge.bundles.build import REPORT
from provaforge.bundles.build import build as build_bundles
from provaforge.intel import links as links_file
from provaforge.release import SigningKey, check_index, release
from provaforge.signing import SigningError, sign_index
from provaforge.util import PipelineError, pretty_json, read_json, sha256_hex

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
PROD = SigningKey("release-2026", Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))
REVIEW = "format: provaset-intel-review/1\nconfirmed: []\nrefused: []\n"
PAGE = config.TTI_URL + "reports/TT-20261201-1-first.html"
LINK = {
    "id": "CVE-2026-0001", "report": "TT-20261201-1", "title": "The first", "url": PAGE, "activity": "exploited in the wild",
    "last_reported": "2026-12-01", "as_of": "2026-12-24", "proofs": ["https://example.org/proof"], "made_by": "rule", "read_at": "2026-12-25T10:00:00Z",
}
CONFIRMED = {k: v for k, v in LINK.items() if k != "read_at"} | {
    "id": "CVE-2026-0002", "activity": "observed in the wild", "made_by": "person", "confirmed_by": "Jane Example", "confirmed_on": "2026-12-25", "read_at": "2026-12-25T10:00:00Z",
}


def put(content, links, feed_time="2026-12-25T00:00:00Z", review=REVIEW):
    (content / "intel").mkdir(exist_ok=True)
    (content / "intel" / "tti-review.yaml").write_text(review)
    (content / "intel" / "tti.json").write_bytes(pretty_json(links_file.document(feed_time, 3, links)))


@pytest.fixture
def content(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    directory = tmp_path / "content"
    directory.mkdir()
    put(directory, [LINK])
    return directory


def approve(content, bundles):
    """What "provaforge approve" writes after a person said yes."""
    record(content, (bundles / REPORT).read_bytes(), "Jane Example", NOW.date(), [], version_in_use(content))


def index_of(content):
    return read_json(content / "index.json")


@pytest.mark.parametrize("key", [DEV, PROD], ids=["development", "release"])
def test_the_links_go_into_the_index_as_they_are(content, key):
    raw = (content / "intel" / "tti.json").read_bytes()
    summary = release(content, key=key, now=NOW)
    index = index_of(content)
    assert (index["schema_version"], index["min_engine"], summary["threat_report_links"], summary["bundles"]) == ("1.3", "0.5.0", 1, 0)
    assert index["bundles"] == [{
        "path": "intel/tti.json", "kind": "intel", "sha256": sha256_hex(raw), "size": len(raw), "raw_size": len(raw), "records": 1,
        "feed": "tti", "feed_time": "2026-12-25T00:00:00Z", "url": "https://tti.truv.is/", "licence": config.TTI_LICENCE,
    }]
    assert schemas.schema_errors(schemas.INDEX_REF, index) == []
    assert check_index((content / "index.json").read_bytes(), (content / "index.json.sig").read_bytes(), [key.public_document()]) == "ok"
    assert (content / "intel" / "tti.json").read_bytes() == raw


def test_without_a_link_nothing_is_shipped(content):
    put(content, [])
    release(content, key=PROD, now=NOW)
    assert (index_of(content)["schema_version"], "bundles" in index_of(content)) == ("1.0", False)
    put(content, [LINK])
    release(content, key=PROD, now=NOW)
    shutil.rmtree(content / "intel")
    release(content, key=PROD, now=NOW)
    assert "bundles" not in index_of(content)


def test_an_older_index_has_no_links():
    entry = {"path": "intel/tti.json", "kind": "intel", "sha256": "0" * 64, "size": 10, "raw_size": 10, "records": 1, "feed": "tti", "feed_time": "2026-12-25T00:00:00Z", "url": config.TTI_URL, "licence": "x"}
    index = {"schema_version": "1.3", "content_version": 1, "generated_at": "2026-12-25T00:00:00Z", "expires_at": "2026-12-26T00:00:00Z", "min_engine": "0.5.0", "entries": [], "bundles": [entry], "revoked": []}
    assert schemas.schema_errors(schemas.INDEX_REF, index) == []
    for wrong in ({"schema_version": "1.2"}, {"schema_version": "1.1"}, {"schema_version": "1.0"}, {"bundles": [{**entry, "path": "signals.json.gz"}]}, {"bundles": [{**entry, "path": "intel/../x.json"}]}, {"bundles": [{**entry, "size": 5_000_000}]}, {"bundles": [{**entry, "kind": "signals"}]}):
        assert schemas.schema_errors(schemas.INDEX_REF, {**index, **wrong}), wrong


@pytest.mark.parametrize(
    "damage, message",
    [
        (lambda c: put(c, [{**LINK, "url": PAGE.replace("https", "http")}]), "url"),
        (lambda c: put(c, [{**LINK, "url": PAGE.replace("tti.truv.is", "example.org")}]), "not the https address"),
        (lambda c: (c / "intel" / "tti.json").write_text("{}"), "required property"),
        (lambda c: (c / "intel" / "other.json").write_text("{}"), "nobody knows: other.json"),
        (lambda c: put(c, [CONFIRMED]), "is not confirmed in"),
        (lambda c: put(c, [LINK], review=REVIEW.replace("refused: []", "refused:\n  - {report: TT-20261201-1, cve: CVE-2026-0001, refused_by: Jane Example, refused_on: 2026-12-25, reason: Never used}")), "was refused"),
        (lambda c: (c / "intel" / "tti-review.yaml").unlink(), "cannot read"),
        (lambda c: put(c, [LINK], feed_time="2026-12-27T00:00:00Z"), "from the future"),
        (lambda c: put(c, [{**LINK, "read_at": "2026-12-27T00:00:00Z"}]), "read in the future"),
    ],
)
def test_a_file_with_a_problem_stops_the_release(content, damage, message):
    damage(content)
    with pytest.raises(PipelineError, match=message):
        release(content, key=DEV, now=NOW)
    assert not (content / "index.json").exists()


def test_a_confirmed_link_needs_the_same_person_in_the_review_file(content):
    review = REVIEW.replace("confirmed: []", f"confirmed:\n  - {{report: TT-20261201-1, cve: CVE-2026-0002, statement: '{'0' * 64}', confirmed_by: Jane Example, confirmed_on: 2026-12-25}}")
    put(content, [CONFIRMED], review=review)
    assert release(content, key=PROD, now=NOW)["threat_report_links"] == 1
    put(content, [CONFIRMED], review=review.replace("Jane", "John"))
    with pytest.raises(PipelineError, match="by the person that the link names"):
        release(content, key=PROD, now=NOW)


def test_the_links_never_go_back(content):
    release(content, key=DEV, now=NOW)
    put(content, [LINK], feed_time="2026-12-24T00:00:00Z")
    with pytest.raises(PipelineError, match="refuse data that goes back"):
        release(content, key=DEV, now=NOW)


def test_the_file_is_not_dropped_like_a_feed(content):
    release(content, key=DEV, now=NOW)
    with pytest.raises(PipelineError, match="Without that file they leave the index"):
        release(content, key=DEV, now=NOW, drop_bundles=["intel/tti.json"])


def test_links_and_row_bundles_do_not_disturb_each_other(content, tmp_path, monkeypatch):
    few_are_enough(monkeypatch)
    release(content, key=DEV, now=NOW)  # the links are in use before the first bundle
    out = tmp_path / "bundles"
    build_bundles(out, downloads=Site(pages()).downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    approve(content, out)
    summary = release(content, key=DEV, now=NOW, bundles=out)
    kinds = [b["kind"] for b in index_of(content)["bundles"]]
    assert kinds[-1] == "intel" and kinds.count("intel") == 1 and "signals" in kinds and summary["bundles"] == len(kinds) - 1
    # A release without either option keeps both. The next build of bundles compares with bundles only.
    release(content, key=DEV, now=NOW)
    assert [b["kind"] for b in index_of(content)["bundles"]] == kinds
    build_bundles(tmp_path / "again", downloads=Site(pages()).downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW)
    approve(content, tmp_path / "again")
    release(content, key=DEV, now=NOW, bundles=tmp_path / "again")
    assert [b["kind"] for b in index_of(content)["bundles"]] == kinds and (content / "intel" / "tti.json").is_file()
    # Without the approval a release key signs neither. With it, the links are no part of what the person approved.
    assert release(content, key=PROD, now=NOW)["bundles"] == summary["bundles"]
    shutil.rmtree(content / "approvals")
    with pytest.raises(PipelineError, match="A file that stays from an earlier release keeps its approval"):
        release(content, key=PROD, now=NOW)


# --- the signing step of its own ---------------------------------------------------------------


@pytest.fixture
def unsigned(content, tmp_path):
    (content / "keys").mkdir()
    (content / "keys" / "release-2026.json").write_bytes(pretty_json(PROD.public_document()))
    index = tmp_path / "unsigned.json"
    release(content, key=None, index_out=index, now=NOW)
    return index


def test_the_signer_signs_the_links_with_a_release_key(content, unsigned):
    sign_index(unsigned, content, PROD, now=NOW)
    assert index_of(content)["bundles"][0]["kind"] == "intel"


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda e: e.update(sha256="0" * 64), "is not the file in"),
        (lambda e: e.update(size=e["size"] + 1), "is not the file in"),
        (lambda e: e.update(raw_size=e["size"] + 1), "is not the file in"),
        (lambda e: e.update(records=2), "says something else than the file"),
        (lambda e: e.update(url="https://example.org/"), "says something else than the file"),
        (lambda e: e.update(feed_time="2026-12-24T00:00:00Z"), "says something else than the file"),
        (lambda e: e.update(path="intel/tti2.json"), "unusable path"),
        (lambda e: e.update(path="intel/../../x.json"), "does not fit index.schema.json"),
        (lambda e: e.update(batch={"approved_by": "x", "report_sha256": "0" * 64}), "does not fit index.schema.json"),
        (lambda e: e.update(kind="rows"), "does not fit index.schema.json"),
        (lambda e: e.clear(), "does not fit index.schema.json"),
    ],
)
def test_the_signer_compares_the_entry_with_the_reviewed_file(content, unsigned, change, message):
    index = json.loads(unsigned.read_bytes())
    change(index["bundles"][0])
    unsigned.write_bytes(pretty_json(index))
    with pytest.raises(SigningError, match=message):
        sign_index(unsigned, content, PROD, now=NOW)


def test_the_signer_misses_links_that_were_left_out(content, unsigned):
    index = json.loads(unsigned.read_bytes())
    del index["bundles"]
    unsigned.write_bytes(pretty_json(index))
    with pytest.raises(SigningError, match="holds links and is not in the index"):
        sign_index(unsigned, content, PROD, now=NOW)


def test_the_signer_sees_a_file_that_changed_after_the_index_was_made(content, unsigned):
    put(content, [{**LINK, "title": "Another"}])
    with pytest.raises(SigningError, match="is not the file in"):
        sign_index(unsigned, content, PROD, now=NOW)


# --- the scanner ----------------------------------------------------------------------------------


def test_the_scanner_takes_what_was_signed(content, tmp_path, engine_tool, monkeypatch):
    monkeypatch.setenv("PROVASET_BIN", engine_tool)
    release(content, key=DEV, now=NOW)
    pulled = subprocess.run([engine_tool, "content", "pull", "--source", str(content), "--trust", str(content / "keys"), "--state", str(tmp_path / "state")], capture_output=True, text=True)
    assert pulled.returncode == 0, pulled.stderr
    bundle = json.loads((tmp_path / "state" / "state.json").read_text())["active"]["bundles"][0]
    assert (bundle["entry"]["path"], bundle["status"], bundle.get("reason")) == ("intel/tti.json", "current", None)
    kept = next((tmp_path / "state" / "sets").glob("*/intel/tti.json"))
    assert kept.read_bytes() == (content / "intel" / "tti.json").read_bytes()
