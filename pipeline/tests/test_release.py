"""The release stage and keygen: index content, versions, expiry, the review gate, revocation and signatures."""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import timedelta

import pytest
from conftest import CVES, NOW, REPO_ROOT, fake_provaset, run_stages
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from provaforge import cli, config, taxonomy
from provaforge.release import SigningKey, check_index, keygen, load_signing_key, release
from provaforge.signing import SigningError, parse_signing_key, read_withdrawn, sign_index, signature_document
from provaforge.util import PipelineError, pretty_json, read_json, rfc3339, sha256_hex

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
PROD = SigningKey("release-2026", Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))


@pytest.fixture(scope="module")
def assembled(tmp_path_factory):
    """Two detections built by the pipeline itself, as parsed documents without a reviewer."""
    from conftest import FIXTURES

    from provaforge.scope import load_scope

    work = tmp_path_factory.mktemp("assembled")
    patch = pytest.MonkeyPatch()
    patch.setenv("PROVAFORGE_SCHEMA_DIR", str(REPO_ROOT / "schema"))
    patch.delenv("PROVASET_BIN", raising=False)
    try:
        documents = {}
        for cve_id in CVES[:2]:
            run_stages(work, load_scope(FIXTURES / "scope.yaml"), cve_id, upto="assemble")
            documents[cve_id] = read_json(work / cve_id / "detection" / f"{cve_id}.json")
        return documents
    finally:
        patch.undo()


@pytest.fixture
def content(tmp_path, assembled, monkeypatch):
    """A content directory with two reviewed detections, and a scanner that passes them."""
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    root = tmp_path / "content"
    for document in json.loads(json.dumps(list(assembled.values()))):
        document["provenance"]["reviewed_by"] = ["reviewer-one"]
        put(root, document)
    return root


def put(content, document):
    path = content / "detections" / f"{document['id']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pretty_json(document))
    return path


def edit(content, cve_id, change):
    document = read_json(content / "detections" / f"{cve_id}.json")
    change(document)
    put(content, document)


def index_of(content):
    return read_json(content / "index.json")


def tree(content):
    return {str(p.relative_to(content)): p.read_bytes() for p in sorted(content.rglob("*")) if p.is_file()}


# --- the index -----------------------------------------------------------------------------


def test_index_lists_every_detection_with_hash_size_and_tier(content):
    summary = release(content, key=PROD, now=NOW)
    index = index_of(content)
    assert list(index) == ["schema_version", "content_version", "generated_at", "expires_at", "min_engine", "entries", "revoked"]
    assert index["schema_version"] == "1.0" and index["min_engine"] == "0.1.0" and index["revoked"] == []
    assert [e["id"] for e in index["entries"]] == ["CVE-2024-47176", "CVE-2024-6387"]
    for entry in index["entries"]:
        raw = (content / entry["path"]).read_bytes()
        assert entry["path"] == f"detections/{entry['id']}.json" and entry["tier"] == "T3"
        assert entry["sha256"] == sha256_hex(raw) and entry["size"] == len(raw)
    assert summary["entries"] == 2 and summary["unreviewed"] == [] and summary["key_id"] == "release-2026"
    assert summary["index_sha256"] == sha256_hex((content / "index.json").read_bytes())


def test_content_version_goes_up_by_one(content):
    assert [release(content, key=PROD, now=NOW)["content_version"] for _ in range(3)] == [1, 2, 3]
    assert index_of(content)["content_version"] == 3


@pytest.mark.parametrize("broken", ["not json", "[]", '{"entries": []}', '{"content_version": "x"}'])
def test_an_unreadable_index_is_not_replaced(content, broken):
    (content / "index.json").write_text(broken)
    before = tree(content)
    with pytest.raises(PipelineError, match="cannot be used as the previous index"):
        release(content, key=PROD)
    assert tree(content) == before


def test_expiry(content):
    release(content, key=PROD, now=NOW)
    index = index_of(content)
    assert index["generated_at"] == "2026-12-25T12:00:00Z" and index["expires_at"] == "2027-01-08T12:00:00Z"
    release(content, key=PROD, now=NOW, expires_days=30, min_engine="0.2.0")
    assert index_of(content)["expires_at"] == rfc3339(NOW + timedelta(days=30)) and index_of(content)["min_engine"] == "0.2.0"
    for days in (0, -1):
        with pytest.raises(PipelineError, match="at least 1"):
            release(content, key=PROD, expires_days=days)


# --- the signature --------------------------------------------------------------------------


def test_signature_verifies_with_the_cryptography_library(content):
    release(content, key=PROD, now=NOW)
    index_bytes = (content / "index.json").read_bytes()
    signature = read_json(content / "index.json.sig")
    public = read_json(content / "keys" / "release-2026.json")
    assert set(signature) == {"key_id", "algorithm", "signature"} and set(public) == {"key_id", "algorithm", "public_key"}
    assert signature["key_id"] == public["key_id"] == "release-2026"
    assert signature["algorithm"] == public["algorithm"] == "ed25519"
    raw_key, raw_signature = base64.b64decode(public["public_key"], validate=True), base64.b64decode(signature["signature"], validate=True)
    assert len(raw_key) == 32 and len(raw_signature) == 64
    verifier = Ed25519PublicKey.from_public_bytes(raw_key)
    verifier.verify(raw_signature, index_bytes)  # raises when it does not verify
    with pytest.raises(InvalidSignature):
        verifier.verify(raw_signature, index_bytes + b"\n")
    assert check_index(index_bytes, (content / "index.json.sig").read_bytes(), [public]) == "ok"


def test_no_private_key_material_is_written(content):
    seed = PROD.private_document()["private_key"]
    release(content, key=PROD, now=NOW)
    assert sorted(tree(content)) == [
        "detections/CVE-2024-47176.json", "detections/CVE-2024-6387.json", "index.json", "index.json.sig", "keys/release-2026.json",
    ]
    assert not any(seed.encode() in data or b"private_key" in data for data in tree(content).values())
    assert seed not in repr(PROD)


def test_a_key_id_cannot_change_its_key(content):
    release(content, key=PROD, now=NOW)
    before = tree(content)
    with pytest.raises(PipelineError, match="holds a different public key"):
        release(content, key=SigningKey("release-2026", Ed25519PrivateKey.generate()))
    assert tree(content) == before


# --- the review gate --------------------------------------------------------------------------


def test_a_draft_is_refused_reviewed_or_not(content):
    edit(content, CVES[0], lambda d: d["validation"].update(tier="draft"))
    before = tree(content)
    for key, allow in ((PROD, False), (DEV, False), (DEV, True)):
        with pytest.raises(PipelineError, match="CVE-2024-6387.json: tier is draft"):
            release(content, key=key, allow_unreviewed=allow)
    assert tree(content) == before


@pytest.mark.parametrize("names", [[], None, ["  "]])
def test_an_unreviewed_detection_is_refused(content, names):
    def change(document):
        if names is None:
            del document["provenance"]["reviewed_by"]
        else:
            document["provenance"]["reviewed_by"] = names

    edit(content, CVES[1], change)
    before = tree(content)
    for key in (PROD, DEV):
        with pytest.raises(PipelineError, match="CVE-2024-47176.json: provenance.reviewed_by is empty") as caught:
            release(content, key=key)
        assert "CVE-2024-6387" not in str(caught.value)
    assert tree(content) == before


def test_allow_unreviewed_works_with_a_dev_key_only_and_is_loud(content, capsys):
    edit(content, CVES[1], lambda d: d["provenance"].update(reviewed_by=[]))
    before = tree(content)
    for key_id in ("release-2026", "dev", "development-1", "Dev-1", "my-dev-1"):
        with pytest.raises(PipelineError, match="development keys only"):
            release(content, key=SigningKey(key_id, Ed25519PrivateKey.generate()), allow_unreviewed=True)
    assert tree(content) == before
    assert capsys.readouterr().err == ""

    summary = release(content, key=DEV, allow_unreviewed=True, now=NOW)
    assert summary["entries"] == 2 and summary["unreviewed"] == ["CVE-2024-47176"]
    warning = capsys.readouterr().err
    assert "!!!!!!!!" in warning and "review gate is OFF" in warning and "CVE-2024-47176" in warning and "dev-test" in warning


def test_the_dev_key_rule_holds_even_when_everything_is_reviewed(content):
    with pytest.raises(PipelineError, match="development keys only"):
        release(content, key=PROD, allow_unreviewed=True)


@pytest.mark.parametrize("author", ["human", "pipeline", "ai-assisted"])
def test_every_kind_of_author_needs_a_reviewer(content, author):
    """D1 and D2: who wrote a detection does not change the gate."""
    edit(content, CVES[0], lambda d: d["provenance"].update(authored_by=author))
    assert release(content, key=PROD)["entries"] == 2
    edit(content, CVES[0], lambda d: d["provenance"].update(reviewed_by=[]))
    with pytest.raises(PipelineError, match="reviewed_by is empty"):
        release(content, key=PROD)


# --- other refusals -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "damage, fragment",
    [
        (lambda p: p.write_text("{"), "not JSON"),
        (lambda p: p.write_bytes(b"\xff\xfe"), "not JSON"),
        (lambda p: p.write_text("{}"), "fails the detection schema"),
        (lambda p: p.write_bytes(b" " * (config.MAX_DETECTION_BYTES + 1)), "over the cap"),
        (lambda p: p.rename(p.with_name("CVE-2099-0001.json")), "does not match the id"),
    ],
)
def test_a_bad_file_stops_the_whole_release(content, damage, fragment):
    damage(content / "detections" / f"{CVES[0]}.json")
    with pytest.raises(PipelineError, match=fragment):
        release(content, key=PROD)
    assert not (content / "index.json").exists() and not (content / "index.json.sig").exists() and not (content / "keys").exists()


def test_the_scanner_lints_every_detection_before_signing(content, tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("PROVASET_BIN")
    good = fake_provaset(tmp_path / "good")
    release(content, key=PROD, provaset_bin=str(good), require_provaset=True)
    calls = (tmp_path / "good" / "calls.log").read_text().splitlines()
    assert calls == [f"{verb} {content / 'detections' / (i + '.json')}" for i in ("CVE-2024-47176", "CVE-2024-6387") for verb in ("lint", "test")]
    # The sources and their terms are one list, and nothing in it is a warning, not even for the key of customers.
    said = capsys.readouterr().err
    assert "WARNING" not in said and said.count("the sources of this release and their terms") == 1
    assert "\n  Debian security team, Debian security tracker, https://security-tracker.debian.org/tracker/. Licence: none found" in said
    before = tree(content)
    with pytest.raises(PipelineError, match="CVE-2024-47176: provaset lint or test failed"):
        release(content, key=PROD, provaset_bin=str(fake_provaset(tmp_path / "bad", lint_exit=1)))
    with pytest.raises(PipelineError, match="--require-provaset"):
        release(content, key=PROD, require_provaset=True)
    with pytest.raises(PipelineError, match="Only a development key may sign"):
        release(content, key=PROD)  # also without the option: a missing scanner is not a pass
    with pytest.raises(PipelineError, match="names .*, which is not an executable file"):
        release(content, key=DEV, provaset_bin=str(tmp_path / "typo"))
    assert tree(content) == before
    release(content, key=DEV)
    assert "SKIPPED" in capsys.readouterr().err


def test_a_scanner_in_the_current_directory_is_found(content, tmp_path, monkeypatch):
    """--provaset-bin ./provaset: without its "./" the name would be looked up in PATH."""
    monkeypatch.delenv("PROVASET_BIN")
    fake_provaset(tmp_path / "here")
    monkeypatch.chdir(tmp_path / "here")
    assert release(content, key=PROD, provaset_bin="./provaset", require_provaset=True)["entries"] == 2


def test_the_real_engine_passes_what_the_pipeline_built(content, real_provaset):
    assert release(content, key=PROD, provaset_bin=real_provaset, require_provaset=True)["entries"] == 2


def test_the_go_scanner_accepts_and_rejects_what_release_wrote(content, tmp_path, real_provaset):
    """Python signs and the scanner's own content pull verifies: the release, a rollback and a changed byte."""
    trust, state = tmp_path / "trust", tmp_path / "state"

    def pull(state_dir=state, trust_dir=trust):
        done = subprocess.run(
            [real_provaset, "content", "pull", "--source", str(content), "--trust", str(trust_dir), "--state", str(state_dir)],
            capture_output=True, text=True, check=False,
        )
        return done.returncode, done.stdout + done.stderr

    trust.mkdir()
    (trust / "k.json").write_bytes(pretty_json(PROD.public_document()))
    release(content, key=PROD)
    first = tree(content)
    code, output = pull()
    assert code == 0, output
    release(content, key=PROD)
    assert pull()[0] == 0

    other = tmp_path / "other-trust"
    other.mkdir()
    (other / "k.json").write_bytes(pretty_json(DEV.public_document()))
    assert pull(tmp_path / "state-2", other)[0] == 3  # signed by a key this scanner does not trust

    index = content / "index.json"
    good = index.read_bytes()
    index.write_bytes(good.replace(b'"content_version": 2', b'"content_version": 9'))
    assert pull()[0] == 3
    index.write_bytes(first["index.json"])  # version 1 again, with its own valid signature
    (content / "index.json.sig").write_bytes(first["index.json.sig"])
    assert pull()[0] == 3
    assert pull(tmp_path / "state-3")[0] == 0  # the same files are fine for a scanner that never saw version 2


# --- revocation -----------------------------------------------------------------------------------


def test_revoke_and_unrevoke(content):
    summary = release(content, key=PROD, revoke=[CVES[0], "CVE-2020-0000", CVES[0]])
    assert summary["revoked"] == ["CVE-2020-0000", "CVE-2024-6387"]
    assert [e["id"] for e in index_of(content)["entries"]] == ["CVE-2024-47176"]
    assert release(content, key=PROD)["revoked"] == ["CVE-2020-0000", "CVE-2024-6387"]  # the list carries over
    summary = release(content, key=PROD, unrevoke=[CVES[0]])
    assert summary["revoked"] == ["CVE-2020-0000"] and summary["content_version"] == 3
    assert [e["id"] for e in index_of(content)["entries"]] == ["CVE-2024-47176", "CVE-2024-6387"]


def test_unrevoke_refuses_what_is_not_revoked_and_contradictions(content):
    release(content, key=PROD, revoke=[CVES[0]])
    before = tree(content)
    with pytest.raises(PipelineError, match="CVE-2020-0000 is not on the revoked list"):
        release(content, key=PROD, unrevoke=[CVES[0], "CVE-2020-0000"])
    with pytest.raises(PipelineError, match="both --revoke and --unrevoke"):
        release(content, key=PROD, revoke=[CVES[0]], unrevoke=[CVES[0]])
    with pytest.raises(PipelineError, match="fails its schema"):
        release(content, key=PROD, revoke=["not an id; rm -rf /"])
    assert tree(content) == before


def test_unrevoke_does_not_get_around_the_review_gate(content):
    release(content, key=PROD, revoke=[CVES[0]])
    edit(content, CVES[0], lambda d: d["provenance"].update(reviewed_by=[]))
    with pytest.raises(PipelineError, match="reviewed_by is empty"):
        release(content, key=PROD, unrevoke=[CVES[0]])


# --- the previous index --------------------------------------------------------------------------


def test_the_previous_index_is_believed_only_with_its_signature(content):
    """Whoever can edit content/index.json must not decide the next version or drop a revocation."""
    release(content, key=PROD, revoke=[CVES[0]])
    good = tree(content)
    index = json.loads(good["index.json"])
    for change in ({"revoked": []}, {"content_version": 10**12}, {"content_version": 0}):
        (content / "index.json").write_bytes(pretty_json({**index, **change}))
        before = tree(content)
        with pytest.raises(PipelineError, match="bad signature"):
            release(content, key=PROD)
        assert tree(content) == before
    (content / "index.json").write_bytes(good["index.json"])
    (content / "index.json.sig").unlink()
    with pytest.raises(PipelineError, match="cannot be used as the previous index"):
        release(content, key=PROD)
    (content / "index.json.sig").write_bytes(good["index.json.sig"])
    summary = release(content, key=PROD)
    assert summary["content_version"] == 2 and summary["revoked"] == [CVES[0]]


def test_after_a_key_was_removed_the_old_index_needs_a_word(content, capsys):
    release(content, key=PROD, revoke=[CVES[0]])
    (content / "keys" / "release-2026.json").unlink()
    new = SigningKey("release-2027", Ed25519PrivateKey.generate())
    with pytest.raises(PipelineError, match="unknown key.*--accept-unverified-previous"):
        release(content, key=new)
    capsys.readouterr()
    summary = release(content, key=new, accept_unverified_previous=True)
    assert summary["content_version"] == 2 and summary["revoked"] == [CVES[0]]
    warning = capsys.readouterr().err
    assert "does not verify" in warning and "version 1" in warning and CVES[0] in warning


def test_an_implausible_version_is_not_continued(content):
    release(content, key=PROD)
    document = pretty_json({**index_of(content), "content_version": 10**9})
    (content / "index.json").write_bytes(document)
    (content / "index.json.sig").write_bytes(pretty_json(signature_document(PROD, document)))
    with pytest.raises(PipelineError, match="not plausible"):
        release(content, key=PROD, accept_unverified_previous=True)


def test_a_pending_release_counts(content, tmp_path):
    """The branch of an earlier run holds version 2. Main still holds version 1. The next index is version 3."""
    release(content, key=PROD, revoke=["CVE-2020-0001"])
    main = tree(content)
    release(content, key=PROD, revoke=[CVES[0]])
    pending = tmp_path / "pending"
    pending.mkdir()
    for name in ("index.json", "index.json.sig"):
        (pending / name).write_bytes((content / name).read_bytes())
        (content / name).write_bytes(main[name])

    summary = release(content, key=PROD, pending=pending)
    assert summary["content_version"] == 3 and set(summary["revoked"]) == {"CVE-2020-0001", CVES[0]}
    # Merged in the meantime: the pending index is not newer than main any more and adds nothing.
    assert release(content, key=PROD, pending=pending, unrevoke=[CVES[0]])["content_version"] == 4
    assert release(content, key=PROD, pending=pending)["revoked"] == ["CVE-2020-0001"]

    (pending / "index.json").write_bytes((pending / "index.json").read_bytes().replace(b'"content_version": 2', b'"content_version": 8'))
    with pytest.raises(PipelineError, match="bad signature"):
        release(content, key=PROD, pending=pending)


# --- signing apart from everything else --------------------------------------------------------------


def _python(*args, env=None):
    done = subprocess.run([sys.executable, *map(str, args)], cwd=REPO_ROOT / "pipeline", env={**os.environ, **(env or {})},
                          capture_output=True, text=True, check=False)
    return done.returncode, done.stdout, done.stderr


def test_an_index_is_built_in_one_place_and_signed_in_another(content, tmp_path):
    release(content, key=PROD)
    before = tree(content)
    unsigned = tmp_path / "unsigned.json"
    summary = release(content, key=None, index_out=unsigned, revoke=[CVES[0]])
    assert tree(content) == before and summary["key_id"] is None and summary["content_version"] == 2

    env = {"PROVAFORGE_SIGNING_KEY": json.dumps(PROD.private_document())}
    code, _, err = _python("-m", "provaforge.signing", "--index", unsigned, "--content", content, env=env)
    assert code == 2 and f"{CVES[0]} is newly revoked, and --revoke does not name it" in err and tree(content) == before
    code, out, err = _python("-m", "provaforge.signing", "--index", unsigned, "--content", content, "--revoke", f" {CVES[0]} ", env=env)
    assert code == 0, err
    assert json.loads(out) == {"content_version": 2, "entries": 1, "revoked": [CVES[0]], "withdrawn": [], "bundles": 0, "batches_approved_by": [], "key_id": "release-2026"}
    after = tree(content)
    assert after["index.json"] == unsigned.read_bytes()
    assert check_index(after["index.json"], after["index.json.sig"], [PROD.public_document()]) == "ok"


def test_the_signing_step_refuses_a_key_that_is_not_committed(content, tmp_path):
    release(content, key=PROD)
    before = tree(content)
    unsigned = tmp_path / "unsigned.json"
    release(content, key=None, index_out=unsigned)
    same_id = SigningKey("release-2026", Ed25519PrivateKey.generate())
    for key in (SigningKey("release-2027", Ed25519PrivateKey.generate()), same_id):
        secret = key.private_document()
        code, out, err = _python("-m", "provaforge.signing", "--index", unsigned, "--content", content, env={"PROVAFORGE_SIGNING_KEY": json.dumps(secret)})
        assert code == 2 and "is not committed" in err and secret["private_key"] not in out + err
    code, _, err = _python("-m", "provaforge.signing", "--index", unsigned, "--content", content)
    assert code == 2 and "no signing key" in err
    (tmp_path / "other.json").write_text("{}")
    code, _, err = _python("-m", "provaforge.signing", "--index", tmp_path / "other.json", "--content", content,
                           env={"PROVAFORGE_SIGNING_KEY": json.dumps(PROD.private_document())})
    assert code == 2 and "the index has no entries" in err
    assert tree(content) == before


@pytest.mark.parametrize("change, message", [
    (lambda i: i["entries"].pop(), "is neither listed nor revoked"),
    (lambda i: i["entries"][0].update(sha256="0" * 64), "is not the file"),
    (lambda i: i["entries"][0].update(tier="T1"), "is not the tier of the file"),
    (lambda i: i["entries"][0].update(path="../../etc/passwd"), "entry 0, path does not have the form"),
    (lambda i: i["entries"][0].update(path="detections/CVE-2099-0001.json"), "unusable id or path"),
    (lambda i: i["entries"].append(i["entries"][0]), "unusable id or path"),
    (lambda i: i.update(content_version=1), "is not above 1"),
    (lambda i: i.update(revoked=[]), "is revoked today and not in the new index"),
    (lambda i: i["revoked"].append(i["entries"][0]["id"]), "is listed and revoked"),
    (lambda i: i.pop("entries"), "the index has no entries"),
    (lambda i: (i["entries"].clear(), i["revoked"].extend(CVES)), "is newly revoked, and --revoke does not name it"),
    (lambda i: i.update(revoked_rows=[{"id": "CVE-2024-6387", "distro": "debian", "release": "12", "package": "openssh"}]), "revoked_rows must not be there"),
    (lambda i: i.update(schema_version="1.1", min_engine="0.2.0", revoked_rows=[{"id": "CVE-2024-6387", "distro": "debian", "release": "12", "package": "openssh"}]), "openssh is newly revoked"),
    (lambda i: i.update(expires_at="2099-01-05T00:00:00Z"), "is more than 14 days away"),
    (lambda i: i.update(generated_at="2099-01-05T00:00:00Z"), "is in the future"),
    (lambda i: i.update(expires_at="2026-12-31T00:00:00"), "expires_at does not have the form"),
    # Scanners never take a lower number again. One jump ends all updates.
    (lambda i: i.update(content_version=3), "content_version 3 is not 2, the next one"),
    (lambda i: i.update(content_version=2**53 - 1), "is not 2, the next one"),
    (lambda i: i.update(content_version=2.0), "content_version is no integer"),
    (lambda i: i.update(content_version=True), "content_version is no integer"),
    # A scanner that is older than this takes nothing at all.
    (lambda i: i.update(min_engine="99.0.0"), "min_engine 99.0.0 is none of 0.1.0"),
    (lambda i: i.update(schema_version="1.1"), "min_engine 0.1.0 is too low. The index has parts that need 0.2.0"),
    # Two states of the main branch called themselves 0.5.0 and do not read this version.
    (lambda i: i.update(schema_version="1.6", min_engine="0.5.0"), "min_engine 0.5.0 is too low. The index has parts that need 0.6.0"),
    (lambda i: i.update(schema_version="9.9"), "schema_version has a value that is not allowed"),
    (lambda i: i.update(note="x"), "the index has the unknown field 'note'"),
    (lambda i: i["entries"][0].update(note="x"), "entry 0 has the unknown field 'note'"),
    (lambda i: i.update(revoked=["CVE-2020-0000", "CVE-2020-0000"]), "revoked has an entry twice"),
    (lambda i: i.update(generated_at="2020-01-01T00:00:00Z"), "generated_at 2020-01-01T00:00:00Z is before .*, when an index before this one was made"),
])
def test_the_signer_does_not_take_the_index_at_its_word(content, tmp_path, change, message):
    """The index comes from a job that runs foreign code. What it could change without being noticed must not be signed."""
    release(content, key=PROD, revoke=["CVE-2020-0000"])
    unsigned = tmp_path / "unsigned.json"
    release(content, key=None, index_out=unsigned)
    before = tree(content)
    index = json.loads(unsigned.read_bytes())
    change(index)
    unsigned.write_bytes(pretty_json(index))
    with pytest.raises(SigningError, match=message):
        sign_index(unsigned, content, PROD)
    assert tree(content) == before


def test_the_command_that_signs_takes_no_longer_time_than_a_release_gets(content, tmp_path):
    """The index job could ask for 89 days, in which a scanner would not notice that it gets nothing new."""
    release(content, key=PROD)
    unsigned = tmp_path / "unsigned.json"
    release(content, key=None, index_out=unsigned, expires_days=30)
    env = {"PROVAFORGE_SIGNING_KEY": json.dumps(PROD.private_document())}
    code, _, err = _python("-m", "provaforge.signing", "--index", unsigned, "--content", content, env=env)
    assert code == 2 and "is more than 14 days away" in err
    code, _, err = _python("-m", "provaforge.signing", "--index", unsigned, "--content", content, "--valid-days", "30", env=env)
    assert code == 0, err


def test_the_form_of_an_index_is_the_one_of_the_schema(content):
    """The process with the key has no package for schemas. What it does instead has to come to the same result."""
    from provaforge import schemas, signing

    release(content, key=PROD)
    schema = signing._schema(signing.INDEX_SCHEMA)
    good = index_of(content)
    rows = {"path": "rows/debian-12.jsonl.gz", "kind": "rows", "sha256": "0" * 64, "size": 5, "raw_size": 5, "records": 1, "distro": "debian", "release": "12", "complete": True,
            "feed": "x", "feed_time": "2026-12-24T00:00:00Z", "url": "https://example.org/{id}", "licence": "x", "batch": {"approved_by": "Jane Example", "report_sha256": "0" * 64}}
    good = {**good, "schema_version": "1.2", "bundles": [rows], "withdrawn": [{"id": "CVE-2099-0001", "reason": "rejected"}], "revoked_rows": [{"id": "CVE-2099-0001", "distro": "debian", "release": "12", "package": "x"}],
            "platforms": [{"distro": "debian", "release": "12", "end_of_support": "2030-01-01", "url": "https://example.org"}]}
    assert signing.form_problems(good, schema, schema) == [] == schemas.schema_errors(schemas.INDEX_REF, good)

    def places(value, path=()):
        yield path
        for key, item in value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ():
            yield from places(item, (*path, key))

    def changed(path, change):
        copy = json.loads(json.dumps(good))
        *way, last = path
        target = copy
        for part in way:
            target = target[part]
        if change is None:
            del target[last]
        else:
            target[last] = change[0]
        return copy

    tried = refused = 0
    for path in places(good):
        for change in (None, [None], [True], [0], [-1], [2.5], [10**17], [""], ["x"], ["x\n"], ["../x"], ["a" * 3000], [[]], [{}], ["2026-12-24T00:00:00"], ["CVE-2099-0001"]) if path else ():
            try:
                index = changed(path, change)
            except (KeyError, IndexError):
                continue
            theirs, ours = schemas.schema_errors(schemas.INDEX_REF, index), signing.form_problems(index, schema, schema)
            tried, refused = tried + 1, refused + bool(ours)
            assert bool(theirs) == bool(ours) or change == ["x\n"] and ours, (path, change, theirs, ours)  # the package takes a line feed at the end
    assert tried > 500 and refused > 400
    # A rule in a form that it does not know is no reason to go on without it.
    with pytest.raises(SigningError, match="words that this program does not know: contains"):
        signing.form_problems(good, {"contains": {}}, schema)


def test_the_engines_that_the_signer_knows_are_the_ones_of_the_release():
    from provaforge import signing
    from provaforge.release import DEFAULT_MIN_ENGINE, MIN_ENGINE_11, MIN_ENGINE_12, MIN_ENGINE_14, MIN_ENGINE_16, MIN_ENGINE_BOTH, MIN_ENGINE_BUILDS

    assert signing.ENGINES == (DEFAULT_MIN_ENGINE, MIN_ENGINE_11, MIN_ENGINE_12, MIN_ENGINE_BOTH, MIN_ENGINE_14, MIN_ENGINE_16, MIN_ENGINE_BUILDS)


def test_the_signer_keeps_the_review_gate_and_the_revoked_list(content, tmp_path):
    unsigned = tmp_path / "unsigned.json"
    release(content, key=PROD, revoke=["CVE-2020-0000"])
    release(content, key=None, index_out=unsigned, unrevoke=["CVE-2020-0000"])
    with pytest.raises(SigningError, match="--unrevoke does not name it"):
        sign_index(unsigned, content, PROD)
    assert sign_index(unsigned, content, PROD, unrevoke=["CVE-2020-0000"])["revoked"] == []

    document = read_json(content / "detections" / f"{CVES[0]}.json")
    document["provenance"]["reviewed_by"] = []
    path = put(content, document)
    release_index = {**index_of(content), "content_version": 9}
    for entry in release_index["entries"]:
        if entry["id"] == CVES[0]:
            entry.update(sha256=sha256_hex(path.read_bytes()), size=path.stat().st_size)
    unsigned.write_bytes(pretty_json(release_index))
    with pytest.raises(SigningError, match="names no reviewer"):
        sign_index(unsigned, content, PROD)


def test_the_signer_refuses_names_that_stand_twice(content, tmp_path):
    """The scanner may take the first value and Python the last one, and only one of them was checked."""
    release(content, key=PROD)
    unsigned = tmp_path / "unsigned.json"
    release(content, key=None, index_out=unsigned)
    good, before = unsigned.read_bytes(), tree(content)
    for old, new in ((b'"entries": [', b'"entries": [], "entries": ['), (b'"tier": ', b'"tier": "T4", "tier": ')):
        unsigned.write_bytes(good.replace(old, new, 1))
        with pytest.raises(SigningError, match="a name stands twice"):
            sign_index(unsigned, content, PROD)
    assert tree(content) == before


def test_the_signer_takes_what_a_pending_release_revokes(content, tmp_path):
    """The person named the id when that release was made. Whoever can write to the branch cannot add one without the key."""
    release(content, key=PROD)
    main = tree(content)
    release(content, key=PROD, revoke=[CVES[0]])
    pending, unsigned = tmp_path / "pending", tmp_path / "unsigned.json"
    pending.mkdir()
    for name in ("index.json", "index.json.sig"):
        (pending / name).write_bytes((content / name).read_bytes())
        (content / name).write_bytes(main[name])
    release(content, key=None, index_out=unsigned, pending=pending)
    with pytest.raises(SigningError, match="is newly revoked"):
        sign_index(unsigned, content, PROD)
    signature = (pending / "index.json.sig").read_bytes()
    (pending / "index.json.sig").write_bytes(main["index.json.sig"])
    with pytest.raises(SigningError, match="is newly revoked"):
        sign_index(unsigned, content, PROD, pending=pending)
    (pending / "index.json.sig").write_bytes(signature)
    assert sign_index(unsigned, content, PROD, pending=pending)["revoked"] == [CVES[0]]


def test_an_old_index_as_the_pending_one_brings_nothing_back(content, tmp_path):
    """Version 2 revoked a detection by mistake, and version 3 took that back. The signature of version 2 is still good."""
    release(content, key=PROD)
    old, unsigned = tmp_path / "old", tmp_path / "unsigned.json"
    release(content, key=PROD, revoke=[CVES[0]])
    old.mkdir()
    for name in ("index.json", "index.json.sig"):
        shutil.copyfile(content / name, old / name)
    release(content, key=PROD, unrevoke=[CVES[0]])
    release(content, key=None, index_out=unsigned)
    index = json.loads(unsigned.read_bytes())
    index.update(revoked=[CVES[0]], entries=[e for e in index["entries"] if e["id"] != CVES[0]])
    unsigned.write_bytes(pretty_json(index))
    with pytest.raises(SigningError, match=f"{CVES[0]} is newly revoked, and --revoke does not name it"):
        sign_index(unsigned, content, PROD, pending=old)
    # It adds nothing to a release that is built here either.
    assert release(content, key=PROD, pending=old)["revoked"] == []


def test_the_version_follows_the_pending_release(content, tmp_path):
    """Two signed indexes with one number: scanners refuse the second one. So the signer counts from the one that waits, too."""
    release(content, key=PROD)
    main = tree(content)
    release(content, key=PROD)
    pending, unsigned = tmp_path / "pending", tmp_path / "unsigned.json"
    pending.mkdir()
    for name in ("index.json", "index.json.sig"):
        shutil.copyfile(content / name, pending / name)
        (content / name).write_bytes(main[name])
    release(content, key=None, index_out=unsigned)
    with pytest.raises(SigningError, match="content_version 2 is not above 2"):
        sign_index(unsigned, content, PROD, pending=pending)
    release(content, key=None, index_out=unsigned, pending=pending)
    with pytest.raises(SigningError, match="content_version 3 is not 2, the next one"):
        sign_index(unsigned, content, PROD)
    assert sign_index(unsigned, content, PROD, pending=pending)["content_version"] == 3


def test_the_signer_checks_the_current_index_too(content, tmp_path):
    release(content, key=PROD)
    unsigned = tmp_path / "unsigned.json"
    release(content, key=None, index_out=unsigned)
    (content / "index.json").write_bytes((content / "index.json").read_bytes() + b"\n")
    with pytest.raises(SigningError, match="does not verify against a key"):
        sign_index(unsigned, content, PROD)
    assert sign_index(unsigned, content, PROD, accept_unverified_previous=True)["content_version"] == 2


def take_back(content, *entries):
    """Write withdrawn.yaml. Each entry is (id, takes_back, reason, row or "")."""
    shutil.copyfile(REPO_ROOT / "content" / "taxonomy.yaml", content / "taxonomy.yaml")
    lines = ["# a comment", "format: provaset-withdrawn/1", "entries:" if entries else "entries: []"]
    for name, what, reason, row in entries:
        lines += [f"  - id: {name}", f"    takes_back: {what}", *([f"    row: {row}"] if row else []), "    date: 2026-12-25", f"    reason: {reason}", "    note: The vendor's sentence for the customer."]
    (content / "withdrawn.yaml").write_text("\n".join(lines) + "\n")


def test_taking_a_check_back_and_taking_an_id_back(content, tmp_path):
    release(content, key=PROD, now=NOW)
    take_back(content, (CVES[0], "detection", "wrong", ""))
    assert release(content, key=PROD, now=NOW)["withdrawn"] == []
    index = index_of(content)
    # Our own check is gone. The rows of the feeds are not, and the list says why.
    assert (index["schema_version"], index["revoked"], [e["id"] for e in index["entries"]]) == ("1.0", [CVES[0]], [CVES[1]]) and "withdrawn" not in index

    take_back(content, ("CVE-2099-0001", "id", "rejected", ""), ("CVE-2099-0002", "row", "source-changed", "debian/12/openssh"), (CVES[0], "id", "rejected", ""))
    with pytest.raises(PipelineError, match="stands behind"):  # the order of the list
        release(content, key=PROD, now=NOW)
    entries = sorted([("CVE-2099-0001", "id", "rejected", ""), ("CVE-2099-0002", "row", "source-changed", "debian/12/openssh"), (CVES[0], "id", "wrong", "")])
    take_back(content, *entries)
    assert release(content, key=PROD, now=NOW)["withdrawn"] == [CVES[0], "CVE-2099-0001"]
    index = index_of(content)
    assert (index["schema_version"], index["min_engine"]) == ("1.2", "0.3.0")
    assert index["withdrawn"] == [{"id": CVES[0], "reason": "wrong"}, {"id": "CVE-2099-0001", "reason": "rejected"}]
    assert index["revoked"] == [CVES[0], "CVE-2099-0001"] and index["revoked_rows"] == [{"id": "CVE-2099-0002", "distro": "debian", "release": "12", "package": "openssh"}]

    # An option cannot bring back what the reviewed list takes back, and an entry that disappears is noticed.
    with pytest.raises(PipelineError, match=f"still takes {CVES[0]} back"):
        release(content, key=PROD, now=NOW, unrevoke=[CVES[0]])
    take_back(content, *entries[1:])
    with pytest.raises(PipelineError, match=f"{CVES[0]} is withdrawn in the index in use"):
        release(content, key=PROD, now=NOW)
    release(content, key=PROD, now=NOW, unrevoke=[CVES[0]])
    assert [e["id"] for e in index_of(content)["entries"]] == sorted(CVES[:2]) and index_of(content)["revoked"] == ["CVE-2099-0001"]

    # --revoke takes the check back and never the id.
    summary = release(content, key=PROD, now=NOW, revoke=[CVES[1]])
    assert summary["withdrawn"] == ["CVE-2099-0001"] and CVES[1] in summary["revoked"]


def test_an_id_that_a_pending_release_withdraws_is_not_forgotten(content, tmp_path):
    release(content, key=PROD, now=NOW)
    pending = tmp_path / "pending"
    shutil.copytree(content, pending)
    take_back(pending, ("CVE-2099-0001", "id", "rejected", ""))
    release(pending, key=PROD, now=NOW)
    with pytest.raises(PipelineError, match="CVE-2099-0001 is withdrawn in the index in use"):
        release(content, key=PROD, now=NOW, pending=pending)
    take_back(content, ("CVE-2099-0001", "id", "rejected", ""))
    assert release(content, key=PROD, now=NOW, pending=pending)["withdrawn"] == ["CVE-2099-0001"]


def test_the_signer_reads_the_list_of_what_was_taken_back(content, tmp_path):
    release(content, key=PROD)
    take_back(content, ("CVE-2099-0001", "id", "rejected", ""), ("CVE-2099-0002", "row", "source-changed", "debian/12/openssh"), ("CVE-2099-0003", "detection", "wrong", ""))
    unsigned = tmp_path / "unsigned.json"
    release(content, key=None, index_out=unsigned)
    good = read_json(unsigned)

    def signed(change):
        document = json.loads(json.dumps(good))
        change(document)
        unsigned.write_bytes(pretty_json(document))
        return sign_index(unsigned, content, PROD)

    for change, message in (
        (lambda d: d["withdrawn"].append({"id": "CVE-2099-0009", "reason": "rejected"}), "CVE-2099-0009 is withdrawn in the index, and withdrawn.yaml has no entry"),
        (lambda d: d["withdrawn"].append({"id": "CVE-2099-0003", "reason": "wrong"}), "CVE-2099-0003 is withdrawn in the index"),  # only the check is taken back
        (lambda d: d["withdrawn"][0].update(reason="wrong"), "for 'wrong' in the index and for 'rejected' in withdrawn.yaml"),
        (lambda d: d.pop("withdrawn"), "withdrawn.yaml withdraws CVE-2099-0001, and the index does not"),
        (lambda d: d["revoked"].remove("CVE-2099-0003"), "withdrawn.yaml takes CVE-2099-0003 back, and the index does not revoke it"),
        (lambda d: d.pop("revoked_rows"), "takes the row CVE-2099-0002/debian/12/openssh back, and the index does not"),
        (lambda d: d["revoked"].append("CVE-2099-0002"), "CVE-2099-0002 is newly revoked"),  # one row of it is taken back and no more
        (lambda d: d["revoked"].append("CVE-2099-0008"), "CVE-2099-0008 is newly revoked, and --revoke does not name it"),
        (lambda d: d["revoked_rows"].append({"id": "CVE-2099-0002", "distro": "debian", "release": "13", "package": "openssh"}), "debian/13/openssh is newly revoked"),
    ):
        with pytest.raises(SigningError, match=message):
            signed(change)
    # What the reviewed list names needs no option.
    assert signed(lambda d: None)["withdrawn"] == ["CVE-2099-0001"]


@pytest.mark.parametrize("text, message", [
    ("format: provaset-withdrawn/1\nentries: []\n  - id: CVE-2099-0001\n", "line 3"),
    ("format: provaset-withdrawn/2\nentries: []\n", "line 1"),
    ("entries: []\n", "no format line"),
    ("format: provaset-withdrawn/1\n", "no format line or no entries"),
    ("format: provaset-withdrawn/1\nentries:\n  - {id: CVE-2099-0001, takes_back: id}\n", "line 3"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: CVE-2099-0001 # really\n", "line 3"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: 'CVE-2099-0001'\n", "line 3"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: CVE-2099-0001 \n", "line 3"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: CVE-2099-0001\n    note: one: two\n", "line 4"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: CVE-2099-0001\n    note: >\n      two lines\n", "line 4"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: &a CVE-2099-0001\n", "line 3"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: CVE-2099-0001\n    takes_back: id\n    takes_back: detection\n", "line 5"),
    ("format: provaset-withdrawn/1\nentries:\n    takes_back: id\n", "line 3"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: CVE-2099-0001\n    takes_back: id\n    reason: wrong\n", "is not complete"),
    ("format: provaset-withdrawn/1\nentries:\n  - id: CVE-2099-0001\n    takes_back: row\n    reason: wrong\n    note: x\n", "is not complete"),
    ("format: provaset-withdrawn/1\nentries:\nentries: []\n", "line 3"),
])
def test_the_signer_skips_nothing_in_the_list(text, message):
    """It has no YAML library. What it does not understand in full stops the signature."""
    with pytest.raises(SigningError, match=message):
        read_withdrawn(text)


def test_the_release_step_refuses_a_list_that_the_signer_reads_differently(content, monkeypatch):
    take_back(content, ("CVE-2099-0001", "id", "rejected", ""))
    path = content / "withdrawn.yaml"
    path.write_text(path.read_text().replace("note: The vendor's sentence for the customer.", 'note: "Quoted: with a colon."'))
    with pytest.raises(PipelineError, match="line 8: not in the plain form"):
        release(content, key=PROD)
    take_back(content, ("CVE-2099-0001", "id", "rejected", ""))
    with monkeypatch.context() as patch:
        patch.setattr("provaforge.signing.load_withdrawn", lambda _: [])
        with pytest.raises(PipelineError, match="the signing step reads other entries than a YAML reader"):
            release(content, key=PROD)
    shipped = REPO_ROOT / "content" / "withdrawn.yaml"
    assert read_withdrawn(shipped.read_text()) == taxonomy.load_withdrawn(REPO_ROOT / "content", taxonomy.load_taxonomy(REPO_ROOT / "content"))


def test_new_words_in_a_detection_need_the_new_engine(content):
    release(content, key=PROD)
    assert index_of(content)["min_engine"] == "0.1.0"
    for change in (
        lambda d: d.update(taxonomy={"type": "configuration", "products": ["cups"]}),
        lambda d: next(iter(d["tests"][0]["facts"]["pkg"].values())).update(vendor="Example"),
        lambda d: d.update(exposure={"expr": "false", "description": "x", "met": "It is on.", "origin": "quoted", "evidence": [{"quote": "x", "url": "https://example.com/"}]}),
        lambda d: d.update(mitigations=[{"id": "m1", "expr": "false", "description": "x", "setting": "a b", "origin": "quoted", "evidence": [{"quote": "x", "url": "https://example.com/"}]}]),
        lambda d: d["requires"].append({"fact": "jsonconf", "path": "/etc/new.json", "format": "new", "keys": ["a"]}),
    ):
        path = content / "detections" / f"{CVES[0]}.json"
        before = path.read_bytes()
        edit(content, CVES[0], change)
        try:
            release(content, key=PROD)
            assert index_of(content)["min_engine"] == "0.3.0"
            release(content, key=PROD, min_engine="0.4.0")
            assert index_of(content)["min_engine"] == "0.4.0"
        except PipelineError as exc:
            assert "new" in str(exc)  # a format that the schema does not know either
        path.write_bytes(before)


def test_the_signing_step_loads_nothing_but_cryptography():
    """The process that holds the release key must not run httpx, jsonschema or an SDK.

    Counted is what the import adds. Python itself loads whatever the .pth
    files of an environment name before the first line runs: the finder of an
    editable install, and _distutils_hack where setuptools is installed, as in
    a virtual environment of Python 3.11. The release workflow has neither,
    because it installs the cryptography package and what that needs.
    """
    code = (
        "import sys; before = set(sys.modules); import provaforge.signing; "
        "print(sorted({m.partition('.')[0] for m in set(sys.modules) - before if 'site-packages' in (getattr(sys.modules[m], '__file__', None) or '')}))"
    )
    status, out, err = _python("-c", code)
    assert status == 0, err
    loaded = set(json.loads(out.replace("'", '"')))
    assert "cryptography" in loaded and loaded <= {"cryptography", "cffi", "_cffi_backend"}


def test_the_signing_step_needs_only_what_its_requirements_name(tmp_path):
    """The same question asked the other way: signing works when nothing else can be imported."""
    code = (
        "import sys, importlib.abc\n"
        "class Refuse(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name.partition('.')[0] in ('httpx', 'jsonschema', 'referencing', 'yaml', 'pydantic', 'anthropic', 'zstandard'):\n"
        "            raise ImportError('not in requirements-signing.lock: ' + name)\n"
        "sys.meta_path.insert(0, Refuse())\n"
        "import provaforge.signing\n"
    )
    status, _, err = _python("-c", code)
    assert status == 0, err


def test_an_unsigned_index_keeps_the_review_gate(content, tmp_path):
    edit(content, CVES[0], lambda d: d["provenance"].update(reviewed_by=[]))
    unsigned = tmp_path / "unsigned.json"
    with pytest.raises(PipelineError, match="development keys only"):
        release(content, key=None, index_out=unsigned, allow_unreviewed=True)
    with pytest.raises(PipelineError, match="reviewed_by is empty"):
        release(content, key=None, index_out=unsigned)
    with pytest.raises(PipelineError, match="needs a signing key, or --index-out"):
        release(content, key=None)
    assert not unsigned.exists()


def test_programs_that_release_starts_do_not_see_a_key(content, tmp_path, monkeypatch):
    log = tmp_path / "env.log"
    spy = tmp_path / "spy"
    spy.write_text(f'#!/bin/sh\nenv >> "{log}"\n')
    spy.chmod(0o755)
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", json.dumps(PROD.private_document()))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-credential")
    assert cli.main(["release", "--content", str(content), "--provaset-bin", str(spy)]) == 0
    text = log.read_text()
    assert "PATH=" in text and "PROVAFORGE_SIGNING_KEY" not in text and "a-credential" not in text
    assert "PROVAFORGE_SIGNING_KEY" not in os.environ


# --- keys ---------------------------------------------------------------------------------------------


def test_keygen_writes_a_usable_pair(tmp_path, content):
    out = tmp_path / "keys"
    made = keygen(out, "dev-7")
    private, public = out / "dev-7.private.json", out / "dev-7.public.json"
    assert made == {"key_id": "dev-7", "private": str(private), "public": str(public)}
    assert stat.S_IMODE(private.stat().st_mode) == 0o600 and stat.S_IMODE(out.stat().st_mode) == 0o700
    assert set(read_json(private)) == {"key_id", "algorithm", "private_key"}
    assert set(read_json(public)) == {"key_id", "algorithm", "public_key"}
    key = load_signing_key(private)
    assert key.public_document() == read_json(public)
    release(content, key=key)
    assert read_json(content / "keys" / "dev-7.json") == read_json(public)


def test_keygen_refuses_to_overwrite_and_bad_ids(tmp_path):
    keygen(tmp_path, "dev-1")
    first = (tmp_path / "dev-1.private.json").read_bytes()
    with pytest.raises(PipelineError, match="use --force"):
        keygen(tmp_path, "dev-1")
    assert (tmp_path / "dev-1.private.json").read_bytes() == first
    keygen(tmp_path, "dev-1", force=True)
    assert (tmp_path / "dev-1.private.json").read_bytes() != first
    for bad in ("../x", "", "a b", "-x", "a" * 65):
        with pytest.raises(PipelineError, match="must match"):
            keygen(tmp_path, bad)


def test_keygen_leaves_the_mode_of_an_existing_directory_alone(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    keygen(shared)
    assert stat.S_IMODE(shared.stat().st_mode) == 0o755
    assert stat.S_IMODE((shared / "dev-1.private.json").stat().st_mode) == 0o600


def test_signing_key_from_file_or_environment(tmp_path, monkeypatch):
    with pytest.raises(PipelineError, match="no signing key"):
        load_signing_key()
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", json.dumps(DEV.private_document()))
    assert load_signing_key().public_document() == DEV.public_document()
    path = tmp_path / "k.json"
    path.write_text(json.dumps(PROD.private_document()))
    assert load_signing_key(path).key_id == "release-2026"  # the file wins over the variable
    with pytest.raises(PipelineError, match="cannot read the key file"):
        load_signing_key(tmp_path / "absent.json")


@pytest.mark.parametrize(
    "text",
    [
        "c2VjcmV0LXNlZWQ=",
        '{"key_id": "k", "algorithm": "ed25519", "private_key": "c2VjcmV0LXNlZWQ="}',
        '{"key_id": "k", "algorithm": "rsa", "private_key": "' + "A" * 43 + '="}',
        '{"key_id": "k", "algorithm": "ed25519", "public_key": "' + "A" * 43 + '="}',
    ],
)
def test_a_bad_key_is_refused_without_echoing_it(text):
    with pytest.raises(SigningError) as caught:
        parse_signing_key(text, "PROVAFORGE_SIGNING_KEY")
    assert "c2VjcmV0" not in str(caught.value) and "AAAA" not in str(caught.value)


# --- the command line -------------------------------------------------------------------------------------


def test_release_and_keygen_from_the_command_line(content, tmp_path, monkeypatch, capsys):
    keys = tmp_path / "keys"
    assert cli.main(["keygen", "--out", str(keys)]) == 0
    dev = ["--key-file", str(keys / "dev-1.private.json")]
    base = ["release", "--content", str(content)]
    edit(content, CVES[0], lambda d: d["provenance"].update(reviewed_by=[]))

    assert cli.main(base) == 2  # no key
    assert cli.main(base + dev) == 2  # unreviewed
    assert "CVE-2024-6387.json: provenance.reviewed_by is empty" in capsys.readouterr().err
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", json.dumps(PROD.private_document()))
    assert cli.main(base + ["--allow-unreviewed"]) == 2
    assert "development keys only" in capsys.readouterr().err
    assert not (content / "index.json").exists()

    assert cli.main(base + dev + ["--allow-unreviewed", "--revoke", CVES[1], "--expires-days", "3"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["unreviewed"] == [CVES[0]] and out["revoked"] == [CVES[1]]
    assert cli.main(base + dev + ["--allow-unreviewed", "--unrevoke", CVES[1]]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["revoked"] == [] and out["entries"] == 2 and out["content_version"] == 2
