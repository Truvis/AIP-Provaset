"""The release stage and keygen: index content, versions, expiry, the review gate, revocation and signatures."""

from __future__ import annotations

import base64
import json
import stat
import subprocess
from datetime import timedelta

import pytest
from conftest import CVES, NOW, REPO_ROOT, fake_vscan, run_stages
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from vforge import cli, config
from vforge.release import SigningKey, check_index, keygen, load_signing_key, parse_signing_key, release
from vforge.util import PipelineError, pretty_json, read_json, rfc3339, sha256_hex

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
PROD = SigningKey("release-2026", Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))


@pytest.fixture(scope="module")
def assembled(tmp_path_factory):
    """Two detections built by the pipeline itself, as parsed documents without a reviewer."""
    from conftest import FIXTURES

    from vforge.scope import load_scope

    work = tmp_path_factory.mktemp("assembled")
    patch = pytest.MonkeyPatch()
    patch.setenv("VFORGE_SCHEMA_DIR", str(REPO_ROOT / "schema"))
    patch.delenv("VSCAN_BIN", raising=False)
    try:
        documents = {}
        for cve_id in CVES[:2]:
            run_stages(work, load_scope(FIXTURES / "scope.yaml"), cve_id, upto="assemble")
            documents[cve_id] = read_json(work / cve_id / "detection" / f"{cve_id}.json")
        return documents
    finally:
        patch.undo()


@pytest.fixture
def content(tmp_path, assembled):
    """A content directory with two reviewed detections."""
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
    with pytest.raises(PipelineError, match="refusing to guess the next content_version"):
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


def test_the_scanner_lints_every_detection_before_signing(content, tmp_path, capsys):
    good = fake_vscan(tmp_path / "good")
    release(content, key=PROD, vscan_bin=str(good), require_vscan=True)
    calls = (tmp_path / "good" / "calls.log").read_text().splitlines()
    assert calls == [f"{verb} {content / 'detections' / (i + '.json')}" for i in ("CVE-2024-47176", "CVE-2024-6387") for verb in ("lint", "test")]
    assert capsys.readouterr().err == ""
    before = tree(content)
    with pytest.raises(PipelineError, match="CVE-2024-47176: vscan lint or test failed"):
        release(content, key=PROD, vscan_bin=str(fake_vscan(tmp_path / "bad", lint_exit=1)))
    with pytest.raises(PipelineError, match="--require-vscan"):
        release(content, key=PROD, require_vscan=True)
    assert tree(content) == before
    release(content, key=PROD)
    assert "SKIPPED" in capsys.readouterr().err


def test_the_real_engine_passes_what_the_pipeline_built(content, real_vscan):
    assert release(content, key=PROD, vscan_bin=real_vscan, require_vscan=True)["entries"] == 2


def test_the_go_scanner_accepts_and_rejects_what_release_wrote(content, tmp_path, real_vscan):
    """Python signs and the scanner's own content pull verifies: the release, a rollback and a changed byte."""
    trust, state = tmp_path / "trust", tmp_path / "state"

    def pull(state_dir=state, trust_dir=trust):
        done = subprocess.run(
            [real_vscan, "content", "pull", "--source", str(content), "--trust", str(trust_dir), "--state", str(state_dir)],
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
    monkeypatch.setenv("VFORGE_SIGNING_KEY", json.dumps(DEV.private_document()))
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
    with pytest.raises(PipelineError) as caught:
        parse_signing_key(text, "VFORGE_SIGNING_KEY")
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
    monkeypatch.setenv("VFORGE_SIGNING_KEY", json.dumps(PROD.private_document()))
    assert cli.main(base + ["--allow-unreviewed"]) == 2
    assert "development keys only" in capsys.readouterr().err
    assert not (content / "index.json").exists()

    assert cli.main(base + dev + ["--allow-unreviewed", "--revoke", CVES[1], "--expires-days", "3"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["unreviewed"] == [CVES[0]] and out["revoked"] == [CVES[1]]
    assert cli.main(base + dev + ["--allow-unreviewed", "--unrevoke", CVES[1]]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["revoked"] == [] and out["entries"] == 2 and out["content_version"] == 2
