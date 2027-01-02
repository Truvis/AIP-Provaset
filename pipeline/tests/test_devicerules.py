"""The rules that say what a device is, as the file of a release."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest
from conftest import REPO_ROOT as REPO
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from provaforge import cli
from provaforge.devicerules import RULES_FILE, RULES_SIGNATURE, pack, products
from provaforge.signing import SigningKey
from provaforge.util import PipelineError, sha256_hex


def generate_key(key_id: str) -> SigningKey:
    return SigningKey(key_id, Ed25519PrivateKey.from_private_bytes(bytes(range(9, 41))))


@pytest.fixture
def release(tmp_path):
    (tmp_path / "release").mkdir()
    (tmp_path / "release/index.json").write_text('{"an":"index"}')
    return tmp_path / "release"


def test_the_rules_of_the_project(release):
    key = generate_key("dev-test")
    done = pack(REPO / "content", release, release, key=key, allow_unreviewed=True)
    document = json.loads((release / RULES_FILE).read_bytes())
    assert document["index_sha256"] == sha256_hex((release / "index.json").read_bytes()) and document["holds"] == "fingerprints"
    assert [p["id"] for p in document["products"]] == sorted(p.stem for p in (REPO / "content/fingerprints").glob("*.json"))
    assert done["products"] == len(document["products"]) == len(products(REPO / "content")) and json.loads((release / RULES_SIGNATURE).read_bytes())["key_id"] == "dev-test"


@pytest.mark.skipif(shutil.which("go") is None, reason="needs Go")
def test_a_console_takes_them(release):
    key = generate_key("dev-test")
    pack(REPO / "content", release, release, key=key, allow_unreviewed=True)
    (release / "keys").mkdir()
    (release / "keys/dev-test.json").write_text(json.dumps(key.public_document()))

    def read() -> subprocess.CompletedProcess[str]:
        return subprocess.run(["go", "run", "./internal/tools/fingerprints", "read", "-release", str(release), "-trust", str(release / "keys")], cwd=REPO, capture_output=True, text=True)

    said = read()
    assert said.returncode == 0 and said.stdout.startswith(f"{len(products(REPO / 'content'))} products with "), said.stderr
    # Those of another list, and a file that somebody changed.
    (release / "index.json").write_text('{"another":"index"}')
    assert read().returncode != 0
    (release / "index.json").write_text('{"an":"index"}')
    (release / RULES_FILE).write_bytes((release / RULES_FILE).read_bytes().replace(b"OpenSSH", b"OpenSSI"))
    assert read().returncode != 0


def test_what_is_refused(release, tmp_path):
    with pytest.raises(PipelineError, match="no person has read the rules of apache"):
        pack(REPO / "content", release, release, key=generate_key("dev-test"))
    with pytest.raises(PipelineError, match="are for a development key"):
        pack(REPO / "content", release, release, key=generate_key("release-1"), allow_unreviewed=True)
    content = tmp_path / "content"
    with pytest.raises(PipelineError, match="has no rules"):
        pack(content, release, release, key=generate_key("dev-test"), allow_unreviewed=True)
    (content / "fingerprints").mkdir(parents=True)
    (content / "fingerprints/thing.json").write_text('{"schema_version":"1.0","id":"other","rules":[{}]}')
    with pytest.raises(PipelineError, match="the id is not the name of the file"):
        products(content)
    assert not (release / RULES_FILE).exists()


def test_the_command(release, tmp_path, capsys):
    key = tmp_path / "key.json"
    key.write_text(json.dumps(generate_key("dev-test").private_document()))
    assert cli.main(["devices", "--content", str(REPO / "content"), "--index", str(release), "--out", str(release), "--key-file", str(key), "--allow-unreviewed"]) == 0
    assert json.loads(capsys.readouterr().out)["key_id"] == "dev-test" and (release / RULES_SIGNATURE).exists()
