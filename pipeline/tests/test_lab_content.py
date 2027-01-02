"""The content of the lab is made by hand-written code beside the release. The long run that uses it
starts by hand only, so that its index fits the schema is looked at here."""

import json
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import REPO_ROOT
from provaforge.signing import SigningKey


def test_the_content_of_the_lab_can_be_made(tmp_path):
    key = tmp_path / "dev-test.private.json"
    key.write_text(json.dumps(SigningKey("dev-test", Ed25519PrivateKey.generate()).private_document()))
    out = tmp_path / "content"
    made = subprocess.run([sys.executable, str(REPO_ROOT / "lab" / "make_content.py"), "--key-file", str(key), "--out", str(out)], capture_output=True, text=True, check=False)
    assert made.returncode == 0, made.stderr
    index = json.loads((out / "index.json").read_text())
    assert index["entries"] and index["bundles"] and index["platforms"]
