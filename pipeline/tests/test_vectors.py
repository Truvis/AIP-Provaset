"""Index signatures against the vectors the Go scanner generates and checks (internal/content/testdata/vectors).

Both directions: Python accepts what Go signed and rejects every negative
case with the same result, and Python signing the same bytes with the same
key gives the same signature.
"""

from __future__ import annotations

import base64
import json

import pytest
from conftest import REPO_ROOT

from provaforge.release import SigningKey, check_index, verify_signature
from provaforge.signing import parse_signing_key
from provaforge.util import sha256_hex

VECTORS = REPO_ROOT / "internal" / "content" / "testdata" / "vectors"
MANIFEST = json.loads((VECTORS / "vectors.json").read_text(encoding="utf-8"))
TRUSTED = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((VECTORS / "keys").glob("*.json"))]


def raw(name: str) -> bytes:
    return (VECTORS / name).read_bytes()


def signing_key() -> SigningKey:
    """The published RFC 8032 test key, built the way the manifest describes."""
    key = MANIFEST["key"]
    document = {
        "key_id": key["key_id"], "algorithm": key["algorithm"],
        "private_key": base64.b64encode(bytes.fromhex(key["seed_hex"])).decode("ascii"),
    }
    return parse_signing_key(json.dumps(document), "vectors.json")


def test_python_verifies_the_index_that_go_signed():
    index = MANIFEST["index"]
    assert len(raw(index["file"])) == index["size"] and sha256_hex(raw(index["file"])) == index["sha256"]
    assert check_index(raw(index["file"]), raw(MANIFEST["signature"]["file"]), TRUSTED) == "ok"


@pytest.mark.parametrize("case", MANIFEST["negative"], ids=lambda c: c["name"])
def test_python_rejects_every_negative_vector_with_the_same_result(case):
    assert case["expect"] != "ok"
    assert check_index(raw(case["index"]), raw(case["signature"]), TRUSTED) == case["expect"]


def test_the_negative_cases_are_all_there():
    """The parametrised test above must not pass because the list became empty."""
    assert {c["name"] for c in MANIFEST["negative"]} >= {
        "tampered-index-byte", "index-with-extra-newline", "signature-by-untrusted-key", "signature-by-impostor-key",
        "malformed-signature-json", "empty-signature-file", "entry-path-traversal",
    }
    assert set(MANIFEST["expect_values"]) == {"ok", "missing_signature", "bad_signature", "unknown_key", "invalid_index"}


def test_python_signs_the_same_bytes_with_the_same_signature():
    key, expected = signing_key(), MANIFEST["signature"]
    signature = key.sign(raw(MANIFEST["index"]["file"]))
    assert signature.hex() == expected["signature_hex"]
    assert base64.b64encode(signature).decode("ascii") == expected["signature_base64"]
    assert json.loads(raw(expected["file"])) == {
        "key_id": key.key_id, "algorithm": "ed25519", "signature": base64.b64encode(signature).decode("ascii"),
    }
    known = MANIFEST["known_answer"]
    assert key.sign(bytes.fromhex(known["message_hex"])).hex() == known["signature_hex"]


def test_python_derives_the_same_public_key_file():
    key = signing_key()
    assert key.public_bytes().hex() == MANIFEST["key"]["public_hex"]
    assert key.public_document() == json.loads(raw(MANIFEST["key"]["public_key_file"]))
    assert verify_signature(raw("index.json"), json.loads(raw("index.json.sig")), key.public_document())


def test_the_entries_match_the_detection_files():
    entries = {e["id"]: e for e in json.loads(raw("index.json"))["entries"]}
    for item in MANIFEST["detections"]:
        data = raw(item["file"])
        assert entries[item["id"]]["sha256"] == item["sha256"] == sha256_hex(data)
        assert entries[item["id"]]["size"] == item["size"] == len(data)


@pytest.mark.parametrize(
    "change",
    [
        lambda i: i["entries"][0].update(tier="draft"),
        lambda i: i.update(content_version=0),
        lambda i: i.update(extra=1),
        lambda i: i.pop("expires_at"),
        lambda i: i["entries"].append(dict(i["entries"][0])),
        lambda i: i["entries"][0].update(path="detections/PROVASET-TEST-0002.json"),
    ],
    ids=["draft-tier", "version-zero", "unknown-key", "no-expiry", "id-twice", "path-of-another-id"],
)
def test_a_good_signature_does_not_make_a_bad_index_good(change):
    index = json.loads(raw("index.json"))
    change(index)
    data = json.dumps(index).encode()
    key = signing_key()
    signature = {"key_id": key.key_id, "algorithm": "ed25519", "signature": base64.b64encode(key.sign(data)).decode("ascii")}
    assert check_index(data, json.dumps(signature).encode(), TRUSTED) == "invalid_index"
    assert check_index(raw("index.json"), raw("index.json.sig"), []) == "unknown_key"


def test_signed_bytes_that_are_not_json():
    key = signing_key()
    signature = {"key_id": key.key_id, "algorithm": "ed25519", "signature": base64.b64encode(key.sign(b"{")).decode("ascii")}
    assert check_index(b"{", json.dumps(signature).encode(), TRUSTED) == "invalid_index"
