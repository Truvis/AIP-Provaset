"""Ed25519 keys and signatures of the content index.

This module imports the standard library and the cryptography package and
nothing else, so that the process that holds the release key runs as little
foreign code as possible. The release workflow runs it on its own:

    python -m vforge.signing --index new-index.json --content content

It takes an unsigned index that "vforge release --index-out" wrote, signs the
exact bytes with the key in VFORGE_SIGNING_KEY and writes index.json and
index.json.sig into the content directory. It refuses a key whose public half
is not committed in <content>/keys.

"vforge release" without --index-out builds and signs in one step. That is
for development and for a release from a trusted machine.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

ALGORITHM = "ed25519"
ENV_SIGNING_KEY = "VFORGE_SIGNING_KEY"
INDEX_FILE = "index.json"
SIGNATURE_FILE = "index.json.sig"
MAX_INDEX_BYTES = 5 * 1024 * 1024
KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class SigningError(Exception):
    """A key or an index cannot be used. The message never holds key material."""


class SigningKey:
    """An Ed25519 signing key with its key id. The seed never appears in a message or a repr."""

    def __init__(self, key_id: str, private: Ed25519PrivateKey) -> None:
        self.key_id = key_id
        self._private = private

    def __repr__(self) -> str:
        return f"SigningKey(key_id={self.key_id!r})"

    def sign(self, data: bytes) -> bytes:
        return self._private.sign(data)

    def public_bytes(self) -> bytes:
        return self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def public_document(self) -> dict[str, str]:
        return {
            "key_id": self.key_id,
            "algorithm": ALGORITHM,
            "public_key": base64.b64encode(self.public_bytes()).decode("ascii"),
        }

    def private_document(self) -> dict[str, str]:
        seed = self._private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        return {"key_id": self.key_id, "algorithm": ALGORITHM, "private_key": base64.b64encode(seed).decode("ascii")}


def parse_signing_key(text: str, origin: str) -> SigningKey:
    """Parse the private key JSON. Error messages name the origin and never the content."""
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise SigningError(f"{origin}: the signing key is not JSON") from None
    if (
        not isinstance(document, dict)
        or set(document) != {"key_id", "algorithm", "private_key"}
        or not all(isinstance(value, str) for value in document.values())
        or document["algorithm"] != ALGORITHM
        or not KEY_ID_RE.match(document["key_id"])
    ):
        raise SigningError(f"{origin}: the signing key does not have the key_id, algorithm and private_key fields")
    try:
        seed = base64.b64decode(document["private_key"], validate=True)
    except (binascii.Error, ValueError):
        raise SigningError(f"{origin}: private_key is not standard base64") from None
    if len(seed) != 32:
        raise SigningError(f"{origin}: the private key seed must be 32 bytes")
    return SigningKey(document["key_id"], Ed25519PrivateKey.from_private_bytes(seed))


def load_signing_key(key_file: Path | None = None) -> SigningKey:
    """The signing key from the file, else from VFORGE_SIGNING_KEY.

    The variable is taken out of the environment of this process, whichever
    source is used, so that no program started later inherits it.
    """
    from_env = os.environ.pop(ENV_SIGNING_KEY, "")
    if key_file is not None:
        try:
            text = Path(key_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise SigningError(f"cannot read the key file {key_file}: {exc.strerror}") from None
        return parse_signing_key(text, str(key_file))
    if not from_env.strip():
        raise SigningError(f"no signing key: pass --key-file or set {ENV_SIGNING_KEY}")
    return parse_signing_key(from_env, ENV_SIGNING_KEY)


def signature_document(key: SigningKey, index_bytes: bytes) -> dict[str, str]:
    return {
        "key_id": key.key_id,
        "algorithm": ALGORITHM,
        "signature": base64.b64encode(key.sign(index_bytes)).decode("ascii"),
    }


def verify_signature(index_bytes: bytes, signature_document: dict[str, Any], public_document: dict[str, Any]) -> bool:
    """Check a detached signature the way the scanner does: over the exact bytes, before parsing."""
    if signature_document.get("algorithm") != ALGORITHM or public_document.get("algorithm") != ALGORITHM:
        return False
    if signature_document.get("key_id") != public_document.get("key_id"):
        return False
    try:
        signature = base64.b64decode(signature_document["signature"], validate=True)
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_document["public_key"], validate=True))
        public.verify(signature, index_bytes)
    except (InvalidSignature, binascii.Error, ValueError, KeyError, TypeError):
        return False
    return True


def _write(path: Path, data: bytes) -> None:
    fd, name = tempfile.mkstemp(prefix=".vforge-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def write_signed_index(content: Path, index_bytes: bytes, signature: dict[str, str]) -> None:
    """Write both files, the signature first.

    A reader that sees the new index before the new signature would reject
    it. The other order leaves a moment in which the old index has a signature
    that does not match, which is the same rejection. Both are safe: the
    scanner keeps its last good set.
    """
    _write(content / SIGNATURE_FILE, (json.dumps(signature, indent=2) + "\n").encode("ascii"))
    _write(content / INDEX_FILE, index_bytes)


def sign_index(index_path: Path, content: Path, key: SigningKey) -> dict[str, Any]:
    """Sign a finished index and put it and its signature into the content directory."""
    index_bytes = Path(index_path).read_bytes()
    if not index_bytes or len(index_bytes) > MAX_INDEX_BYTES:
        raise SigningError(f"{index_path}: an index has 1 to {MAX_INDEX_BYTES} bytes, this file has {len(index_bytes)}")
    try:
        index = json.loads(index_bytes)
        version, entries, revoked = int(index["content_version"]), len(index["entries"]), list(index["revoked"])
    except (ValueError, KeyError, TypeError, RecursionError):
        raise SigningError(f"{index_path} is not a content index") from None
    committed = Path(content) / "keys" / f"{key.key_id}.json"
    try:
        public = json.loads(committed.read_bytes())
    except (OSError, ValueError, RecursionError):
        public = None
    if public != key.public_document():
        raise SigningError(
            f"the public key of signing key {key.key_id!r} is not committed as {committed}. "
            "Add it by pull request first (docs/RUNBOOK.md section 2.2)."
        )
    signature = signature_document(key, index_bytes)
    if not verify_signature(index_bytes, signature, public):
        raise SigningError("the new signature does not verify")
    write_signed_index(Path(content), index_bytes, signature)
    return {"content_version": version, "entries": entries, "revoked": revoked, "key_id": key.key_id}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m vforge.signing", description="Sign a content index that vforge release --index-out wrote."
    )
    parser.add_argument("--index", type=Path, required=True, help="the unsigned index")
    parser.add_argument("--content", type=Path, default=Path("content"), help="content directory that gets index.json and index.json.sig")
    parser.add_argument("--key-file", type=Path, default=None, help=f"signing key JSON (default: {ENV_SIGNING_KEY})")
    args = parser.parse_args(argv)
    try:
        result = sign_index(args.index, args.content, load_signing_key(args.key_file))
    except (SigningError, OSError) as exc:
        print(f"vforge.signing: error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
