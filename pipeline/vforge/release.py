"""Stage 7, release: rebuild and sign the content index. Also the keygen helper.

Formats are those of SPEC section 7:

    index.json       the index, validated by schema/index.schema.json
    index.json.sig   {"key_id", "algorithm": "ed25519", "signature": base64 of the
                     Ed25519 signature over the exact bytes of index.json}
    keys/<id>.json   {"key_id", "algorithm": "ed25519", "public_key": base64 of the 32 raw bytes}

The signing key is JSON, {"key_id", "algorithm": "ed25519", "private_key":
base64 of the 32 byte seed}, read from a file or from the VFORGE_SIGNING_KEY
environment variable. This stage is meant to run in CI on the default branch
after a person has reviewed and merged the proposals.

Review gate: a detection whose provenance.reviewed_by names nobody stops the
release, and so does one of tier draft. For development, allow_unreviewed
lifts the first rule and only the first, and only for a signing key whose id
starts with "dev-".
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from . import config, schemas
from .assemble import find_vscan, run_vscan
from .util import PipelineError, loud_warning, pretty_json, read_json, rfc3339, sha256_hex, utc_now, write_bytes_atomic

ALGORITHM = "ed25519"
DEFAULT_EXPIRES_DAYS = 14
DEFAULT_MIN_ENGINE = "0.1.0"
INDEX_FILE = "index.json"
SIGNATURE_FILE = "index.json.sig"
DEV_KEY_PREFIX = "dev-"
MAX_SIGNATURE_BYTES = 16 * 1024
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


# --- keys -----------------------------------------------------------------------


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
    except ValueError:
        raise PipelineError(f"{origin}: the signing key is not JSON") from None
    if schemas.schema_errors(schemas.PRIVATE_KEY_REF, document):
        raise PipelineError(f"{origin}: the signing key does not have the key_id, algorithm and private_key fields")
    try:
        seed = base64.b64decode(document["private_key"], validate=True)
    except (binascii.Error, ValueError):
        raise PipelineError(f"{origin}: private_key is not standard base64") from None
    if len(seed) != 32:
        raise PipelineError(f"{origin}: the private key seed must be 32 bytes")
    return SigningKey(document["key_id"], Ed25519PrivateKey.from_private_bytes(seed))


def load_signing_key(key_file: Path | None = None) -> SigningKey:
    """The signing key from the file, else from VFORGE_SIGNING_KEY."""
    if key_file is not None:
        try:
            text = Path(key_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise PipelineError(f"cannot read the key file {key_file}: {exc.strerror}") from None
        return parse_signing_key(text, str(key_file))
    text = os.environ.get(config.ENV_SIGNING_KEY, "")
    if not text.strip():
        raise PipelineError(f"no signing key: pass --key-file or set {config.ENV_SIGNING_KEY}")
    return parse_signing_key(text, config.ENV_SIGNING_KEY)


def keygen(directory: Path, key_id: str = "dev-1", force: bool = False) -> dict[str, str]:
    """Create a development key pair: <dir>/<key id>.private.json (mode 0600) and <key id>.public.json.

    The file names and formats match "make dev-keys". A key made here is for
    the lab and for local runs. Release keys are created and held outside the
    repository.
    """
    if not _KEY_ID_RE.match(key_id):
        raise PipelineError(f"key id {key_id!r} must match {_KEY_ID_RE.pattern}")
    directory = Path(directory)
    private_path = directory / f"{key_id}.private.json"
    public_path = directory / f"{key_id}.public.json"
    if not force:
        for path in (private_path, public_path):
            if path.exists():
                raise PipelineError(f"{path} exists; use --force to replace it")
    if not directory.exists():
        # A directory that already exists keeps its mode. It may be shared.
        directory.mkdir(parents=True)
        os.chmod(directory, 0o700)
    key = SigningKey(key_id, Ed25519PrivateKey.generate())
    write_bytes_atomic(private_path, pretty_json(key.private_document()), mode=0o600)
    write_bytes_atomic(public_path, pretty_json(key.public_document()), mode=0o644)
    return {"key_id": key_id, "private": str(private_path), "public": str(public_path)}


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
    except (InvalidSignature, binascii.Error, ValueError, KeyError):
        return False
    return True


def check_index(index_bytes: bytes, signature_bytes: bytes, trusted: list[dict[str, Any]]) -> str:
    """The result a scanner reaches for an index, its signature file and a list of trusted public keys.

    The steps run in the scanner's order: nothing looks inside the index
    before the signature over its exact bytes has verified. The result names
    are those of internal/content/testdata/vectors: ok, missing_signature,
    bad_signature, unknown_key or invalid_index.
    """
    if not signature_bytes.strip():
        return "missing_signature"
    if len(signature_bytes) > MAX_SIGNATURE_BYTES:
        return "bad_signature"
    try:
        signature = json.loads(signature_bytes.decode("utf-8"))
    except ValueError:
        return "bad_signature"
    if schemas.schema_errors(schemas.SIGNATURE_REF, signature):
        return "bad_signature"
    keys = [key for key in trusted if key.get("key_id") == signature["key_id"]]
    if not keys:
        return "unknown_key"
    if not any(verify_signature(index_bytes, signature, key) for key in keys):
        return "bad_signature"
    try:
        index = json.loads(index_bytes.decode("utf-8"))
    except ValueError:
        return "invalid_index"
    if len(index_bytes) > config.MAX_INDEX_BYTES or schemas.schema_errors(schemas.INDEX_REF, index):
        return "invalid_index"
    ids = [entry["id"] for entry in index["entries"]]
    if len(ids) != len(set(ids)) or any(e["path"] != f"detections/{e['id']}.json" for e in index["entries"]):
        return "invalid_index"
    return "ok"


# --- the index ------------------------------------------------------------------


def is_reviewed(document: dict[str, Any]) -> bool:
    """True when provenance.reviewed_by names at least one person."""
    return any(name.strip() for name in document["provenance"].get("reviewed_by") or [])


def _load_detections(content: Path, allow_unreviewed: bool) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Index entries for every detection file, the problems that block a release, and the unreviewed ids let through."""
    entries: list[dict[str, Any]] = []
    problems: list[str] = []
    unreviewed: list[str] = []
    directory = content / "detections"
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        raw = path.read_bytes()
        name = path.name
        if len(raw) > config.MAX_DETECTION_BYTES:
            problems.append(f"{name}: {len(raw)} bytes is over the cap of {config.MAX_DETECTION_BYTES}")
            continue
        try:
            document = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            problems.append(f"{name}: not JSON: {exc}")
            continue
        errors = schemas.schema_errors(schemas.DETECTION_REF, document)
        if errors:
            problems.append(f"{name}: fails the detection schema: {errors[0]}")
            continue
        if f"{document['id']}.json" != name:
            problems.append(f"{name}: the file name does not match the id {document['id']!r}")
            continue
        tier = document["validation"]["tier"]
        if tier == "draft":
            problems.append(f"{name}: tier is draft; a draft is never released")
            continue
        if not is_reviewed(document):
            if not allow_unreviewed:
                problems.append(f"{name}: provenance.reviewed_by is empty; a person has to review it and add their name")
                continue
            unreviewed.append(document["id"])
        entries.append(
            {
                "id": document["id"],
                "path": f"detections/{name}",
                "sha256": sha256_hex(raw),
                "size": len(raw),
                "tier": tier,
            }
        )
    return entries, problems, unreviewed


def release(
    content: Path,
    *,
    key: SigningKey,
    expires_days: int = DEFAULT_EXPIRES_DAYS,
    min_engine: str = DEFAULT_MIN_ENGINE,
    revoke: list[str] | None = None,
    unrevoke: list[str] | None = None,
    allow_unreviewed: bool = False,
    vscan_bin: str | None = None,
    require_vscan: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Rebuild <content>/index.json, sign it and write the signature and the public key file.

    Nothing is written when any detection is a draft, names no reviewer,
    fails the schema or fails the scanner's lint. The checks cover every file
    in <content>/detections, including one whose id is revoked.
    content_version is one more than the version of the index that is being
    replaced, and the revoked list carries over from it: revoke adds ids to
    the list and unrevoke takes ids off it. Returns a summary.

    allow_unreviewed lifts the reviewer rule for development. It is refused
    for a key whose id does not start with "dev-".
    """
    content = Path(content)
    if allow_unreviewed and not key.key_id.startswith(DEV_KEY_PREFIX):
        raise PipelineError(
            f"--allow-unreviewed is for development keys only: key id {key.key_id!r} does not start with {DEV_KEY_PREFIX!r}"
        )
    revoke = list(dict.fromkeys(revoke or []))
    unrevoke = list(dict.fromkeys(unrevoke or []))
    both = sorted(set(revoke) & set(unrevoke))
    if both:
        raise PipelineError(f"{', '.join(both)}: named by both --revoke and --unrevoke")
    if expires_days < 1:
        raise PipelineError("--expires-days must be at least 1")
    entries, problems, unreviewed = _load_detections(content, allow_unreviewed)
    if allow_unreviewed:
        listed = f"{len(unreviewed)} detections that no person has reviewed: {', '.join(unreviewed)}" if unreviewed else "no unreviewed detection"
        loud_warning(
            f"release: --allow-unreviewed is set, the review gate is OFF. This run covers {listed}. "
            f"The index is signed with development key {key.key_id!r}. Never serve it to a scanner outside your own lab."
        )

    binary = find_vscan(vscan_bin)
    if binary is None:
        if require_vscan:
            problems.append("--require-vscan is set and no scanner binary was found")
        elif entries:
            loud_warning(
                "release: vscan lint and vscan test were SKIPPED because no scanner binary was found. "
                f"Set {config.ENV_VSCAN_BIN}. The index will list detections that only passed schema validation."
            )
    else:
        for entry in entries:
            outcome = run_vscan(binary, content / entry["path"])
            if outcome["status"] != "passed":
                problems.append(f"{entry['id']}: vscan lint or test failed")
    if problems:
        raise PipelineError("release refused, nothing was written:\n  " + "\n  ".join(problems))

    index_path = content / INDEX_FILE
    previous_version = 0
    revoked: list[str] = []
    if index_path.is_file():
        try:
            previous = read_json(index_path)
            previous_version = int(previous["content_version"])
            revoked = [r for r in previous.get("revoked", []) if isinstance(r, str)]
        except (ValueError, KeyError, TypeError) as exc:
            raise PipelineError(
                f"{index_path} exists but cannot be read ({exc}); refusing to guess the next content_version"
            ) from exc
    not_revoked = [i for i in unrevoke if i not in revoked]
    if not_revoked:
        raise PipelineError(f"--unrevoke: {', '.join(not_revoked)} is not on the revoked list of {index_path}")
    revoked = [i for i in revoked if i not in unrevoke] + [i for i in revoke if i not in revoked]
    entries = [e for e in entries if e["id"] not in revoked]

    moment = now or utc_now()
    index = {
        "schema_version": "1.0",
        "content_version": previous_version + 1,
        "generated_at": rfc3339(moment),
        "expires_at": rfc3339(moment + timedelta(days=expires_days)),
        "min_engine": min_engine,
        "entries": entries,
        "revoked": sorted(revoked),
    }
    errors = schemas.schema_errors(schemas.INDEX_REF, index)
    if errors:
        raise PipelineError("the new index fails its schema: " + "; ".join(errors[:3]))
    index_bytes = pretty_json(index)
    if len(index_bytes) > config.MAX_INDEX_BYTES:
        raise PipelineError(f"the index is {len(index_bytes)} bytes, over the cap of {config.MAX_INDEX_BYTES}")

    signature = {
        "key_id": key.key_id,
        "algorithm": ALGORITHM,
        "signature": base64.b64encode(key.sign(index_bytes)).decode("ascii"),
    }
    signature_bytes = pretty_json(signature)
    public = key.public_document()
    check = check_index(index_bytes, signature_bytes, [public])
    if check != "ok":
        raise PipelineError(f"the new index does not pass the scanner's own check: {check}")

    key_path = content / "keys" / f"{key.key_id}.json"
    if key_path.is_file():
        existing = read_json(key_path)
        if existing != public:
            raise PipelineError(
                f"{key_path} holds a different public key for key id {key.key_id!r}; use a new key id for a new key"
            )
    else:
        write_bytes_atomic(key_path, pretty_json(public))
    # The signature is written first. A reader that sees the new index before
    # the new signature would reject it; the other order leaves a moment in
    # which the old index has a signature that does not match, which is the
    # same rejection. Both are safe: the scanner keeps its last good set.
    write_bytes_atomic(content / SIGNATURE_FILE, signature_bytes)
    write_bytes_atomic(index_path, index_bytes)

    return {
        "content_version": index["content_version"],
        "generated_at": index["generated_at"],
        "expires_at": index["expires_at"],
        "entries": len(entries),
        "revoked": index["revoked"],
        "unreviewed": [i for i in unreviewed if i not in revoked],
        "key_id": key.key_id,
        "index_sha256": sha256_hex(index_bytes),
    }
