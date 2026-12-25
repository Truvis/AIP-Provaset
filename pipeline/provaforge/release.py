"""Stage 7, release: rebuild and sign the content index. Also the keygen helper.

Formats are those of SPEC section 7:

    index.json       the index, validated by schema/index.schema.json
    index.json.sig   {"key_id", "algorithm": "ed25519", "signature": base64 of the
                     Ed25519 signature over the exact bytes of index.json}
    keys/<id>.json   {"key_id", "algorithm": "ed25519", "public_key": base64 of the 32 raw bytes}

The signing key is JSON, {"key_id", "algorithm": "ed25519", "private_key":
base64 of the 32 byte seed}, read from a file or from the PROVAFORGE_SIGNING_KEY
environment variable. This stage is meant to run in CI on the default branch
after a person has reviewed and merged the proposals.

Review gate: a detection whose provenance.reviewed_by names nobody stops the
release, and so does one of tier draft. For development, allow_unreviewed
lifts the first rule and only the first, and only for a signing key whose id
starts with "dev-".
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import config, schemas, signing
from .assemble import find_provaset, run_provaset
from .signing import (
    INDEX_FILE,
    KEY_ID_RE,
    SIGNATURE_FILE,
    SigningKey,
    signature_document,
    verify_signature,
    write_signed_index,
)
from .util import (
    PipelineError,
    info,
    loud_warning,
    parse_json,
    pretty_json,
    read_json,
    rfc3339,
    sha256_hex,
    utc_now,
    write_bytes_atomic,
)

DEFAULT_EXPIRES_DAYS = 14
DEFAULT_MIN_ENGINE = "0.1.0"
DEV_KEY_PREFIX = "dev-"
MAX_SIGNATURE_BYTES = 16 * 1024
# One release an hour for a hundred years stays below this. A higher number in
# an earlier index is a mistake or an attack: scanners never accept a lower
# one again, so signing its successor would end all updates.
MAX_PLAUSIBLE_VERSION = 1_000_000


# --- keys -----------------------------------------------------------------------


def load_signing_key(key_file: Path | None = None) -> SigningKey:
    """signing.load_signing_key with the error type of the command line."""
    try:
        return signing.load_signing_key(key_file)
    except signing.SigningError as exc:
        raise PipelineError(str(exc)) from None


def keygen(directory: Path, key_id: str = "dev-1", force: bool = False) -> dict[str, str]:
    """Create a development key pair: <dir>/<key id>.private.json (mode 0600) and <key id>.public.json.

    The file names and formats match "make dev-keys". A key made here is for
    the lab and for local runs. Release keys are created and held outside the
    repository.
    """
    if not KEY_ID_RE.match(key_id):
        raise PipelineError(f"key id {key_id!r} must match {KEY_ID_RE.pattern}")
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
        signature = parse_json(signature_bytes)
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
        index = parse_json(index_bytes)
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
            document = parse_json(raw)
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


def _previous(directory: Path, trusted: list[dict[str, Any]], accept_unverified: bool) -> tuple[int, list[str]]:
    """content_version and revoked list of the signed index in a directory, (0, []) when there is none.

    Both decide what the next index says, so they are believed only when the
    signature verifies against a key in content/keys. An index that somebody
    edited could otherwise drop a revocation or raise the version so far that
    no later release is possible.
    """
    index_path = directory / INDEX_FILE
    if not index_path.is_file():
        return 0, []
    index_bytes = index_path.read_bytes()
    signature_path = directory / SIGNATURE_FILE
    result = check_index(index_bytes, signature_path.read_bytes() if signature_path.is_file() else b"", trusted)
    if result == "invalid_index" or (result != "ok" and not accept_unverified):
        raise PipelineError(
            f"{index_path} cannot be used as the previous index: {result.replace('_', ' ')}. Its version and its revoked list "
            "carry over into the new index, so its signature has to verify against a key in content/keys. "
            "Restore the last released files. After a key was removed, --accept-unverified-previous takes the file as it is."
        )
    index = parse_json(index_bytes)
    if result != "ok":
        loud_warning(
            f"release: the signature of {index_path} does not verify ({result.replace('_', ' ')}) and was accepted by option. "
            f"The new index continues from version {index['content_version']} and revokes {', '.join(index['revoked']) or 'nothing'}. Check both by hand."
        )
    version = index["content_version"]
    if version > MAX_PLAUSIBLE_VERSION:
        raise PipelineError(f"{index_path}: content_version {version} is not plausible (over {MAX_PLAUSIBLE_VERSION}). Nothing was signed.")
    return version, list(index["revoked"])


def release(
    content: Path,
    *,
    key: SigningKey | None,
    expires_days: int = DEFAULT_EXPIRES_DAYS,
    min_engine: str = DEFAULT_MIN_ENGINE,
    revoke: list[str] | None = None,
    unrevoke: list[str] | None = None,
    allow_unreviewed: bool = False,
    provaset_bin: str | None = None,
    require_provaset: bool = False,
    accept_unverified_previous: bool = False,
    pending: Path | None = None,
    index_out: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Rebuild <content>/index.json, sign it and write the signature and the public key file.

    Nothing is written when any detection is a draft, names no reviewer,
    fails the schema or fails the scanner's lint. The checks cover every file
    in <content>/detections, including one whose id is revoked.
    content_version is one more than the version of the index that is being
    replaced, and the revoked list carries over from it: revoke adds ids to
    the list and unrevoke takes ids off it. The signature of that index has to
    verify. Returns a summary.

    pending is a directory with an index and signature that were made earlier
    and are not merged yet. Its version counts and its revocations are kept,
    so two runs never sign two indexes with one version.

    index_out writes the finished, unsigned index to that file and changes
    nothing in content. No key is needed: signing.py signs the file.

    allow_unreviewed lifts the reviewer rule for development. It is refused
    for a key whose id does not start with "dev-". With such a key the scanner
    binary may be missing. With any other key it may not.
    """
    content = Path(content)
    if key is None and index_out is None:
        raise PipelineError("release needs a signing key, or --index-out to write an unsigned index")
    development = key is not None and key.key_id.startswith(DEV_KEY_PREFIX)
    if allow_unreviewed and not development:
        named = f"key id {key.key_id!r} does not start with {DEV_KEY_PREFIX!r}" if key else "an index for a separate signing step has no key id yet"
        raise PipelineError(f"--allow-unreviewed is for development keys only: {named}")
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
            f"The index is signed with development key {key.key_id if key else ''!r}. Never serve it to a scanner outside your own lab."
        )

    binary = find_provaset(provaset_bin)
    if binary is None:
        if require_provaset:
            problems.append("--require-provaset is set and no scanner binary is named")
        elif not development:
            problems.append(f"no scanner binary is named ({config.ENV_PROVASET_BIN} or --provaset-bin). Only a development key may sign detections that no scanner has linted")
        elif entries:
            loud_warning(
                "release: provaset lint and provaset test were SKIPPED because no scanner binary was found. "
                f"Set {config.ENV_PROVASET_BIN}. The index will list detections that only passed schema validation."
            )
    else:
        for entry in entries:
            outcome = run_provaset(binary, content / entry["path"])
            if outcome["status"] != "passed":
                problems.append(f"{entry['id']}: provaset lint or test failed")
    if problems:
        raise PipelineError("release refused, nothing was written:\n  " + "\n  ".join(problems))

    keys_dir = content / "keys"
    trusted = []
    for path in sorted(keys_dir.glob("*.json")) if keys_dir.is_dir() else []:
        try:
            document = parse_json(path.read_bytes())
        except ValueError:
            continue
        if not schemas.schema_errors(schemas.PUBLIC_KEY_REF, document):
            trusted.append(document)
    previous_version, revoked = _previous(content, trusted, accept_unverified_previous)
    if pending is not None:
        pending_version, pending_revoked = _previous(Path(pending), trusted, accept_unverified_previous)
        if pending_version > previous_version:
            kept = [i for i in pending_revoked if i not in revoked]
            if kept:
                info(f"release: {', '.join(kept)} is revoked by the pending index and stays revoked")
            restored = [i for i in revoked if i not in pending_revoked and i not in unrevoke]
            if restored:
                info(f"release: the pending index no longer revoked {', '.join(restored)}. This one does, unless --unrevoke is given again")
            previous_version = pending_version
            revoked += kept
    not_revoked = [i for i in unrevoke if i not in revoked]
    if not_revoked:
        raise PipelineError(f"--unrevoke: {', '.join(not_revoked)} is not on the revoked list")
    if unrevoke:
        info(f"release: no longer revoked: {', '.join(unrevoke)}")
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

    if index_out is not None:
        write_bytes_atomic(Path(index_out), index_bytes)
    else:
        assert key is not None
        signature = signature_document(key, index_bytes)
        public = key.public_document()
        check = check_index(index_bytes, pretty_json(signature), [public])
        if check != "ok":
            raise PipelineError(f"the new index does not pass the scanner's own check: {check}")
        key_path = keys_dir / f"{key.key_id}.json"
        if key_path.is_file():
            if read_json(key_path) != public:
                raise PipelineError(
                    f"{key_path} holds a different public key for key id {key.key_id!r}; use a new key id for a new key"
                )
        else:
            write_bytes_atomic(key_path, pretty_json(public))
        write_signed_index(content, index_bytes, signature)

    return {
        "content_version": index["content_version"],
        "generated_at": index["generated_at"],
        "expires_at": index["expires_at"],
        "entries": len(entries),
        "revoked": index["revoked"],
        "unrevoked": unrevoke,
        "unreviewed": [i for i in unreviewed if i not in revoked],
        "key_id": key.key_id if key and index_out is None else None,
        "index_sha256": sha256_hex(index_bytes),
    }
