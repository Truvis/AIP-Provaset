"""The rules that say what a device is, as one signed file of a release.

content/fingerprints/ has one file for each product, proven on recordings of the lab
("make lint-fingerprints"). A console takes them as fingerprints.json with its signature
(docs/PLATFORMS.md stage 5, internal/content/fingerprints.go). Without this file a search
finds devices and cannot name them.

internal/tools/fingerprints writes the same file. It needs Go, and the machine that Provaset
was installed on with scripts/ has none. The file belongs to one index: its digest is in it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import signing
from .release import DEV_KEY_PREFIX
from .signing import INDEX_FILE, SigningKey, signature_document
from .util import PipelineError, pretty_json, sha256_hex, write_bytes_atomic

RULES_FILE = "fingerprints.json"
RULES_SIGNATURE = "fingerprints.json.sig"
SCHEMA_VERSION = "1.0"
# The word that tells this file apart from the others that the same key signs.
HOLDS = "fingerprints"
# The limits of internal/outside/recognise/rules.go.
MAX_BYTES = 4 * 1024 * 1024
MAX_PRODUCTS = 2000
_ID = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")


def products(content: Path) -> list[dict[str, Any]]:
    """The files of content/fingerprints in the order of their names."""
    out = []
    for path in sorted((content / "fingerprints").glob("*.json")):
        document = signing._parse(path.read_bytes())
        if not isinstance(document, dict) or document.get("id") != path.stem or not _ID.fullmatch(path.stem):
            raise PipelineError(f"{path}: the id is not the name of the file")
        if document.get("schema_version") != SCHEMA_VERSION or not document.get("rules"):
            raise PipelineError(f"{path} has no rules of the form {SCHEMA_VERSION}")
        out.append(document)
    if len(out) > MAX_PRODUCTS:
        raise PipelineError(f"{len(out)} products, at most {MAX_PRODUCTS}")
    return out


def pack(content: Path, index_dir: Path, out: Path, *, key: SigningKey, allow_unreviewed: bool = False) -> dict[str, Any]:
    """Write the rules with their signature next to the release that they belong to."""
    if allow_unreviewed and not key.key_id.startswith(DEV_KEY_PREFIX):
        raise PipelineError(f"rules that no person has read are for a development key, and {key.key_id} is none")
    found = products(content)
    if not found:
        raise PipelineError(f"{content / 'fingerprints'} has no rules")
    unread = [p["id"] for p in found if (p.get("review") or {}).get("state") != "approved"]
    if unread and not allow_unreviewed:
        raise PipelineError("no person has read the rules of " + ", ".join(unread[:5]))
    document = {"schema_version": SCHEMA_VERSION, "holds": HOLDS, "index_sha256": sha256_hex((index_dir / INDEX_FILE).read_bytes()), "products": found}
    raw = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_BYTES:
        raise PipelineError(f"the rules have {len(raw)} bytes, at most {MAX_BYTES}")
    write_bytes_atomic(out / RULES_FILE, raw)
    write_bytes_atomic(out / RULES_SIGNATURE, pretty_json(signature_document(key, raw)))
    return {"products": len(found), "not_read_by_a_person": len(unread), "file": str(out / RULES_FILE), "key_id": key.key_id}
