"""Locate and use the JSON Schemas of the scanner (schema/*.schema.json).

The schemas are the contract between the pipeline and the scanner, so the
pipeline reads the files of the repository it runs in and keeps no copy.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from .config import ENV_SCHEMA_DIR
from .util import PipelineError

BASE_URL = "https://provaset.example/schema/"
DETECTION_REF = BASE_URL + "detection.schema.json"
INDEX_REF = BASE_URL + "index.schema.json"
BUNDLE_REF = BASE_URL + "bundle.schema.json"
INTEL_REF = BASE_URL + "intel.schema.json"
ATTACKS_REF = BASE_URL + "attacks.schema.json"
FACTS_REF = BASE_URL + "facts.schema.json"
SOURCES_REF = BASE_URL + "sources.schema.json"
LIST_REF = BASE_URL + "list.schema.json"
FACT_REQUEST_REF = FACTS_REF + "#/$defs/fact_request"
UNKNOWN_PATH_REF = FACTS_REF + "#/$defs/unknown_path"
SIGNATURE_REF = INDEX_REF + "#/$defs/signature"
PUBLIC_KEY_REF = INDEX_REF + "#/$defs/public_key"
PRIVATE_KEY_REF = INDEX_REF + "#/$defs/private_key"

_MARKER = "detection.schema.json"


def find_schema_dir(start: Path | None = None) -> Path:
    """Return the directory that holds the schema files.

    Order: the PROVAFORGE_SCHEMA_DIR environment variable, then a "schema"
    directory in the start directory or one of its parents, then the same
    search from this package's own location (an editable install inside the
    repository).
    """
    override = os.environ.get(ENV_SCHEMA_DIR, "").strip()
    if override:
        path = Path(override)
        if not (path / _MARKER).is_file():
            raise PipelineError(f"{ENV_SCHEMA_DIR}={override} does not contain {_MARKER}")
        return path
    roots = [start or Path.cwd(), Path(__file__).resolve().parent]
    for root in roots:
        for directory in [root, *root.parents]:
            candidate = directory / "schema"
            if (candidate / _MARKER).is_file():
                return candidate
    raise PipelineError(
        "cannot find the provaset schema directory; run inside the repository or set " + ENV_SCHEMA_DIR
    )


@lru_cache(maxsize=8)
def _registry(schema_dir: str) -> Registry:
    resources = []
    for path in sorted(Path(schema_dir).glob("*.schema.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        resources.append((document["$id"], Resource.from_contents(document)))
    if not resources:
        raise PipelineError(f"no *.schema.json files in {schema_dir}")
    return Registry().with_resources(resources)


@lru_cache(maxsize=64)
def _validator(schema_dir: str, ref: str) -> Draft202012Validator:
    return Draft202012Validator({"$ref": ref}, registry=_registry(schema_dir))


def load_schema(name: str, schema_dir: Path | None = None) -> dict[str, Any]:
    directory = schema_dir or find_schema_dir()
    return json.loads((directory / name).read_text(encoding="utf-8"))


def schema_errors(ref: str, document: Any, schema_dir: Path | None = None) -> list[str]:
    """Validate document against the schema at ref. Returns messages, empty when valid."""
    directory = schema_dir or find_schema_dir()
    validator = _validator(str(directory), ref)
    errors = sorted(validator.iter_errors(document), key=lambda e: [str(p) for p in e.absolute_path])
    out = []
    for error in errors:
        pointer = "/" + "/".join(str(p) for p in error.absolute_path) if error.absolute_path else "/"
        out.append(f"{pointer}: {error.message}")
    return out


def is_valid(ref: str, document: Any, schema_dir: Path | None = None) -> bool:
    directory = schema_dir or find_schema_dir()
    return _validator(str(directory), ref).is_valid(document)
