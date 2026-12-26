"""content/retired.json: models and programs that get no security fixes any more (SPEC section 7.2).

What platforms.json says for the releases of systems, this table says for things that have
no release in a rows file: a router that its maker has given up, a program like Flash
Player. A person maintains it from the pages of the makers, and the release step copies it
into the signed index. A machine with one of them gets a finding that names no flaw.

An entry has the names as the machine gives them ("matches"), and "attacked": the flaws on
CISA's list that name the thing. The report gives their number and says that nobody has
checked them.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from . import schemas
from .util import PipelineError, parse_json

FILE = "retired.json"
_REF = schemas.INDEX_REF + "#/$defs/retired"


def load(content: Path) -> list[dict[str, Any]]:
    """The checked table, [] when the content directory has none."""
    path = Path(content) / FILE
    if not path.is_file():
        return []
    try:
        document = parse_json(path.read_bytes())
    except ValueError as exc:
        raise PipelineError(f"{path} is not JSON: {exc}") from None
    listed = document.get("retired") if isinstance(document, dict) else None
    if not isinstance(listed, list) or not listed:
        raise PipelineError(f"{path} has no list of models and programs")
    seen: set[tuple[str, str]] = set()
    for number, entry in enumerate(listed, 1):
        errors = schemas.schema_errors(_REF, entry)
        if errors:
            raise PipelineError(f"{path}, entry {number}: {errors[0]}")
        try:
            date.fromisoformat(entry.get("end_of_support", "2000-01-01"))
        except ValueError:
            raise PipelineError(f"{path}, entry {number}: {entry['end_of_support']} is no day") from None
        for key in (("id", entry["id"]), *((entry["kind"], name.lower()) for name in entry["matches"])):
            if key in seen:
                raise PipelineError(f"{path}, entry {number}: {key[1]} is there twice")
            seen.add(key)
    return listed
