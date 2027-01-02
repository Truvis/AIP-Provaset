"""content/intel/tti.json: the links that are shipped, and their entry in the index.

The file is not packed. A person reads its change in a pull request, and the bytes that
were read are the bytes that are signed and shipped.
"""

from __future__ import annotations

from datetime import date, datetime
from pathlib import Path
from typing import Any

from .. import config, schemas
from ..util import PipelineError, parse_json, parse_rfc3339, pretty_json, sha256_hex
from . import notes, review
from .addresses import is_cited, is_proof, report_of
from .rule import MAX_PROOFS

DIRECTORY = "intel"
FILE = f"{config.TTI_FEED}.json"
PATH = f"{DIRECTORY}/{FILE}"
KIND = "intel"
FORMAT = "1.0"
RULE, PERSON = "rule", "person"


def key_of(link: dict[str, Any]) -> tuple[str, str]:
    return link["id"], link["report"]


def document(feed_time: str, reports: int, links: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "kind": KIND, "schema_version": FORMAT, "feed": config.TTI_FEED, "feed_time": feed_time, "url": config.TTI_URL,
        "licence": config.TTI_LICENCE, "publisher": config.TTI_PUBLISHER, "reports": reports, "links": sorted(links, key=key_of),
    }


def _link_problem(link: dict[str, Any]) -> str:
    if report_of(link["url"], "html") != link["report"]:
        return f"{link['url']} is not the https address of this report on {config.TTI_HOST}"
    for proof in link["proofs"]:
        if not is_proof(proof) or not is_cited(proof):
            return f"{proof} cannot stand as proof"
    if len(link["proofs"]) > MAX_PROOFS:
        return "too many proofs"
    try:
        stated = date.fromisoformat(link["as_of"])
        if "last_reported" in link:
            last = link["last_reported"]
            if date.fromisoformat(last if len(last) == 10 else last + "-01") > stated:
                return "the latest activity is later than the day of the statement"
        if "confirmed_on" in link:
            date.fromisoformat(link["confirmed_on"])
    except ValueError:
        return "a date is no day"
    return ""


def check(raw: bytes, name: str) -> dict[str, Any]:
    """The document in the bytes of a tti.json. Everything a scanner refuses is an error here."""
    if len(raw) > config.MAX_INTEL_BYTES:
        raise PipelineError(f"{name} has {len(raw)} bytes, over the cap of {config.MAX_INTEL_BYTES}")
    try:
        found = parse_json(raw)
    except ValueError as exc:
        raise PipelineError(f"{name} is not JSON: {exc}") from None
    errors = schemas.schema_errors(schemas.INTEL_REF, found)
    if errors:
        raise PipelineError(f"{name}: {errors[0]}")
    if pretty_json(found) != raw:
        # Also catches a name that stands twice in one object.
        raise PipelineError(f"{name} is not written the way provaforge intel writes it. Do not edit it, decide in {review.REVIEW_FILE} and run provaforge intel again")
    expected = document(found["feed_time"], found["reports"], found["links"])
    for field in ("feed", "url", "licence", "publisher"):
        if found[field] != expected[field]:
            raise PipelineError(f"{name}: {field} is {found[field]!r} and has to be {expected[field]!r}")
    keys = [key_of(link) for link in found["links"]]
    if keys != sorted(set(keys)):
        raise PipelineError(f"{name}: the links are not in order, or one stands twice")
    for link in found["links"]:
        problem = _link_problem(link)
        if problem:
            raise PipelineError(f"{name}: {link['id']}, {link['report']}: {problem}")
    return found


def load(directory: Path) -> dict[str, Any] | None:
    """The checked links in a content/intel directory, None when there is no file."""
    path = Path(directory) / FILE
    return check(path.read_bytes(), str(path)) if path.is_file() else None


def index_entries(content: Path, now: datetime) -> list[dict[str, Any]]:
    """The entries for the index of a release, after all checks. A file without a link is not shipped.

    A link that a person made has to stand in the review file, and one that a person
    refused must not be there.
    """
    directory = Path(content) / DIRECTORY
    if not directory.is_dir():
        return []
    others = sorted(p.name for p in directory.iterdir() if p.name not in (FILE, review.REVIEW_FILE, Path(notes.PATH).name))
    if others:
        raise PipelineError(f"{directory} holds files that nobody knows: {', '.join(others)}")
    path = directory / FILE
    if not path.is_file():
        return []
    raw = path.read_bytes()
    found = check(raw, str(path))
    decided = review.load(directory, now)
    for link in found["links"]:
        key = (link["report"], link["id"])
        given = decided.confirmed.get(key, {})
        if key in decided.refused:
            raise PipelineError(f"{path}: {link['id']}, {link['report']} was refused in {review.REVIEW_FILE}. Run provaforge intel again")
        if link["made_by"] == PERSON and (given.get("confirmed_by"), given.get("confirmed_on")) != (link["confirmed_by"], link["confirmed_on"]):
            raise PipelineError(f"{path}: {link['id']}, {link['report']} is not confirmed in {review.REVIEW_FILE} by the person that the link names")
        if parse_rfc3339(link["read_at"]) > now:
            raise PipelineError(f"{path}: {link['id']}, {link['report']} was read in the future")
    if not found["links"]:
        return []
    return [{
        "path": PATH, "kind": KIND, "sha256": sha256_hex(raw), "size": len(raw), "raw_size": len(raw), "records": len(found["links"]),
        **{field: found[field] for field in ("feed", "feed_time", "url", "licence")},
    }]
