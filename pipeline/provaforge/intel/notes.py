"""Our own claims about attacks: content/claims/<year>/<CVE>.yaml, made to content/intel/provaset.json.

A claim says what one page says: that attackers use a flaw, that somebody looked and
saw nothing, which technique goes with it, what to look for in a log, or who a source
names. An agent or a person writes the files. Then

    prove   opens each page and looks for the words, the CVE id and the product in it.
            A claim whose words are not there cannot be shipped (prove.py)
    notes   writes content/intel/provaset.json, which a person reads in a pull request
            and which is signed as it is

What is shipped without a person who has read the source: techniques and hints, and the
page then says that nobody has. What is not: that attackers use a flaw, that somebody
saw nothing, and every name of an attacker. Those wait, and the report names them.

content/claims/publishers.yaml says which sites may be read and which may be quoted. The
words of the others are the proof in our own file and are not shipped.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .. import config, schemas
from ..taxonomy import read_yaml
from ..util import PipelineError, host_of, parse_json, parse_rfc3339, pretty_json, sha256_hex

SOURCE_DIRECTORY, PUBLISHERS = "claims", "publishers.yaml"
FEED = "provaset"
PATH = f"intel/{FEED}.json"
KIND = "intel"
URL, LICENCE, PUBLISHER = "https://provaset.example/", "Provaset. The words of a source belong to the source", "Provaset"
FILE_REF, PUBLISHERS_REF = schemas.ATTACKS_REF + "#/$defs/note_file", schemas.ATTACKS_REF + "#/$defs/publishers_file"
# The lists of a file whose entries name a page, and those that need a person.
WITH_PAGE = ("statements", "looked", "hints", "named")
NEEDS_PERSON = ("statements", "looked", "named")
LISTS = ("statements", "looked", "techniques", "hints", "named")
_ONLY_HERE = ("product", "page_sha256")  # what stands in our file and is not shipped
_FILE = re.compile(r"(CVE-([0-9]{4})-[0-9]{4,12})\.yaml", re.ASCII)


def publishers(content: Path) -> dict[str, dict[str, Any]]:
    """What may be done with the pages of a site, by host."""
    out: dict[str, dict[str, Any]] = {}
    path = Path(content) / SOURCE_DIRECTORY / PUBLISHERS
    for entry in read_yaml(path, PUBLISHERS_REF)["publishers"]:
        if config.host_is_denied(entry["host"]):
            raise PipelineError(f"{path}: {entry['host']} is excluded by the clean-room rule")
        if entry["host"] in out:
            raise PipelineError(f"{path}: {entry['host']} stands twice")
        out[entry["host"]] = entry
    return out


def load(content: Path) -> list[tuple[Path, dict[str, Any]]]:
    """Every file with claims, in the order of their ids. A file with a problem is an error."""
    directory = Path(content) / SOURCE_DIRECTORY
    known = publishers(content) if directory.is_dir() else {}
    out = []
    for path in sorted(p for p in directory.rglob("*") if p.is_file()) if directory.is_dir() else []:
        if path.name == PUBLISHERS and path.parent == directory:
            continue
        match = _FILE.fullmatch(path.name)
        if not match or path.parent != directory / match.group(2):
            raise PipelineError(f"{path}: a file with claims is {SOURCE_DIRECTORY}/<year>/<CVE>.yaml")
        document = read_yaml(path, FILE_REF)
        if document["id"] != match.group(1):
            raise PipelineError(f"{path}: the file is about {document['id']}")
        for kind in WITH_PAGE:
            for claim in document.get(kind, []):
                host = host_of(claim["url"]).lower()
                if host not in known:
                    raise PipelineError(f"{path}: nobody has said in {PUBLISHERS} whether pages of {host or claim['url']} may be read and quoted")
                if known[host]["publisher"] != claim["publisher"]:
                    raise PipelineError(f"{path}: {host} is {known[host]['publisher']} and not {claim['publisher']}")
        out.append((path, document))
    return sorted(out, key=lambda item: item[1]["id"])


def _days(claim: dict[str, Any]) -> list[str]:
    return [claim[key] for key in ("published", "read_on", "reviewed_on") if key in claim]


def _shipped(claim: dict[str, Any], known: dict[str, dict[str, Any]]) -> dict[str, Any]:
    out = {k: v for k, v in claim.items() if k not in _ONLY_HERE}
    if "url" in claim and not known[host_of(claim["url"]).lower()]["quote"]:
        out.pop("words", None)
    return out


def make(content: Path, now: datetime) -> tuple[dict[str, Any] | None, list[str]]:
    """(the document to ship, None without a claim; what waits, in sentences)."""
    known: dict[str, dict[str, Any]] | None = None
    notes: list[dict[str, Any]] = []
    waiting: list[str] = []
    latest = "2026-01-01"
    for path, document in load(content):
        known = known if known is not None else publishers(content)
        note: dict[str, Any] = {"id": document["id"]}
        for kind in LISTS:
            ready = []
            for number, claim in enumerate(document.get(kind, []), 1):
                name = f"{document['id']}, {kind} {number}"
                for day in _days(claim):
                    if date.fromisoformat(day) > now.date():
                        raise PipelineError(f"{path}: {name}: {day} is in the future")
                if "page_sha256" not in claim and kind in WITH_PAGE:
                    waiting.append(f"{name}: nobody has looked for the words in the page. Run provaforge attacks prove")
                elif kind in NEEDS_PERSON and "reviewed_by" not in claim:
                    waiting.append(f"{name}: a person has to read {claim['url']} and add reviewed_by and reviewed_on")
                else:
                    if "read_on" not in claim:
                        raise PipelineError(f"{path}: {name}: read_on is missing")
                    ready.append(_shipped(claim, known))
                    latest = max([latest, *(day for key, day in claim.items() if key in ("read_on", "reviewed_on"))])
            if ready:
                note[kind] = ready
        if len(note) > 1:
            notes.append(note)
    if not notes:
        return None, waiting
    return {
        "kind": KIND, "schema_version": "1.0", "feed": FEED, "feed_time": f"{latest}T00:00:00Z", "url": URL, "licence": LICENCE, "publisher": PUBLISHER, "notes": notes,
    }, waiting


def check(raw: bytes, name: str) -> dict[str, Any]:
    """The document in the bytes of a provaset.json. What a scanner refuses is an error here."""
    if len(raw) > config.MAX_INTEL_BYTES:
        raise PipelineError(f"{name} has {len(raw)} bytes, over the cap of {config.MAX_INTEL_BYTES}")
    try:
        found = parse_json(raw)
    except ValueError as exc:
        raise PipelineError(f"{name} is not JSON: {exc}") from None
    errors = schemas.schema_errors(schemas.ATTACKS_REF, found)
    if errors:
        raise PipelineError(f"{name}: {errors[0]}")
    ids = [note["id"] for note in found["notes"]]
    if ids != sorted(set(ids)):
        raise PipelineError(f"{name}: the notes are not in order, or one stands twice")
    return found


def write(content: Path, now: datetime) -> tuple[dict[str, Any] | None, list[str]]:
    """Make the file again. Without a claim to ship it is taken away."""
    document, waiting = make(content, now)
    path = Path(content) / PATH
    if document is None:
        path.unlink(missing_ok=True)
        return None, waiting
    if path.is_file():
        # The day of the newest claim can go back when that claim is taken out. Scanners
        # refuse data that goes back.
        document["feed_time"] = max(document["feed_time"], check(path.read_bytes(), str(path))["feed_time"], key=parse_rfc3339)
    raw = pretty_json(document)
    check(raw, str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return document, waiting


def index_entries(content: Path, now: datetime) -> list[dict[str, Any]]:
    """The entry for the index of a release: the committed file, when it is the one that the claims make today."""
    path = Path(content) / PATH
    document, _ = make(content, now)
    if not path.is_file():
        if document is not None:
            raise PipelineError(f"{Path(content) / SOURCE_DIRECTORY} holds claims that are ready and {path} is missing. Run provaforge attacks notes and let a person read the file")
        return []
    raw = path.read_bytes()
    found = check(raw, str(path))
    if document is None or pretty_json({**document, "feed_time": found["feed_time"]}) != raw or parse_rfc3339(found["feed_time"]) < parse_rfc3339(document["feed_time"]):
        raise PipelineError(f"{path} is not what the files in {Path(content) / SOURCE_DIRECTORY} make. Run provaforge attacks notes and let a person read the change")
    return [{
        "path": PATH, "kind": KIND, "sha256": sha256_hex(raw), "size": len(raw), "raw_size": len(raw), "records": len(found["notes"]),
        **{field: found[field] for field in ("feed", "feed_time", "url", "licence")},
    }]
