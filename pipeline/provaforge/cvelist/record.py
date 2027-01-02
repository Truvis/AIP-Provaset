"""One record of the CVE List, as far as the rows need it, and the way through the archive of the whole list."""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from ..bundles.archive import members
from ..bundles.model import FeedError, Notes, short_id

# https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main, one download (docs/PLATFORMS.md 4.2, rule 7).
ARCHIVE_URL = "https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main"
MAX_UNPACKED_BYTES = 8 * 1024 * 1024 * 1024
MAX_WORDS = 20_000
_MEMBER = re.compile(r"(?:^|/)cves/[0-9]{4}/[0-9]+xxx/CVE-[0-9]{4}-[0-9]{4,}\.json")


@dataclass
class Record:
    id: str  # without "CVE-"
    cna: str  # short name of the organisation that wrote the record, lower case
    published: str  # "2026-12", "" when the record does not say
    affected: list[dict[str, Any]] = field(default_factory=list)
    words: str = ""  # the English sentence that describes the flaw
    remedy: str = ""  # what the maker says about the repair, in English


def from_document(document: Any) -> Record | None:
    """The record, None for one that was rejected or withdrawn.

    Only the part that the organisation behind the id wrote itself is read
    (rule 1). What others added, for example CISA in "adp", is not a statement of
    the maker.
    """
    meta = document["cveMetadata"]
    if meta["state"] != "PUBLISHED":
        return None
    identifier = short_id(meta["cveId"])
    if identifier is None:
        raise ValueError("no usable CVE id")
    published = meta.get("datePublished") or ""
    month = published[:7] if isinstance(published, str) and re.match(r"[0-9]{4}-(0[1-9]|1[0-2])-", published) else ""
    affected = document["containers"]["cna"].get("affected") or []
    if not isinstance(affected, list) or not all(isinstance(entry, dict) for entry in affected):
        raise ValueError("affected is no list of products")
    cna = document["containers"]["cna"]
    return Record(identifier, str(meta.get("assignerShortName") or "").lower(), month, affected, _english(cna.get("descriptions")), _english(cna.get("solutions")))


def _english(said: Any) -> str:
    """The first English text of a list."""
    return next((d["value"] for d in said if isinstance(d, dict) and str(d.get("lang")).lower().startswith("en") and isinstance(d.get("value"), str)), "")[:MAX_WORDS] if isinstance(said, list) else ""


@dataclass
class Read:
    """What went through while reading."""

    files: int = 0
    rejected: int = 0
    unusable: Notes = field(default_factory=Notes)


def records(path: Path, seen: Read) -> Iterator[Record]:
    """Every published record of an archive, or of a file with one record per line (.jsonl or .jsonl.gz, for work on an extract)."""
    for name, content in contents(Path(path)):
        seen.files += 1
        try:
            record = from_document(json.loads(content))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            seen.unusable.add(f"no CVE record: {type(exc).__name__}", name)
            continue
        if record is None:
            seen.rejected += 1
            continue
        yield record


def contents(path: Path) -> Iterator[tuple[str, bytes]]:
    if path.name.endswith((".jsonl", ".jsonl.gz")):
        opener = gzip.open if path.name.endswith(".gz") else open
        try:
            with opener(path, "rb") as handle:
                for number, line in enumerate(handle, 1):
                    yield f"line {number}", line
        except (OSError, EOFError) as exc:
            raise FeedError(f"{path.name} is damaged or cut off: {exc}") from exc
        return
    yield from members(path, MAX_UNPACKED_BYTES, wanted=lambda name: bool(_MEMBER.search(name)))


def text(value: Any) -> str:
    """The text of a field as it is written, "" when there is none. White space at the ends stays: it is a sign of a careless entry."""
    return value if isinstance(value, str) else ""
