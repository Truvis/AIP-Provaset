"""Debian 9, 10 and 11 after their end of support, from the tracker of Freexian's Extended LTS.

Debian's own tracker drops a release at its end. Freexian goes on with a part of
the packages for customers and publishes its tracker in the same form: what is
still open, what never had a flaw, and which version repairs it.

Three things differ from the tracker of Debian:

- A package that nobody supports any more has every new flaw as "open,
  end-of-life". Nobody has looked whether the old version has it: of the 32,361
  such entries for Debian 10, 19,442 are flaws of the kernel. They are written
  as undetermined, and the scanner says that nobody knows.
- A repair is written as "fixed", also when it came after Debian's own support.
  The file does not say which of them are only in the repository of Freexian, so
  the scanner says on every such host that this can be the case.
- The file has 162 MB. It is read package by package and never held as a whole.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Iterator

from .. import config
from ..feeds import debian, valid_package
from .model import LATEST, UNDETERMINED, FeedData, FeedError, ReleaseRows, short_id

DISTRO, SOURCE_NAME = "debian", "debian-elts"
LICENCE = "unstated, source: Extended LTS tracker of Freexian"
CODENAMES = {"9": "stretch", "10": "buster", "11": "bullseye"}
END_OF_LIFE = "end-of-life"
LEAST = 20_000  # about a quarter of the entries of one release in December 2026

_CHUNK = 1 << 21
_SPACE, _COLON = re.compile(r"[\s,]*"), re.compile(r"\s*:\s*")


def members(path: Path, limit: int) -> Iterator[tuple[str, Any]]:
    """(key, value) of the JSON object in a file, one after the other. Raises FeedError when it is none or is cut off."""
    decoder = json.JSONDecoder()
    name = Path(path).name
    try:
        with open(path, encoding="utf-8") as handle:
            text, at = handle.read(_CHUNK), 1
            if not text.startswith("{"):
                raise FeedError(f"{name} is no JSON object")
            while True:
                at = _SPACE.match(text, at).end()  # type: ignore[union-attr]
                if text[at:at + 1] == "}":
                    if text[at + 1:].strip() or handle.read().strip():
                        raise FeedError(f"{name}: something stands behind the JSON object")
                    return
                try:
                    key, end = decoder.raw_decode(text, at)
                    value, end = decoder.raw_decode(text, _COLON.match(text, end).end())  # type: ignore[union-attr]
                    if end == len(text):  # a number could go on
                        raise ValueError
                except (ValueError, AttributeError):
                    more = handle.read(_CHUNK)
                    if not more or len(text) - at > limit:
                        raise FeedError(f"{name} is damaged or cut off") from None
                    text, at = text[at:] + more, 0
                    continue
                if not isinstance(key, str):
                    raise FeedError(f"{name} is no JSON object")
                yield key, value
                at = end
    except (OSError, UnicodeDecodeError) as exc:
        raise FeedError(f"{name} is not readable: {exc}") from None


def _decide(entry: dict[str, Any]) -> tuple[str, str] | str:
    """The statement for one release, or why there is none that can be used."""
    if entry.get("status") == "open" and entry.get("urgency") == END_OF_LIFE:
        return UNDETERMINED, ""
    decision = debian.decide(entry)
    if isinstance(decision, str):
        return decision
    return decision[0], decision[1] or ""


def read_elts(path: Path, releases: Iterable[str], *, least: int | None = None) -> FeedData:
    """The tracker of Freexian. A package that it does not name for a release has no statement."""
    data = FeedData(rows=[ReleaseRows(DISTRO, release) for release in releases])
    by_codename = {CODENAMES[rows.release]: rows for rows in data.rows}
    for rows in data.rows:
        rows.how = LATEST
    for package, entries in members(path, config.MAX_ARCHIVE_MEMBER_BYTES):
        if not valid_package(package) or not isinstance(entries, dict):
            data.entries += 1
            data.unusable.add("package without a usable name or entries", str(package))
            continue
        for cve, entry in entries.items():
            data.entries += 1
            per_release = entry.get("releases") if isinstance(entry, dict) else None
            if not isinstance(per_release, dict):
                data.unusable.add("entry without releases", f"{package} {cve}")
                continue
            short = short_id(cve)
            if short is None:
                data.notes.add("no CVE id yet", f"{package} {cve}")
                continue
            for codename, rows in by_codename.items():
                release = per_release.get(codename)
                if release is None:
                    continue
                decision = _decide(release) if isinstance(release, dict) else "the entry for the release is not an object"
                if isinstance(release, dict) and package not in rows.published and (listed := debian.published(release)):
                    rows.published[package] = sorted(set(listed))
                if isinstance(decision, str):
                    if "undetermined" in decision:
                        data.notes.add("the feed has not decided yet, so it is written as undetermined", f"{package} {cve} {codename}")
                    else:
                        data.unusable.add(decision, f"{package} {cve} {codename}")
                    decision = (UNDETERMINED, "")
                elif decision[0] == UNDETERMINED:
                    data.notes.add("nobody supports the package on this release, so it is written as undetermined", f"{package} {cve} {codename}")
                rows.add(package, short, decision)
    data.check("elts", LEAST if least is None else least)
    return data
