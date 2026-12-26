"""What a manifest may say, before a word of it gets into a change report.

The job that writes manifest.json reads public lists, so it runs on what others
wrote. The report is made again from the manifest and the files, by the job that
offers a batch, on the machine of the person and by the release. That is worth
nothing when the manifest can bring its own sentences: a "content version" with
line feeds in it could be a whole first page that says that all is well.

So everything in a manifest that a report shows is either checked against the
files and the index in use, or has a form in which nothing can be told: a number,
a digest, a day, a name from a fixed list. Two things stay the words of that job,
the reason why a list was not read and what a list said that has no row. They
stand in quotation marks, on one line, and are short.
"""

from __future__ import annotations

import re
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from .. import signing
from ..util import parse_json, sha256_hex
from . import build, files, meta

NEW, KEPT, MISSING = "new", "kept", "missing"
OFFER_DAYS = 2  # how old a batch may be when it is offered
APPROVE_DAYS = 14  # and when a person approves it. A release is good for as long

_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ADDRESS = re.compile(r"https://[!-~]{1,500}")
_GROUP = re.compile(r"rows/[a-z0-9][a-z0-9._-]{0,31}-[A-Za-z0-9][A-Za-z0-9._-]{0,31}\.jsonl\.gz|meta|signals\.json\.gz")
_LABEL = re.compile(r"[a-z]{2,20}(?: (?:[0-9]{1,3}(?:\.[0-9]{1,3})?|[a-z]{2,12}))?")

_FORM: dict[str, Any] = {
    "format": lambda v: v == build.MANIFEST_FORMAT,
    "made_on": lambda v: _is(_DAY, v) and date.fromisoformat(v) is not None,
    "previous": lambda v: v is None or _has(v, {"content_version": lambda n: _number(n, 1, signing.MAX_PLAUSIBLE_VERSION), "index_sha256": lambda t: _is(_SHA256, t), "bundles": _objects}),
    "accepted_moves": lambda v: isinstance(v, list) and all(_is(_GROUP, group) for group in v),
    "feeds": lambda v: isinstance(v, list) and len(v) <= 100 and all(_has(state, _FEED) for state in v),
    "bundles": lambda v: _objects(v) and len(v) > 0,
}
_FEED: dict[str, Any] = {
    "name": lambda v: v in (*build.FEEDS, "meta"),
    "label": lambda v: _is(_LABEL, v),
    "feed": lambda v: isinstance(v, str),
    "status": lambda v: v in (NEW, KEPT, MISSING),
    "message": lambda v: isinstance(v, str) and len(v) <= 2000,
    "feed_time": lambda v: v is None or _is(_TIME, v),
    "read": lambda v: isinstance(v, bool),
    "files": lambda v: isinstance(v, list) and all(_has(f, {"url": lambda t: _is(_ADDRESS, t), "size": lambda n: _number(n, 0, 10**12), "sha256": lambda t: _is(_SHA256, t)}) for f in v),
    "left_out": lambda v: isinstance(v, list) and len(v) <= 200 and all(_has(note, {
        "reason": lambda t: isinstance(t, str) and 1 <= len(t) <= 400, "count": lambda n: _number(n, 1, 10**9),
        "examples": lambda many: isinstance(many, list) and len(many) <= 5 and all(isinstance(t, str) and len(t) <= 200 for t in many)}) for note in v),
}


def _is(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _number(value: Any, least: int, most: int) -> bool:
    return type(value) is int and least <= value <= most


def _objects(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def _wrong(value: Any, form: dict[str, Any]) -> str:
    """The first field that does not fit, "" when all do."""
    if not isinstance(value, dict):
        return "an entry is no object"
    if odd := form.keys() ^ value.keys():
        return f"the fields {', '.join(sorted(map(repr, odd)))[:200]} are missing or not known"
    for name, fits in form.items():
        try:
            if not fits(value[name]):
                return f"{name} does not have its form"
        except (ValueError, TypeError):
            return f"{name} does not have its form"
    return ""


def _has(value: Any, form: dict[str, Any]) -> bool:
    return not _wrong(value, form)


def check_form(manifest: Any) -> None:
    """Raise ValueError unless every field is there, is known and has its form."""
    if isinstance(manifest, dict) and manifest.get("format") != build.MANIFEST_FORMAT:
        raise ValueError(f"format {str(manifest.get('format'))[:20]!r} is not known")
    if wrong := _wrong(manifest, _FORM):
        raise ValueError(wrong)


def _made(manifest: dict[str, Any], today: date, oldest: int | None) -> list[str]:
    made = date.fromisoformat(manifest["made_on"])
    if made > today + timedelta(days=1):
        return [f"it was made on {made}, and that is in the future"]
    if oldest is not None and made < today - timedelta(days=oldest):
        return [f"it was made on {made}, more than {oldest} days ago. Make a new batch"]
    return []


def _previous(manifest: dict[str, Any], index: bytes | None, same_release: bool) -> list[str]:
    """Whether the release that the report names is the one in use, or an earlier one with the same version data."""
    said, now = manifest["previous"], parse_json(index) if index is not None else None
    if said is None:
        return ["it says that there is no release yet, and there is one"] if same_release and now is not None else []
    if now is None:
        return ["it names a release in use, and there is none"]
    version = now["content_version"]
    if said["content_version"] > version or same_release and said["content_version"] != version:
        return [f"it compares with content version {said['content_version']}, and version {version} is in use"]
    if said["content_version"] == version and said["index_sha256"] != sha256_hex(index or b""):
        return [f"it gives another sha256 for the index of content version {version}"]
    return []


def _feeds(manifest: dict[str, Any]) -> list[str]:
    """Whether the state of each list is what the files say. The first page tells from it how old each list is and whether it was read."""
    kept = {(e["path"], e["sha256"]) for e in (manifest["previous"] or {"bundles": []})["bundles"]}
    left = {e["path"]: e for e in manifest["bundles"]}
    out, seen = [], set()
    for state in manifest["feeds"]:
        name, label = state["name"], state["label"]
        first, _, release = label.partition(" ")
        if label in seen or first != ("titles" if name == "meta" else name) or release and name != build.ALPINE:
            out.append(f"the list {label} has another name or stands twice")
        seen.add(label)
        if state["feed"] not in (meta.FEEDS.values() if name == "meta" else (build.HEADERS[name]["feed"],)):
            out.append(f"the list {label} has another feed")
        mine = [e for e in left.values() if (e["kind"] == "meta") == (name == "meta") and e["feed"] == state["feed"] and (not release or e.get("release") == release)]
        for entry in mine:
            del left[entry["path"]]
        times = {e["feed_time"] for e in mine}
        if bool(mine) != (state["status"] != MISSING):
            out.append(f"the list {label} is called {state['status']}, and there are {len(mine)} files of it")
        elif state["feed_time"] != max(times, default=None) or state["status"] == NEW and len(times) != 1:
            out.append(f"the list {label} is from another time than its files")
        if state["status"] == KEPT and any((e["path"], e["sha256"]) not in kept for e in mine):
            out.append(f"the list {label} is called kept, and its files are others than the ones in use")
        if (state["status"] == NEW) != (state["message"] == ""):
            out.append(f"the list {label} has a message that does not fit its state")
    return out + ([f"no list says where {', '.join(sorted(left)[:3])} comes from"] if left else [])


def _heads(manifest: dict[str, Any], directory: Path) -> list[str]:
    """Whether each new file calls itself what this program calls it: the address behind a row is the page that a person opens to check it."""
    kept = {(e["path"], e["sha256"]) for e in (manifest["previous"] or {"bundles": []})["bundles"]}
    latest = date.fromisoformat(manifest["made_on"]) + timedelta(days=1)
    out = []
    for entry in manifest["bundles"]:
        if (entry["path"], entry["sha256"]) in kept:
            continue
        head = files.head(directory, entry)
        if head != build.head_of(entry, head):
            out.append(f"the head of {entry['path']} is not the one that this program writes")
        if not _is(_TIME, entry["feed_time"]) or date.fromisoformat(entry["feed_time"][:10]) > latest:
            out.append(f"{entry['path']} is from {entry['feed_time'][:40]!r}, and the batch was made on {manifest['made_on']}")
    return out


def problems(manifest: dict[str, Any], directory: Path, index: bytes | None, *, today: date, oldest: int | None = None, same_release: bool = False) -> list[str]:
    """Where a manifest of the right form does not fit its files, the index in use or the calendar. index are the bytes of the index in use."""
    return _made(manifest, today, oldest) + _previous(manifest, index, same_release) + _feeds(manifest) + _heads(manifest, Path(directory))
