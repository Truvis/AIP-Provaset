"""What a manifest may say, before a word of it gets into a change report.

The job that writes manifest.json reads public lists, so it runs on what others
wrote. The report is made again from the manifest and the files, by the job that
offers a batch, on the machine of the person and by the release. That is worth
nothing when the manifest can bring its own sentences: a "content version" with
line feeds in it could be a whole first page that says that all is well.

So everything in a manifest that a report shows is either checked against the
files and the index in use, or has a form in which nothing can be told: a number,
a digest, a day, a name from a fixed list. Three things stay the words of that job,
the reason why a list was not read, what a list said that has no row, and why a file
was held back. They stand in quotation marks, on one line, and are short.
"""

from __future__ import annotations

import re
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from .. import config, register, signing
from ..applies import write as applies
from ..kernelparts import write as kernelparts
from ..util import parse_json, sha256_hex
from . import build, files, makers, meta, report

NEW, KEPT, MISSING = "new", "kept", "missing"
OFFER_DAYS = 2  # how old a batch may be when it is offered
APPROVE_DAYS = 14  # and when a person approves it. A release is good for as long

_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ADDRESS = re.compile(r"https://[!-~]{1,500}")
_GROUP = re.compile(r"rows/[a-z0-9][a-z0-9._-]{0,31}-[A-Za-z0-9][A-Za-z0-9._-]{0,31}\.jsonl\.gz|attacks/[a-z0-9][a-z0-9._-]{0,63}\.jsonl\.gz|meta|signals\.json\.gz|kernel\.jsonl\.gz|applies/[a-z0-9][a-z0-9._-]{0,31}-[A-Za-z0-9][A-Za-z0-9._-]{0,31}\.jsonl\.gz")
_LABEL = re.compile(r"[a-z][a-z0-9-]{1,39}(?: [a-z0-9][a-z0-9._-]{0,39})?")
# One file of these feeds after the other is asked for, and each has a state of its own.
_IN_PARTS = {build.ALPINE, build.ALMALINUX, build.ROCKY, build.AMAZON, build.SUSE, build.APPLIES}
# These are made by this program itself, and no publisher stands behind them.
_OWN = {build.KERNEL: kernelparts.FEED, build.APPLIES: applies.FEED}

_FORM: dict[str, Any] = {
    "format": lambda v: v == build.MANIFEST_FORMAT,
    "made_on": lambda v: _is(_DAY, v) and date.fromisoformat(v) is not None,
    "previous": lambda v: v is None or _has(v, {"content_version": lambda n: _number(n, 1, signing.MAX_PLAUSIBLE_VERSION), "index_sha256": lambda t: _is(_SHA256, t), "bundles": _objects}),
    "accepted_moves": lambda v: isinstance(v, list) and all(group == report.NEW or _is(_GROUP, group) for group in v),
    "held_back": lambda v: isinstance(v, list) and len(v) <= 1000 and all(isinstance(t, str) and len(t) <= 400 and t.isprintable() and _is(_GROUP, t.partition(": ")[0]) for t in v),
    "feeds": lambda v: isinstance(v, list) and len(v) <= 300 and all(_has(state, _FEED) for state in v),
    "bundles": lambda v: _objects(v) and len(v) > 0,
}
_FEED: dict[str, Any] = {
    "name": lambda v: v in (*build.FEEDS, "meta", *_OWN) or _maker(v),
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


def _maker(name: Any) -> bool:
    """Whether this is a source of rows about Windows, systems, programs or libraries."""
    from ..gather import steps

    return isinstance(name, str) and (name in steps.names() or _has_feed(register.load(), name))


def _has_feed(known: register.Register, name: str) -> bool:
    try:
        known.of_feed(name)
    except register.NotAllowed:
        return False
    return True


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


def _belongs(entry: dict[str, Any], name: str, part: str) -> bool:
    """Whether a file is one of a feed, or of the part of it that is asked for on its own."""
    if name in ("meta", *_OWN):
        return entry["kind"] == name and (not part or part == f"{entry['distro']}-{entry['release']}")
    if entry["kind"] in _OWN:
        return False
    if entry["kind"] == "meta" or entry["feed"] not in (build.feeds_of(name) if name in build.FEEDS else (name,)):
        return False
    if name == build.SUSE and part:
        return any(entry["distro"] == distro and (entry["release"] + ".").startswith(f"{major}.") for distro, major in config.SUSE_OVAL_FILES.get(part, ()))
    return not part or entry.get("release") == part


def _held(manifest: dict[str, Any]) -> set[str]:
    """What keeps its older files, or has none, because too much moved (build.py)."""
    return {text.partition(": ")[0] for text in manifest["held_back"]}


def _group_of(name: str, part: str, group: str) -> bool:
    """Whether a held group is one of a feed. Its file can be missing, so only its name tells."""
    if name == build.APPLIES:
        return group == f"{name}/{part}.jsonl.gz"
    if name == "meta" or group == "meta" or name == build.KERNEL:
        return name == group
    if name not in build.FEEDS:
        return group.startswith("rows/")
    if not group.startswith("rows/"):
        return name in build.LISTS
    return group.removeprefix("rows/").rpartition("-")[0] in build.in_files(name)


def _feeds(manifest: dict[str, Any]) -> list[str]:
    """Whether the state of each list is what the files say. The first page tells from it how old each list is and whether it was read."""
    kept = {(e["path"], e["sha256"]) for e in (manifest["previous"] or {"bundles": []})["bundles"]}
    left = {e["path"]: e for e in manifest["bundles"]}
    held, latest = _held(manifest), _latest(manifest)
    out, seen = [], set()
    for state in manifest["feeds"]:
        name, label = state["name"], state["label"]
        first, _, part = label.partition(" ")
        if label in seen or first != ("titles" if name == "meta" else name) or part and name not in _IN_PARTS:
            out.append(f"the list {label} has another name or stands twice")
        seen.add(label)
        of_maker = name not in (*build.FEEDS, "meta", *_OWN)
        if state["feed"] not in ((*meta.FEEDS.values(), makers.CVE_LIST) if name == "meta" else (_OWN[name],) if name in _OWN else build.feeds_of(name) if not of_maker else (state["feed"] if _has_feed(register.load(), state["feed"]) else name,)):
            out.append(f"the list {label} has another feed")
        mine = [e for e in left.values() if _belongs(e, name, part)]
        for entry in mine:
            del left[entry["path"]]
        is_held = any(_group_of(name, part, group) for group in held)
        mine = [e for e in mine if report.group_of(e["path"]) not in held]
        times = {e["feed_time"] for e in mine}
        if (state["status"] == NEW) != (state["message"] == ""):
            out.append(f"the list {label} has a message that does not fit its state")
        if not mine and (of_maker and state["status"] != NEW or is_held):
            # A maker that gave nothing has no file of its own. Its state can only say that something is missing.
            if state["feed_time"] is not None and date.fromisoformat(state["feed_time"][:10]) > latest:
                out.append(f"the list {label} is from {state['feed_time']}, and the batch was made on {manifest['made_on']}")
            continue
        if bool(mine) != (state["status"] != MISSING) and not of_maker:
            out.append(f"the list {label} is called {state['status']}, and there are {len(mine)} files of it")
        elif not mine and of_maker:
            out.append(f"the list {label} is called {state['status']}, and there are no files of it")
        elif state["feed_time"] != max(times, default=None) and not is_held or state["status"] == NEW and len(times) != 1 and not of_maker:
            out.append(f"the list {label} is from another time than its files")
        # Of a maker some files can be new and others kept. Titles in use can get those of new files (build.py, _add_titles).
        same = [(e["path"], e["sha256"]) in kept for e in mine]
        if state["status"] == KEPT and not all(same) and not (of_maker and any(same)) and not (name == "meta" and kept):
            out.append(f"the list {label} is called kept, and its files are others than the ones in use")
    for entry in manifest["bundles"]:
        if report.group_of(entry["path"]) in held and (entry["path"], entry["sha256"]) not in kept:
            out.append(f"{entry['path']} is called held back, and it is not the file in use")
    return out + ([f"no list says where {', '.join(sorted(left)[:3])} comes from"] if left else [])


def _latest(manifest: dict[str, Any]) -> date:
    return date.fromisoformat(manifest["made_on"]) + timedelta(days=1)


def _heads(manifest: dict[str, Any], directory: Path) -> list[str]:
    """Whether each new file calls itself what this program calls it: the address behind a row is the page that a person opens to check it."""
    kept = {(e["path"], e["sha256"]) for e in (manifest["previous"] or {"bundles": []})["bundles"]}
    latest = _latest(manifest)
    out = []
    for entry in manifest["bundles"]:
        if (entry["path"], entry["sha256"]) in kept:
            continue
        head = files.head(directory, entry)
        if head != build.head_of(entry, head):
            out.append(f"the head of {entry['path']} is not the one that this program writes")
        if not _is(_TIME, entry["feed_time"]) or date.fromisoformat(entry["feed_time"][:10]) > latest:
            out.append(f"{entry['path']} is from {entry['feed_time'][:40]!r}, and the batch was made on {manifest['made_on']}")
        # The silence of a list about attacks counts from this day on.
        if (read_on := head.get("read_on")) is not None and not (_is(_DAY, read_on) and date.fromisoformat(read_on) <= latest):
            out.append(f"{entry['path']} was read on {str(read_on)[:40]!r}, and the batch was made on {manifest['made_on']}")
    return out


def problems(manifest: dict[str, Any], directory: Path, index: bytes | None, *, today: date, oldest: int | None = None, same_release: bool = False) -> list[str]:
    """Where a manifest of the right form does not fit its files, the index in use or the calendar. index are the bytes of the index in use."""
    return _made(manifest, today, oldest) + _previous(manifest, index, same_release) + _feeds(manifest) + _heads(manifest, Path(directory))
