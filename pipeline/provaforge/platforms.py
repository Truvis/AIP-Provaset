"""content/platforms.json: until when each release gets security fixes (SPEC section 7.2).

A small table that a person maintains from the pages of the distributions. The
release step copies it into the signed index. A host whose release has ended
gets a finding of its own, because the feeds say nothing about it any more.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from . import config, schemas
from .util import PipelineError, parse_json

FILE = "platforms.json"
ROLLING = "all"  # the release of a distribution that has none
_REF = schemas.INDEX_REF + "#/$defs/platform"
# The os-release ID of each feed's distribution.
_DISTRO = {"redhat": "rhel", "elts": "debian"}


def load(content: Path) -> list[dict[str, Any]]:
    """The checked table, [] when the content directory has none."""
    path = Path(content) / FILE
    if not path.is_file():
        return []
    try:
        document = parse_json(path.read_bytes())
    except ValueError as exc:
        raise PipelineError(f"{path} is not JSON: {exc}") from None
    listed = document.get("platforms") if isinstance(document, dict) else None
    if not isinstance(listed, list) or not listed:
        raise PipelineError(f"{path} has no list of platforms")
    keys = []
    for number, entry in enumerate(listed, 1):
        errors = schemas.schema_errors(_REF, entry)
        if errors:
            raise PipelineError(f"{path}, entry {number}: {errors[0]}")
        try:
            date.fromisoformat(entry["end_of_support"])
        except ValueError:
            raise PipelineError(f"{path}, entry {number}: {entry['end_of_support']} is no day") from None
        keys.append((entry["distro"], entry["release"]))
    if len(set(keys)) != len(keys):
        raise PipelineError(f"{path} names a release twice")
    return listed


def out_of_step(table: list[dict[str, Any]], releases: dict[str, tuple[str, ...]], today: date) -> list[str]:
    """Where the table and the releases that get rows do not fit together any more."""
    if not table:
        return ["content/platforms.json is missing: no host will be told that its release has ended"]
    ends = {(p["distro"], p["release"]): date.fromisoformat(p["end_of_support"]) for p in table}
    out = []
    with_rows = {(_DISTRO.get(feed, feed), release) for feed, names in releases.items() for release in names}
    for distro, release in sorted(with_rows):
        end = ends.get((distro, release))
        if release == ROLLING or (distro, release) in config.NO_END_STATED:
            continue
        if end is None:
            out.append(f"{distro} {release} gets rows and is not in content/platforms.json")
        elif end < today and (distro, release) not in config.ROWS_AFTER_THE_END:
            out.append(f"{distro} {release} gets rows and its support ended on {end}")
    distros = {distro for distro, _ in with_rows}
    for (distro, release), end in sorted(ends.items()):
        if distro in distros and end >= today and (distro, release) not in with_rows:
            out.append(f"{distro} {release} is supported until {end} and gets no rows (BUNDLE_RELEASES in provaforge/config.py)")
    return out
