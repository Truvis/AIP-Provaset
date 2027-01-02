"""applies/<distro>-<release>.jsonl.gz: checking the readable form, and reading the bundle back."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from ..bundles import files
from ..bundles.model import FeedError
from ..util import parse_json
from . import rules, whole

DATA = whole.DATA
# What every header says, and the page about the flaws of each distribution.
FEED, LICENCE = "provaset-readers", "LicenseRef-Provaset"
URLS = whole.URLS


def path_of(distro: str, release: str) -> str:
    return f"applies/{distro}-{release}.jsonl.gz"


@dataclass(frozen=True)
class Contents:
    """The file, read back."""

    header: dict[str, Any]
    conditions: dict[str, dict[str, Any]]
    takes: dict[tuple[str, str], str]  # (package, CVE without its first four letters) to what it takes, as text: an entry for each line about it

    def __len__(self) -> int:
        return len(self.takes)

    @property
    def path(self) -> str:
        return path_of(self.header["distro"], self.header["release"])

    def proven(self) -> set[str]:
        return {name for name, c in self.conditions.items() if c["proven"]}


def read(raw: bytes, origin: str) -> Contents:
    """The file with every check that the scanner makes too."""
    try:
        if not raw.endswith(b"\n"):
            raise ValueError("it is cut off")
        lines = [parse_json(line) for line in raw.removesuffix(b"\n").split(b"\n")]
        found = rules.errors(lines)
        if found:
            raise ValueError("; ".join(found[:3]) + (f" and {len(found) - 3} more" if len(found) > 3 else ""))
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FeedError(f"{origin} does not say what flaws take: {exc}") from None
    n = lines[0]["conditions"]
    takes: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for line in lines[1 + n :]:
        for cve in line["ids"]:
            takes[line["package"], cve].append([line["versions"], line["all"], bool(line["checked_by"])])
    return Contents(lines[0], {c["condition"]: c for c in lines[1 : 1 + n]}, {key: json.dumps(found) for key, found in takes.items()})


def sources() -> list[Path]:
    """The files of every release about which something was read. One whose answers all come from packets is not on the disk."""
    return [DATA / f"{release}.jsonl" for release in whole.releases(DATA)]


def raw_of(path: Path) -> bytes:
    """The readable form of a file. One of ours has the answers of its packets in it, when there are any."""
    if path.parent == DATA and (lines := whole.lines_of(path.stem, DATA)) and (not path.is_file() or whole.has_packets(path.stem, DATA)):
        return b"".join(files.dump(line) + b"\n" for line in lines)
    return path.read_bytes()


def check(path: Path, today: date | None = None) -> tuple[Contents, list[str]]:
    """The readable form, and what a person should look at in it."""
    raw = raw_of(path)
    contents = read(raw, str(path))
    if path.stem != f"{contents.header['distro']}-{contents.header['release']}":
        raise FeedError(f"{path} says that it is about {contents.header['distro']} {contents.header['release']}")
    return contents, rules.warnings([parse_json(line) for line in raw.splitlines()], today)


def write(sources: list[Path], out: Path, time: str | None = None) -> list[dict[str, Any]]:
    """Pack some files into a directory for --prepared, and return their entries for an index."""
    entries = []
    for source in sources:
        contents, _ = check(source)
        raw = raw_of(source)
        if time:
            head, rest = raw.split(b"\n", 1)
            raw = files.dump({**parse_json(head), "feed_time": time}) + b"\n" + rest
            contents = read(raw, str(source))
        h = contents.header
        entries.append(files.write(out, contents.path, raw, raw.count(b"\n") - 1, h, distro=h["distro"], release=h["release"]))
    return entries
