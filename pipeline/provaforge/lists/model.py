"""What a reader of a list produces, and the rules for text that comes from the web."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable

from .. import config
from ..bundles.meta import one_line
from ..bundles.model import MAX_UNUSABLE_ALWAYS, MAX_UNUSABLE_SHARE, FeedError, Notes, short_id
from ..util import split_url, truncate

FORMAT = "1.0"
_DAY = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])", re.ASCII)
_VERSION = re.compile(r"[!-~]{1,120}", re.ASCII)
_CWE = re.compile(r"CWE-[1-9][0-9]{0,5}", re.ASCII)
_VECTOR = re.compile(r"CVSS:[34]\.[01]/[A-Za-z0-9:./-]{1,240}", re.ASCII)


@dataclass
class Made:
    """Everything one list holds, before it becomes a file."""

    lines: dict[str, dict[str, Any]] = field(default_factory=dict)  # id -> line, "id" included
    entries: int = 0  # how many entries were read
    unusable: Notes = field(default_factory=Notes)  # those that did not have the known form
    notes: Notes = field(default_factory=Notes)  # what was left out on purpose
    time: str | None = None  # when the data says that it was made, if it does
    version: str = ""  # which edition or model the data is of, when its values are only comparable within one

    def add(self, line: dict[str, Any]) -> None:
        identifier = line["id"]
        if identifier in self.lines:
            raise FeedError(f"{identifier} stands twice")
        self.lines[identifier] = line

    def check(self, name: str, least: int) -> None:
        """Raise FeedError when the list is too small or too much was not understood."""
        if len(self.lines) < least:
            raise FeedError(f"{name}: only {len(self.lines)} lines, at least {least} are expected. The source is cut off or has another structure")
        unusable = len(self.unusable)
        if unusable > max(MAX_UNUSABLE_ALWAYS, self.entries * MAX_UNUSABLE_SHARE):
            first = self.unusable.as_list()[0]
            raise FeedError(f"{name}: {unusable} of {self.entries} entries do not have the known form, for example: {first['reason']}: {first['examples'][0]}")  # type: ignore[index]


def text(value: object, limit: int = 300) -> str:
    """One line without control and hidden characters, cut at a word. An empty text for anything that is no text."""
    return truncate(one_line(value[: limit * 8]), limit) if isinstance(value, str) else ""


def day(value: object) -> str | None:
    """A calendar day, "2026-12-25", or None."""
    if not isinstance(value, str) or not _DAY.fullmatch(value[:10]):
        return None
    try:
        datetime.strptime(value[:10], "%Y-%m-%d")
    except ValueError:
        return None
    return value[:10]


def version(value: object) -> str | None:
    """A version as the source writes it, or None for anything with a space or a sign outside printable ASCII."""
    return value if isinstance(value, str) and _VERSION.fullmatch(value) else None


def web(value: object) -> str | None:
    """An https address that a report may show, or None. Never one of the four excluded vendors."""
    if not isinstance(value, str) or len(value) > 500 or not value.isascii() or not value.isprintable() or re.search(r"[\s\"'<>\\]", value):
        return None
    parts = split_url(value)
    if parts is None or parts.scheme != "https" or not parts.hostname or parts.username or parts.password or config.host_is_denied(parts.hostname):
        return None
    return value


def cwes(values: Iterable[object]) -> list[str]:
    found = {v for v in values if isinstance(v, str) and _CWE.fullmatch(v)}
    return sorted(found, key=lambda v: int(v[4:]))


def vector(value: object) -> str | None:
    return value if isinstance(value, str) and _VECTOR.fullmatch(value) else None


def cves(values: Iterable[object]) -> list[str]:
    """The CVE ids among identifiers, without "CVE-", in order."""
    return sorted({short for v in values if (short := short_id(v))})


def put(line: dict[str, Any], **fields: Any) -> dict[str, Any]:
    """Add the fields that have a value. False and 0 are values, None and empty ones are not."""
    line.update({key: value for key, value in fields.items() if value is not None and value != "" and value != [] and value != {}})
    return line
