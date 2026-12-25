"""The head of a report: its title and the lines about CVEs, activity and status.

A report is Markdown. Its first line is the title, then follow lines of the form
"- **Name**: text", each on one line, up to the first heading of the second level.
Everything here is text from outside. It is taken apart and never followed.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

MAX_HEAD_CHARS = 64 * 1024
MAX_LINE_CHARS = 8 * 1024
MAX_TITLE_CHARS = 300

CVES, ACTIVITY, STATUS = "CVEs", "Activity", "Status"
FIELDS = (CVES, ACTIVITY, STATUS)

_FIELD_RE = re.compile(r"- \*\*([^*\n]{1,40})\*\*:[ \t]*(.*)")
# The one spelling of an id that the scanner knows: no leading zero in a long number.
CVE_RE = re.compile(r"(?<![A-Za-z0-9_-])CVE-[0-9]{4}-(?:[1-9][0-9]{4,11}|[0-9]{4})(?![A-Za-z0-9_-])", re.ASCII)


@dataclass(frozen=True)
class Head:
    title: str = ""
    # The text of each of FIELDS that stands in the head exactly once.
    lines: dict[str, str] = field(default_factory=dict)
    # Why the head cannot be believed as a whole.
    problems: tuple[str, ...] = ()
    # CVEs that the report names anywhere but in its CVEs line.
    elsewhere: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {"title": self.title, "lines": self.lines, "problems": list(self.problems), "elsewhere": list(self.elsewhere)}

    @classmethod
    def from_dict(cls, value: dict) -> "Head":
        lines = {name: text for name, text in value["lines"].items() if name in FIELDS and isinstance(text, str)}
        return cls(str(value["title"]), lines, tuple(map(str, value["problems"])), tuple(map(str, value["elsewhere"])))


def cves_in(text: str) -> list[str]:
    """The CVE ids in a text, each once, in the order of the text."""
    return list(dict.fromkeys(CVE_RE.findall(text)))


def hidden_character(text: str) -> bool:
    """True when a text holds a character that is not shown, that reorders text or that ends a line."""
    return any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") for c in text)


def parse_head(source: bytes) -> Head:
    """Read the head of a report. What cannot be read is a problem and never a guess."""
    try:
        text = source.decode("utf-8")
    except UnicodeDecodeError:
        return Head(problems=("the report is not UTF-8 text",))
    lines = text.removeprefix("\ufeff").replace("\r\n", "\n").split("\n")
    problems: list[str] = []

    title = ""
    if lines[0].startswith("# "):
        title = " ".join(lines[0][2:].replace("`", "").split(" ")).strip()
    if not title:
        problems.append("the first line is no title")
    elif len(title) > MAX_TITLE_CHARS or hidden_character(title):
        title = ""
        problems.append("the title is too long or has characters that are not shown")

    end = next((number for number, line in enumerate(lines) if number and line.startswith("## ")), None)
    head = lines[1:end]
    if end is None or sum(len(line) + 1 for line in head) > MAX_HEAD_CHARS:
        problems.append("the head has no end, or it is too long")
        head = []

    found: dict[str, list[str]] = {name: [] for name in FIELDS}
    for number, line in enumerate(head):
        match = _FIELD_RE.fullmatch(line)
        if match is None or match.group(1) not in FIELDS:
            continue
        name, value = match.group(1), match.group(2).strip()
        found[name].append(value)
        following = head[number + 1] if number + 1 < len(head) else ""
        if following.strip() and not following.startswith("- "):
            problems.append(f"the {name} line goes on in the next line")
        if len(value) > MAX_LINE_CHARS:
            problems.append(f"the {name} line is too long")
        if hidden_character(value):
            problems.append(f"the {name} line has characters that are not shown")
    for name, values in found.items():
        if head and len(values) != 1:
            problems.append(f"the head has {len(values) or 'no'} {name} line{'s' if len(values) != 1 else ''}")
    single = {name: values[0][:MAX_LINE_CHARS] for name, values in found.items() if len(values) == 1}
    in_line = set(cves_in(single.get(CVES, "")))
    elsewhere = tuple(sorted(set(CVE_RE.findall(text)) - in_line))
    return Head(title, single, tuple(dict.fromkeys(problems)), elsewhere)
