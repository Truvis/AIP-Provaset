"""The head of a report: its title and the lines about CVEs, activity and status.

A report is Markdown. Its first line is the title, then follow lines of the form
"- **Name**: text", each on one line, up to the first heading of the second level.
Only three of them are kept. The others can take trust away and never add any.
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
# On 2026-12-25 all 351 reports had only lines of this form in the head, with 13 names. A
# new name is no problem, except one that could speak about our three lines or take the
# report back. Text of any other form is where a site puts a notice, so it is a problem.
_SPEAKS_OF_IT_RE = re.compile(r"cve|activity|status|exploit|correct|retract|withdr|supersed|obsolete|invalid|disput|reject|duplicate|replac|notice|note\b|warning|erratum|errata", re.IGNORECASE)
_TAKEN_BACK_RE = re.compile(r"\b(?:retract(?:ed|ion)|withdrawn|withdrawal|superseded|debunked|obsolete|rejected|duplicate|merged into|correction|disputed)\b", re.IGNORECASE)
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


# A sentence that denies the use. rule.py asks it about the CVEs line, and here it is asked
# about the lines that sum the report up: they prove nothing, but they can contradict.
DENIAL_RE = re.compile(
    r"\b(?:not|never)\s+(?:yet\s+|been\s+|be\s+|being\s+|actually\s+|known\s+to\s+be\s+|believed\s+to\s+be\s+)*(?:used|exploited|abused|leveraged|involved|seen|observed|part\s+of)\b"
    r"|\b(?:wasn|isn|weren|aren|hasn|haven)['\u2019]t\s+(?:been\s+)?(?:used|exploited|abused|leveraged|involved|seen|observed)\b"
    r"|\bno\s+(?:evidence|sign|signs|indication|proof|known|reported|use|exploitation|abuse)\b[^.;]{0,300}\b(?:use|used|using|exploit\w*|abuse\w*|link\w*)\b"
    r"|\bno\s+(?:use|exploitation|abuse)\b|\b(?:unused|unexploited)\b"
    r"|\b(?:does|do)(?:\s+not|n['\u2019]t)\s+exist\b|\bnon-?existent\b",
    re.IGNORECASE,
)
_NOBODY_SAW_IT_RE = re.compile(r"\bno\s+(?:source|vendor|publisher|one|report)\b[^.;]{0,300}\b(?:exploit\w*|abuse\w*)\b", re.IGNORECASE)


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
    elif _TAKEN_BACK_RE.search(title):
        problems.append("the title reads as if the report was taken back")

    end = next((number for number, line in enumerate(lines) if number and line.startswith("## ")), None)
    head = lines[1:end]
    if end is None or sum(len(line) + 1 for line in head) > MAX_HEAD_CHARS:
        problems.append("the head has no end, or it is too long")
        head = []

    found: dict[str, list[str]] = {name: [] for name in FIELDS}
    summed_up: list[str] = []
    for number, line in enumerate(head):
        match = _FIELD_RE.fullmatch(line)
        if match is None:
            if line.strip():
                problems.append("the head has a line that is not of the form \"- **Name**: text\"")
            continue
        if match.group(1) not in FIELDS:
            if _SPEAKS_OF_IT_RE.search(match.group(1)):
                problems.append("the head has a line that could change what the others say, and the rule does not know it")
            if match.group(1) in ("Confidence", "Description"):
                summed_up.append(match.group(2))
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
    if in_line and any(DENIAL_RE.search(text_) or _NOBODY_SAW_IT_RE.search(text_) for text_ in summed_up):
        problems.append("the Confidence or the Description line denies a use")
    elsewhere = tuple(sorted(set(CVE_RE.findall(text)) - in_line))
    return Head(title, single, tuple(dict.fromkeys(problems)), elsewhere)
