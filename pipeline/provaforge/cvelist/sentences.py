"""Versions in sentences: "FortiOS 6.4.0, 6.2.0 to 6.2.3, 6.0.9 and below".

Fortinet and Palo Alto wrote their records like that until about 2021, and the
notices of Fortinet still have such a note. The grammar below is closed: a list
of versions, ranges and ends, nothing else. Reading stops at the first word that
is not in it. When a version stands behind that word, the rest is unknown and the
answer says so, because it can be an exception.

"6.0.9 and below" is read as the branch 6.0 up to 6.0.9. Whether 5.6 is meant too
is not said, and in several cases the notice of the maker shows that a repair for
5.6 exists. So nothing is said about older branches.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_V = r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}(?:-h[0-9]{1,3})?(?![0-9])"
_B = r"[0-9]{1,2}\.[0-9]{1,2}(?![0-9]|\.[0-9])"
_DOWN = r"(?:,\s*)?(?:and|or)\s+(?:all\s+)?(?:below|before|earlier|prior|lower|older)(?:\s+(?:versions?|releases?))?"
_ITEMS = re.compile(
    rf"""(?P<heading>{_B}\s*[-:]\s*(?={_V}))
    |(?P<first>{_V})\s*(?:to|through|thru|until|up\s+to|->?)\s*(?P<last>{_V})
    |(?P<until>{_V})\s*{_DOWN}(?!\s+until)
    |(?:before|below|prior\s+to|<)\s*(?P<before>{_V})
    |(?P<one>{_V})
    |(?P<branch>{_B})(?:\.x|\.\*)?(?:\s+all(?:\s+(?:affected\s+)?versions?)?|(?<=\.x)|(?<=\.\*))
    |(?P<filler>[\s,;:&.]+|(?:and|or|all|versions?|releases?|branch(?:es)?)(?![a-z0-9]))
    """,
    re.VERBOSE | re.IGNORECASE,
)
_NOT = re.compile(r"(?:\s+versions?)?\s+(?:(?:are|is)\s+)?not\b", re.IGNORECASE)
_ANY = re.compile(r"[0-9]{1,2}\.[0-9]{1,2}")
_UPGRADE = re.compile(r"upgrade\s+to\s+", re.IGNORECASE)
_GOOD = re.compile(rf"(?:{_V}|[\s,;:.&/]+|(?:the|following|versions?|releases?|or|and|above|later|newer|higher|upcoming|firmware|branch|patch)(?![a-z0-9])|{_B}(?=\s+branch))", re.IGNORECASE)


@dataclass
class Sentence:
    ranges: set[tuple[str, str]] = field(default_factory=set)  # (first, last one that is affected)
    before: set[str] = field(default_factory=set)  # the first good one of its branch
    listed: set[str] = field(default_factory=set)
    branches: set[str] = field(default_factory=set)  # every version of a branch
    unsure: bool = False  # something about other versions was not said or not understood

    @property
    def empty(self) -> bool:
        return not (self.ranges or self.before or self.listed or self.branches)


def segments(text: str, names: tuple[str, ...], others: re.Pattern[str]) -> list[str]:
    """The parts of a text that are about one of names. Without any name in it the whole text is.

    A text such as "FortiOS 6.0.2 and before, FortiADC 6.1.0" is cut in front of every name. The notices of Fortinet have
    lost their line breaks, so a name can stand right behind a number.
    """
    found = [(m.start(), m.end(), m.group(0).lower()) for m in others.finditer(text)]
    if not found:
        return [text]
    out = []
    for (_, start, name), (end, _, _) in zip(found, [*found[1:], (len(text), 0, "")]):
        if name in names:
            out.append(text[start:end])
    return out


def affected(part: str) -> Sentence:
    """What one segment says is affected."""
    out, at = Sentence(), 0
    while at < len(part):
        match = _ITEMS.match(part, at)
        if match is None or match.end() == at:
            break
        at = match.end()
        if match["first"]:
            out.ranges.add((match["first"], match["last"]))
        elif match["until"]:
            branch = match["until"].split("-")[0].rpartition(".")[0]
            out.ranges.add((f"{branch}.0", match["until"]))
            out.unsure = True
        elif match["before"]:
            out.before.add(match["before"])
            out.unsure = True
        elif match["one"]:
            out.listed.add(match["one"])
        elif match["branch"] and not _NOT.match(part, at):  # "FortiProxy 7.2 all versions are not affected" (FG-IR-21-248)
            out.branches.add(match["branch"])
    if _ANY.search(part, at):
        out.unsure = True
    return out


def good(text: str, names: tuple[str, ...], products: re.Pattern[str]) -> set[str]:
    """The versions behind "Upgrade to FortiOS", each the first good one of its branch.

    Without the name of a product they count only when the text names no other one.
    """
    out: set[str] = set()
    alone = all(m.group(0).lower() in names for m in products.finditer(text))
    for start in _UPGRADE.finditer(text):
        at, ours = start.end(), alone
        if name := re.compile(rf"(?:the\s+following\s+)?(?P<name>{products.pattern})\s*", re.IGNORECASE).match(text, at):
            at, ours = name.end(), name["name"].lower() in names
        while (match := _GOOD.match(text, at)) and match.end() > at:
            if ours and re.fullmatch(_V, match.group(0)):
                out.add(match.group(0))
            at = match.end()
    return out
