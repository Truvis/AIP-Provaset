"""Which versions a text of a CSAF document means.

The format leaves the text open, and the makers write "vers:intdot/>=4.0|<5.2",
"<V7.1_SP2", ">=8.0.2|<=8.0.5", "< 1.5.0" and "All versions < V14". A span says
the same in one form. What this file does not understand gives None, and then
nobody guesses: the version is unknown.

The versions themselves stay as they are written, without the "V" in front and
with a space for each "_". How two of them compare depends on the maker and is
decided in versions.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_ALL = re.compile(r"(?:vers:[a-z]+/)?(?:\*|all|all[ _]versions?|any|vers:all/\*)", re.IGNORECASE)
_WORDS = re.compile(r"all[ _]versions?[ _]*(?=[<>=])", re.IGNORECASE)
_PART = re.compile(r"\s*(<=|>=|<|>|=)\s*([^<>=|]+?)\s*(?=[<>=|]|$)")
# A version begins with a number, with one letter in front of it at most. Words such as "serial number" are no version.
_VERSION = re.compile(r"[A-Za-z]{0,2}[0-9][0-9A-Za-z.()\- +/:]{0,60}")


@dataclass(frozen=True)
class Span:
    """The versions from low to high. "" is an open end. One version has the same text at both ends."""

    low: str = ""
    high: str = ""
    with_low: bool = True
    with_high: bool = False

    @property
    def one(self) -> bool:
        return bool(self.low) and self.low == self.high and self.with_low and self.with_high

    @property
    def everything(self) -> bool:
        return not self.low and not self.high


ALL = Span()


def plain(text: str) -> str | None:
    """A version without its decoration, None when the text is none."""
    text = " ".join(text.replace("_", " ").split())
    text = re.sub(r"^(?:version|ver\.?|release|rel\.?|firmware)\s*(?=[vV]?[0-9])", "", text, flags=re.IGNORECASE)
    text = re.sub(r"^[vV]\.?\s?(?=[0-9])", "", text)
    return text if _VERSION.fullmatch(text) else None


def read(text: str, *, is_range: bool) -> list[Span] | None:
    """The spans in the text of a branch, None when it says something else. [] never comes back."""
    text = text.strip()
    if _ALL.fullmatch(text):
        return [ALL]
    body = _WORDS.sub("", re.sub(r"^vers:[a-z]+/", "", text))
    if text.startswith("vers:") and re.fullmatch(r"[^<>=|]+(?:\|[^<>=|]+)+", body):  # "vers:intdot/1.0.0|1.0.1": two single versions
        single = [plain(part) for part in body.split("|")]
        return None if None in single else [Span(v, v, True, True) for v in single if v]
    if not re.match(r"\s*[<>=]", body):
        # Without a sign a range text is no range that we can trust: "10.1 and earlier" stands in some of them.
        version = plain(body)
        return [Span(version, version, True, True)] if version is not None and not is_range else None
    parts, at = [], 0
    while at < len(body):
        match = _PART.match(body, at)
        if match is None:
            return None
        version = plain(match.group(2))
        if version is None:
            return None
        parts.append((match.group(1), version))
        at = match.end()
        if body[at : at + 1] == "|":
            at += 1
            if at == len(body):
                return None
    return _pair(parts)


def _pair(parts: list[tuple[str, str]]) -> list[Span] | None:
    """Bounds in the order in which they stand: a lower one and the upper one behind it make one span."""
    out: list[Span] = []
    low: tuple[str, str] | None = None
    for sign, version in parts:
        if sign == "=":
            if low is not None:
                return None
            out.append(Span(version, version, True, True))
        elif sign in (">", ">="):
            if low is not None:
                return None  # two lower bounds in a row
            low = (sign, version)
        else:
            if low is None and out:
                return None  # "<1|<2": which one counts is not said
            out.append(Span(low[1] if low else "", version, low is None or low[0] == ">=", sign == "<="))
            low = None
    if low is not None:
        out.append(Span(low[1], "", low[0] == ">=", False))
    return out or None
