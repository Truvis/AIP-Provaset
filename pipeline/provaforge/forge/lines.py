"""Which form of a line opens a flaw, in words on which two readers can agree, and the pattern that code makes from them.

"Substitutions that use a back reference or a variable as the first segment are affected": each reader would write another
pattern for that, and a pattern of one reader proves nothing. So a claim says which word of the line is meant (argument),
how it is tested (begins_with, contains, equals) and with what: a text, or one of two closed words for what changes with
each request (lines.yaml). Code makes the pattern, and it makes two lines to try it on, because pages hardly ever print one.

What these words cannot say, such as what a capture lets through, stays a condition that no test can hold.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

TESTS = ("begins_with", "contains", "equals")
REFERENCE, VARIABLE = "<back reference>", "<variable>"
# How a reader can write the two closed words: "$1", "$N", "a backreference", "%{HTTP_HOST}", "variables"
_REFERENCE = re.compile(r"[$%](?:[0-9]|n)|<?back[ -]?references?>?(?: *\(.*\))?", re.IGNORECASE)
_VARIABLE = re.compile(r"[$%][{][^{}]*[}]|<?(?:server[ -])?variables?>?(?: *\(.*\))?", re.IGNORECASE)


@lru_cache(maxsize=1)
def table() -> dict[str, Any]:
    return yaml.safe_load((Path(__file__).with_name("lines.yaml")).read_text(encoding="utf-8"))["programs"]


def of_a_line(claim: dict[str, Any]) -> bool:
    """Whether a claim speaks about one word of a line with several."""
    return claim.get("argument") is not None and claim["test"] in TESTS


def word(value: str) -> str:
    """One value of such a claim in the form in which two of them are compared."""
    text = " ".join(value.split()).strip("`'\"")
    return REFERENCE if _REFERENCE.fullmatch(text) else VARIABLE if _VARIABLE.fullmatch(text) else text


_NAMED = {REFERENCE: re.compile(r"back[ -]?referenc|[$%][0-9]", re.IGNORECASE), VARIABLE: re.compile(r"variable|[$%][{]", re.IGNORECASE)}


def named(value: str, text: str) -> bool | None:
    """Whether the pages speak of one of the two closed words at all. None when the value is a text of its own."""
    return bool(_NAMED[word(value)].search(text)) if word(value) in _NAMED else None


def problem(program: str | None, claim: dict[str, Any]) -> str | None:
    """Why no pattern can be made from a claim, for a person, or None."""
    known = table().get(program or "")
    if known is None:
        return f"nobody has written down how the lines of {program or 'this program'} are written (forge/lines.yaml)"
    if not [v for v in claim["values"] if v.strip()]:
        return "no claim says what the word of the line begins with or contains"
    strange = next((word(v) for v in claim["values"] if re.fullmatch(r"<[^<>]*>", word(v)) and word(v) not in known["words"]), None)
    return f"{strange} is no word that stands for a part of a line" if strange else None


def match(program: str, claim: dict[str, Any]) -> dict[str, Any]:
    """{argument, pattern} of a form: the word of the line, 0 for the first one, and the pattern for it."""
    words = table()[program]["words"]
    kind = "whole" if claim["test"] == "equals" else "pattern"
    parts = [words[w].get(kind, words[w]["pattern"]) if w in words else re.escape(w) for w in dict.fromkeys(word(v) for v in claim["values"] if v.strip())]
    any_of = parts[0] if len(parts) == 1 else "(" + "|".join(parts) + ")"
    # "As the first segment": the slash in front of it belongs to no segment.
    pattern = {"begins_with": f"^/?{any_of}", "contains": any_of, "equals": f"^{any_of}$"}[claim["test"]]
    return {"argument": claim["argument"] - 1, "pattern": pattern}


def examples(program: str, key: str, claim: dict[str, Any]) -> list[dict[str, Any]]:
    """One line with the form of the claim and one without it, or none when the line of this kind is not written down. They
    try the pattern and not the claim: whether such a line opens the flaw is what the pages say."""
    line = table()[program]["lines"].get(key.lower())
    if line is None or line["word"] != claim["argument"]:
        return []
    words, out = table()[program]["words"], []
    for value in dict.fromkeys(word(v) for v in claim["values"] if v.strip()):
        shown = words[value]["example"] if value in words else value
        shown = shown if claim["test"] != "contains" else f"{line['plain']}-{shown}"
        out.append({"key": key, "args": [shown if part == "{}" else part for part in line["line"]], "open": True})
    return [*out, {"key": key, "args": [line["plain"] if part == "{}" else part for part in line["line"]], "open": False}]


def is_one(args: list[str], words: int = 1) -> bool:
    """Whether what stands behind the name of a directive on a page is a line of it and not the rest of a sentence: its first word is a
    path or a pattern, and the word that counts is there."""
    return len(args) >= words and re.search(r"[\^$*/\\(){}|%]|\[", args[0]) is not None


def inside(program: str) -> str:
    """The pattern for the names of blocks in which a line is not one of the whole server."""
    return table()[program]["inside"]


def a_place(program: str, where: str) -> str:
    """The blocks around a line that stands there, as the scanner writes them."""
    return table()[program]["places"][where]


def stands(program: str, where: str | None, context: str) -> bool:
    """Whether a line that stands in these blocks is where the form wants it."""
    return where is None or (re.search(inside(program), context) is not None) == (where == "directory")
