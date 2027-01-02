"""Where a repair is: the pieces of each file that it touches, read from its diff.

The diff of the kernel developers names the function in front of each hunk, and a hunk shows where the next one begins. So
the names come from the diff alone. They are looked up in the source of a build afterwards (ways.py).
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

_HUNK = re.compile(r"@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@ ?(.*)")
_CALL = re.compile(r"([A-Za-z_]\w*)\s*\(")
_TYPE = re.compile(r"(?:(?:static|const|typedef)\s+)*(?:struct|union|enum)\s+(?:__\w+\s+)*([A-Za-z_]\w*)\s*\{?\s*$")
_DATA = re.compile(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:__\w+(?:\([^)]*\))?\s*)*(?:=|;)")
_LEADING = frozenset("static const extern inline __always_inline noinline asmlinkage __visible __init __exit notrace".split())


@dataclass
class Touched:
    """What a repair does to one file."""

    names: set[str] = field(default_factory=set)  # pieces that are there before it
    new: set[str] = field(default_factory=set)  # pieces that it adds
    before: set[str] = field(default_factory=set)  # pieces that the diff shows as they were, changed or not
    unsure: int = 0  # changed lines of which the diff does not say where they are
    said: bool = False  # it changes what a file says about the functions of another one
    is_new: bool = False  # the whole file
    lines: set[str] = field(default_factory=set)  # those that the diff shows as they were, when they say something


def lines_of(text: str) -> set[str]:
    """The lines of a text with two words or more, without the room in front."""
    return {flat for line in text.splitlines() if len(re.findall(r"\w+", flat := " ".join(line.split()))) > 1}


def name_at(line: str) -> str | None:
    """The name of the piece that begins on a line that stands at the left edge, and "" when the line does not have it yet."""
    if found := re.match(r"#\s*define\s+(\w+)", line):
        return found[1]
    if not re.match(r"[A-Za-z_]", line) or re.match(r"\w+\s*:(?!:)", line):  # a label is no piece
        return None
    if found := _TYPE.match(line):
        return found[1]
    flat = line.partition("=")[0] if re.search(r"(?<![=!<>])=(?!=)", line.partition("(")[0]) else ""
    if flat:
        found = _DATA.search(flat + "=")
        return found[1] if found else ""
    for found in _CALL.finditer(line):
        before = line[: found.start()].split()
        if found[1].startswith("__") and (found[1].islower() and _CALL.search(line, found.end()) or found[1].endswith("__")):
            continue
        if all(w in _LEADING for w in before) and re.match(r"(?:[A-Z_0-9]+|DEFINE_\w+|BPF_CALL_\d|SYSCALL_DEFINE\d)$", found[1]):
            first = re.search(r"[A-Za-z_]\w*", line[found.end() :])
            return first[0] if first else found[1]
        return found[1]
    found = _DATA.search(line)
    return found[1] if found else ""


def touched(diff: str) -> dict[str, Touched]:
    """{path before the repair (after it, for a new file): what it does there}."""
    out: dict[str, Touched] = defaultdict(Touched)
    at: Touched | None = None
    old, here, comment = "", None, False
    mine = False  # the piece at this place is one that the repair adds
    macro = goes_on = False  # this place is in a macro, and the line before says that it goes on
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            at, old = None, ""
        elif line.startswith("--- "):
            old = line[4:].split("\t")[0].removeprefix("a/")
        elif line.startswith("+++ ") and at is None:
            path = line[4:].split("\t")[0].removeprefix("b/")
            at = out[path if old == "/dev/null" else old]
            at.is_new = old == "/dev/null"
        elif found := _HUNK.match(line):
            here, comment, mine, macro, goes_on = name_at(found[1]) or None, False, False, False, False
            at.before |= {here} if here else set()
        elif at is not None and line[:1] in (" ", "+", "-"):
            sign, text = line[0], line[1:]
            if sign != "+":
                at.lines |= lines_of(text)
            start, said = name_at(text), False
            if start is not None and not (start == "" and here and text.rstrip().endswith((",", "\\"))):
                if text.rstrip().endswith(";") and "(" in text and "=" not in text and not text.startswith("#"):
                    begins, here, mine, said = None, None, False, True  # a prototype, or EXPORT_SYMBOL(...)
                    at.said |= sign != " "
                else:
                    begins = start
                if begins is not None:
                    here, mine, macro = begins or here, sign == "+", text.startswith("#")
                    if begins and not mine:
                        at.before.add(begins)
            bare = text.strip()
            if sign != " " and bare:
                comment = comment or bare.startswith("/*")
                plain = said or comment or bare.startswith(("//", "*")) or re.match(r"#\s*include\b", bare) is not None or bare == "}"
                if "*/" in bare:
                    comment = False
                if not plain:
                    if (goes_on or bare.endswith("\\")) and not macro:
                        at.unsure += 1  # the diff names the function in front of a macro, and never the macro
                    elif here:
                        (at.new if mine else at.names).add(here)
                    elif start is None or start == "":
                        at.unsure += 1
            goes_on = text.rstrip().endswith("\\")
            if text.startswith("}") and sign != "+" or text.startswith("}") and mine:
                here, mine = None, False
    for t in out.values():
        # A changed first line stands in the diff twice: the old one and the new one.
        t.names |= t.new & t.before
        t.new -= t.before
    return dict(out)
