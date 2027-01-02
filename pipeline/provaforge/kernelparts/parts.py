"""In which part of a kernel a flaw is: the files of its record, looked up in each source tree."""

from __future__ import annotations

import re
from typing import Iterable, Sequence

from .kbuild import UNSURE, Rule
from .tree import SOURCES, Tree, shorter

# Files that become no part of any kernel: programs for people, and those that build a kernel.
_BESIDE = re.compile(r"(tools|scripts)/")
_TEXT = re.compile(r"Documentation/")
_CODE = (*SOURCES, ".h", ".inc", ".dts", ".dtsi")
NOBODY_KNOWS = Rule("", frozenset({UNSURE}))
# A header that more parts than this take in belongs to no part. That is so for 1 of 100
# flaws, and all of these parts would be half of the file.
WIDE = 60

# What stands for one CVE in one tree: the rules of its files. Empty means that none of
# them becomes a part of a kernel. NOBODY_KNOWS is among them when a file cannot be placed.
Place = frozenset[Rule]


def place(files: Iterable[str], tree: Tree, others: Sequence[Tree]) -> Place:
    """others are the trees that are asked for a file that this one does not have, the nearest first.

    A record names the files as they are called in the newest kernel. An older one can
    have the same code under another name, so nothing is concluded from the settings
    of a rule that another tree has. The name of the part still leads to it.
    """
    files = list(files)
    code = [f for f in files if f.endswith(_CODE) and not _TEXT.match(f)]
    if not code:
        beside = [f for f in files if _BESIDE.match(f)]
        return frozenset() if beside and len(beside) == len(files) else frozenset({NOBODY_KNOWS})
    found: set[Rule] = set()
    for file in code:
        if _BESIDE.match(file):
            continue
        rules = tree.of(file)
        if rules is None:
            rules = next((r for r in (other.of(file) for other in others) if r is not None), None)
            rules = frozenset(Rule(r.module, r.needs | {UNSURE}, r.piece) for r in rules) if rules is not None else frozenset({NOBODY_KNOWS})
        found |= rules
    found = set(shorter(found))
    return frozenset(found) if len(found) <= WIDE else frozenset({NOBODY_KNOWS})


def nearest(name: str, trees: Sequence[Tree]) -> list[Tree]:
    """The other trees with sources, the newer ones first: from this one up, then down."""
    whole = [t for t in trees if t.complete]
    key = lambda t: tuple(int(n) for n in t.name.split("."))  # noqa: E731
    whole.sort(key=key)
    me = next((t for t in trees if t.name == name), None)
    like = me.like if me is not None and me.like else name
    at = tuple(int(n) for n in like.split("."))
    up, down = [t for t in whole if key(t) >= at and t.name != name], [t for t in whole if key(t) < at]
    return up + down[::-1]

