"""One flaw as a reader gets it: its text, its repair, and the code around it in every version that our systems have.

Two systems whose code is the same on the whole way to a flaw are one case: one answer holds for both. Everything else is a case
of its own, and what differs is shown.
"""

from __future__ import annotations

import difflib
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from . import blocks, repair, repairs
from .blocks import Block, File, Place, Sight
from .pages import Page
from .repairs import Repair
from .sources import Tree, changes, is_code, outside

MOST_TOUCHED = 12  # blocks that a repair changes. With more of them it is a change of the whole program
MOST_LINES = 50  # of one block in front of a reader. Of a longer one its head and the places that matter
AROUND = 9  # lines before and behind such a place
_NAMED = re.compile(r"`([A-Za-z_][\w.>:-]*?)(?:\(\))?`|\b([A-Za-z_]\w*)\(\)|\b([a-z][a-z0-9]*_[a-z0-9_]{2,})\b|\b([\w-]+\.(?:c|cc|cpp|h|py|pl|pm|js|rb|go))\b")


@dataclass
class Spot:
    """A block that matters for a flaw, with the lines that the repair changes."""

    block: Block
    lines: set[int] = field(default_factory=set)


@dataclass
class Case:
    """A flaw in all its systems."""

    program: str
    cve: str
    at: dict[str, str]  # a system to the name of its package
    page: Page
    repairs: list[Repair] = field(default_factory=list)
    spots: dict[str, list[Spot]] = field(default_factory=dict)  # a system to what the repair touches there
    places: dict[str, Place] = field(default_factory=dict)
    groups: list[list[str]] = field(default_factory=list)  # systems with one answer
    named: bool = False  # the place comes from names in its text and not from a repair

    @property
    def files(self) -> list[str]:
        return sorted({spot.block.path for some in self.spots.values() for spot in some})


def code_of(tree: Tree) -> Sight:
    """The code of a version without its tests and documents."""
    return Sight(tree.text, [path for path in tree.raw if is_code(path) and not outside(path) and not path.startswith("debian/")])


def _flat(line: str) -> str:
    return " ".join(line.split())


def _anchor(lines: list[str], want: list[str], near: int) -> int | None:
    """Where a piece of another version stands in a file: the place that most of its lines agree on. None when fewer than half do."""
    votes: Counter[int] = Counter()
    where: dict[str, list[int]] = defaultdict(list)
    for i, line in enumerate(lines):
        where[_flat(line)].append(i)
    asked = [(k, flat) for k, line in enumerate(want) if len(re.findall(r"\w+", flat := _flat(line))) > 1]
    for k, flat in asked:
        for i in where.get(flat, ()):
            for loose in (-2, -1, 0, 1, 2):
                votes[i - k + loose] += 3 - abs(loose)
    if not votes:
        return None
    best = max(votes, key=lambda at: (votes[at], -abs(at - near)))
    hits = sum(any(0 <= best + k + loose < len(lines) and _flat(lines[best + k + loose]) == flat for loose in (-2, -1, 0, 1, 2)) for k, flat in asked)
    return best if 2 * hits >= len(asked) else None


def elsewhere(path: str, paths: list[str]) -> str | None:
    """The same file under another directory, such as lib/Net/Cmd.pm in cpan/libnet/lib/Net/Cmd.pm: the one that has most of the
    path in common. None when there is none, or when two are as good."""
    want = path.split("/")[::-1]
    common = lambda p: next((n for n, (a, b) in enumerate(zip(want, p.split("/")[::-1], strict=False)) if a != b), min(len(want), p.count("/") + 1))  # noqa: E731
    some = sorted(((common(p), p) for p in paths if p.rpartition("/")[2] == want[0]), reverse=True)
    return some[0][1] if some and (len(some) == 1 or some[0][0] > some[1][0]) else None


def touched(diff: str, sight: Sight) -> tuple[list[Spot], list[str]]:
    """(what a repair changes in this version, the files and functions of it that are not there)."""
    spots: dict[tuple[str, str, int], Spot] = {}
    lost: list[str] = []
    paths = sight.paths()
    try:
        some = changes(diff)
    except ValueError:
        return [], ["the repair cannot be read"]
    by_file = {path: t.names for path, t in repair.touched(diff).items()}
    for change in some:
        old = (change.old or "").partition("/")[2] or change.old
        new = (change.new or "").partition("/")[2] or change.new
        path = old or new
        if not path or not is_code(path) or outside(path):
            continue
        if path not in paths:
            found = elsewhere(path, paths)
            if found is None:
                if change.old:
                    lost.append(path)
                continue
            path = found
        file = sight.file(path)
        if file is None:
            continue
        for start, body, *_ in change.hunks:
            before = [row[1:] for row in body if row[0] != "+"]
            at = _anchor(file.lines, before, start - 1)
            if at is None:  # other lines than these. The function can be there all the same
                mine = [b for name in sorted(by_file.get(path, by_file.get(old)) or ()) for b in file.named(name)]
                for block in mine:
                    spots.setdefault((block.path, block.name, block.first), Spot(block))
                if not mine:
                    lost.append(f"{path} at line {start}")
                continue
            line = at
            for row in body:
                if row[0] != " " and row[1:].strip():
                    here = min(max(line + 1, 1), len(file.lines))
                    block = file.at(here) or next((s.block for s in spots.values() if s.block.path == path and s.block.first <= here <= s.block.last), None) or file.around(here)
                    spots.setdefault((block.path, block.name, block.first), Spot(block)).lines.add(here)
                line += row[0] != "+"
    return list(spots.values()), lost


def by_name(text: str, sight: Sight) -> list[Spot]:
    """The blocks that the text of a flaw names."""
    out: dict[tuple[str, str, int], Spot] = {}
    for groups in _NAMED.findall(text):
        name = next(g for g in groups if g)
        for path in sorted(sight.where(name))[:40]:
            file = sight.file(path)
            for block in file.named(name) if file else ():
                out.setdefault((block.path, block.name, block.first), Spot(block))
    return list(out.values())[:3]


def find(case: Case, sights: dict[str, Sight]) -> None:
    """Fill in where the flaw is in each system, and which systems are one case."""
    for system in case.at:
        sight = sights[system]
        spots, lost = [], []
        for repair in case.repairs:
            some, gone = touched(repairs.without_remarks(repairs.code_only(repair.diff)), sight)
            spots += some
            lost += gone
        if not spots:
            spots, case.named = by_name(" ".join([case.page.text, *case.page.posts.values()]), sight), True
        if len(spots) > MOST_TOUCHED:
            spots = sorted(spots, key=lambda s: -len(s.lines))[:MOST_TOUCHED]
        case.spots[system] = spots
        case.places[system] = blocks.place(sight, [s.block for s in spots], lost)
    left = list(case.at)
    while left:
        first = left.pop(0)
        group = [first, *[other for other in left if not blocks.differ(case.places[first], case.places[other])]]
        left = [other for other in left if other not in group]
        case.groups.append(group)


# --- how a piece of code looks in front of a reader ---------------------------------------------


def excerpt(file: File, block: Block, lines: Iterable[int]) -> str:
    """A block with the numbers of its lines. A long one without what is far from the places that matter."""
    want = set(range(block.first, block.last + 1))
    if len(want) > MOST_LINES:
        marks = {n for n in lines if block.first <= n <= block.last}
        want = {n for n in want if n < block.first + 10 or any(abs(n - m) <= AROUND for m in marks)}
    out, last = [], block.first - 1
    for n in sorted(want):
        if n != last + 1:
            out.append("  ...")
        if text := file.lines[n - 1].rstrip().expandtabs(2):
            out.append(text)
        last = n
    if last < block.last:
        out.append("  ...")
    return "\n".join(out)


def calls(sight: Sight, caller: Block, name: str, around: int = 3) -> str:
    """Where one block names another one, with what stands before it."""
    file = sight.file(caller.path)
    if file is None:
        return ""
    at = [n for n in range(caller.first, caller.last + 1) if re.search(rf"\b{re.escape(name)}\b", file.lines[n - 1])]
    if not at:
        return ""
    want = {n for m in at[:2] for n in range(max(caller.first, m - around), min(caller.last, m + 1) + 1)}
    out, last = [], min(want) - 1
    for n in sorted(want):
        if n != last + 1:
            out.append("  ...")
        if text := file.lines[n - 1].rstrip().expandtabs(2):
            out.append(text)
        last = n
    return "\n".join(out)


def apart(a: str, b: str) -> str:
    """What is another text in b, short."""
    rows = [row for row in difflib.unified_diff(a.splitlines(), b.splitlines(), n=1, lineterm="") if not row.startswith(("--- ", "+++ "))]
    return "\n".join(row if not row.startswith("@@") else "@@" for row in rows)
