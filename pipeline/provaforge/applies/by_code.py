"""What code can say about a flaw before anybody reads it, so that no reading is paid for it.

Three things, and each only for a repair that a list or a distribution names, never for one that was guessed:

- The code is not in this source: none of the files of the repair is there under any directory, and none of its functions anywhere.
- It is in no program: the debug symbols of every package of this build were read, and none has one of these files or functions
  (built.py).

Both are said for C and C++ alone. A program in Go or Rust has code of other source packages in it, so what is not in its source
can be in the program all the same.
- It is the same as in a version that somebody has read: the flaw, everything that leads to it, and what stands beside it.

None of these lines has a checker. They go through the same lot as the answers of readers (lot.py) before they can say more than
"Only if".

And one thing that is true beside what a reader finds: a flaw can only be used where one of the packages is installed that have
its file in them. That is a condition too, and the list of packages of a machine answers it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from . import repairs
from .answers import Groups
from .blocks import Sight
from .built import Built
from .cases import Case
from .repairs import paths_of
from .sources import Tree, is_code, outside

NOT_BUILT = "code-is-in-a-program"
# The condition of a flaw whose code is in none of our programs. The version of the line is the one that was looked at.
IN_A_PROGRAM: dict[str, Any] = {
    "condition": NOT_BUILT, "shape": "build-part", "fact": {"fact": "build"}, "open": ["another"], "shut": ["read"], "asks": "A program of this package has the code with the flaw", "shown": "version {value}",
    "true": "A program has the code.", "false": "No program of this version has the code.", "unread": "The version could not be read.", "short": "Not in this build", "word": "not_in_use",
    "sources": [{"url": "https://wiki.debian.org/AutomaticDebugPackages", "says": "the debug symbols for a package foo are stored in the package foo-dbgsym", "seen": "2027-01-02"}],
    "read_by": ["code"], "checked_by": [], "proven": {"how": "code", "where": "the source and the debug symbols of exactly this version", "on": "2027-01-02", "states": ["the files that the repair changes are not in the source, or in none of the programs"]}, "approved_by": None,
}
LANGUAGES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp")
NO_SOURCE, NO_PROGRAM, SAME = "not in this source", "in no program", "the same code was read"


@dataclass
class ByCode:
    """An answer of code for one system."""

    why: str
    takes: Groups
    proof: str  # one sentence: what was looked at
    needs: str = ""


def not_here(case: Case, system: str, tree: Tree, sight: Sight, built: Built | None) -> ByCode | None:
    """Whether the code of a flaw is in no program of this version."""
    some = [r for r in case.repairs if r.how != repairs.GUESSED]
    if not some:
        return None
    paths = {p for r in some for p in paths_of(repairs.code_only(r.diff)) if is_code(p) and not outside(p)}
    names = {name for r in some for t in _touched(r.diff).values() for name in (*t.names, *t.new) if len(name) > 5}
    if not paths or not names or any(not p.endswith(LANGUAGES) for p in paths) or tree.broken:
        return None
    last = {path.rpartition("/")[2]: path for path in tree.digests}
    there = {p for p in paths if p in tree.digests or p.rpartition("/")[2] in last}
    if not there:
        if not any(name.encode() in raw for name in names for raw in tree.raw.values()):
            return ByCode(NO_SOURCE, [[NOT_BUILT]], f"{', '.join(sorted(paths)[:3])} and the functions of the repair are not in the source of {tree.package} {tree.version}")
        return None
    real = {p if p in tree.digests else last[p.rpartition("/")[2]] for p in there}
    if built is not None and built.whole and all(built.not_in(path, tree, names) for path in real):
        return ByCode(NO_PROGRAM, [[NOT_BUILT]], f"the debug symbols of every package of {tree.package} {tree.version} were read, and none has {', '.join(sorted(real)[:3])} or the functions of the repair")
    return None


def _touched(diff: str) -> dict[str, Any]:
    from .repair import touched

    return touched(repairs.code_only(diff))


def packages_with(case: Case, system: str, tree: Tree, built: Built | None) -> list[str]:
    """The packages of which one has to be installed. [] when nobody knows, or when it is every package of this source."""
    if built is None or not built.whole:
        return []
    found: set[str] = set()
    for path in {spot.block.path for spot in case.spots.get(system, ())}:
        mine = built.packages(path)
        if not mine:  # a header, a script, or something that the symbols do not say
            return []
        found.update(mine)
    return sorted(found) if found and len(found) < len({p for some in built.where.values() for p in some}) else []


def installed(packages: list[str], program: str, day: str, source: str) -> dict[str, Any]:
    """The condition that one of these packages is installed. The list of files of a package is the proof."""
    name = f"in-{packages[0]}" if len(packages) == 1 else f"in-{len(packages)}-of-{program}-{_sum(packages)}"
    what = packages[0] if len(packages) == 1 else f"{', '.join(packages[:-1])} or {packages[-1]}"
    what = what if len(what) < 80 else f"{packages[0]} or one of {len(packages) - 1} others"
    return {
        "condition": "".join(c if c.isalnum() else "-" for c in name.lower())[:60].strip("-"), "shape": "package-part", "fact": {"fact": "pkg_any", "names": packages}, "open": ["some"], "shut": ["none"],
        "asks": f"{what} is installed", "shown": "{value}", "true": "The package with the flaw is installed.", "false": f"{what} is not installed."[:120], "unread": "The list of packages could not be read.",
        "short": "The package with it is not installed", "word": "not_in_use", "sources": [{"url": source, "says": "the debug symbols of every package of this build: which of them has the file of the flaw", "seen": day}],
        "read_by": ["code"], "checked_by": [], "proven": {"how": "code", "where": "the debug symbols of the packages of this build", "on": day, "states": ["the file of the flaw is in these packages and in no other one of this source"]}, "approved_by": None,
    }


def _sum(packages: list[str]) -> str:
    import hashlib

    return hashlib.sha256(" ".join(packages).encode()).hexdigest()[:6]
