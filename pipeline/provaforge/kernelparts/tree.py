"""One source tree of the kernel: read from the stream of its archive, kept as a small extract.

An archive has 150 MB and unpacks to 1.5 GB. What is kept are the build rules, the
names of the sources and the lines that take in another file, about 3 MB packed. An
archive of a released version never changes, so its extract is made once.
"""

from __future__ import annotations

import gzip
import json
import posixpath
import re
from collections import defaultdict
from pathlib import Path
from typing import Iterable

from ..bundles.archive import members
from ..bundles.model import FeedError
from ..util import write_bytes_atomic
from .kbuild import ARCHITECTURES, UNSURE, Reader, Rule

ALWAYS = Rule("", frozenset())  # built into every kernel

MAX_TREE_BYTES = 512 * 1024 * 1024
MAX_TREE_UNPACKED_BYTES = 8 * 1024 * 1024 * 1024
FORMAT = 2  # of the extract
SOURCES = (".c", ".S", ".rs")
_CODE = (*SOURCES, ".h", ".inc", ".dtsi", ".dts")
_INCLUDE = re.compile(rb'^[ \t]*#[ \t]*include[ \t]*([<"])([^>"\n]+)[>"]', re.M)
_LEFT_OUT = ("Documentation/", "tools/", "LICENSES/")


def extract(archive: Path) -> dict:
    """What is kept of a tree."""
    makes: dict[str, str] = {}
    includes: dict[str, list[str]] = {}
    for name, body in members(archive, MAX_TREE_UNPACKED_BYTES, wanted=lambda n: True):
        path = name.partition("/")[2]
        base = posixpath.basename(path)
        if not path or path.startswith(_LEFT_OUT):
            continue
        if base.startswith(("Makefile", "Kbuild")) or base.endswith((".mk", ".make")):
            makes[path] = body.decode("utf-8", "replace")
        elif base.endswith(_CODE):
            includes[path] = sorted({("" if kind == b"<" else '"') + target.decode("utf-8", "replace") for kind, target in _INCLUDE.findall(body)})
    if len(makes) < 500 or len(includes) < 10_000:
        raise FeedError(f"{archive.name} is no source tree of the kernel: {len(makes)} files with build rules, {len(includes)} sources")
    return {"format": FORMAT, "makes": makes, "includes": includes}


def save(path: Path, tree: dict) -> None:
    write_bytes_atomic(path, gzip.compress(json.dumps(tree, separators=(",", ":")).encode(), 6, mtime=0))


def load(path: Path) -> dict | None:
    """An extract of this format, or None."""
    try:
        tree = json.loads(gzip.decompress(path.read_bytes()))
    except (OSError, ValueError, EOFError):
        return None
    return tree if tree.get("format") == FORMAT else None


class Tree:
    """Which rules a file of a tree has."""

    def __init__(self, name: str, extract: dict, like: str = "", sources: dict | None = None) -> None:
        """sources is the extract of the tree called like, for one that has the build rules alone: the package for people who
        build parts for a kernel of Red Hat."""
        self.name, self.like = name, like
        self.complete = sources is None
        self._includes: dict[str, list[str]] = (sources or extract)["includes"]
        self.rules = Reader(extract["makes"], self._includes).read()
        self.modules = {rule.module for rules in self.rules.values() for rule in rules if rule.module}
        self._users: dict[str, list[str]] | None = None
        self._known: dict[str, frozenset[Rule] | None] = {}

    def of(self, file: str) -> frozenset[Rule] | None:
        """How a file gets into a kernel of this tree. None: nobody can say, or it is not in the tree."""
        if file not in self._known:
            self._known[file] = self._find(file)
        return self._known[file]

    def _find(self, file: str) -> frozenset[Rule] | None:
        base, ending = posixpath.splitext(file)
        own = self.rules.get(base) if ending in SOURCES else None
        if own and (file in self._includes or not self.complete):
            return shorter(own)
        if file not in self._includes:
            return None
        # No rule of its own: other files take it in, as they do with every header.
        found: set[Rule] = set()
        for user in self._all_users(file):
            base, ending = posixpath.splitext(user)
            if ending in SOURCES:
                found |= self.rules.get(base, set())
                if ALWAYS in found:
                    break
        if found:
            return shorter(found)
        architecture = re.match(r"arch/([a-z0-9]+)/", file)
        if architecture and architecture[1] in ARCHITECTURES:
            return frozenset({Rule("", frozenset({ARCHITECTURES[architecture[1]], UNSURE}))})
        return None

    # -- who takes in a file ----------------------------------------------------------------

    def _all_users(self, file: str) -> Iterable[str]:
        if self._users is None:
            self._users = self._index()
        seen, open_files = {file}, [file]
        while open_files:
            for user in self._users.get(open_files.pop(), ()):
                if user not in seen:
                    seen.add(user)
                    open_files.append(user)
                    yield user

    def _index(self) -> dict[str, list[str]]:
        """Header to the files that name it. A name that can mean several files means all of them."""
        by_end: dict[str, list[str]] = defaultdict(list)
        for path in self._includes:
            by_end[posixpath.basename(path)].append(path)
        arch_include = re.compile(r"arch/[^/]+/include/(?:uapi/|generated/)?")

        def places(user: str, name: str) -> list[str]:
            if name.startswith('"'):
                name = name[1:]
                here = posixpath.normpath(posixpath.join(posixpath.dirname(user), name))
                if here in self._includes:
                    return [here]
            name = posixpath.normpath(name)
            usual = [p for p in (f"include/{name}", f"include/uapi/{name}") if p in self._includes]
            if name.startswith("asm/"):
                mine = re.match(r"arch/[^/]+/", user)
                of_arch = [p for p in by_end[posixpath.basename(name)] if arch_include.sub("", p) == name and (mine is None or p.startswith(mine[0]))]
                generic = f"include/asm-generic/{name[4:]}"
                return usual + of_arch + ([generic] if generic in self._includes else [])
            if usual:
                return usual
            tail = "/" + re.sub(r"^(\.\./)+", "", name)
            return [p for p in by_end[posixpath.basename(name)] if ("/" + p).endswith(tail)]

        users: dict[str, list[str]] = defaultdict(list)
        cache: dict[tuple[str, str], list[str]] = {}
        for user, names in self._includes.items():
            for name in names:
                # The answer for <linux/x.h> is the same for every file outside of arch/.
                key = (name, user.split("/")[1] if user.startswith("arch/") else "" if not name.startswith('"') else posixpath.dirname(user))
                if key not in cache:
                    cache[key] = places(user, name)
                for target in cache[key]:
                    users[target].append(user)
        return users


def shorter(rules: Iterable[Rule]) -> frozenset[Rule]:
    """The same without rules that say less than another one: what is there whenever X is on is there when X and Y are."""
    by_module: dict[str, set[Rule]] = defaultdict(set)
    for rule in rules:
        by_module[rule.module].add(rule)
    if ALWAYS in by_module.get("", ()):
        return frozenset({ALWAYS})
    return frozenset(
        rule for same in by_module.values() for rule in same if not any(other != rule and other.needs <= rule.needs and other.piece <= rule.piece for other in same)
    )
