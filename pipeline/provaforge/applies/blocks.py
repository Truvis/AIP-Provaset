"""Code of any language as a row of blocks, what leads to a block, and whether that is the same in two versions.

C is taken apart by ccode.py. What that cannot take apart, and every other language, is cut at the lines where a function begins.
That is good enough to show a reader the place. It is no proof, so "the same" is said only when nothing differs on the whole way:
the block itself, every block in the source that names it, those that name these, and what stands beside them in their files.
"""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cached_property

from . import same
from .ccode import Code, Unreadable

C = (".c", ".h")
CPP = (".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".ic", ".inl", ".c", ".h", ".y", ".yy", ".l", ".ll", ".m", ".java", ".cs", ".rs", ".go", ".php", ".js", ".mjs", ".cjs", ".ts")
SHARP = (".py", ".pyx", ".pl", ".pm", ".t", ".rb", ".sh", ".in", ".awk", ".lua")
MOST_WAY = 60  # blocks on the way to a flaw. With more of them everything leads there
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
_HEADS: dict[tuple[str, ...], re.Pattern[str]] = {
    (".py", ".pyx"): re.compile(r"^[ \t]*(?:async\s+)?(?:c?p?def|class)\s+(\w+)"),
    (".pl", ".pm", ".t"): re.compile(r"^[ \t]*sub\s+(\w+)"),
    (".rb",): re.compile(r"^[ \t]*(?:def\s+(?:self\.)?|class\s+|module\s+)([\w?!]+)"),
    (".js", ".mjs", ".cjs", ".ts"): re.compile(r"^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s*\*?\s*(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)|(?:static\s+)?(?:async\s+)?(?!if|for|while|switch|catch|return)(\w+)\s*\([^)]*\)\s*\{\s*$)"),
    (".go",): re.compile(r"^(?:func\s+(?:\([^)]*\)\s*)?|type\s+)(\w+)"),
    (".rs",): re.compile(r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+|async\s+|const\s+)*(?:fn|struct|enum|impl|trait)\s+(?:<[^>]*>\s*)?(\w+)"),
    (".lua",): re.compile(r"^[ \t]*(?:local\s+)?function\s+([\w.:]+)"),
    (".php",): re.compile(r"^[ \t]*(?:(?:public|private|protected|static|final|abstract)\s+)*(?:function|class)\s+&?(\w+)"),
    (".sh", ".in"): re.compile(r"^(?:function\s+)?(\w+)\s*\(\)"),
    # C++ and the C that ccode.py does not take apart: a line at the left edge with a bracket, which ends no statement.
    CPP: re.compile(r"^(?!(?:if|for|while|switch|return|else|case|do|typedef|extern|using|namespace|public|private|protected)\b)[A-Za-z_~][\w:<>,*&\s~\[\]]*?\b(~?\w+)\s*\([^;]*$|^(?:class|struct|union|enum)\s+(?:\w+\s+)?(\w+)[^;]*$"),
}


@dataclass(frozen=True)
class Block:
    """A function, a type or a table of a file."""

    path: str
    name: str
    first: int  # its lines, counted from 1
    last: int
    text: str  # without comments and without room
    words: frozenset[str] = field(hash=False, compare=False)
    static: bool = False  # only its own file can name it
    runs: bool = True  # a function, and no type or table: the way to a type leads through half of a program

    @property
    def key(self) -> tuple[str, str]:
        return self.path, self.name


def _heads(path: str) -> re.Pattern[str] | None:
    return next((pattern for ends, pattern in _HEADS.items() if path.endswith(ends)), None)


def plain(path: str, text: str) -> str:
    """Code without comments and with one space where there was any room."""
    if path.endswith(CPP):
        text = re.sub(r'/\*.*?\*/|//[^\n]*|("(?:\\.|[^"\\\n])*")', lambda m: m[1] or " ", text, flags=re.S)
    elif path.endswith(SHARP) or "." not in path.rpartition("/")[2]:
        text = re.sub(r"^[ \t]*#(?!!)[^\n]*", "", text, flags=re.M)
    return " ".join(text.split())


class File:
    """One file with code."""

    def __init__(self, path: str, text: str) -> None:
        self.path, self.text, self.lines = path, text, text.split("\n")
        self.code: Code | None = None
        if path.endswith(C):
            try:
                self.code = Code(text)
            except (Unreadable, RecursionError):
                pass

    @cached_property
    def words(self) -> frozenset[str]:
        return frozenset(_WORD.findall(self.text))

    @cached_property
    def blocks(self) -> list[Block]:
        if self.code is not None:
            out = []
            for piece in self.code.pieces:
                if piece.kind != "prototype" and piece.names:
                    name = min(piece.names, key=lambda n: (n.startswith("sys_"), piece.text.find(n), n))
                    out.append(Block(self.path, name, piece.first, piece.last, piece.text, piece.words, piece.static and piece.kind == "function" and self.path.endswith(".c"), same._runs(piece)))
            return out
        pattern = _heads(self.path)
        starts = [(i, next(g for g in found.groups() if g)) for i, line in enumerate(self.lines, 1) if pattern and (found := pattern.match(line))]
        out = []
        for at, (first, name) in enumerate(starts):
            last = starts[at + 1][0] - 1 if at + 1 < len(starts) else len(self.lines)
            raw = plain(self.path, "\n".join(self.lines[first - 1 : last]))
            out.append(Block(self.path, name, first, last, raw, frozenset(_WORD.findall(raw))))
        return out

    def at(self, line: int) -> Block | None:
        """The block around a line, the smallest one."""
        return min((b for b in self.blocks if b.first <= line <= b.last), key=lambda b: b.last - b.first, default=None)

    def around(self, line: int, lines: int = 15) -> Block:
        """The lines around a place that is in no function, such as in a file with settings. It has no name that somebody could call."""
        first, last = max(1, line - lines), min(len(self.lines), line + lines)
        text = plain(self.path, "\n".join(self.lines[first - 1 : last]))
        return Block(self.path, f"(around line {line})", first, last, text, frozenset(_WORD.findall(text)))

    def named(self, name: str) -> list[Block]:
        return [b for b in self.blocks if b.name == name] or ([self._block(i) for i in sorted(self.code.named([name])) if self.code.pieces[i].kind != "prototype"] if self.code is not None else [])

    def _block(self, i: int) -> Block:
        assert self.code is not None
        piece = self.code.pieces[i]
        return Block(self.path, min(piece.names), piece.first, piece.last, piece.text, piece.words, piece.static and piece.kind == "function" and self.path.endswith(".c"), same._runs(piece))


class Sight:
    """A source as a reader sees it: its files with code, and who names whom."""

    def __init__(self, text: Callable[[str], str | None], paths: Iterable[str]) -> None:
        self._text, self._paths = text, sorted(paths)
        self._files: dict[str, File | None] = {}
        self._with: dict[str, set[str]] | None = None

    def paths(self) -> list[str]:
        return self._paths

    def file(self, path: str) -> File | None:
        if path not in self._files:
            text = self._text(path)
            self._files[path] = None if text is None else File(path, text)
        return self._files[path]

    def where(self, word: str) -> set[str]:
        """The files that have a word."""
        if self._with is None:
            self._with = defaultdict(set)
            for path in self._paths:
                for one in set(_WORD.findall(self._text(path) or "")):
                    self._with[one].add(path)
        return self._with.get(word, set())

    def users(self, block: Block) -> list[Block]:
        """The blocks that name this one, in its own file and in all others."""
        out = []
        for path in [block.path] if block.static else sorted(self.where(block.name) | {block.path}):
            file = self.file(path)
            if file is not None:
                out += [b for b in file.blocks if block.name in b.words and b.key != block.key]
        return out

    def way(self, start: Iterable[Block], most: int = MOST_WAY) -> tuple[list[tuple[int, Block]], bool]:
        """(everything that leads to some blocks with how many steps away it is, whether that is all of it). A name that everything has is not followed."""
        found = {b.key: (0, b) for b in start}
        rest = list(found.values())
        whole = True
        while rest:
            step, block = rest.pop(0)
            if block.name == "main" or block.name.startswith("("):
                continue
            if len(block.name) < 4 or block.name in ("init", "close", "open", "read", "write", "free", "next", "self"):
                whole = False
                continue
            for other in self.users(block):
                if other.key not in found:
                    if len(found) >= most:
                        return list(found.values()), False
                    found[other.key] = (step + 1, other)
                    rest.append((step + 1, other))
        return list(found.values()), whole

    def beside(self, block: Block) -> list[Block]:
        """What a block uses of its own file: macros, types, tables and functions beside it, one of which can be what says no."""
        file = self.file(block.path)
        if file is None:
            return []
        if file.code is not None:
            mine = {i for i, piece in enumerate(file.code.pieces) if piece.first == block.first and piece.last == block.last}
            return [file._block(i) for i in sorted(same._near(file.code, mine) - mine) if file.code.pieces[i].names and file.code.pieces[i].kind != "prototype"]
        return [b for b in file.blocks if b.key != block.key and b.name in block.words]


@dataclass
class Place:
    """Where a flaw is in one version."""

    touched: list[Block] = field(default_factory=list)
    way: list[tuple[int, Block]] = field(default_factory=list)
    beside: list[Block] = field(default_factory=list)
    whole: bool = True  # the way is all of it
    lost: list[str] = field(default_factory=list)  # files and functions of the repair that this version does not have

    def counts(self) -> dict[tuple[str, str], tuple[str, ...]]:
        """Everything that has to be the same, by its file and name."""
        out: dict[tuple[str, str], list[str]] = defaultdict(list)
        for block in {(b.path, b.name, b.first): b for b in [*self.touched, *(b for _, b in self.way), *self.beside]}.values():
            out[block.key].append(block.text)
        return {key: tuple(sorted(texts)) for key, texts in out.items()}

    def digest(self) -> str:
        """"" when nobody can say what counts."""
        if not self.touched or not self.whole:
            return ""
        return hashlib.sha256(repr((sorted(self.counts().items()), sorted(self.lost))).encode()).hexdigest()


def place(sight: Sight, touched: Iterable[Block], lost: Iterable[str] = ()) -> Place:
    first = list({(b.path, b.name, b.first): b for b in touched}.values())
    way, whole = sight.way([b for b in first if b.runs] or first)
    beside: dict[tuple[str, str, int], Block] = {}
    for block in first:
        for other in sight.beside(block):
            beside.setdefault((other.path, other.name, other.first), other)
    return Place(first, [(step, b) for step, b in way if step], list(beside.values()), whole, sorted(set(lost)))


def differ(a: Place, b: Place) -> list[str]:
    """What is not the same in two versions on the way to a flaw. Empty: it is the same where it counts."""
    if not a.digest() or not b.digest():
        return ["nobody can say from the code what leads to it"]
    if a.digest() == b.digest():
        return []
    mine, theirs = a.counts(), b.counts()
    return [f"{path}: {name}" for path, name in sorted(mine.keys() | theirs.keys()) if mine.get((path, name)) != theirs.get((path, name))] or ["files that only one of them has"]
