"""What a file with C code consists of, and which of its pieces lead to which.

A new build of the kernel changes a few hundred files, and most of them in one function only. To say that the code around
a flaw is the same, this module takes a file apart: functions, tables, types, macros. Each piece knows the names that it
defines and the names that it uses. Nothing is compiled and nothing is run.

It reads the way the kernel writes C. What it cannot take apart raises Unreadable, and the file then counts as one piece:
it is the same, byte for byte, or nobody knows.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from functools import cached_property


class Unreadable(ValueError):
    """This file cannot be taken apart."""


_COMMENT = re.compile(r'/\*.*?\*/|//(?:\\\n|[^\n])*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)
_DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*(\w*)((?:\\\n|[^\n])*)", re.M)
_SIGNS = re.compile(r"[{}();]")
_WORD = re.compile(r"[A-Za-z_]\w*")
_CALL = re.compile(r"([A-Za-z_]\w*)\s*\(")
_TYPE = re.compile(r"\s*(?:(?:static|const|typedef|extern|volatile|__\w+(?:\([^()]*\))?)\s+)*(struct|union|enum)\b\s*(?:__\w+(?:\s*\([^{}]*?\))?\s+)*([A-Za-z_]\w*)?")
_LEADING = re.compile(r"(?:\s*(?:static|const|extern|inline|__always_inline|noinline|asmlinkage|__visible|__init|__exit|notrace)\b)*\s*$")
_ONCE = re.compile(r"\b__(?:net_)?(?:init|exit)\b|\b__(?:net_)?(?:init|exit)data\b")
_KEYWORDS = frozenset(
    "auto break case char const continue default do double else enum extern float for goto if inline int long register return short signed sizeof static struct "
    "switch typedef union unsigned void volatile while bool true false NULL u8 u16 u32 u64 s8 s16 s32 s64 size_t".split()
)


@dataclass(frozen=True)
class Piece:
    """One thing that stands on its own in a file."""

    kind: str  # function, data, type, macro, call (a macro of the kernel that stands outside of a function), prototype
    names: frozenset[str]  # that it defines
    text: str  # without comments, and with one space where there was any room, behind the #if lines around it
    first: int  # its lines, counted from 1
    last: int
    static: bool = False
    once: bool = False  # it runs when its part of the kernel is loaded or unloaded, and never again

    @cached_property
    def words(self) -> frozenset[str]:
        return frozenset(_WORD.findall(self.text)) - _KEYWORDS

    @cached_property
    def calls(self) -> frozenset[str]:
        return frozenset(_CALL.findall(self.text)) - _KEYWORDS

    @property
    def key(self) -> tuple[str, ...]:
        return (self.kind, *sorted(self.names))


def _without_comments(text: str) -> tuple[str, str]:
    """(the code, the code with empty strings). Both have every character in its old place."""
    def blank(match: re.Match[str]) -> str:
        found = match[0]
        if found[0] in "\"'":
            return found
        begin = text.rfind("\n", 0, match.start()) + 1
        while begin > 1 and text[begin - 2] == "\\":
            begin = text.rfind("\n", 0, begin - 1) + 1
        empty = re.sub(r"[^\n]", " ", found)
        # A comment inside of a macro can go over several lines, and the macro goes on behind it.
        return re.sub(r" \n", "\\\\\n", empty) if text[begin : match.start()].lstrip().startswith("#") else empty

    code = _COMMENT.sub(blank, text)
    return code, re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', lambda m: m[0][0] + " " * (len(m[0]) - 2) + m[0][0], code, flags=re.S)


class _Reader:
    def __init__(self, text: str) -> None:
        self.code, self.bare = _without_comments(text)
        self.pieces: list[Piece] = []
        self.around: list[str] = []  # the #if lines around this place
        self.levels: list[tuple[int, int]] = []  # how deep it was at each of them
        self.depth = self.round = 0
        self.start: int | None = None  # of the piece that is being read
        self.function = False
        self.context = ""
        self._ends = [m.start() for m in re.finditer(r"\n", text)]

    def line(self, at: int) -> int:
        from bisect import bisect_left

        return bisect_left(self._ends, at) + 1

    def read(self) -> list[Piece]:
        at, skipped = 0, 0
        for found in _DIRECTIVE.finditer(self.bare):
            if found.start() < at:
                continue
            word, rest = found[1], found[2]
            if skipped:  # inside of #if 0, and of what is for another language alone
                if word in ("if", "ifdef", "ifndef"):
                    skipped += 1
                elif word == "endif" or (word in ("else", "elif") and skipped == 1):
                    skipped -= 1
                    if not skipped:
                        self._conditional(word, rest)
                at = found.end()
                continue
            self._code(at, found.start())
            at = found.end()
            if word in ("if", "ifdef", "ifndef", "else", "elif", "endif"):
                self._conditional(word, rest)
                if word == "if" and rest.strip() == "0" or word == "ifdef" and rest.strip() == "__cplusplus":
                    skipped = 1
            elif word == "define":
                name = _WORD.search(rest)
                if name is None:
                    raise Unreadable("a macro without a name")
                text = "#define " + self.code[found.start(2) : found.end(2)]
                self._add("macro", {name[0]}, text, found.start(), found.end(), " ".join(self.around))
        self._code(at, len(self.bare))
        if self.start is not None and not self.depth and not self.round:
            self._finish(len(self.bare))  # module_exit(...) at the end, without its semicolon
        if self.depth or self.round or self.levels or self.start is not None:
            raise Unreadable(f"the brackets do not close (line {self.line(self.start or len(self.bare))})")
        return self.pieces

    def _conditional(self, word: str, rest: str) -> None:
        if word == "endif":
            if not self.levels:
                raise Unreadable("an #endif too many")
            self.levels.pop()
            self.around.pop()
        elif word in ("else", "elif"):
            if not self.levels:
                raise Unreadable("an #else without an #if")
            self.depth, self.round = self.levels[-1]
            self.around[-1] = f"{self.around[-1]} #{word} {' '.join(rest.split())}"
        else:
            self.levels.append((self.depth, self.round))
            self.around.append(f"#{word} {' '.join(rest.split())}")

    def _code(self, begin: int, end: int) -> None:
        """Code without a line for the preprocessor in it."""
        at = begin
        while at < end:
            if self.start is None:
                found = re.compile(r"\S").search(self.bare, at, end)
                if found is None:
                    return
                if found[0] == ";":  # one too many behind a function
                    at = found.end()
                    continue
                self.start, self.function, self.context, at = found.start(), False, " ".join(self.around), found.start()
            sign = _SIGNS.search(self.bare, at, end)
            if sign is None:
                return
            at = sign.end()
            what = sign[0]
            if what == "(":
                self.round += 1
            elif what == ")":
                self.round -= 1
                if not self.depth and not self.round and self._stands_alone(at):
                    self._finish(at)
            elif what == "{":
                if not self.depth and not self.round:
                    self.function = self._is_function(self._head(self.start, sign.start()))
                self.depth += 1
            elif what == "}":
                self.depth -= 1
                if not self.depth and not self.round and self.function:
                    self._finish(at)
            elif not self.depth and not self.round:  # ;
                self._finish(at)
            if self.depth < 0 or self.round < 0:
                raise Unreadable(f"a bracket too many (line {self.line(at)})")

    def _stands_alone(self, at: int) -> bool:
        """module_init(...) without a semicolon, and the next thing begins on a line of its own."""
        assert self.start is not None
        behind = re.compile(r"[ \t]*\n").match(self.bare, at)
        if behind is None and self.bare[at:].strip():
            return False
        next_ = self._next(at)
        begins = next_ == len(self.bare) or re.compile(r"(?!__)[A-Za-z_]").match(self.bare, next_) is not None
        return begins and re.match(r"[A-Za-z_]\w*\s*\(", self.bare[self.start : at]) is not None and not self.bare[self.start : at].startswith("__")

    def _next(self, at: int) -> int:
        """Where the next code begins. The head of one function can stand in every branch of an #if, and its body behind the #endif."""
        depth = 0
        while found := re.compile(r"\s*(?:#[ \t]*(\w*)(?:\\\n|[^\n])*)?").match(self.bare, at):
            if found.end() == at or not found[0].strip():
                if not depth:
                    return found.end()
                line = self.bare.find("\n", found.end())
                at = len(self.bare) if line < 0 else line  # code in another branch
                if line < 0:
                    return at
                continue
            at = found.end()
            if found[1] in ("else", "elif") and not depth:
                depth = 1
            elif depth:
                depth += (found[1] in ("if", "ifdef", "ifndef")) - (found[1] == "endif")
        return at

    def _head(self, begin: int, end: int) -> str:
        return _DIRECTIVE.sub("", self.bare[begin:end])

    @staticmethod
    def _is_function(head: str) -> bool:
        if re.search(r"=(?!=)", re.sub(r"\([^()]*\)", "", head)):
            return False
        return not (_TYPE.match(head) and not head.rstrip().endswith(")"))

    def _finish(self, end: int) -> None:
        begin, self.start = self.start, None
        assert begin is not None
        bare = self._head(begin, end)
        # The head of a function in front of an #if, and a body for it in each of its branches.
        another_body = self.function and bare.startswith("{") and "#else" in self.context and bool(self.pieces) and self.pieces[-1].kind == "function"
        kind, names, static = ("data", set[str](), False) if another_body else self._named(bare)
        if kind == "nothing":
            return
        if not names and kind in ("data", "prototype"):  # the other half of something that an #if has cut in two
            if not self.pieces:
                raise Unreadable(f"something without a name: {' '.join(bare.split())[:60]!r}")
            last = self.pieces.pop()
            self.pieces.append(replace(last, text=f"{last.text}\n{self.context}\n{' '.join(self.code[begin:end].split())}", last=self.line(end - 1)))
            return
        self._add(kind, names, self.code[begin:end], begin, end, self.context, static, bool(_ONCE.search(bare.partition("{")[0])))

    def _named(self, bare: str) -> tuple[str, set[str], bool]:
        static = re.search(r"\bstatic\b", bare.partition("{")[0]) is not None
        if self.function:
            head = bare.partition("{")[0]
            for found in _CALL.finditer(head):
                name, before = found[1], head[: found.start()]
                if before.count("(") != before.count(")") or name.startswith("__") and name.endswith("__"):
                    continue
                if _LEADING.match(before):
                    if name.startswith("__") and name.islower() and _CALL.search(head, found.end()):
                        continue  # __printf(1, 2) in front of the function
                    first = _WORD.search(head, found.end())
                    if first is None:
                        raise Unreadable(f"a function without a name: {head[:60]!r}")
                    return "function", {first[0], "sys_" + first[0]}, static
                return "function", {name}, static
            raise Unreadable(f"a function without a name: {head.strip()[:60]!r}")
        match = _TYPE.match(bare)
        flat = self._flat(bare)
        if match and "{" in bare and "=" not in flat:
            names = {match[2]} if match[2] else set()
            if match[1] == "enum":
                inside = bare[bare.index("{") + 1 : bare.rindex("}")]
                names |= set(re.findall(r"(?:^|,)\s*([A-Za-z_]\w*)", re.sub(r"\([^()]*\)", "", inside)))
            tail = bare[bare.rindex("}") + 1 :]
            names |= {w for w in _WORD.findall(re.sub(r"\b__\w+(?:\s*\([^;]*\))?", "", tail)) if w not in _KEYWORDS} or {w for w in _WORD.findall(tail)[:1] if not names}
            return ("data" if not bare.lstrip().startswith("typedef") and tail.strip(" \n\t;") and static else "type"), names, static
        if match and re.fullmatch(r"\s*(?:struct|union|enum)\s+\w+\s*;", bare):
            return "nothing", set(), static
        if bare.lstrip().startswith("typedef"):
            words = [w for w in _WORD.findall(bare) if w not in _KEYWORDS]
            return "type", set(words), static
        call = _CALL.search(flat)
        if call and "=" not in flat[: call.start()]:
            if _LEADING.match(flat[: call.start()]):
                inside = bare[bare.index("(") + 1 :]
                return "call", {w for w in _WORD.findall(inside.partition("{")[0]) if w not in _KEYWORDS}, static
            if "=" not in flat:
                return ("nothing" if static else "prototype"), {call[1]}, static
        plain = re.sub(r"=[^,;]*", "=", re.sub(r"\[[^\[\]]*\]|\b__attribute__\s*\(\(.*?\)\)|\bSEC\s*\([^()]*\)", " ", flat))
        kind = "prototype" if bare.lstrip().startswith("extern") and "=" not in flat else "data"  # it stands in another file
        for text in (re.sub(r"\b__\w+(?:\s*\([^()]*\))?", " ", plain), plain):  # a name can begin with __ like an attribute
            if names := {w for w in re.findall(r"([A-Za-z_]\w*)\s*(?==|,|;)", text) if w not in _KEYWORDS}:
                break
        return kind, names, static

    @staticmethod
    def _flat(bare: str) -> str:
        """Without what stands in { }, and in ( ) behind the first level."""
        out, depth = [], 0
        for part in re.split(r"([{}])", bare):
            if part == "{":
                depth += 1
            elif part == "}":
                depth -= 1
            elif not depth:
                out.append(part)
        return " ".join(out)

    def _add(self, kind: str, names: set[str], text: str, begin: int, end: int, context: str, static: bool = False, once: bool = False) -> None:
        self.pieces.append(Piece(kind, frozenset(names), f"{context}\n{' '.join(text.split())}", self.line(begin), self.line(end - 1), static, once))


def may_make(text: str) -> set[str]:
    """The names that a file can define when it cannot be taken apart. In the kernel a definition begins at the left edge of its line, and what
    stands in a function does not. A function that begins elsewhere is known by its brackets, and a macro by its word."""
    bare = _without_comments(text)[1]
    found = {word for line in bare.splitlines() if re.match(r"[A-Za-z_]", line) for word in _WORD.findall(line)}
    found.update(re.findall(r"^[ \t]*#[ \t]*define[ \t]+(\w+)", bare, re.M))
    found.update(re.findall(r"\b(?=([A-Za-z_]\w*)\s*\([^;{}]*\)[^;{}()]*\{)", _DIRECTIVE.sub("", bare)))
    return found - _KEYWORDS


def words_of(text: str) -> set[str]:
    """Every word of a file, without those of the language."""
    return set(_WORD.findall(text)) - _KEYWORDS


def read(text: str) -> list[Piece]:
    """The pieces of a file, in their order."""
    return _Reader(text).read()


class Code:
    """One file: its pieces, and the ways between them."""

    def __init__(self, text: str) -> None:
        self.pieces = read(text)
        self.by_name: dict[str, set[int]] = defaultdict(set)
        for i, piece in enumerate(self.pieces):
            for name in piece.names:
                self.by_name[name].add(i)
        self._uses: list[set[int]] | None = None
        self._used: list[set[int]] | None = None

    def texts(self) -> dict[tuple[str, ...], tuple[str, ...]]:
        """Everything in the file under its name. Two pieces can have one name, such as both sides of an #if."""
        out: dict[tuple[str, ...], list[str]] = defaultdict(list)
        for piece in self.pieces:
            out[piece.key].append(piece.text)
        return {key: tuple(texts) for key, texts in out.items()}

    def _edges(self) -> None:
        uses: list[set[int]] = [set() for _ in self.pieces]
        for i, piece in enumerate(self.pieces):
            words = piece.words
            if piece.kind == "call" or "##" in piece.text:
                # DEFINE_SHOW_ATTRIBUTE(state) uses state_show and makes state_fops. Whoever has such a name belongs to it.
                roots = {w for w in (piece.names if piece.kind == "call" else words) if len(w) > 2}
                for name, others in self.by_name.items():
                    if any(name.startswith(root + "_") or name.endswith("_" + root) for root in roots):
                        uses[i] |= others
                for j, other in enumerate(self.pieces):
                    if j != i and any(w.startswith(root + "_") for root in roots for w in other.words):
                        uses[j].add(i)
            for word in words:
                uses[i] |= self.by_name.get(word, set())
            uses[i].discard(i)
        used: list[set[int]] = [set() for _ in self.pieces]
        for i, others in enumerate(uses):
            for j in others:
                used[j].add(i)
        self._uses, self._used = uses, used

    @property
    def uses(self) -> list[set[int]]:
        if self._uses is None:
            self._edges()
        assert self._uses is not None
        return self._uses

    @property
    def used(self) -> list[set[int]]:
        if self._used is None:
            self._edges()
        assert self._used is not None
        return self._used

    def named(self, names: Iterable[str]) -> set[int]:
        return {i for name in names for i in self.by_name.get(name, ())}
