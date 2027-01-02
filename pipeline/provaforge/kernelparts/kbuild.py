"""The build rules of the Linux kernel, read without running them.

A Makefile of the kernel is mostly lists: "obj-$(CONFIG_X) += name.o" makes a part,
"name-$(CONFIG_Y) += piece.o" puts a piece into it, and "obj-$(CONFIG_Z) += dir/"
leads on. This module follows them from the top and notes for each source file which
part it becomes and which settings have to be on. Nothing is run, and no setting has
a value here: the same rules hold for every build of a tree.

What it cannot read becomes the condition UNSURE. A rule with it never proves that a
build does not have a file.

What the lists mean: Documentation/kbuild/makefiles.rst and modules.rst of the kernel.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping, NamedTuple

UNSURE = "?"
MAX_DEPTH = 12  # of lists that name other lists, and of files that include others
_CONFIG = re.compile(r"\$[({]CONFIG_(\w+)[)}]")
_SUBST_CONFIG = re.compile(r"\$[({]subst m,y,\s*\$[({]CONFIG_(\w+)[)}][)}]")
_ASSIGN = re.compile(r"\s*(?:export\s+|override\s+)?((?:\$[({][^=]*?[)}]|[^\s:=+?$#])+)\s*(\+=|::?=|\?=|=)\s*(.*)$")
_LISTED = re.compile(r"\s+[\w.-]+-(?:y|m|objs|(?:objs-)?\$[({]CONFIG_\w+[)}])\s*[:+]?=")

# The setting that is on in every build for an architecture. Only these are told apart.
# Files of any other one are not used by a distribution that Provaset has data for.
ARCHITECTURES = {
    "alpha": "ALPHA", "arc": "ARC", "arm": "ARM", "arm64": "ARM64", "csky": "CSKY", "hexagon": "HEXAGON", "ia64": "IA64", "loongarch": "LOONGARCH", "m68k": "M68K",
    "microblaze": "MICROBLAZE", "mips": "MIPS", "nios2": "NIOS2", "openrisc": "OPENRISC", "parisc": "PARISC", "powerpc": "PPC", "riscv": "RISCV", "s390": "S390", "sh": "SUPERH",
    "sparc": "SPARC", "um": "UML", "x86": "X86", "xtensa": "XTENSA",
}
# The directories that the top of a tree leads to, with the setting of those that have one.
# Newer trees say it in a file "Kbuild", older ones in lists of the top Makefile.
TOP = {
    "init": "", "usr": "", "kernel": "", "certs": "", "mm": "", "fs": "", "ipc": "", "security": "", "crypto": "", "block": "BLOCK", "io_uring": "IO_URING", "rust": "RUST",
    "drivers": "", "sound": "", "samples": "SAMPLES", "net": "NET", "virt": "", "lib": "", "firmware": "",
}


class Rule(NamedTuple):
    """How a source file gets into a kernel. The settings are without CONFIG_, all of them have to be on, and UNSURE can be among them."""

    module: str  # the name of the part, "" when it can only be built in
    needs: frozenset[str]  # what the part needs
    piece: frozenset[str] = frozenset()  # what the file needs beside that, to be in the part


def module_name(name: str) -> str:
    """The name of a part as a running kernel writes it."""
    return posixpath.basename(name).replace("-", "_")


Word = tuple[frozenset[str], str]
_NOTHING: frozenset[str] = frozenset()


@dataclass
class _Makefile:
    """The lists of one directory: name to its words, each with the settings that it needs."""

    lists: dict[str, list[Word]] = field(default_factory=dict)
    variables: dict[str, list[Word]] = field(default_factory=dict)


class Reader:
    """The rules of one tree. texts are its Makefile and Kbuild files (and what they include) by path, files the paths of all sources."""

    def __init__(self, texts: Mapping[str, str], files: Iterable[str]) -> None:
        self._texts = texts
        self._files = set(files)
        self._by_directory: dict[str, list[str]] = {}
        for name in self._files:
            self._by_directory.setdefault(posixpath.dirname(name), []).append(posixpath.basename(name))
        self.rules: dict[str, set[Rule]] = {}  # by path without the ending: "net/core/dev"
        self._seen: set[tuple[str, frozenset[str]]] = set()

    def read(self) -> dict[str, set[Rule]]:
        for name, setting in TOP.items():
            if self._makefile_of(name):
                self._directory(name, frozenset({setting}) if setting else _NOTHING)
        for name, setting in ARCHITECTURES.items():
            top = f"arch/{name}"
            needs = frozenset({setting})
            if self._makefile_of(top):
                self._directory(top, needs)
            # Older trees name the directories in the Makefile of the architecture.
            if f"{top}/Makefile" in self._texts:
                made = self._parse(f"{top}/Makefile", top)
                for group in ("core", "drivers", "libs", "net", "virt", "init", "head"):
                    for guard, word in made.lists.get(group, ()):
                        if word.startswith(top + "/") and word.endswith("/"):
                            self._directory(word.strip("/"), needs | guard)
                        elif word.startswith(top + "/") and word.endswith(".o"):
                            self._put(word[:-2], Rule("", needs | guard))
        return self.rules

    # -- directories ------------------------------------------------------------------

    def _makefile_of(self, directory: str) -> str:
        for name in ("Kbuild", "Makefile"):  # in this order, as scripts/Kbuild.include has it
            if f"{directory}/{name}" in self._texts:
                return f"{directory}/{name}"
        return ""

    def _put(self, path: str, rule: Rule) -> None:
        self.rules.setdefault(posixpath.normpath(path), set()).add(rule)

    def _directory(self, directory: str, needs: frozenset[str]) -> None:
        directory = posixpath.normpath(directory)
        if (directory, needs) in self._seen or len(needs) > 12 or directory.startswith(".."):
            return
        self._seen.add((directory, needs))
        file = self._makefile_of(directory)
        if not file:
            return
        made = self._parse(file, directory)
        for group in ("obj", "lib"):
            for guard, word in made.lists.get(group, ()):
                if word.endswith("/"):
                    self._directory(f"{directory}/{word}", needs | guard)
                elif word.endswith(".o"):
                    # A part with a setting of its own can become a module. One that is always built cannot.
                    rule = Rule(module_name(word[:-2]) if guard and group == "obj" else "", needs | guard)
                    self._object(directory, made, word[:-2], rule, 0)

    def _object(self, directory: str, made: _Makefile, name: str, rule: Rule, depth: int) -> None:
        pieces = [w for w in made.lists.get(name, ()) if w[1].endswith(".o")]
        if not pieces or any(word[:-2] == name for _, word in pieces):
            self._put(f"{directory}/{name}", rule)
        if depth < MAX_DEPTH:
            for guard, word in pieces:
                if word[:-2] != name:
                    self._object(directory, made, word[:-2], rule._replace(piece=(rule.piece | guard) - rule.needs), depth + 1)

    # -- one file ------------------------------------------------------------------------

    def _parse(self, file: str, directory: str) -> _Makefile:
        made = _Makefile()
        self._lines(file, directory, made, _NOTHING, 0)
        return made

    def _lines(self, file: str, directory: str, made: _Makefile, outer: frozenset[str], depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        text = re.sub(r"\\\r?\n", " ", self._texts[file])
        stack: list[tuple[frozenset[str], bool]] = []  # (what the open branch needs, whether an earlier branch of it was understood)
        for raw in text.split("\n"):
            if raw.startswith("\t") and not _LISTED.match(raw):
                continue  # a command, and no list that somebody has put below a condition
            line = re.sub(r"(^|\s)#.*$", "", raw).strip()
            if not line:
                continue
            word = line.split(None, 1)[0]
            if word in ("ifeq", "ifneq", "ifdef", "ifndef"):
                stack.append((self._condition(line, made), True))
                continue
            if word == "else":
                if stack:
                    rest = line[4:].strip()
                    # What makes the first branch false is not written down as a setting that is on.
                    stack[-1] = ((self._condition(rest, made) if rest else _NOTHING) | {UNSURE}, True)
                continue
            if word == "endif":
                if stack:
                    stack.pop()
                continue
            needs = outer.union(*(s[0] for s in stack)) if stack else outer
            if word in ("include", "-include"):
                for guard, name in self._expand(line.split(None, 1)[1] if " " in line else "", directory, made, 0):
                    name = posixpath.normpath(name)
                    if name not in self._texts and f"{directory}/{name}" in self._texts:
                        name = f"{directory}/{name}"
                    if name in self._texts:
                        self._lines(name, directory, made, needs | guard, depth + 1)
                continue
            match = _ASSIGN.match(line)
            if match:
                self._assign(*match.groups(), directory, made, needs)

    def _condition(self, line: str, made: _Makefile) -> frozenset[str]:
        """What a conditional line needs. Only the plain questions about one setting are understood."""
        line = line.strip()
        match = re.fullmatch(r"ifdef\s+CONFIG_(\w+)", line)
        if match:
            return frozenset({match[1]})
        match = re.fullmatch(r"(ifeq|ifneq)\s*(?:\((.*),\s*(.*?)\s*\)|[\"'](.*?)[\"']\s+[\"'](.*?)[\"'])", line)
        if match:
            left, right = (match[2], match[3]) if match[2] is not None else (match[4], match[5])
            setting = _CONFIG.fullmatch(left.strip()) or _SUBST_CONFIG.fullmatch(left.strip())
            if setting and (match[1] == "ifeq" and right in ("y", "m") or match[1] == "ifneq" and right == ""):
                return frozenset({setting[1]})
        return frozenset({UNSURE})

    def _assign(self, left: str, operator: str, right: str, directory: str, made: _Makefile, needs: frozenset[str]) -> None:
        words = [(needs | guard, word) for guard, word in self._expand(right, directory, made, 0)]
        name, guard = self._list_name(left)
        if name is not None:
            group = made.lists.setdefault(name, [])
            words = [(guard | g, w) for g, w in words]
            # "=" replaces a list. A part that is written twice in one file has both.
            group.extend(w for w in words if w not in group)
        # The left side can be the name of a variable too: "drm-y" is used as $(drm-y).
        plain = left.strip()
        if "$" in plain:
            match = re.fullmatch(r"([\w./-]*)\$[({]CONFIG_(\w+)[)}]", plain)
            if not match:
                return
            plain, words = match[1] + "y", [(g | {match[2]}, w) for g, w in words]
        if operator == "+=":
            made.variables.setdefault(plain, []).extend(words)
        elif operator != "?=" or plain not in made.variables:
            if needs and plain in made.variables:
                words = made.variables[plain] + words  # one branch of a condition does not end what stands before it
            made.variables[plain] = words

    @staticmethod
    def _list_name(left: str) -> tuple[str | None, frozenset[str]]:
        """("nf_tables", {}) for nf_tables-y, ("obj", {"X"}) for obj-$(CONFIG_X)."""
        left = left.strip()
        for pattern in (_SUBST_CONFIG, _CONFIG):
            match = re.fullmatch(r"(.+?)-(?:objs-)?" + pattern.pattern, left)
            if match and "$" not in match[1]:
                return match[1], frozenset({match[2]})
        match = re.fullmatch(r"(.+?)-(?:objs-)?(?:y|m|objs)", left)
        if match and "$" not in match[1]:
            return match[1], _NOTHING
        match = re.fullmatch(r"(.+?)-\$.*", left)
        if match and "$" not in match[1]:
            return match[1], frozenset({UNSURE, *_CONFIG.findall(left)}) if len(set(_CONFIG.findall(left))) < 2 else frozenset({UNSURE})
        return None, _NOTHING

    # -- words ----------------------------------------------------------------------------

    def _expand(self, text: str, directory: str, made: _Makefile, depth: int) -> list[Word]:
        """The words of a text with variables and the few functions that name files."""
        out: list[Word] = []
        if depth > MAX_DEPTH:
            return out
        for token in _tokens(text):
            if "$" not in token:
                out.append((_NOTHING, token))
                continue
            out.extend(self._token(token, directory, made, depth))
        return out

    def _token(self, token: str, directory: str, made: _Makefile, depth: int) -> list[Word]:
        at = token.index("$")
        inside, end = _reference(token, at)
        if inside is None:
            return []
        values = self._value(inside, directory, made, depth)
        head, tail = token[:at], token[end:]
        rest = self._token(tail, directory, made, depth) if "$" in tail else [(_NOTHING, tail)]
        return [(g | h, head + v + r) for g, v in values for h, r in rest] if (head or tail) else values

    def _value(self, inside: str, directory: str, made: _Makefile, depth: int) -> list[Word]:
        builtin = {"src": directory, "obj": directory, "srctree": ".", "objtree": ".", "srcroot": "."}
        if inside in builtin:
            return [(_NOTHING, builtin[inside])]
        match = re.match(r"(addprefix|addsuffix|patsubst|subst|wildcard|notdir|sort|strip|filter|filter-out|basename|foreach|if|call|shell|or|and)\s+(.*)$", inside, re.S)
        if match:
            return self._function(match[1], _arguments(match[2]), directory, made, depth + 1)
        match = re.fullmatch(r"([\w./-]+):([^=]*)=(.*)", inside)
        if match:
            old, new = match[2] if "%" in match[2] else "%" + match[2], match[3] if "%" in match[3] else "%" + match[3]
            return [(g, _patsubst(old, new, w)) for g, w in self._value(match[1], directory, made, depth + 1)]
        if inside.startswith("CONFIG_"):
            return [(frozenset({inside[7:]}), "y")]
        return list(made.variables.get(inside, ()))

    def _function(self, name: str, args: list[str], directory: str, made: _Makefile, depth: int) -> list[Word]:
        words = lambda i: self._expand(args[i], directory, made, depth) if i < len(args) else []  # noqa: E731
        if name in ("addprefix", "addsuffix") and len(args) == 2:
            return [(g | h, (p + w) if name == "addprefix" else (w + p)) for g, p in words(0) for h, w in words(1)]
        if name == "patsubst" and len(args) == 3:
            old, new = "".join(w for _, w in words(0)), "".join(w for _, w in words(1))
            return [(g, _patsubst(old, new, w)) for g, w in words(2)]
        if name == "subst" and len(args) == 3 and "$" not in args[0] + args[1]:
            return [(g, w.replace(args[0], args[1])) for g, w in words(2)]
        if name == "notdir":
            return [(g, posixpath.basename(w)) for g, w in words(0)]
        if name in ("sort", "strip"):
            return words(0)
        if name in ("filter", "filter-out") and len(args) == 2:
            return [(g | {UNSURE}, w) for g, w in words(1)]
        if name == "wildcard":
            found: list[Word] = []
            for guard, pattern in words(0):
                pattern = posixpath.normpath(pattern)
                parent, base = posixpath.split(pattern)
                expression = re.compile(re.escape(base).replace(r"\*", "[^/]*"))
                found += [(guard, f"{parent}/{n}") for n in sorted(self._by_directory.get(parent, ())) if expression.fullmatch(n)]
            return found
        # A function that this reader does not know. Its arguments can name files.
        return [(g | {UNSURE}, w) for i in range(len(args)) for g, w in words(i)]


def _patsubst(old: str, new: str, word: str) -> str:
    before, percent, after = old.partition("%")
    if not percent:
        return new if word == old else word
    if word.startswith(before) and word.endswith(after) and len(word) >= len(before) + len(after):
        return new.replace("%", word[len(before) : len(word) - len(after)], 1)
    return word


def _reference(text: str, at: int) -> tuple[str | None, int]:
    """What stands in the reference at text[at] == "$", and where it ends."""
    if at + 1 >= len(text):
        return None, len(text)
    close = {"(": ")", "{": "}"}.get(text[at + 1])
    if close is None:
        return text[at + 1], at + 2
    depth = 0
    for i in range(at + 1, len(text)):
        if text[i] == text[at + 1]:
            depth += 1
        elif text[i] == close:
            depth -= 1
            if depth == 0:
                return text[at + 2 : i], i + 1
    return None, len(text)


def _tokens(text: str) -> list[str]:
    """Words, split at blanks that are in no reference."""
    out, start, i = [], None, 0
    while i < len(text):
        if text[i].isspace():
            if start is not None:
                out.append(text[start:i])
                start = None
            i += 1
            continue
        if start is None:
            start = i
        i = _reference(text, i)[1] if text[i] == "$" else i + 1
    if start is not None:
        out.append(text[start:])
    return out


def _arguments(text: str) -> list[str]:
    out, start, i = [], 0, 0
    while i < len(text):
        if text[i] == ",":
            out.append(text[start:i].strip())
            start = i + 1
        i = _reference(text, i)[1] if text[i] == "$" else i + 1
    return [*out, text[start:].strip()]
