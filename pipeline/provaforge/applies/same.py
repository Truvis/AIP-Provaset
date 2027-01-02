"""Is what was read about a flaw still so in the next build? This module shows it from the code, or says what is in the way.

An answer "Protected" or "Not in use" rests on one sentence: nobody gets to the flaw without this condition. A new build
can break it in three ways: the flaw itself has other code, somebody new calls it or a caller has changed, or the place
where the kernel asks for the condition has changed. So three things are compared, and all three have to be the same:

    1. The pieces of a file that the repair touches, everything in the file that leads to them, and everything that this
       uses (ccode.py). A file that is the same byte for byte needs no such look.
    2. What leads to them from other files: no changed piece of the whole source names a function that leads to the flaw,
       and no function that they call in another file has changed.
    3. The gate: the pieces of the kernel that ask for the condition (gates.json), and nobody new calls behind it what it
       gives away.

A condition that says in which part of the kernel a flaw is needs less. Code of a part that is not there does not run,
whatever stands in it. Here the build rules have to be the same, the code has to stay in its file, and the ways in which
the kernel asks for parts. A condition that says "the code is not in this source" needs more than the place of the repair:
what brings a flaw in often stands in another file, so the files of the change that brought it in have to be the same too.

What nobody can show is not carried. A way through a third file that did not change is not followed: see docs/LIMITS.md.
"""

from __future__ import annotations

import difflib
import gzip
import json
import posixpath
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..kernelparts import write as kernelparts
from ..util import parse_json
from .ccode import Code, Piece, Unreadable, may_make, without_comments, words_of
from .debian import OUTSIDE, Source, outside, series

CODE = (".c", ".h")
OTHER_CODE = (".S", ".rs", ".tbl", ".inc")
KEPT = 60  # files that stay taken apart. One of them can take 20 MB of memory
DATA = Path(__file__).parent.parent / "data" / "applies"
# The parts of the kernel behind the words of the fact kernel_service (internal/applies/facts.go).
SERVICES = {"ksmbd": r"ksmbd", "nfsd": r"nfsd", "target": r"target_core_\w+|iscsi_target_mod", "nvmet": r"nvmet(?:_\w+)?", "rds": r"rds(?:_\w+)?", "rtrs": r"rtrs_\w+"}
_RULES = re.compile(r"(?:^|/)(?:Makefile|Kbuild)[^/]*$|\.mk$")
_ASKS = re.compile(r"\b(?:(?:__|try_then_)?request_module(?:_nowait)?|symbol_request|dvb_attach)\s*\([^;]*?\)\s*[;)]")
_TAKES_IN = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"\n]+)[>"]', re.M)
_OPTION = re.compile(r"\bCONFIG_(\w+?)(?:_MODULE)?\b")
_X86 = re.compile(r"arch/(?!x86/)[a-z0-9]+/")
# A line that puts no file into a kernel: a remark, the number of the version, words for a compiler (also RUSTC_FLAGS_CFI), and that
# other Makefiles can see such words.
_TAKES_A_DIRECTORY = re.compile(r"\s*obj-(?:[ym]|\$\(CONFIG_\w+\))\s*\+=((?:\s*[\w-]+/)+)\s*(?:#.*)?")  # obj-$(CONFIG_NTFS_FS) += ntfs/
_NO_RULE = re.compile(r"\s*(?:#.*|(?:VERSION|PATCHLEVEL|SUBLEVEL|EXTRAVERSION|NAME) *=.*|[A-Z_]*FLAGS(?:_[\w.$()/-]+)?\s*[:+?]?=.*|export(?:\s+[A-Z_]*FLAGS\w*)+\s*)?")
_WHEN = re.compile(r"\s*(ifn?eq|ifn?def|else|endif)\b(.*)")
_BUILT = re.compile(r"([^\s:=]*?[A-Za-z0-9_+-]+)(?:\.o\b|/(?=\s|$))")  # what a build rule names: an object, or a directory


@dataclass(frozen=True)
class Place:
    """Where the repair of a flaw is, in the source of the build that was read."""

    repair: str  # the commit of the kernel developers. "" when there is none, and a reader has found the place
    files: dict[str, list[str] | None]  # a file to the pieces that the repair touches. None: nobody knows which
    missing: tuple[str, ...] = ()  # files that the build does not have
    # Files that the build does not have, and whose code somebody has found in another file of it. When one of them comes, the
    # code can have come with it.
    instead: dict[str, str] = field(default_factory=dict)
    # The files of the change that brought the flaw in, for a flaw that is not in this source. None: nobody knows them.
    came_with: tuple[str, ...] | None = None

    def code(self) -> dict[str, list[str] | None]:
        return {path: names for path, names in self.files.items() if not outside(path)}


@dataclass
class Shown:
    """What came of looking at one flaw."""

    why: list[str] = field(default_factory=list)  # what is in the way. Empty: everything that was read still holds
    files: set[str] = field(default_factory=set)  # where a reader has to look

    def no(self, text: str, *files: str) -> None:
        if text not in self.why:
            self.why.append(text)
        self.files.update(files)

    def add(self, other: Shown) -> None:
        for text in other.why:
            self.no(text)
        self.files |= other.files


def read_places(path: Path) -> dict[str, Place]:
    out = {}
    for line in map(parse_json, path.read_bytes().splitlines()):
        came = line.get("came_with")
        out[line["id"]] = Place(line["repair"], line["files"], tuple(line.get("missing", ())), line.get("instead", {}), None if came is None else tuple(came))
    return out


def read_gates(path: Path) -> dict[str, Any]:
    return parse_json(path.read_bytes())


def read_rules(path: Path = DATA.parent / "kernel" / kernelparts.PATH) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Flaw to the build rules of its files in each series of the kernel, from the file that the scanner has too."""
    found = kernelparts.read(gzip.decompress(path.read_bytes()), str(path))
    return {cve: {tree: [json.loads(rule) for rule in rules] for tree, rules in json.loads(text).items()} for cve, text in found.places.items()}


class Compared:
    """Two builds of one package."""

    def __init__(self, old: Source, new: Source, *, gates: dict[str, Any], rules: dict[str, dict[str, list[dict[str, Any]]]]) -> None:
        self.old, self.new, self.gates, self.rules = old, new, gates, rules
        self.changed = [p for p in sorted(old.digests.keys() | new.digests.keys()) if old.digests.get(p) != new.digests.get(p) and not p.startswith(OUTSIDE)]
        self._changed = set(self.changed)
        self._codes: dict[tuple[str, str], Code | None] = {}
        self._rules_changed: list[str] | None = None
        self.options = None if old.settings is None or new.settings is None else {k for k in old.settings.keys() | new.settings.keys() if old.settings.get(k) != new.settings.get(k)}
        # Of the pieces that changed: a name to the files where it is made, and a name to the places that use it.
        self.made: dict[str, set[str]] = defaultdict(set)
        self.mentioned: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self.moved: dict[str, set[str] | None] = {}  # file to the names of its pieces that changed. None: it cannot be taken apart
        self.asks: dict[str, list[str]] = {}  # a file to its new ways to ask for a part of the kernel
        self._asked: tuple[dict[str, list[str]], dict[str, list[str]]] = (defaultdict(list), defaultdict(list))  # in each build: what is asked for to the files
        self.takes: dict[str, set[str]] = defaultdict(set)  # a file with code to the files that take it in now and did not before
        self.defined: dict[str, set[str]] = defaultdict(set)  # the name of a function to the files that have it since this build
        self.builds: dict[str, set[str]] = defaultdict(set)  # an object or a directory to the changed files with a build rule about it
        for path in self.changed:
            if path.endswith(CODE):
                self._look(path)
            elif _X86.match(path):
                continue
            elif _RULES.search(path):
                lines = [set((s.text(path) or "").splitlines()) for s in (old, new)]
                text = "\n".join(lines[0] ^ lines[1])
                for name in _BUILT.findall(text):
                    self.builds[_object(path, name)].add(path)
                for name in _OPTION.findall(text):
                    self.mentioned[f"CONFIG_{name}"].add((path, "a build rule"))
            elif path.endswith(OTHER_CODE):  # the lines that differ can name a function too, such as a new system call
                lines = [set((s.text(path) or "").splitlines()) for s in (old, new)]
                for word in set(re.findall(r"[A-Za-z_]\w*", "\n".join(lines[0] ^ lines[1]))):
                    self.mentioned[word].add((path, "a line"))
        before, now = self._asked
        for what, where in now.items():  # a request that went to another file with its code is no new one
            if len(where) > len(before.get(what, ())):
                for path in where if what not in before else [p for p in where if where.count(p) > before[what].count(p)]:
                    self.asks.setdefault(path, []).append(what)

    def code(self, source: Source, path: str) -> Code | None:
        """None for a file that is not there or cannot be taken apart."""
        key = (source.version, path)
        if key in self._codes:
            self._codes[key] = self._codes.pop(key)  # the last one that was used goes last
        else:
            self._codes[key] = _apart(source.text(path))
            if len(self._codes) > KEPT:
                del self._codes[next(iter(self._codes))]
        return self._codes[key]

    def _look(self, path: str) -> None:
        texts = [s.text(path) for s in (self.old, self.new)]
        # Code for another processor is in no kernel for this one, so nothing of it leads anywhere. A flaw can have a file there all the same.
        here = _X86.match(path) is None
        before, after = (_TAKES_IN.findall(t or "") for t in texts)
        for name in set(after) - set(before) if here else ():
            self.takes[name.rpartition("/")[2]].add(path)
        codes = [_apart(t) for t in texts]  # not kept: there are some 700 files, and few of them are asked for again
        for text, code, asked in zip(texts, codes, self._asked, strict=True) if here else ():
            # A comment asks for nothing. Where the file cannot be taken apart nobody knows what is one, and all of it counts.
            for found in _ASKS.findall(text if text is None or code is None or not _ASKS.search(text) else without_comments(text)[0]) if text else ():
                asked[_wanted(found)].append(path)
        if any(c is None and t is not None for c, t in zip(codes, texts, strict=True)):
            self.moved[path] = None
            for text in texts if here else ():
                for word in words_of(text or ""):
                    self.mentioned[word].add((path, "?"))
                for word in may_make(text or ""):
                    self.made[word].add(path)
                    self.defined[word].add(path)
            return
        old, new = (c.texts() if c else {} for c in codes)
        keys = {k for k in old.keys() | new.keys() if old.get(k) != new.get(k)}
        self.moved[path] = {name for key in keys for name in key[1:]}
        if not here:
            return
        for name in {n for key in new.keys() - old.keys() if key[0] in ("function", "macro") for n in key[1:]}:
            self.defined[name].add(path)
        for code in codes:
            for piece in code.pieces if code else ():
                if piece.key in keys:
                    name = min(piece.names, default="?")
                    for word in piece.words:
                        self.mentioned[word].add((path, name))
                    if _seen_outside(path, piece, self._taken_in(path)) and _runs(piece):
                        for one in piece.names:
                            self.made[one].add(path)

    def _taken_in(self, path: str) -> bool:
        base = path.rpartition("/")[2]
        return base in self.old.taken_in or base in self.new.taken_in

    # -- the code around a flaw ------------------------------------------------------------

    def ways(self, place: Place) -> Shown:
        """Whether the flaw, what leads to it and what this uses are the same."""
        out = self._come(place)
        for path in place.missing:
            if path not in out.files and not outside(path) and path.endswith(CODE):
                out.no(f"{path} is not in this source, and nobody wrote down in which file the code is", path)
        # A repair of a function often gives a type a new field. The way to the flaw is the one to the function then, and the
        # type only has to be the same.
        runs = any(_runs(code.pieces[i]) for path, names in place.code().items() if names and (code := self.code(self.old, path)) is not None for i in code.named(names))
        for path, names in place.code().items():
            same = path not in self._changed
            if path not in self.new.digests:
                out.no(f"{path} is gone", path)
                continue
            if not path.endswith(CODE):
                if not same:
                    out.no(f"{path} is another one", path)
                continue
            codes = [c for c in (self.code(self.old, path), self.code(self.new, path)) if c is not None]
            known = names is not None and len(codes) == 2 and all(name in codes[0].by_name for name in names)
            if not same and not known:
                lost = [] if names is None or len(codes) < 2 else [n for n in names if n not in codes[0].by_name]
                out.no(f"{path} is another one, and " + (f"it did not have {_some(lost)} of the repair before" if lost else "nobody knows which part of it has the flaw"), path)
                continue
            if not codes and self.old.text(path) is None:  # whoever read the source did not keep it
                out.no(f"nobody has looked at {path}", path)
                continue
            if not codes:  # the same file, and it cannot be taken apart
                words = words_of(self.old.text(path) or "")
                self._from_outside(out, path, words, words, words)
                continue
            leading: set[str] = set()
            calls: set[str] = set()
            own = set().union(*(c.by_name.keys() for c in codes))
            options: set[str] = set()
            for code in codes:
                flaw = code.named(names or ())
                way = _up(code, {i for i in flaw if not runs or _runs(code.pieces[i])}) if known else set(range(len(code.pieces)))
                near = _near(code, way | flaw) if known else way
                if not same and (found := {n for i in near for n in code.pieces[i].names} & (self.moved[path] or set())):
                    out.no(f"{path}: {_some(found)} changed", path)
                taken_in = self._taken_in(path)
                leading |= {n for i in way if _runs(code.pieces[i]) and _seen_outside(path, code.pieces[i], taken_in) for n in code.pieces[i].names}
                calls |= {c for i in way for c in code.pieces[i].calls}
                options |= {o for i in near for o in _OPTION.findall(code.pieces[i].text)}
            self._from_outside(out, path, leading, calls - own, options)
        return out

    def _come(self, place: Place) -> Shown:
        """Whether a file of the repair that the source did not have is there now. Its code has to be read then."""
        out = Shown()
        for path in dict.fromkeys((*place.missing, *place.instead)):
            if outside(path):
                continue
            if path in self.new.digests:
                out.no(f"{path} was not in the source before and is now" if path not in self.old.digests else f"{path} is in the source, and nobody wrote down which part of it has the flaw", path)
            elif other := self._with_name(path):
                out.no(f"{path} was not in the source before, and {other} is now", path, other)
        return out

    def _from_outside(self, out: Shown, path: str, leading: set[str], calls: set[str], options: set[str]) -> None:
        for name in sorted(leading & self.mentioned.keys()):
            for where, piece in sorted(self.mentioned[name]):
                if where != path:
                    out.no(f"{where}: {piece} changed, and it has to do with {name} of {path}", where)
        looked_at = self.gates.get("looked_at", {}).get(self.new.version, {})
        for name in sorted(calls & self.made.keys()):
            for where in sorted(self.made[name] - {path}):
                if f"{where}: {name}" in looked_at:  # somebody has read this change once for all flaws: it asks for nothing
                    continue
                out.no(f"{where}: {name} changed, and the way to the flaw in {path} calls it", where)
        if self.options is None:
            out.no("the settings of one of the two builds could not be read")
        elif found := options & self.options:
            out.no(f"the build has another setting: {_some('CONFIG_' + o for o in found)}")

    def gate(self, condition: str) -> Shown:
        """Whether the pieces of the kernel that ask for a condition are the same."""
        out = Shown()
        gate = self.gates["gates"].get(condition)
        if gate is None:
            out.no(f"nobody wrote down where the kernel asks for the condition {condition}")
            return out
        if self.new.version in gate.get("read_again", ()):
            return out
        for path, words in gate.get("without", {}).items():
            text = self.new.text(path)
            if text is None or (found := [w for w in words if re.search(rf"\b{re.escape(w)}\b", text)]):
                out.no(f"the gate of {condition} is not where it was: {path} " + ("is gone" if text is None else f"has {_some(found)} now"), path)
        for path, listed in gate["files"].items():
            names = {name.partition("@")[0]: name.partition("@")[2] for name in listed}
            codes = [self.code(s, path) for s in (self.old, self.new)]
            if path not in self.old.digests or None not in codes and (lost := [n for n in names if n not in codes[0].by_name]):  # type: ignore[union-attr]
                out.no(f"the gate of {condition} is not where it was: {path}" + (f" has no {_some(lost)}" if path in self.old.digests else ""), path)
            elif None in codes:
                if path in self._changed:
                    out.no(f"the gate of {condition} changed: {path}", path)
            elif path in self._changed and (found := {name for name, last in names.items() if _asking(codes[0], name, last) != _asking(codes[1], name, last)}):  # type: ignore[arg-type]
                out.no(f"the gate of {condition} changed: {path}, {_some(found)}", path)
            if codes[1] is not None:  # a setting that somebody else writes or reads now
                for name in names:
                    if any(codes[1].pieces[i].kind == "data" for i in codes[1].named([name])):
                        for where, piece in sorted(self.mentioned.get(name, ())):
                            if where != path and where not in gate["files"]:
                                out.no(f"{where}: {piece} changed, and it has to do with {name}, the gate of {condition}", where)
            if self.options and None not in codes:
                used = {o for name, last in names.items() for text in _asking(codes[1], name, last) for o in _OPTION.findall(text)}  # type: ignore[arg-type]
                if found := used & self.options:
                    out.no(f"the gate of {condition} has another setting: {_some('CONFIG_' + o for o in found)}", path)
        # What a gate gives away behind its question: whoever calls that without asking goes around the gate.
        for name in gate.get("gives", ()):
            if not any((code := self.code(self.old, path)) is not None and name in code.by_name for path in gate["files"]):
                out.no(f"the gate of {condition} is not where it was: no file of it has {name}", *gate["files"])
            for where, piece in sorted(self.mentioned.get(name, ())):
                if piece not in {listed.partition("@")[0] for listed in gate["files"].get(where, ())}:
                    out.no(f"{where}: {piece} changed, and it has to do with {name}, which is behind the gate of {condition}", where)
        return out

    # -- the part of the kernel that a flaw is in ------------------------------------------------

    def part(self, place: Place, *, parts: Iterable[str] = (), asked: bool = True) -> Shown:
        """Whether the code of a flaw is in the same part of the kernel. parts are the names of this part, when somebody knows them.
        asked: also whether the kernel asks for its parts in the same ways."""
        code = place.code()
        if (code or place.missing) and all(_X86.match(path) for path in (*code, *place.missing)):  # for other processors, and the kernel is for this one
            return Shown()
        out = self._come(place)
        if not code:
            out.no("nobody knows in which file of this source the flaw is", *place.missing)
        for path, names in code.items():
            if path not in self.old.digests or path not in self.new.digests:
                out.no(f"{path} is gone", path)
                continue
            for rules in self._rules_beside(path):
                out.no(f"{rules} changed, and it says in which part of the kernel {path} is", rules)
            if more := self.takes.get(path.rpartition("/")[2]):
                out.no(f"{_some(more)} takes in {path} now", path, *more)
            self._stays(out, path, names, parts)
        for path, found in self.asks.items() if asked else ():
            out.no(f"{path} asks for a part of the kernel in a new way: {found[0][:80]}", path)
        return out

    def _stays(self, out: Shown, path: str, names: list[str] | None, parts: Iterable[str]) -> None:
        """Whether the code of a flaw is still in its file, and nobody else builds or has it."""
        folder = path.rpartition("/")[0]
        mine = {path.rpartition(".")[0], *(f"{folder}/{part}" for part in parts), *(folder.rsplit("/", n)[0] for n in range(folder.count("/") + 1))}
        for name in {one for whole in mine for one in (_object("", whole), "*" + _object("", whole.rpartition("/")[2]))}:
            for rules in sorted(self.builds.get(name, ())):
                out.no(f"{rules} changed, and it has a rule about {name.removeprefix('*')}, where {path} is", rules)
        if path in self._changed and path.endswith(CODE):
            codes = [self.code(s, path) for s in (self.old, self.new)]
            if None in codes:
                out.no(f"{path} changed and cannot be taken apart, so nobody knows whether the flaw is still in it", path)
            else:
                # Without the names of the repair every function of the file can be the one.
                mine = codes[0].by_name.keys() if names is None else names  # type: ignore[union-attr]
                runs = {n for n in mine if any(_runs(codes[0].pieces[i]) for i in codes[0].named([n]))}  # type: ignore[union-attr]
                if gone := runs - codes[1].by_name.keys():  # type: ignore[union-attr]
                    out.no(f"{path} has no {_some(gone)} any more, and nobody knows where the code is now", path)
        for name in names or ():
            if others := self.defined.get(name, set()) - {path}:
                out.no(f"{_some(others)} has a function {name} now, like {path}", path, *others)

    def _rules_beside(self, path: str) -> Iterable[str]:
        """Changed files with build rules in the directory of a file and in those above it."""
        above = {path.rsplit("/", n)[0] if n <= path.count("/") else "" for n in range(1, path.count("/") + 2)}
        return (rules for rules in self.changed_rules() if rules.rpartition("/")[0] in above and not self._about_others(rules, path))

    def _about_others(self, rules: str, path: str) -> bool:
        """Whether what differs in the rules of a directory further up takes in other directories and nothing else. ntfs left
        fs/Makefile in 6.8.0-151, and no file of nfsd is in another part of the kernel for it."""
        place = rules.rpartition("/")[0]
        down, _, rest = path[len(place) :].lstrip("/").partition("/")
        if not rest or not rules.endswith("Makefile"):  # a rule beside the file can name it in many ways
            return False
        said = [[line for line in self._says(s, rules) or ["?"] if not ((found := _TAKES_A_DIRECTORY.fullmatch(line[-1])) and down not in (w.rstrip("/") for w in found[1].split()))] for s in (self.old, self.new)]
        return all("?" not in lines for lines in said) and said[0] == said[1]

    def changed_rules(self) -> list[str]:
        """The files with build rules that say something else. Those for another processor are never read for this one, and the
        number of the version and the words for the compiler put no file into a kernel."""
        if self._rules_changed is None:
            self._rules_changed = [path for path in self.changed if _RULES.search(path) and not _X86.match(path) and self._says(self.old, path) != self._says(self.new, path)]
        return self._rules_changed

    @staticmethod
    def _says(source: Source, path: str) -> list[tuple[str, ...]] | None:
        """The rules of a file, each with the questions around it. A question with nothing but words for a compiler in it is none."""
        text = source.text(path)
        if text is None:
            return None
        out: list[tuple[str, ...]] = []
        around: list[str] = []
        for line in re.sub(r"[ \t]*\\\n", " ", text).splitlines():
            asks = _WHEN.match(line)
            if asks and asks[1].startswith("if"):
                around.append(" ".join(line.partition("#")[0].split()))
            elif asks and around:
                if asks[1] == "endif":
                    around.pop()
                else:
                    around[-1] += " / " + " ".join(line.partition("#")[0].split())
            elif asks or not _NO_RULE.fullmatch(line):
                out.append((*around, line))
        return [*out, *[(one,) for one in around]]  # a question that never ends

    def option(self, cve: str, place: Place, option: str) -> Shown:
        """Whether the code of a flaw is in no kernel without a setting."""
        out = self.part(place, parts=self._parts(cve), asked=False)
        code = place.code()
        rules = self.rules.get(cve, {}).get(series(self.new.version)) or []
        if rules and all(option in rule.get("needs", ()) or option in rule.get("piece", ()) for rule in rules):
            return out
        if option == "X86" and all(_X86.match(path) for path in (*code, *place.missing)):  # code for other processors, whatever it is
            return Shown()
        for path, names in code.items():
            if path not in self._changed or not path.endswith(CODE) and not _RULES.search(path):
                continue
            moved = self.moved.get(path)
            before = self.code(self.old, path)
            if moved is None or names is None or before is None or not all(n in before.by_name for n in names) or set(names) & moved:
                out.no(f"{path}: {_some(set(names or ()) & (moved or set())) or 'the code of the flaw'} changed, and nobody can say whether it still needs CONFIG_{option}", path)
        if option == "X86":  # code asks for its processor in a hundred ways, and seldom by this name: what leads to the flaw has to be the same
            out.add(self.ways(Place(place.repair, {path: names for path, names in code.items() if not _X86.match(path)})))
            return out
        # The question for the setting can stand in a function that leads to the flaw from far away.
        for where, piece in sorted({*self.mentioned.get(f"CONFIG_{option}", ()), *self.mentioned.get(f"CONFIG_{option}_MODULE", ())}):
            out.no(f"{where}: {piece} changed, and it asks for CONFIG_{option}", where)
        return out

    def not_here(self, place: Place) -> Shown:
        """Whether a source that did not have the code of a flaw still does not have it."""
        out = self._come(place)
        if place.came_with is None:
            out.no("nobody wrote down with which change the flaw came in", *place.code(), *place.missing)
        for path in place.came_with or ():
            if path in self._changed:
                out.no(f"{path} changed, and the flaw came in with a change of this file", path)
            elif path not in self.old.digests and path.endswith(CODE) and (other := self._with_name(path)):
                out.no(f"{other} is in the source now, and the flaw came in with a file of this name", other)
        here: dict[str, list[str] | None] = {}  # the function of the repair is there, and what makes it a flaw is not
        for path, names in place.code().items():
            codes = [self.code(s, path) for s in (self.old, self.new)]
            there = not names or None in codes or any(n in c.by_name for c in codes for n in names)  # type: ignore[union-attr]
            if path in self._changed and there:
                out.no(f"{path} changed, and nobody can say whether it has the code of the flaw now", path)
            elif there and path.endswith(CODE):
                here[path] = names
        if here:
            out.add(self.ways(Place(place.repair, here)))
        return out

    def _parts(self, cve: str) -> set[str]:
        return {rule["part"] for rule in self.rules.get(cve, {}).get(series(self.new.version)) or [] if rule.get("part")}

    def _is_in(self, cve: str, fact: dict[str, Any]) -> bool:
        """Whether a flaw is in the one part of the kernel that a condition names, and in no other."""
        name = SERVICES[fact["name"]] if fact["fact"] == "kernel_service" else re.escape(fact["name"])
        rules = self.rules.get(cve, {}).get(series(self.new.version)) or []
        return bool(rules) and all(re.fullmatch(name, rule.get("part", "")) for rule in rules)

    def _with_name(self, path: str) -> str:
        """A new file with the same name somewhere else: the code can have come that way. "" for none."""
        base = "/" + path.rpartition("/")[2]
        return next((p for p in self.changed if p.endswith(base) and p not in self.old.digests), "")

    def difference(self, path: str) -> str:
        """The lines of a file that differ, as a diff. "" when it is the same, or is not in the kernel."""
        if path not in self._changed:
            return ""
        texts = [(s.text(path) or "").splitlines(keepends=True) for s in (self.old, self.new)]
        lines = difflib.unified_diff(*texts, f"{self.old.version}/{path}", f"{self.new.version}/{path}", n=6)
        return "".join(line if line.endswith("\n") else line + "\n" for line in lines)

    # -- one flaw ----------------------------------------------------------------------------

    def shows(self, cve: str, takes: list[Any], conditions: dict[str, dict[str, Any]], place: Place | None) -> Shown:
        """Whether what one flaw takes was shown for the new build."""
        out = Shown()
        ways = False
        for name in dict.fromkeys(n for names in takes for n in ([names] if isinstance(names, str) else names)):
            condition = conditions[name]
            fact = (condition.get("fact") or {}).get("fact")
            if condition["shape"] == "not-read-yet":  # says nothing that could be wrong
                continue
            if place is None:
                out.no("no list says in which files the flaw is")
                return out
            if fact == "kernel_part" or fact in ("kmod", "kernel_service") and self._is_in(cve, condition["fact"]):
                found = self.part(place, parts=self._parts(cve), asked=set(condition.get("shut", ())) != {"not in this build"})
            elif fact == "kernel_config":
                found = self.option(cve, place, condition["fact"]["name"])
            elif fact == "build":
                found = self.not_here(place)
            else:
                ways = True
                found = self.gate(name) if fact else Shown()
            out.add(found)
        if ways:
            assert place is not None
            out.add(self.ways(place))
        return out


def _wanted(call: str) -> str:
    """What a request for a part of the kernel asks for. The names stand in its text: request_module("team-mode-%s", kind) brings in parts
    with these names alone, whatever the variable is called. A request without such a text counts as it is."""
    flat = " ".join(call.split())
    said = re.findall(r'"((?:\\.|[^"\\])*)"', flat)
    return f"{flat.partition('(')[0].strip()}({', '.join(said)})" if any(len(re.findall(r"[A-Za-z]", re.sub(r"%[-+ #0-9.*]*(?:hh?|ll?|z|j|t)?[a-zA-Z]", "", one))) >= 3 for one in said) else flat


def _object(rules: str, name: str) -> str:
    """The path of what a build rule names, as seen from the top. One with a variable in it counts for every directory: "*" stands in front."""
    place = posixpath.normpath(posixpath.join(posixpath.dirname(rules), name)) if "$" not in name else "*" + name.rpartition("/")[2]
    return place.replace("-", "_")


def _apart(text: str | None) -> Code | None:
    try:
        return None if text is None else Code(text)
    except Unreadable:
        return None


def _runs(piece: Piece) -> bool:
    """A piece that code can come to: a function, a table with functions, a macro that is called like one."""
    return piece.kind in ("function", "data") or piece.kind == "macro" and re.match(r"[^\n]*\n#define \w+\(", piece.text) is not None


def _seen_outside(path: str, piece: Piece, taken_in: bool) -> bool:
    return path.endswith(".h") or taken_in or not piece.static and piece.kind != "macro"


def _up(code: Code, start: set[int]) -> set[int]:
    """Some pieces, and everything in the file that leads to them."""
    found, rest = set(start), list(start)
    while rest:
        for i in code.used[rest.pop()] - found:
            found.add(i)
            rest.append(i)
    return found


def _near(code: Code, way: set[int]) -> set[int]:
    """What a way uses: a function beside it can be the one that says no. What runs once when a part is loaded names every
    table of the file, so only what it calls counts. Of something that can be written, everybody who uses it counts."""
    found, rest = set(way), list(way)
    while rest:
        piece = code.pieces[i := rest.pop()]
        uses = {j for j in code.uses[i] if code.pieces[j].names & piece.calls} if piece.once else code.uses[i]
        for j in uses - found:
            found.add(j)
            rest.append(j)
    for i in [i for i in found if code.pieces[i].kind == "data" and not re.search(r"\bconst\b", code.pieces[i].text.partition("=")[0])]:
        found |= code.used[i]
    return found


def _asking(code: Code, name: str, last: str) -> list[str]:
    """The pieces with a name. Of a long function that asks at its beginning only what comes before the answer: everything
    up to the end of the statement that has the word last for the last time. What runs behind it has passed the gate."""
    out = []
    for i in code.named([name]):
        text = code.pieces[i].text
        if last:
            at = text.rfind(last)
            text = text[: text.find(";", at) + 1] if at >= 0 else ""
        out.append(text)
    return sorted(out)


def _some(names: Iterable[str]) -> str:
    listed = sorted(names)
    return ", ".join(listed[:5]) + (f" and {len(listed) - 5} more" if len(listed) > 5 else "")


def need(place: Place | None, gates: dict[str, Any]) -> set[str]:
    """The files whose text has to be there to look at a flaw."""
    return set(place.code() if place else ()) | {path for gate in gates["gates"].values() for path in (*gate["files"], *gate.get("without", ()))}
