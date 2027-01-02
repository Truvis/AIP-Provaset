"""Which files of a source are in which program, from the debug symbols that a distribution keeps beside its packages.

The compiler writes the name of each file into the symbols of the program that it made, and the name of each function. So they
say for exactly this build in which package a flaw can be, and that it is in none of them. This is what code may call "Not in
use" without a reader, and it went wrong three times on real packages before it held:

- krb5 puts the symbols of its libraries into a package with another name. So every package that is built for a processor has to
  have its symbols, and one without them is fetched: it may have no program in it.
- sqlite3 is compiled from one file that is made of all others. So the name of a file is not enough. None of the functions of the
  repair may stand in the symbols either.
- A file can be taken in by another one with #include, which comes to the same.

Ubuntu keeps its symbols on a site that answers without https alone. They are not fetched, and so code says nothing about builds of Ubuntu.
"""

from __future__ import annotations

import lzma
import re
import struct
import zlib
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import zstandard

from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..kernelparts import packages
from ..util import info
from . import debian
from .sources import System, Tree, stanzas

MAX_LIST = 64 * 1024 * 1024
MAX_SYMBOLS = 40 * 1024 * 1024  # of one source package, all together. Those of a database are ten times as large, and are left out
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SWITCHED_OFF = re.compile(r"no-automatic-dbgsym|noautodbgsym|nostrip")
# Packages with headers and libraries to build with, documents and descriptions.
_NO_PROGRAM = re.compile(r"-dev$|-doc$|^gir1\.2-")
COMPILED = (".c", ".cc", ".cpp", ".cxx")


@dataclass
class Built:
    """The files that are in the programs of one source package."""

    where: dict[str, set[str]] = field(default_factory=dict)  # the end of a path, or its last name, to the packages
    whole: bool = False  # the symbols of every package with programs were read
    strings: list[bytes] = field(default_factory=list)  # the names of everything in the programs

    def packages(self, path: str) -> list[str]:
        """The packages that have a file, as far as the symbols say so."""
        return sorted(self.where.get(path) or self.where.get(path.rpartition("/")[2], ()))

    def not_in(self, path: str, tree: Tree, names: Iterable[str]) -> bool:
        """Whether code shows that no program of this build has a file with these functions. A file that another one takes in is in
        that one, and a header is nowhere, so nothing is said about these. Without a function nobody knows what to look for."""
        last = path.rpartition("/")[2]
        names = [name for name in names if len(name) > 5]
        if not self.whole or not names or not path.endswith(COMPILED) or last in self.where:
            return False
        if any(name.encode() in text for name in names for text in self.strings):
            return False
        named = re.compile(rb'^[ \t]*#[ \t]*include[ \t]*["<][^">\n]*' + re.escape(last.encode()) + rb'[">]', re.M)
        return not any(named.search(raw) for raw in tree.raw.values())


def _lists(where: System) -> list[tuple[str, str]]:
    if where.distro == "debian":
        return [(f"{debian.MAIN}-debug", f"{debian.MAIN}-debug/dists/{where.suite}-debug/main/binary-amd64/Packages.xz"), (f"{debian.SECURITY}-debug", f"{debian.SECURITY}-debug/dists/{where.suite}-security-debug/main/binary-amd64/Packages.xz")]
    return []


class Symbols:
    """The lists of debug packages of one system, read once."""

    def __init__(self, downloads: Downloads, where: System) -> None:
        self._downloads, self._where = downloads, where
        self._entries: dict[str, list[tuple[str, str]]] | None = None

    def _all(self) -> dict[str, list[tuple[str, str]]]:
        """A package of symbols to its entries, each with the address of its archive."""
        if self._entries is None:
            self._entries = defaultdict(list)
            for base, url in _lists(self._where):
                stored = self._downloads.get(url, MAX_LIST)
                for name, block in stanzas(lzma.decompress(self._downloads.path(stored).read_bytes()).decode("utf-8", "replace")):
                    self._entries[name].append((base, block))
                self._downloads.forget(stored)
        return self._entries

    def of(self, tree: Tree) -> Built:
        """What the symbols of one source package say. Nothing when there are none, or more than MAX_SYMBOLS."""
        out, seen = Built(), set()
        found: dict[str, tuple[str, str, int]] = {}
        for name in tree.with_code:
            for base, block in self._all().get(f"{name}-dbgsym", ()):
                fields = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", block, re.M))
                version = re.search(r"\((.+)\)", fields.get("Source", ""))
                if (version[1] if version else fields.get("Version")) == tree.version and re.fullmatch(r"pool/[A-Za-z0-9/._+~-]+\.d?deb", fields.get("Filename", "")) and ".." not in fields["Filename"] and _SHA256.fullmatch(fields.get("SHA256", "")):
                    found[name] = (f"{base}/{fields['Filename']}", fields["SHA256"], int(fields.get("Size", 0)))
        if not found or sum(size for _, _, size in found.values()) > MAX_SYMBOLS:
            return out
        where: dict[str, set[str]] = defaultdict(set)
        for name, (url, sha, _) in found.items():
            stored = self._downloads.get(url, MAX_SYMBOLS, sha256=sha)
            try:
                files, strings = files_in(self._downloads.path(stored))
                out.strings += strings
            except (FeedError, ValueError, struct.error, IndexError, zlib.error) as exc:
                info(f"{name} {tree.version}: its symbols cannot be read: {exc}")
                continue
            finally:
                self._downloads.forget(stored)
            if files:
                seen.add(name)
            for path in files:
                parts = [p for p in path.split("/") if p not in ("", ".", "..")]
                for n in range(1, len(parts) + 1):
                    where["/".join(parts[-n:])].add(name)
        rest = {name for name in tree.with_code if not _NO_PROGRAM.search(name)} - seen
        out.where = dict(where)
        out.whole = bool(seen) and not _SWITCHED_OFF.search(tree.text("debian/rules") or "") and all(self._without_programs(name, tree) for name in sorted(rest))
        return out

    def _without_programs(self, name: str, tree: Tree) -> bool:
        """Whether a package without symbols has no program in it. Nobody can tell when it cannot be had."""
        try:
            stored = self._downloads.get(f"{tree.address}/{name}_{tree.version.rpartition(':')[2]}_amd64.deb", MAX_SYMBOLS)
        except FeedError as exc:
            info(f"{name} {tree.version} has no symbols, and it cannot be looked at: {exc}")
            return False
        try:
            return not any(raw[:4] == b"\x7fELF" or raw[:8] == b"!<arch>\n" for _, raw in packages.deb_files(self._downloads.path(stored), lambda _: True))
        except FeedError:
            return False
        finally:
            self._downloads.forget(stored)


# --- ELF and DWARF, as far as the name of each file ------------------------------------------------


def files_in(path: Path) -> tuple[set[str], list[bytes]]:
    """(the files that the programs of a debug package were made of, the names of everything in them)."""
    parts = dict(packages.deb_files(path, lambda name: name.startswith("usr/lib/debug/")))
    shared = [raw for name, raw in parts.items() if "/.dwz/" in name]  # names that several programs of a package have in common
    out: set[str] = set()
    strings = []
    for name, raw in parts.items():
        if raw[:4] == b"\x7fELF":
            mine = sections(raw)
            strings += [mine.get(title, b"") for title in (".debug_str", ".debug_info")]  # a short name stands in the second one itself
            if "/.dwz/" not in name:
                out |= units(raw, next(iter(shared), None))
    return out, strings


def sections(raw: bytes) -> dict[str, bytes]:
    if raw[:6] != b"\x7fELF\x02\x01":
        raise ValueError("no ELF file with 64 bits")
    at, size, count, names = struct.unpack_from("<Q", raw, 40)[0], *struct.unpack_from("<HHH", raw, 58)
    heads = [struct.unpack_from("<IIQQQQIIQQ", raw, at + size * i) for i in range(count)]
    if not heads:
        return {}
    table = raw[heads[names][4] : heads[names][4] + heads[names][5]]
    out = {}
    for name, kind, flags, _, offset, length, *_ in heads:
        title = table[name : table.index(b"\0", name)].decode("ascii", "replace")
        if title not in (".debug_info", ".debug_abbrev", ".debug_str", ".debug_line_str") or kind == 8:
            continue
        body = raw[offset : offset + length]
        if flags & 0x800:
            packed, whole = struct.unpack_from("<IxxxxQ", body)
            if whole > 1 << 30:
                raise ValueError(f"{title} unpacks to more than 1 GB")
            body = zlib.decompress(body[24:]) if packed == 1 else zstandard.ZstdDecompressor().decompress(body[24:], max_output_size=whole)
        out[title] = body
    return out


def _uleb(data: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, at


def _text(data: bytes, at: int) -> str:
    return data[at : data.index(b"\0", at)].decode("utf-8", "replace")


_SIZES = {0x01: 8, 0x0B: 1, 0x05: 2, 0x06: 4, 0x07: 8, 0x0C: 1, 0x11: 1, 0x12: 2, 0x13: 4, 0x14: 8, 0x19: 0, 0x25: 1, 0x26: 2, 0x28: 4, 0x29: 1, 0x2A: 2, 0x2C: 4}


def units(raw: bytes, shared: bytes | None) -> set[str]:
    """The name of each compile unit of a program."""
    mine, other = sections(raw), sections(shared) if shared else {}
    data, abbreviations = mine.get(".debug_info", b""), mine.get(".debug_abbrev", b"")
    out: set[str] = set()
    at = 0
    while at + 11 < len(data):
        length = struct.unpack_from("<I", data, at)[0]
        wide = length == 0xFFFFFFFF
        begin = at + (12 if wide else 4)
        if wide:
            length = struct.unpack_from("<Q", data, at + 4)[0]
        end, size = begin + length, 8 if wide else 4
        version = struct.unpack_from("<H", data, begin)[0]
        fmt = "<Q" if wide else "<I"
        if version >= 5:
            kind, _, table = data[begin + 2], data[begin + 3], struct.unpack_from(fmt, data, begin + 4)[0]
            here = begin + 4 + size + {4: 8, 5: 8, 2: 8 + size, 6: 8 + size}.get(kind, 0)
        else:
            table = struct.unpack_from(fmt, data, begin + 2)[0]
            here = begin + 2 + size + 1
        code, here = _uleb(data, here)
        shape = _abbreviation(abbreviations, table, code) if code else None
        if shape is not None and shape[0] == 0x11:  # a compile unit, and neither a shared part nor a type
            for attribute, form in shape[1]:
                if attribute == 0x03:
                    if form == 0x08:
                        out.add(_text(data, here))
                    elif form in (0x0E, 0x1F, 0x1F21, 0x1D):
                        where = struct.unpack_from(fmt, data, here)[0]
                        source = mine.get(".debug_line_str", b"") if form == 0x1F else mine.get(".debug_str", b"") if form == 0x0E else other.get(".debug_str", b"")
                        if where < len(source):
                            out.add(_text(source, where))
                        else:
                            raise ValueError("the name of a file stands in a part that is not here")
                    else:
                        raise ValueError(f"the name of a file has the form {form:#x}")
                    break
                if form == 0x08:
                    here = data.index(b"\0", here) + 1
                elif form in (0x0E, 0x1F, 0x17, 0x1F21, 0x1F20, 0x1D):
                    here += size
                elif form in (0x0D, 0x0F, 0x15, 0x1A, 0x1B):
                    here = _uleb(data, here)[1]
                elif form in _SIZES:
                    here += _SIZES[form]
                elif form != 0x21:
                    raise ValueError(f"an attribute has the form {form:#x}")
        at = end
    return out


def _abbreviation(data: bytes, at: int, code: int) -> tuple[int, list[tuple[int, int]]] | None:
    while at < len(data):
        number, at = _uleb(data, at)
        if not number:
            return None
        tag, at = _uleb(data, at)
        at += 1
        pairs = []
        while True:
            attribute, at = _uleb(data, at)
            form, at = _uleb(data, at)
            if form == 0x21:
                at = _uleb(data, at)[1]
            if not attribute and not form:
                break
            pairs.append((attribute, form))
        if number == code:
            return tag, pairs
    return None


def names(built: dict[str, Built], paths: Iterable[str]) -> dict[str, list[str]]:
    """For a reader: each file with the packages that have it, in any system."""
    return {path: found for path in paths if (found := sorted({p for one in built.values() for p in one.packages(path)}))}
