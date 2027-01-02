"""Reading the packages of distributions without their tools: only names and small files.

A .deb is an ar archive with a tar in it, and an .rpm has a header with the names of
all of its files in front of a cpio. Both come from the internet, so every length is
checked before it is used, and nothing is written to disk.
"""

from __future__ import annotations

import io
import lzma
import posixpath
import struct
import tarfile
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

import zstandard

from ..bundles.archive import members_of
from ..bundles.model import FeedError

_MAX_UNPACKED = 4 * 1024 * 1024 * 1024
_MAX_FILE = 32 * 1024 * 1024
_NAMES, _DIRECTORIES, _INDEXES = 1117, 1118, 1116


class _Limited(io.RawIOBase):
    def __init__(self, inner: io.BufferedIOBase) -> None:
        self._inner, self._left = inner, _MAX_UNPACKED

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]
        data = self._inner.read(len(buffer))
        self._left -= len(data)
        if self._left < 0:
            raise FeedError("the package unpacks to more than 4 GB")
        buffer[: len(data)] = data
        return len(data)


def _unpacked(handle: io.BufferedIOBase, magic: bytes) -> io.BufferedReader:
    if magic.startswith(b"\xfd7zXZ"):
        return io.BufferedReader(_Limited(lzma.LZMAFile(handle)), 1 << 20)
    if magic.startswith(b"\x28\xb5\x2f\xfd"):
        return io.BufferedReader(_Limited(zstandard.ZstdDecompressor(max_window_size=1 << 27).stream_reader(handle)), 1 << 20)
    raise FeedError("the package is packed in a way that is not known here")


@contextmanager
def _deb_tar(path: Path) -> Iterator[tarfile.TarFile]:
    """The files of a .deb as a stream."""
    try:
        with open(path, "rb") as handle:
            if handle.read(8) != b"!<arch>\n":
                raise FeedError(f"{path.name} is no .deb")
            while head := handle.read(60):
                name, size = head[:16].decode("ascii", "replace").strip(), int(head[48:58])
                if name.startswith("data.tar"):
                    start = handle.tell()
                    magic = handle.read(6)
                    handle.seek(start)
                    with tarfile.open(fileobj=_unpacked(handle, magic), mode="r|") as tar:
                        yield tar
                    return
                handle.seek(size + size % 2, 1)
    except (OSError, ValueError, EOFError, tarfile.TarError, lzma.LZMAError, zstandard.ZstdError) as exc:
        raise FeedError(f"{path.name} is damaged: {type(exc).__name__}: {exc}") from exc
    raise FeedError(f"{path.name} has no files")


def deb_files(path: Path, wanted: Callable[[str], bool]) -> Iterator[tuple[str, bytes]]:
    """(name, content) of the files of a .deb whose name is wanted, without the "./" in front."""
    with _deb_tar(path) as tar:
        for member in tar:
            if member.isfile() and member.size <= _MAX_FILE and wanted(member.name.removeprefix("./")):
                source = tar.extractfile(member)
                yield member.name.removeprefix("./"), source.read() if source else b""


def deb_archive(path: Path, wanted: Callable[[str], bool], max_unpacked: int) -> Iterator[tuple[str, bytes]]:
    """(name, content) of the files of the first archive in a .deb whose name is wanted. Debian packs the sources of its kernel so."""
    with _deb_tar(path) as tar:
        for member in tar:
            if member.isfile() and wanted(member.name.removeprefix("./")):
                yield from members_of(tar.extractfile(member), posixpath.basename(member.name), max_unpacked, wanted=lambda name: True)
                return
    raise FeedError(f"{path.name} has no archive in it")


def _rpm_header(data: bytes, at: int) -> tuple[dict[int, tuple[int, int, int]], int, int]:
    """(entries, where their data begins, where the header ends)."""
    if data[at : at + 3] != b"\x8e\xad\xe8" or len(data) < at + 16:
        raise FeedError("the package has no header where one belongs")
    count, size = struct.unpack(">II", data[at + 8 : at + 16])
    if count > 1000 or size > 256 << 20 or at + 16 + 16 * count + size > len(data):
        raise FeedError("the header of the package is cut off")
    entries = {}
    for i in range(count):
        tag, kind, offset, n = struct.unpack(">IIII", data[at + 16 + 16 * i : at + 32 + 16 * i])
        entries[tag] = (kind, offset, n)
    begin = at + 16 + 16 * count
    return entries, begin, begin + size


def _rpm_main(data: bytes) -> tuple[dict[int, tuple[int, int, int]], int, int]:
    if data[:4] != b"\xed\xab\xee\xdb":
        raise FeedError("this is no .rpm")
    _, _, end = _rpm_header(data, 96)
    return _rpm_header(data, end + -end % 8)


def rpm_names(data: bytes) -> list[str]:
    """The paths of all files of an .rpm, from its first bytes."""
    entries, begin, _ = _rpm_main(data)

    def texts(tag: int) -> list[str]:
        if tag not in entries:
            return []
        _, offset, count = entries[tag]
        out, at = [], begin + offset
        for _ in range(count):
            end = data.index(b"\0", at)
            out.append(data[at:end].decode("utf-8", "replace"))
            at = end + 1
        return out

    try:
        names, directories = texts(_NAMES), texts(_DIRECTORIES)
        _, offset, count = entries[_INDEXES]
        places = struct.unpack(f">{count}I", data[begin + offset : begin + offset + 4 * count])
        return [directories[i] + name for i, name in zip(places, names, strict=True)]
    except (KeyError, IndexError, ValueError, struct.error) as exc:
        raise FeedError(f"the list of files of the package cannot be read: {type(exc).__name__}") from None


def rpm_files(path: Path, wanted: Callable[[str], bool]) -> Iterator[tuple[str, bytes]]:
    """(name, content) of the files of an .rpm whose name is wanted, without the "./" in front."""
    try:
        with open(path, "rb") as handle:
            start = handle.read(32 << 20)
            _, _, end = _rpm_main(start)
            handle.seek(end)
            magic = handle.read(6)
            handle.seek(end)
            stream = _unpacked(handle, magic)
            while True:
                head = stream.read(110)
                if head[:6] != b"070701":
                    raise FeedError(f"{path.name}: an entry has another form")
                mode, size, length = int(head[14:22], 16), int(head[54:62], 16), int(head[94:102], 16)
                if length > 4096:
                    raise FeedError(f"{path.name}: a name has {length} bytes")
                name = stream.read(length + -(110 + length) % 4)[: length - 1].decode("utf-8", "replace").removeprefix("./")
                if name == "TRAILER!!!":
                    return
                room = size + -size % 4
                if mode & 0o170000 == 0o100000 and size <= _MAX_FILE and wanted(name):
                    yield name, stream.read(room)[:size]
                else:
                    while room:
                        room -= len(stream.read(min(room, 1 << 20))) or room
    except (OSError, ValueError, EOFError, lzma.LZMAError, zstandard.ZstdError) as exc:
        raise FeedError(f"{path.name} is damaged: {type(exc).__name__}: {exc}") from exc
