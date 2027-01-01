"""Reading tar archives of tens of gigabytes as a stream, and working on their members in parallel.

Nothing is written to disk and no member name becomes a path. The archive
comes from the internet: what it unpacks to is counted while it is read, and
a member that is too large ends the run. The same holds for the headers in
front of a member. A tar file can have a header of any size, which tarfile
reads into memory before it says that there is a member at all.
"""

from __future__ import annotations

import gzip
import io
import lzma
import multiprocessing
import tarfile
import zipfile
import zlib
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any, Callable, Iterator

import zstandard

from .. import config
from .model import FeedError

_CHUNK = 1 << 20
_XZ_MEMORY = 512 * 1024 * 1024
_ZSTD_WINDOW = 1 << 27  # 128 MB, the most that "zstd --long" makes
_BATCH_BYTES = 16 * 1024 * 1024
# Long names and pax headers. The archives of the feeds have a few hundred bytes of them.
_MAX_HEADER_BYTES = 64 * 1024


class _XzReader(io.RawIOBase):
    """Unpacks an xz file with a memory limit, never more than asked for at a time. A file can hold several streams, one after the other."""

    def __init__(self, handle: io.BufferedIOBase) -> None:
        self._handle = handle
        self._decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=_XZ_MEMORY)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        waiting = b""
        while True:
            if self._decoder.eof:
                waiting = self._decoder.unused_data.lstrip(b"\0")  # zeros can stand between two streams
                while not waiting:
                    waiting = self._handle.read(_CHUNK)
                    if not waiting:
                        return 0
                    waiting = waiting.lstrip(b"\0")
                self._decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=_XZ_MEMORY)
            data, waiting = waiting or (self._handle.read(_CHUNK) if self._decoder.needs_input else b""), b""
            if self._decoder.needs_input and not data:
                raise EOFError("the archive ends early")
            out = self._decoder.decompress(data, max_length=len(buffer))
            if out:
                buffer[: len(out)] = out
                return len(out)


class _Counted(io.RawIOBase):
    """Passes bytes on and stops at a limit."""

    def __init__(self, inner: Any, limit: int, name: str) -> None:
        self._inner, self._left, self._limit, self._name = inner, limit, limit, name

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        data = self._inner.read(size)
        self._left -= len(data)
        if self._left < 0:
            raise FeedError(f"{self._name} unpacks to more than {self._limit} bytes")
        return data


class _Member(tarfile.TarInfo):
    """A member whose extended headers are small, and that is not a sparse file.

    The methods are the ones tarfile calls for these types. They are not part
    of its documentation, so a test builds such archives and looks at the
    memory.
    """

    _LONG = (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE)

    def _proc_member(self, tar: tarfile.TarFile) -> Any:
        if self.size < 0:
            raise FeedError("a member of the archive has a negative size")
        if self.type in self._LONG and self.size > _MAX_HEADER_BYTES:
            raise FeedError(f"a header in the archive has {self.size} bytes, over the cap of {_MAX_HEADER_BYTES}")
        return super()._proc_member(tar)  # type: ignore[misc]

    def _refuse_sparse(self, *_: Any) -> Any:
        raise FeedError("the archive holds a sparse file, and no feed has one")

    _proc_sparse = _proc_gnusparse_00 = _proc_gnusparse_01 = _proc_gnusparse_10 = _refuse_sparse


def members(path: Path, max_unpacked: int, *, wanted: Callable[[str], bool]) -> Iterator[tuple[str, bytes]]:
    """(name, content) of the regular files of a .tar.xz, .tar.gz or .tar.zst whose name is wanted."""
    path = Path(path)
    try:
        with open(path, "rb") as handle:
            yield from members_of(handle, path.name, max_unpacked, wanted=wanted)
    except OSError as exc:
        raise FeedError(f"{path.name} is damaged or cut off: {type(exc).__name__}: {exc}") from exc


def members_of(handle: Any, label: str, max_unpacked: int, *, wanted: Callable[[str], bool]) -> Iterator[tuple[str, bytes]]:
    """The same from anything that has read(), for example an answer that is still arriving. label is its name and says how it is packed."""
    count = 0
    try:
        if label.endswith(".xz"):
            stream: Any = io.BufferedReader(_XzReader(handle), _CHUNK)
        elif label.endswith(".gz"):
            stream = gzip.GzipFile(fileobj=handle, mode="rb")
        else:
            stream = zstandard.ZstdDecompressor(max_window_size=_ZSTD_WINDOW).stream_reader(handle, read_size=_CHUNK)
        with tarfile.open(fileobj=_Counted(stream, max_unpacked, label), mode="r|", bufsize=_CHUNK, tarinfo=_Member) as tar:
            for member in tar:
                count += 1
                if count > config.MAX_ARCHIVE_MEMBERS:
                    raise FeedError(f"{label} has more than {config.MAX_ARCHIVE_MEMBERS} members")
                tar.members = []  # type: ignore[attr-defined]  # tarfile keeps every member that it has read: 200 MB for the CVE List
                if not member.isfile() or not wanted(member.name):
                    continue
                if member.size > config.MAX_ARCHIVE_MEMBER_BYTES:
                    raise FeedError(f"{label}: {member.name[:100]} has {member.size} bytes")
                source = tar.extractfile(member)
                yield member.name, source.read() if source else b""
    except (tarfile.TarError, lzma.LZMAError, zlib.error, zstandard.ZstdError, EOFError, OSError) as exc:
        raise FeedError(f"{label} is damaged or cut off: {type(exc).__name__}: {exc}") from exc
    except (MemoryError, RecursionError) as exc:
        raise FeedError(f"{label} cannot be read with the memory of this machine: {type(exc).__name__}") from exc


def zip_members(path: Path, max_unpacked: int, *, wanted: Callable[[str], bool], max_member: int) -> Iterator[tuple[str, bytes]]:
    """(name, content) of the files of a zip whose name is wanted, in the order of the archive."""
    path = Path(path)
    left = max_unpacked
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.infolist()
            if len(names) > config.MAX_ARCHIVE_MEMBERS:
                raise FeedError(f"{path.name} has more than {config.MAX_ARCHIVE_MEMBERS} members")
            for member in names:
                if member.is_dir() or not wanted(member.filename):
                    continue
                if member.flag_bits & 0x1:
                    raise FeedError(f"{path.name}: {member.filename[:100]} is encrypted")
                # The size in the directory of the zip is a claim. What comes out is counted.
                with archive.open(member) as source:
                    raw = source.read(max_member + 1)
                if len(raw) > max_member:
                    raise FeedError(f"{path.name}: {member.filename[:100]} has more than {max_member} bytes")
                left -= len(raw)
                if left < 0:
                    raise FeedError(f"{path.name} unpacks to more than {max_unpacked} bytes")
                yield member.filename, raw
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, NotImplementedError, RuntimeError, ValueError) as exc:
        raise FeedError(f"{path.name} is damaged or cut off: {type(exc).__name__}: {exc}") from exc


def _batches(items: Iterator[tuple[str, bytes]]) -> Iterator[list[tuple[str, bytes]]]:
    batch: list[tuple[str, bytes]] = []
    size = 0
    for item in items:
        batch.append(item)
        size += len(item[1])
        if size >= _BATCH_BYTES:
            yield batch
            batch, size = [], 0
    if batch:
        yield batch


def work_on(items: Iterator[tuple[str, bytes]], function: Callable[..., Any], *args: Any, jobs: int = 1) -> Iterator[Any]:
    """function(batch, *args) for batches of members, in the order of the archive.

    With several jobs the batches go to other processes. Only a few are under
    way at a time, so the memory does not grow with the archive.
    """
    if jobs < 2:
        for batch in _batches(items):
            yield function(batch, *args)
        return
    # New processes and not copies of this one: a copy would hold everything
    # that was read before, and copying a process with threads can hang.
    with ProcessPoolExecutor(jobs, mp_context=multiprocessing.get_context("spawn")) as pool:
        pending: deque[Any] = deque()
        try:
            for batch in _batches(items):
                pending.append(pool.submit(function, batch, *args))
                while len(pending) > jobs + 2:
                    yield pending.popleft().result()
            while pending:
                yield pending.popleft().result()
        except BrokenProcessPool as exc:
            raise FeedError(f"a process that read the archive ended early, perhaps for lack of memory: {exc}") from exc
        finally:
            for future in pending:
                future.cancel()
