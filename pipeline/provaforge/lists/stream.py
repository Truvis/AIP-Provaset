"""Zip and tar.gz archives from the web, read member by member with limits.

Nothing is written to disk and no name of a member becomes a path.
"""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import Callable, Iterator

from .. import config
from ..bundles.archive import _Counted, _Member
from ..bundles.model import FeedError

_CHUNK = 1 << 20


def zip_members(path: Path, max_unpacked: int, *, wanted: Callable[[str], bool], max_member: int) -> Iterator[tuple[str, bytes]]:
    """(name, content) of the files of a zip whose name is wanted, in the order of their names."""
    path = Path(path)
    left = max_unpacked
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.infolist()
            if len(names) > config.MAX_ARCHIVE_MEMBERS:
                raise FeedError(f"{path.name} has more than {config.MAX_ARCHIVE_MEMBERS} members")
            for member in sorted(names, key=lambda m: m.filename):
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


def tar_members(path: Path, max_unpacked: int, *, wanted: Callable[[str], bool], max_member: int) -> Iterator[tuple[str, bytes]]:
    """(name without its first folder, content) of the files of a .tar.gz of a repository."""
    path = Path(path)
    count = 0
    try:
        with gzip.open(path, "rb") as stream, tarfile.open(fileobj=_Counted(io.BufferedReader(stream, _CHUNK), max_unpacked, path.name), mode="r|", bufsize=_CHUNK, tarinfo=_Member) as tar:  # type: ignore[arg-type]
            for member in tar:
                count += 1
                if count > config.MAX_ARCHIVE_MEMBERS:
                    raise FeedError(f"{path.name} has more than {config.MAX_ARCHIVE_MEMBERS} members")
                name = member.name.partition("/")[2]
                if not member.isfile() or not wanted(name):
                    continue
                if member.size > max_member:
                    raise FeedError(f"{path.name}: {name[:100]} has {member.size} bytes, over the cap of {max_member}")
                source = tar.extractfile(member)
                yield name, source.read() if source else b""
    except (tarfile.TarError, zlib.error, EOFError, OSError) as exc:
        raise FeedError(f"{path.name} is damaged or cut off: {type(exc).__name__}: {exc}") from exc
