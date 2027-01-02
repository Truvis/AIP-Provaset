"""The records of the kernel developers: which source files each CVE is about.

They keep one repository with a file for each CVE. Its archive has 40 MB and unpacks
to 700 MB of small files, so it is read as a stream and thrown away. The name of the
newest commit is asked for first: when it is the one of the last run, nothing is
fetched.
"""

from __future__ import annotations

import gzip
import json
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from ..bundles.archive import members
from ..bundles.download import Downloads, Stored
from ..bundles.model import FeedError
from ..util import info, rfc3339, write_bytes_atomic

BASE = "https://git.kernel.org/pub/scm/linux/security/vulns.git"
MAX_ARCHIVE = 512 * 1024 * 1024
MAX_UNPACKED = 8 * 1024 * 1024 * 1024
LEAST = 15_000  # records. 21,901 in December 2026
_RECORD = re.compile(r"[^/]+/cve/published/[0-9]{4}/CVE-([0-9]{4}-[0-9]{4,7})\.json")
_FILE = re.compile(r"[A-Za-z0-9_.+@,=-]+(?:/[A-Za-z0-9_.+@,=-]+)*")


def files_of(record: dict) -> list[str]:
    """The source files that a record names."""
    found: set[str] = set()
    for item in record["containers"]["cna"].get("affected", []):
        found.update(name for name in item.get("programFiles") or [] if isinstance(name, str) and len(name) < 200 and _FILE.fullmatch(name) and ".." not in name.split("/"))
    return sorted(found)


def read(archive: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, body in members(archive, MAX_UNPACKED, wanted=lambda n: _RECORD.fullmatch(n) is not None):
        match = _RECORD.fullmatch(name)
        assert match is not None
        try:
            out[match[1]] = files_of(json.loads(body))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise FeedError(f"{name} is no CVE record: {type(exc).__name__}") from None
    return out


def _committed_at(archive: Path) -> str:
    """An archive that git makes has the time of the commit on each file."""
    with tarfile.open(archive, mode="r:gz") as tar:
        first = tar.next()
        if first is None:
            raise FeedError(f"{archive.name} is empty")
        return rfc3339(datetime.fromtimestamp(first.mtime, timezone.utc))


def _archive(downloads: Downloads, address: str) -> Stored:
    """The archive. A cache in front of the site can hold an empty file for an address for an hour (seen on 2026-12-26). With a question mark it is another address, and the end of it says how it is packed."""
    stored = downloads.get(address, MAX_ARCHIVE)
    if stored.size == 0:
        downloads.forget(stored)
        stored = downloads.get(f"{address}?again=.tar.gz", MAX_ARCHIVE)
    return stored


def fetch(downloads: Downloads, kept: Path, *, least: int = LEAST) -> dict:
    """{"commit", "time", "files"}. kept is where the last answer is, and where the new one goes."""
    try:
        old = json.loads(gzip.decompress(kept.read_bytes()))
    except (OSError, ValueError, EOFError):
        old = None
    if downloads.offline:
        if old is None:
            raise FeedError(f"{kept} does not exist, and offline mode opens no connection")
        return old
    refs = downloads.text(f"{BASE}/info/refs")
    match = re.search(r"^([0-9a-f]{40})\trefs/heads/master$", refs, re.M)
    if match is None:
        raise FeedError(f"{BASE}/info/refs names no master")
    if old is not None and old["commit"] == match[1]:
        info("kernel records: nothing new")
        return old
    stored = _archive(downloads, f"{BASE}/snapshot/vulns-{match[1]}.tar.gz")
    path = downloads.path(stored)
    files = read(path)
    if len(files) < least:
        raise FeedError(f"{stored.url} has {len(files)} records, fewer than {least}: it is cut off")
    new = {"commit": match[1], "time": _committed_at(path), "files": files}
    downloads.forget(stored)
    write_bytes_atomic(kept, gzip.compress(json.dumps(new, separators=(",", ":"), sort_keys=True).encode(), 6, mtime=0))
    return new
