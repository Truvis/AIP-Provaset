"""The builds of the kernel that Debian offers: which there are, their source and their settings.

A list of packages has every build that the archive still keeps, with the digest of each file. A package linux-source has
the source with the patches of Debian in it, 150 MB packed. It is read as a stream and never unpacked to the disk.
"""

from __future__ import annotations

import functools
import hashlib
import lzma
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .. import versions
from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..feeds.debian import CODENAMES
from ..kernelparts import packages
from ..util import info

PACKAGE = "linux"
MAIN = "https://deb.debian.org/debian"
SECURITY = "https://deb.debian.org/debian-security"
ARCHITECTURE = "amd64"
MAX_LIST = 256 * 1024 * 1024
MAX_PACKAGE = 512 * 1024 * 1024
MAX_UNPACKED = 8 * 1024 * 1024 * 1024
LEAST = 20_000  # files with code. 62,000 in December 2026
# What is in the source and never in a kernel.
OUTSIDE = ("Documentation/", "LICENSES/", "samples/", "tools/", "usr/", "debian/")
_TESTS = re.compile(r"/(?:self)?tests?/|[_-](?:kunit|test|selftest)\.c$")  # Debian builds none of them
_BUILD = re.compile(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?-[0-9]+(?:\+deb[0-9]+u[0-9]+)?")


@dataclass(frozen=True)
class Build:
    version: str
    source: str  # the address of the package with the source
    source_sha256: str | None = None  # None for a build that is in no list any more, and only in the archive


@dataclass
class Source:
    """The source of one build: the digest of every file, and the text of those that somebody asked for."""

    version: str
    digests: dict[str, str] = field(default_factory=dict)
    raw: dict[str, bytes] = field(default_factory=dict)
    settings: dict[str, str] | None = None  # CONFIG_... without its first seven letters. None when nobody could read them
    taken_in: frozenset[str] = frozenset()  # files with code that another file takes in with #include

    def text(self, path: str) -> str | None:
        raw = self.raw.get(path)
        return None if raw is None else raw.decode("utf-8", "replace")


def outside(path: str) -> bool:
    """Whether a file that a repair names is none of the kernel: its documents, its tools and its tests."""
    return path.startswith(OUTSIDE) or _TESTS.search(path) is not None


def series(version: str) -> str:
    return ".".join(version.split("-")[0].split(".")[:2])


def _name(what: str, version: str, architecture: str) -> str:
    return f"linux-{what}-{series(version)}_{version}_{architecture}.deb"


def older(version: str) -> Build:
    """A build that no list names any more. The archive keeps its files for a while."""
    return Build(version, f"{SECURITY}/pool/updates/main/l/linux/{_name('source', version, 'all')}")


def builds(downloads: Downloads, release: str, kernel: str) -> dict[str, Build]:
    """Every build of a series of the kernel that Debian has brought to a release: updates for security and those that are proposed.

    A build that is in the release itself came through one of the two, and that list would be 10 MB more each day."""
    suite = next((name for name, number in CODENAMES.items() if number == release), None)
    if suite is None:
        raise FeedError(f"nobody here knows the name of Debian {release}")
    found: dict[str, Build] = {}
    for base, part in ((SECURITY, f"{suite}-security"), (MAIN, f"{suite}-proposed-updates")):
        stored = downloads.get(f"{base}/dists/{part}/main/binary-{ARCHITECTURE}/Packages.xz", MAX_LIST)
        text = lzma.decompress(downloads.path(stored).read_bytes()).decode("utf-8", "replace")
        for block in re.findall(rf"^Package: linux-source-{re.escape(kernel)}\n(?:.+\n)+", text, re.M):
            entry = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", block, re.M))
            version, address = entry.get("Version", ""), entry.get("Filename", "")
            if not _BUILD.fullmatch(version) or not re.fullmatch(r"pool/[A-Za-z0-9/._+~-]+\.deb", address) or ".." in address or not re.fullmatch(r"[0-9a-f]{64}", entry.get("SHA256", "")):
                raise FeedError(f"{stored.url}: an entry about the source of the kernel has another form")
            found.setdefault(version, Build(version, f"{base}/{address}", entry["SHA256"]))
    return found


order = functools.cmp_to_key(lambda a, b: versions.compare(versions.DEB, a, b))  # key=order puts versions into their order


def settings(downloads: Downloads, build: Build) -> dict[str, str] | None:
    """The settings of a build, from a package of 2 MB. None when it is not there: then nobody compares them."""
    try:
        stored = downloads.get(f"{build.source.rpartition('/')[0]}/{_name('config', build.version, ARCHITECTURE)}", MAX_PACKAGE)
    except FeedError as exc:
        info(f"{PACKAGE} {build.version}: the settings of the build cannot be had: {exc}")
        return None
    try:
        for _, body in packages.deb_files(downloads.path(stored), lambda name: name.endswith(f"/config.{ARCHITECTURE}_none_{ARCHITECTURE}.xz")):
            return read_settings(lzma.decompress(body).decode("utf-8", "replace"))
    finally:
        downloads.forget(stored)
    return None


def read_settings(text: str) -> dict[str, str] | None:
    out = dict(re.findall(r"^CONFIG_(\w+)=(.*)$", text, re.M))
    out.update(dict.fromkeys(re.findall(r"^# CONFIG_(\w+) is not set$", text, re.M), "not set"))
    return out if len(out) > 1000 else None


def read(path: Path, version: str, keep: Callable[[str, str, bytes], bool]) -> Source:
    """A source from its package. keep says for a file, its digest and its content whether the content is needed later."""
    source, taken_in = Source(version), set()
    code = 0
    for name, body in packages.deb_archive(path, lambda n: re.fullmatch(r"usr/src/linux-source-[0-9.]+\.tar\.xz", n) is not None, MAX_UNPACKED):
        name = name.partition("/")[2]
        digest = source.digests[name] = hashlib.sha256(body).hexdigest()
        if name.endswith((".c", ".h")):
            code += 1
            if b'.c"' in body:
                taken_in.update(f.decode("utf-8", "replace").rpartition("/")[2] for f in re.findall(rb'^[ \t]*#[ \t]*include[ \t]*"([^"\n]+\.c)"', body, re.M))
        if keep(name, digest, body):
            source.raw[name] = body
    if code < LEAST:
        raise FeedError(f"{path.name} has {code} files with code, fewer than {LEAST}: this is no source of the kernel")
    source.taken_in = frozenset(taken_in)
    return source
