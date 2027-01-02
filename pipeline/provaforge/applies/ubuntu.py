"""The builds of the kernel that Ubuntu has published: which there are, their source and their settings.

Launchpad keeps every build for ever, with the digest of each of its files. The source of a build is the first source of
its series (linux_6.8.0.orig.tar.gz, 230 MB, the same for all builds) and one difference to it (13 to 16 MB packed). So the
first build costs 230 MB, and every further one the difference and 0.7 MB for its settings. Both are read as a stream and
never unpacked to the disk (patched.py).

The digest that stands for a source is the one of its .dsc. That file names the digests of the other two, and nothing is
believed without them.
"""

from __future__ import annotations

import gzip
import hashlib
import re
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from ..bundles.archive import members
from ..bundles.download import Downloads, Stored
from ..bundles.model import FeedError
from ..feeds.ubuntu_vex import CODENAMES
from ..kernelparts import packages
from ..util import info, parse_json
from . import debian, patched
from .debian import ARCHITECTURE, MAX_PACKAGE, MAX_UNPACKED, Source

PACKAGE = debian.PACKAGE
API = "https://api.launchpad.net/1.0/ubuntu"
FILES = "https://launchpad.net/ubuntu/+archive/primary"
ARCHIVE = "https://archive.ubuntu.com/ubuntu"
# The kind of kernel that is read, out of those that Ubuntu builds: linux-image-...-generic, and neither -generic-64k nor -lowlatency.
# The kernels of the clouds (linux-aws and so on) are packages of their own with settings of their own.
KIND = "generic"
# Where a machine gets its updates from. What was only ever in "Proposed" or in "Backports" counts as a build of somebody who knows it.
POCKETS = ("Release", "Security", "Updates")
PROPOSED = ("Proposed",)
PAGE, MAX_PAGES = 300, 20
MAX_ANSWER, MAX_DSC, MAX_DIFFERENCE = 16 * 1024 * 1024, 1024 * 1024, 256 * 1024 * 1024
MAX_TEXT = 1024 * 1024 * 1024  # a difference when it is unpacked. 48 MB for 6.8.0-155.155
NEVER_CHANGES = timedelta(days=3650)  # a file with a digest, and what Launchpad says about the files of one build
_BUILD = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-[0-9]+\.[0-9]+(?:~[0-9.]+)?")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_LINK = re.compile(re.escape(API) + r"/\+archive/primary/\+(?:source|binary)pub/[0-9]+")
_TAKES_IN = re.compile(rb'^[ \t]*#[ \t]*include[ \t]*"([^"\n]+\.c)"', re.M)
# What is packed beside the kernel: how Ubuntu builds it. Its settings are compared on their own, from the package that has them.
_OWN = re.compile(r"debian(?:\.[a-z0-9.-]+)?/")
_DELETES = re.compile(r"^debian\.[a-z0-9.-]+/reconstruct$")
_STEP = re.compile(r"(?:rm -f '(?P<gone>[^'\n]+)'|chmod \+?[0-7ugoarwx+=-]+ '[^'\n]+'|ln -sf? '[^'\n]+' '[^'\n]+'|mkdir -p '[^'\n]+'|exit 0|#.*|\s*)")


@dataclass(frozen=True)
class Build(debian.Build):
    series: str = ""  # the name of its release, as Launchpad says it: noble


def _json(downloads: Downloads, url: str, every: timedelta | None = None) -> Any:
    try:
        return parse_json(downloads.path(downloads.get(url, MAX_ANSWER, every=every)).read_bytes())
    except ValueError:
        raise FeedError(f"{url} is no JSON") from None


def _published(downloads: Downloads, url: str, pockets: tuple[str, ...] = POCKETS) -> dict[str, str]:
    """A version to the address of what Launchpad says about it, for every version that machines have got. One that Ubuntu has taken back
    afterwards (5.15.0-76.83) still runs where nobody has started the machine again. What was only ever proposed is none, unless it is asked for."""
    states = ("Published",) if pockets == PROPOSED else ("Published", "Superseded", "Deleted", "Obsolete")
    found: dict[str, str] = {}
    for page in range(MAX_PAGES):
        got = _json(downloads, f"{url}&ws.size={PAGE}&ws.start={page * PAGE}")
        try:
            for entry in got["entries"]:
                version = entry.get("source_package_version") or entry["binary_package_version"]
                if entry["pocket"] not in pockets or entry["status"] not in states:
                    continue
                if not _BUILD.fullmatch(version) or not _LINK.fullmatch(entry["self_link"]):
                    raise FeedError(f"{url}: an entry about {version[:60]!r} has another form")
                found.setdefault(version, entry["self_link"])
            if not got.get("next_collection_link"):
                return found
        except (KeyError, TypeError, AttributeError):
            raise FeedError(f"{url}: the list has another form") from None
    raise FeedError(f"{url} has more than {MAX_PAGES} pages")


def builds(downloads: Downloads, release: str, kernel: str = "", *, since: str = "", pockets: tuple[str, ...] = POCKETS) -> dict[str, debian.Build]:
    """Every build of a series of the kernel that machines with a release have got, from one version on.

    The source is the address of its .dsc with the digest. kernel is the series (6.8), for a release whose package had several.
    pockets is for a build that is on its way: the one in "Proposed" comes to every machine some weeks later."""
    if (series := CODENAMES.get(release)) is None:
        raise FeedError(f"nobody here knows the name of Ubuntu {release}")
    found = _published(downloads, f"{API}/+archive/primary?ws.op=getPublishedSources&source_name={PACKAGE}&exact_match=true&distro_series={API}/{series}", pockets)
    out: dict[str, debian.Build] = {}
    for version in sorted(found, key=debian.order):
        if kernel and debian.series(version) != kernel or since and debian.order(version) < debian.order(since):
            continue
        name = f"{PACKAGE}_{version}.dsc"
        for file in _json(downloads, f"{found[version]}?ws.op=sourceFileUrls&include_meta=true", NEVER_CHANGES):
            if file["url"] == _address(version, name) and _SHA256.fullmatch(file.get("sha256") or ""):
                out[version] = Build(version, file["url"], file["sha256"], series=series)
        if version not in out:
            raise FeedError(f"Launchpad names no {name} with a digest")
    return out


def _address(version: str, name: str) -> str:
    return f"{FILES}/+sourcefiles/{PACKAGE}/{version}/{name}"


def parts(downloads: Downloads, build: debian.Build) -> tuple[tuple[str, str], tuple[str, str]]:
    """((name, digest) of the first source, (name, digest) of the difference), out of the .dsc of a build."""
    stored = downloads.get(build.source, MAX_DSC, sha256=build.source_sha256, every=NEVER_CHANGES)
    text = downloads.path(stored).read_bytes().decode("utf-8", "replace")
    listed = re.search(r"^Checksums-Sha256:[ \t]*\n((?: .*\n)+)", text, re.M)
    files = {name: digest for digest, name in re.findall(r"^ ([0-9a-f]{64}) [0-9]+ (\S+)$", listed[1] if listed else "", re.M)}
    first = [name for name in files if re.fullmatch(rf"{PACKAGE}_[0-9.]+\.orig\.tar\.gz", name)]
    difference = f"{PACKAGE}_{build.version}.diff.gz"
    if not re.search(r"^Format: 1\.0$", text, re.M) or not re.search(rf"^Version: {re.escape(build.version)}$", text, re.M) or len(files) != 2 or len(first) != 1 or difference not in files:
        raise FeedError(f"{build.source}: this is no source of one archive and one difference")
    return (first[0], files[first[0]]), (difference, files[difference])


def fetch(downloads: Downloads, build: debian.Build) -> tuple[Stored, Stored]:
    """The first source and the difference of a build. The first one comes from the archive under an address that is the same for
    every build, so it is loaded once, and from Launchpad when it is gone there."""
    first, difference = parts(downloads, build)
    found = downloads.get(_address(build.version, difference[0]), MAX_DIFFERENCE, sha256=difference[1], every=NEVER_CHANGES)
    try:
        whole = downloads.get(f"{ARCHIVE}/pool/main/l/{PACKAGE}/{first[0]}", MAX_PACKAGE, sha256=first[1], every=NEVER_CHANGES)
    except FeedError as exc:
        info(f"{exc}. Asking Launchpad")
        whole = downloads.get(_address(build.version, first[0]), MAX_PACKAGE, sha256=first[1], every=NEVER_CHANGES)
    return whole, found


def settings(downloads: Downloads, build: debian.Build) -> str | None:
    """The file with the settings of a build, from the package linux-buildinfo of 0.7 MB. None when it is not there: then nobody compares them."""
    number = build.version.rpartition(".")[0].partition("~")[0]
    package = f"{PACKAGE}-buildinfo-{number}-{KIND}"
    stored = None
    try:
        found = _published(downloads, f"{API}/+archive/primary?ws.op=getPublishedBinaries&binary_name={package}&exact_match=true&distro_arch_series={API}/{getattr(build, 'series', '')}/{ARCHITECTURE}")
        link = found[build.version].replace("/1.0/", "/devel/", 1)  # the older form of the interface does not say where a binary package is
        name = f"{package}_{build.version}_{ARCHITECTURE}.deb"
        file = next(f for f in _json(downloads, f"{link}?ws.op=binaryFileUrls&include_meta=true", NEVER_CHANGES) if f["url"] == f"{FILES}/+files/{name}" and _SHA256.fullmatch(f.get("sha256") or ""))
        stored = downloads.get(file["url"], MAX_PACKAGE, sha256=file["sha256"], every=NEVER_CHANGES)
        for _, body in packages.deb_files(downloads.path(stored), lambda n: n == f"usr/lib/linux/{number}-{KIND}/config"):
            return body.decode("utf-8", "replace")
    except (FeedError, KeyError, StopIteration) as exc:
        info(f"{PACKAGE} {build.version}: the settings of the build cannot be had: {exc or 'Launchpad names no package with them'}")
    finally:
        if stored is not None:
            downloads.forget(stored)
    return None


def difference(path: Path) -> patched.Difference:
    """What a build changes in the first source. A difference can empty a file and never take it away, so the package has a list of those
    that are gone. Without it a file that Ubuntu has thrown out long ago would still be there."""
    try:
        with gzip.open(path) as handle:
            text = handle.read(MAX_TEXT + 1)
    except (OSError, EOFError, zlib.error) as exc:
        raise FeedError(f"{path.name} is damaged: {type(exc).__name__}: {exc}") from None
    if len(text) > MAX_TEXT:
        raise FeedError(f"{path.name} unpacks to more than {MAX_TEXT} bytes")
    out = patched.read(text)
    lists = [name for name in out.hunks if _DELETES.match(name)]
    if not lists:
        raise FeedError(f"{path.name} has no list of the files that are gone (debian.master/reconstruct)")
    for name in lists:
        for line in (patched.after(None, out, name) or b"").decode("utf-8", "replace").splitlines():
            step = _STEP.fullmatch(line)
            if step is None:
                raise FeedError(f"{path.name}: {name} has a line that is not known here: {line[:80]!r}")
            if step["gone"]:
                out.gone.add(step["gone"])
    return out


def repaired(one: patched.Difference, after: str) -> set[str]:
    """The flaws that the change log of a build calls repaired since an older one."""
    text = b"".join(patched.after(None, one, name) or b"" for name in sorted(one.hunks) if re.fullmatch(r"debian\.[a-z0-9.-]+/changelog", name)).decode("utf-8", "replace")
    out: set[str] = set()
    for entry in re.split(rf"^(?={PACKAGE}[a-z0-9.-]* \()", text, flags=re.M):
        head = re.match(r"\S+ \(([^)\s]+)\)", entry)
        if head and _BUILD.fullmatch(head[1]) and debian.order(head[1]) > debian.order(after):
            out.update(re.findall(r"\bCVE-([0-9]{4}-[0-9]{4,})\b", entry))
    return out


def _counts(name: str) -> bool:
    return not name.startswith(debian.OUTSIDE) and _OWN.match(name) is None


def read(first: Path, differences: dict[str, patched.Difference], keep: Callable[[str, list[str | None], list[bytes | None]], bool]) -> dict[str, Source]:
    """The sources of some builds with the same first source, in one pass over it: 20 seconds, however many they are.

    keep gets the name of a file, and its digest and its content in each build (None where it is not there). It says whether the
    content is needed later.
    What is never in a kernel, its documents, tools and the files of the package, is left out."""
    out = {version: Source(version) for version in differences}
    code, taken_in = dict.fromkeys(differences, 0), {version: set[str]() for version in differences}
    left = {name for one in differences.values() for name in one.hunks if _counts(name)}

    def put(name: str, body: bytes | None) -> None:
        made: dict[tuple[bytes, ...] | None, tuple[bytes, str]] = {}  # most builds change a file in the same way
        here: dict[str, tuple[bytes, str] | None] = {}
        for version, one in differences.items():
            hunks = tuple(one.hunks.get(name, ()))
            if name in one.gone or body is None and not hunks:
                here[version] = None
                continue
            if hunks not in made:
                text = patched.after(body, one, name)
                assert text is not None
                made[hunks] = (text, hashlib.sha256(text).hexdigest())
            here[version] = made[hunks]
        needed = keep(name, [None if found is None else found[1] for found in here.values()], [None if found is None else found[0] for found in here.values()])
        for version, found in here.items():
            if found is None:
                continue
            text, out[version].digests[name] = found
            if name.endswith((".c", ".h")):
                code[version] += 1
                if b'.c"' in text:
                    taken_in[version].update(f.decode("utf-8", "replace").rpartition("/")[2] for f in _TAKES_IN.findall(text))
            if needed:
                out[version].raw[name] = text

    for name, body in members(first, MAX_UNPACKED, wanted=lambda n: _counts(n.partition("/")[2])):
        name = name.partition("/")[2]
        left.discard(name)
        put(name, body)
    for name in sorted(left):
        put(name, None)
    for version, source in out.items():
        if code[version] < debian.LEAST:
            raise FeedError(f"{PACKAGE} {version} has {code[version]} files with code, fewer than {debian.LEAST}: this is no source of the kernel")
        source.taken_in = frozenset(taken_in[version])
    return out
