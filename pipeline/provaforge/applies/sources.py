"""The source of a package as a distribution builds it: read from the archive, with its patches in it, and never unpacked.

A flaw stands in one version of a program, and a distribution changes that version with patches. So what a reader sees has to
be the source with every patch applied. This module reads the parts of a source package as streams, applies the patches in
memory in the way of dpkg-source, and keeps the code. What does not apply is named and never guessed: such a file counts as one
that nobody could read.

    newest(index(downloads, system, {"openssh"})["openssh"])  ->  the source package that a server with all updates has
    read(downloads, entry)                                    ->  its files
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import re
import tarfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .. import versions
from ..bundles.archive import members_of
from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..feeds.debian import CODENAMES as DEBIAN
from ..feeds.ubuntu_vex import CODENAMES as UBUNTU
from . import debian

UBUNTU_ARCHIVE = "https://archive.ubuntu.com/ubuntu"
MAX_LIST = 64 * 1024 * 1024
MAX_PART = 512 * 1024 * 1024
MAX_UNPACKED = 8 * 1024 * 1024 * 1024
MAX_TEXT = 4 * 1024 * 1024  # a file of code. What is longer is made by a program
CODE = re.compile(r"\.(?:c|h|cc|cpp|cxx|hh|hpp|hxx|ic|inl|y|yy|l|ll|s|S|asm|py|pyx|pl|pm|t|rb|js|mjs|cjs|ts|go|lua|sh|java|rs|php|inc|m|cs|ps1|awk|vim|in|conf|service)$")
# What no program is made of. A flaw that is repaired there alone is none of the package.
OUTSIDE = re.compile(r"(?:^|/)(?:tests?|testsuite|t|testing|unittests?|unittest|regress|fuzz|fuzzing|benchmarks?|examples?|samples?|docs?|documentation|po|locale|\.github|\.gitlab-ci|mysql-test|man)/|(?:^|/)(?:test_[^/]*|[^/]*[_-](?:test|tests|unittest))\.\w+$|(?:^|/)(?:ChangeLog|NEWS|README|CHANGES|CHANGELOG|RELEASE[^/]*|AUTHORS|COPYING)[^/]*$", re.I)
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PATH = re.compile(r"pool/[A-Za-z0-9/._+~-]+")
_FILE = re.compile(r"[A-Za-z0-9._+~%-]+")


@dataclass(frozen=True)
class System:
    """One release of a distribution."""

    distro: str
    release: str
    suite: str

    @property
    def name(self) -> str:
        return f"{self.distro}-{self.release}"

    def lists(self) -> list[tuple[str, str]]:
        """(the archive, the address of one of its lists of source packages)."""
        if self.distro == "debian":
            places = [(debian.MAIN, self.suite, c) for c in ("main", "non-free-firmware")] + [(debian.SECURITY, f"{self.suite}-security", "main")]
        else:
            places = [(UBUNTU_ARCHIVE, f"{self.suite}{pocket}", c) for pocket in ("", "-security", "-updates") for c in ("main", "universe", "restricted")]
        return [(base, f"{base}/dists/{suite}/{component}/source/Sources.xz") for base, suite, component in places]


def system(name: str) -> System:
    distro, _, release = name.partition("-")
    suite = {number: suite for suite, number in DEBIAN.items()}.get(release) if distro == "debian" else UBUNTU.get(release) if distro == "ubuntu" else None
    if suite is None:
        raise FeedError(f"nobody here knows the archive of {name}. Known are debian-NUMBER and ubuntu-NUMBER")
    return System(distro, release, suite)


@dataclass(frozen=True)
class Entry:
    """A source package in a list of an archive."""

    package: str
    version: str
    address: str  # of the directory with its parts
    parts: tuple[tuple[str, str, int], ...]  # name, sha256, size
    binaries: tuple[str, ...]
    with_code: tuple[str, ...] = ()  # the packages among them that are built for each processor. The others have no program of C in them

    @property
    def size(self) -> int:
        return sum(size for name, _, size in self.parts if not name.endswith((".asc", ".dsc")))


def index(downloads: Downloads, where: System, packages: Iterable[str], kept: Path | None = None) -> dict[str, list[Entry]]:
    """The source packages of a release with these names, every version that its lists have. The lists are 40 MB for a release, so
    what was found stays in a small file when kept names one, and the lists go."""
    wanted = set(packages)
    if kept is not None and kept.is_file():
        found = {name: [Entry(e["package"], e["version"], e["address"], tuple((n, s, z) for n, s, z in e["parts"]), tuple(e["binaries"]), tuple(e["with_code"])) for e in some] for name, some in json.loads(kept.read_bytes()).items()}
        if wanted <= found.keys():
            return {name: found[name] for name in wanted}
        wanted |= found.keys()
    out: dict[str, list[Entry]] = {name: [] for name in wanted}
    for base, url in where.lists():
        stored = downloads.get(url, MAX_LIST)
        text = lzma.decompress(downloads.path(stored).read_bytes()).decode("utf-8", "replace")
        for name, block in stanzas(text):
            if name in wanted:
                entry = _entry(base, block, stored.url)
                if all(entry.version != other.version for other in out[name]):
                    out[name].append(entry)
        downloads.forget(stored)
    if kept is not None:
        kept.parent.mkdir(parents=True, exist_ok=True)
        kept.write_text(json.dumps({name: [asdict(e) for e in some] for name, some in sorted(out.items())}), encoding="utf-8")
    return {name: out[name] for name in packages}


def stanzas(text: str) -> Iterator[tuple[str, str]]:
    """(package, its entry) of a list of packages."""
    for block in text.split("\n\n"):
        if found := re.search(r"^Package: (\S+)$", block, re.M):
            yield found[1], block.strip("\n") + "\n"


def _entry(base: str, block: str, origin: str) -> Entry:
    fields = dict(re.findall(r"^([A-Za-z0-9-]+):[ \t]*((?:.*)(?:\n[ \t].*)*)", block, re.M))
    parts = tuple((name, sha, int(size)) for sha, size, name in re.findall(r"^ (\S+) (\d+) (\S+)$", fields.get("Checksums-Sha256", ""), re.M))
    directory = fields.get("Directory", "")
    if not parts or not _PATH.fullmatch(directory) or ".." in directory or not versions.usable(versions.DEB, fields.get("Version", "")) or any(not _SHA256.fullmatch(s) or not _FILE.fullmatch(n) for n, s, _ in parts):
        raise FeedError(f"{origin}: an entry about a source package has another form")
    kinds = [row.split() for row in fields.get("Package-List", "").splitlines()]
    mine = tuple(row[0] for row in kinds if len(row) > 4 and row[1] == "deb" and any(word.startswith("arch=") and word != "arch=all" for word in row[4:]))
    return Entry(fields["Package"], fields["Version"], f"{base}/{directory}", parts, tuple(re.split(r",\s*", fields.get("Binary", "").strip())), mine)


def newest(some: list[Entry]) -> Entry | None:
    return max(some, key=lambda e: debian.order(e.version)) if some else None


# --- patches ------------------------------------------------------------------------------------


@dataclass
class Change:
    """What a patch does to one file."""

    old: str  # "" for a new file
    new: str  # "" for one that goes
    # The first line in the old file, the lines with their sign, and whether the old and the new file end here without a line feed.
    hunks: list[tuple[int, list[str], bool, bool]] = field(default_factory=list)
    moved: bool = False
    binary: bool = False


_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _name(text: str) -> str:
    name = text.split("\t")[0].strip()
    return "" if name == "/dev/null" else name.strip('"')


def changes(patch: str) -> list[Change]:
    """A patch taken apart. The names keep their first directory ("a/")."""
    out: list[Change] = []
    lines = patch.split("\n")
    at, old, git = 0, None, None
    while at < len(lines):
        line = lines[at]
        at += 1
        if line.startswith("diff --git "):
            git = None
            if found := re.match(r"diff --git (\S+) (\S+)$", line.rstrip("\r")):
                git = Change(found[1], found[2])
        elif git is not None and line.startswith(("rename from ", "rename to ")):
            git.moved = True
            if git not in out:
                out.append(git)
        elif git is not None and line.startswith("GIT binary patch"):
            git.binary = True
            out.append(git)
        elif line.startswith("--- "):
            old = _name(line[4:].rstrip("\r"))
        elif line.startswith("+++ ") and old is not None:
            new = _name(line[4:].rstrip("\r"))
            if git is not None and git.moved and git in out:
                change = git
            else:
                change = Change(old, new)
                out.append(change)
            old = None
            while at < len(lines) and (head := _HUNK.match(lines[at])):
                at += 1
                left, right = int(head[2] or 1), int(head[4] or 1)
                body: list[str] = []
                bare = {"-": False, "+": False}
                while (left > 0 or right > 0) and at < len(lines):
                    row = lines[at] or " "
                    at += 1
                    if row[0] == "\\" and body:
                        bare.update(dict.fromkeys("-+" if body[-1][0] == " " else body[-1][0], True))
                        continue
                    if row[0] not in " +-":
                        raise ValueError(f"a patch ends in the middle of {new or old}")
                    left -= row[0] != "+"
                    right -= row[0] != "-"
                    body.append(row)
                if left or right:
                    raise ValueError(f"a patch ends in the middle of {new or old}")
                while at < len(lines) and lines[at].startswith("\\"):
                    bare.update(dict.fromkeys("-+" if body[-1][0] == " " else body[-1][0], True))
                    at += 1
                change.hunks.append((int(head[1]), body, bare["-"], bare["+"]))
    return out


def _find(have: list[str], want: list[str], near: int) -> int | None:
    """Where some lines stand in a file, the place nearest to the one that the patch says."""
    last = len(have) - len(want)
    if last < 0:
        return None
    for away in range(max(near, last - near, 0) + 1):
        for at in (near - away, near + away) if away else (near,):
            if 0 <= at <= last and have[at : at + len(want)] == want:
                return at
    return None


def apply(text: str | None, change: Change) -> str:
    """One file with a patch in it. ValueError when it does not fit: dpkg-source would refuse the package."""
    have = [] if text is None else text.split("\n")
    moved = 0
    for start, body, old_bare, new_bare in change.hunks:
        for loose in range(3):  # quilt lets go of two lines at each end, and packages with their own rules rest on it
            head = tail = 0
            while head < loose and head < len(body) and body[head][0] == " ":
                head += 1
            while tail < loose and tail < len(body) - head and body[len(body) - 1 - tail][0] == " ":
                tail += 1
            part = body[head : len(body) - tail]
            before = [row[1:] for row in part if row[0] != "+"]
            after = [row[1:] for row in part if row[0] != "-"]
            if text is None:  # what stands behind the last line feed is an empty line here
                after += [] if new_bare else [""]
            elif old_bare != new_bare:
                (before if new_bare else after).append("")
            near = max(start - 1, 0) + head + moved
            at = 0 if not before and text is None else _find(have, before, near)
            if at is not None:
                break
        else:
            raise ValueError(f"a piece at line {start} does not fit")
        have[at : at + len(before)] = after
        moved += len(after) - len(before) + at - near
    return "\n".join(have)


# --- a whole source -------------------------------------------------------------------------------


@dataclass
class Tree(debian.Source):
    """The source of one version of a package, with the patches of the distribution in it."""

    package: str = ""
    patches: dict[str, str] = field(default_factory=dict)  # those that are applied, in their order
    broken: dict[str, str] = field(default_factory=dict)  # a file to the reason why nobody can say what is in it
    address: str = ""  # the directory of the archive that has the package
    binaries: tuple[str, ...] = ()
    with_code: tuple[str, ...] = ()


def is_code(path: str) -> bool:
    return CODE.search(path) is not None or "." not in path.rpartition("/")[2]


def outside(path: str) -> bool:
    return OUTSIDE.search(path) is not None


def _members(path: Path, name: str, wanted: Callable[[str], bool]) -> Iterator[tuple[str, bytes]]:
    with open(path, "rb") as handle:
        if name.endswith((".bz2", ".tbz2")):
            data = io.BytesIO(bz2.decompress(handle.read()))
            with tarfile.open(fileobj=data, mode="r:") as tar:
                for member in tar:
                    if member.isfile() and wanted(member.name):
                        source = tar.extractfile(member)
                        yield member.name, source.read() if source else b""
            return
        label = name.replace(".tgz", ".tar.gz")
        yield from members_of(handle, label, MAX_UNPACKED, wanted=wanted)


def read(downloads: Downloads, entry: Entry, *, keep: Callable[[str], bool] = is_code, forget: bool = True) -> Tree:
    """A source package from its archive. keep says which files are needed later. The parts are deleted when they were read."""
    tree = Tree(entry.version, package=entry.package, binaries=entry.binaries, with_code=entry.with_code, address=entry.address)
    parts = {name: sha for name, sha, _ in entry.parts}
    stored = {}
    try:
        for name, sha in parts.items():
            if not name.endswith((".asc", ".dsc", ".sig")):
                stored[name] = downloads.get(f"{entry.address}/{name}", MAX_PART, sha256=sha)
        small = next((name for name in stored if ".debian.tar." in name), None)
        series: list[tuple[str, int, str]] = []
        files: dict[str, bytes] = {}
        if small:
            files = {name.removeprefix("./"): raw for name, raw in _members(downloads.path(stored[small]), small, lambda _: True)}
            listed = files.get("debian/patches/series", b"").decode("utf-8", "replace")
            for row in listed.splitlines():
                words = row.split("#")[0].split()
                if words and (raw := files.get(f"debian/patches/{words[0]}")) is not None:
                    series.append((words[0], next((int(w[2:]) for w in words[1:] if re.fullmatch(r"-p\d", w)), 1), raw.decode("latin-1")))
        for name in stored:
            if name.endswith(".diff.gz"):
                series.append((name, 1, gzip.decompress(downloads.path(stored[name]).read_bytes()).decode("latin-1")))
        made = {}
        for name, level, text in series:
            try:
                made[name] = [(c, _strip(c.old, level), _strip(c.new, level)) for c in changes(text)]
            except ValueError as exc:
                raise FeedError(f"{entry.package} {entry.version}: {name}: {exc}") from None
        touched = {path for some in made.values() for _, a, b in some for path in (a, b) if path}
        for name in stored:
            if name == small or name.endswith(".diff.gz"):
                continue
            below = re.search(r"\.orig-([A-Za-z0-9-]+)\.tar\.", name)
            prefix = f"{below[1]}/" if below else ""
            take = lambda path: path in touched or keep(path)  # noqa: E731
            for path, digest, raw in _unpacked(downloads.path(stored[name]), name, prefix, take):
                tree.digests[path] = digest
                if raw is not None and (path in touched or len(raw) <= MAX_TEXT and b"\0" not in raw[:8000]):
                    tree.raw[path] = raw
        for path, raw in files.items():
            tree.digests[path] = hashlib.sha256(raw).hexdigest()
            tree.raw[path] = raw
        for name, _, text in series:
            _patch(tree, name, made[name])
            tree.patches[name] = text.encode("latin-1").decode("utf-8", "replace")
        for path in touched & tree.raw.keys():
            tree.digests[path] = hashlib.sha256(tree.raw[path]).hexdigest()
            if not keep(path) and not path.startswith("debian/"):
                del tree.raw[path]
    finally:
        if forget:
            for one in stored.values():
                downloads.forget(one)
    if not tree.raw:
        raise FeedError(f"{entry.package} {entry.version} has no code in it")
    return tree


def _strip(path: str, level: int) -> str:
    return "/".join(path.split("/")[level:]) if path else ""


def _unpacked(path: Path, name: str, prefix: str, keep: Callable[[str], bool]) -> Iterator[tuple[str, str, bytes | None]]:
    """(name, digest, content when it is kept) of every file. The one directory around everything is no part of a name."""
    tops: set[str] = set()
    rows = []
    for full, raw in _members(path, name, lambda _: True):
        full = full.removeprefix("./")
        top, _, rest = full.rpartition("/")[0].partition("/")[0], "", full.partition("/")[2]
        tops.add(top)
        rows.append((full, hashlib.sha256(raw).hexdigest(), raw if keep(prefix + (rest or full)) or keep(prefix + full) else None))
    cut = len(tops.pop()) + 1 if len(tops) == 1 and "" not in tops else 0
    for full, digest, kept in rows:
        yield prefix + full[cut:], digest, kept


def _patch(tree: Tree, name: str, some: list[tuple[Change, str, str]]) -> None:
    for change, old, new in some:
        path = old if old in tree.raw or not new else new
        if change.binary:
            tree.broken[new or old] = f"{name} brings it in a form that is no text"
            continue
        raw = tree.raw.get(path)
        if raw is None and change.old and old in tree.digests:
            tree.broken[old] = f"{name} changes it, and it is no text"
            continue
        try:
            text = apply(None if raw is None else raw.decode("latin-1"), change)
        except ValueError as exc:
            tree.broken[new or old] = f"{name}: {exc}"
            continue
        if not new:
            tree.raw.pop(old, None)
            tree.digests.pop(old, None)
            continue
        if change.moved and old != new:
            tree.raw.pop(old, None)
            tree.digests.pop(old, None)
            tree.raw[new] = text.encode("latin-1")
        else:
            tree.raw[path] = text.encode("latin-1")
            tree.digests.setdefault(path, "")
