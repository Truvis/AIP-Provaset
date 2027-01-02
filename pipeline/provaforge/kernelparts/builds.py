"""The source trees that are read, and the real builds that their rules are checked against.

A rule says "with these settings this part exists". A distribution publishes both the
settings of each of its builds and the list of the parts in it. So the rules can be
asked for every part of a build, and the answer is counted (Check). The scanner says
"this kernel does not have that part" only for a tree and a distribution where this
was done and went well (docs/SPEC.md section 7.5).
"""

from __future__ import annotations

import gzip
import lzma
import posixpath
import re
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..util import info
from . import packages
from .kbuild import UNSURE, Rule, module_name
from .tree import FORMAT, MAX_TREE_BYTES, Tree, extract, load, save

CDN = "https://cdn.kernel.org/pub/linux/kernel"
DEBIAN = "https://deb.debian.org/debian"
UBUNTU = "https://archive.ubuntu.com/ubuntu"
ROCKY = "https://dl.rockylinux.org/pub/rocky"
MAX_LIST = 256 * 1024 * 1024
MAX_PACKAGE = 256 * 1024 * 1024

# The series that a distribution with version data has, and one of today for the names of
# the files. "newest" is the newest one that the kernel developers offer.
TREES = ("4.9", "4.12", "4.19", "5.4", "5.10", "5.14", "5.15", "6.1", "6.4", "6.6", "6.8", "6.11", "6.12", "6.14", "6.17", "6.18", "7.0", "7.3", "newest")
# Red Hat takes much of later kernels into its own, build rules too. The package for
# people who build parts has all of these rules, and no sources: the third value is the
# tree whose sources come nearest.
REDHAT = {"el8": ("8", "BaseOS", "5.14"), "el9": ("9", "AppStream", "6.12"), "el10": ("10", "AppStream", "6.14")}


@dataclass(frozen=True)
class Check:
    """What came of asking the rules for the parts of one real build."""

    tree: str
    distro: str
    release: str
    build: str
    parts: int  # that the build has
    named: int  # of them, those that the rules expect with the settings of the build
    denied: int  # of them, those that the rules say it cannot have
    settings: int  # that are on

    @property
    def passed(self) -> bool:
        return self.parts >= 200 and self.named >= 0.97 * self.parts and self.denied <= 0.005 * self.parts

    def line(self) -> str:
        return f"{self.tree}: {self.distro} {self.release} {self.build}: {self.named} of {self.parts} parts named, {self.denied} denied, {'passed' if self.passed else 'NOT PASSED'}"


def settings_of(text: str) -> dict[str, str]:
    """The settings of a build that are on: y or m. Text and numbers do not decide about a part."""
    return dict(re.findall(r"^CONFIG_(\w+)=([ym])$", text, re.M))


def state(needs: frozenset[str], settings: dict[str, str]) -> str:
    """n when one setting is off, whatever is unsure. Then "?", m or y."""
    values = {"?" if name == UNSURE else settings.get(name, "n") for name in needs}
    return next((v for v in "n?m" if v in values), "y")


def check(tree: Tree, distro: str, release: str, build: str, config: str, real: set[str]) -> Check:
    settings = settings_of(config)
    if len(settings) < 500:
        raise FeedError(f"{distro} {build}: the file with its settings has only {len(settings)}")
    states: dict[str, set[str]] = {}
    for rules in tree.rules.values():
        for rule in rules:
            if rule.module:
                states.setdefault(rule.module, set()).add(state(rule.needs, settings))
    named = {m for m in real if states.get(m, set()) & {"m", "y", "?"}}
    denied = {m for m in real if states.get(m) == {"n"}}
    return Check(tree.name, distro, release, build, len(real), len(named), len(denied), len(settings))


def modules_in(paths: Any) -> set[str]:
    """The names of the parts in a list of files: kernel/net/foo-bar.ko.xz is foo_bar."""
    return {module_name(posixpath.basename(p).partition(".ko")[0]) for p in paths if re.search(r"/kernel/.*\.ko(\.[a-z0-9]+)?$", "/" + p)}


# --- source trees -----------------------------------------------------------------------


def _newest(downloads: Downloads, series: str) -> tuple[str, str, str]:
    """(series, version, sha256 of its archive)."""
    majors = [series.partition(".")[0]] if series != "newest" else [str(n) for n in range(9, 6, -1)]
    found: list[tuple[tuple[int, ...], str, str]] = []
    for major in majors:
        try:
            text = downloads.text(f"{CDN}/v{major}.x/sha256sums.asc", MAX_LIST)
        except FeedError:
            if series == "newest":
                continue  # that number is not reached yet
            raise
        for digest, version in re.findall(r"^([0-9a-f]{64})\s+linux-([0-9.]+)\.tar\.xz$", text, re.M):
            numbers = tuple(int(n) for n in version.split("."))
            if series == "newest" or numbers[:2] == tuple(int(n) for n in series.split(".")):
                found.append((numbers, version, digest))
        if found:
            break
    if not found:
        raise FeedError(f"{CDN} has no kernel {series}")
    numbers, version, digest = max(found)
    return f"{numbers[0]}.{numbers[1]}", version, digest


def source_tree(downloads: Downloads, kept: Path, series: str) -> tuple[Tree, str]:
    """(tree, its version). The build rules of a series hardly change after its first release, so the extract that is there stays."""
    if series != "newest":
        for path in sorted(kept.glob(f"linux-{series}.json.gz")):
            old = load(path)
            if old is not None:
                return Tree(series, old), old["version"]
    if downloads.offline:
        names = [p for p in kept.glob("linux-*.json.gz") if series == "newest"]
        if not names:
            raise FeedError(f"there is no extract of the kernel {series} in {kept}, and offline mode opens no connection")
        path = max(names, key=lambda p: [int(n) for n in re.findall(r"[0-9]+", p.name)])
        old = load(path)
        if old is None:
            raise FeedError(f"{path} cannot be read")
        return Tree(path.name[6:-8], old), old["version"]
    series, version, digest = _newest(downloads, series)
    path = kept / f"linux-{series}.json.gz"
    old = load(path)
    if old is not None:
        return Tree(series, old), old["version"]
    major = version.partition(".")[0]
    stored = downloads.get(f"{CDN}/v{major}.x/linux-{version}.tar.xz", MAX_TREE_BYTES, sha256=digest)
    info(f"kernel sources: reading {version}")
    tree = {**extract(downloads.path(stored)), "version": version}
    downloads.forget(stored)
    save(path, tree)
    return Tree(series, tree), version


def _repository(downloads: Downloads, base: str, wanted: re.Pattern[str]) -> dict[str, tuple[str, str, int]]:
    """Name of a package to (version-release, address, end of its header), the newest build of each."""
    marks = downloads.text(f"{base}/repodata/repomd.xml", 1 << 20)
    match = re.search(r'href="(repodata/[^"]*primary\.xml\.gz)"', marks)
    if match is None:
        raise FeedError(f"{base} names no list of packages")
    stored = downloads.get(f"{base}/{match[1]}", MAX_LIST, every=timedelta(days=30))
    out: dict[str, tuple[str, str, int]] = {}
    pattern = re.compile(
        r'<package type="rpm">\s*<name>([^<]+)</name>\s*<arch>x86_64</arch>\s*<version epoch="[0-9]+" ver="([^"]+)" rel="([^"]+)"/>(.*?)</package>', re.S
    )
    text = gzip.decompress(downloads.path(stored).read_bytes()).decode("utf-8", "replace")
    for name, version, release, rest in pattern.findall(text):
        if not wanted.fullmatch(name):
            continue
        place = re.search(r'<location href="([^"]+)"', rest)
        header = re.search(r'<rpm:header-range start="[0-9]+" end="([0-9]+)"', rest)
        full = f"{version}-{release}"
        numbers = lambda v: [int(n) for n in re.findall(r"[0-9]+", v)]  # noqa: E731
        if place and header and (name not in out or numbers(full) > numbers(out[name][0])):
            out[name] = (full, f"{base}/{place[1]}", int(header[1]))
    downloads.forget(stored)
    return out


def redhat_tree(downloads: Downloads, kept: Path, name: str, trees: dict[str, Tree]) -> tuple[Tree, Check, str]:
    """The tree of a release of Red Hat from the packages of Rocky Linux, with its check."""
    release, where, like = REDHAT[name]
    path = kept / f"{name}.json.gz"
    sources = load(kept / f"linux-{like}.json.gz")
    if sources is None:
        raise FeedError(f"there is no extract of the kernel {like}, which {name} needs")
    old = load(path)
    if old is None:
        base = f"{ROCKY}/{release}/{{}}/x86_64/os"
        devel = _repository(downloads, base.format(where), re.compile("kernel-devel"))["kernel-devel"]
        lists = _repository(downloads, base.format("BaseOS"), re.compile("kernel-(core|modules|modules-core|modules-extra)"))
        stored = downloads.get(devel[1], MAX_PACKAGE)
        makes, config = {}, ""
        for file, body in packages.rpm_files(downloads.path(stored), lambda n: re.search(r"/(Makefile|Kbuild)[^/]*$|\.(mk|config)$", n) is not None):
            inside = file.split("/", 4)[4]  # usr/src/kernels/<build>/
            if inside == ".config":
                config = body.decode("utf-8", "replace")
            elif not inside.startswith(("Documentation/", "tools/")):
                makes[inside] = body.decode("utf-8", "replace")
        downloads.forget(stored)
        real: set[str] = set()
        for package, (version, address, end) in sorted(lists.items()):
            if version == devel[0]:
                real |= modules_in(packages.rpm_names(downloads.first(address, end)))
        old = {"format": FORMAT, "version": devel[0], "makes": makes, "includes": {}, "config": config, "modules": sorted(real)}
        save(path, old)
    # The package has the files called Makefile and leaves out those called Kbuild. A few
    # directories have only that one, and the nearest tree has it too.
    kbuild = {p: t for p, t in sources["makes"].items() if posixpath.basename(p) == "Kbuild" and p not in old["makes"]}
    tree = Tree(name, {**old, "makes": {**kbuild, **old["makes"]}}, like, sources)
    return tree, check(tree, "rhel", release, old["version"], old["config"], set(old["modules"])), old["version"]


# --- builds of Debian and Ubuntu --------------------------------------------------------------


def _debian_packages(downloads: Downloads, base: str, suite: str) -> str:
    stored = downloads.get(f"{base}/dists/{suite}/main/binary-amd64/Packages.xz", MAX_LIST, every=timedelta(days=30))
    return lzma.decompress(downloads.path(stored).read_bytes()).decode("utf-8", "replace")


def _entries(text: str, name: str) -> list[dict[str, str]]:
    """The entries of a list of packages whose name fits a pattern."""
    out = []
    for block in re.findall(rf"^Package: {name}\n(?:.+\n)+", text, re.M):
        out.append(dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", block, re.M)))
    return out


def debian_build(downloads: Downloads, tree: Tree, release: str, suite: str) -> Check:
    """One build: the settings are in a small package, the parts in the list of all files of the release."""
    text = _debian_packages(downloads, DEBIAN, suite)
    config = _entries(text, rf"linux-config-{re.escape(tree.name)}")
    if not config:
        raise FeedError(f"Debian {suite} has no linux-config-{tree.name}")
    version = config[0]["Version"]
    images = [e for e in _entries(text, r"linux-image-[0-9][^\n]*-amd64") if e["Version"] == version and not re.search(r"-(cloud|rt)-amd64$", e["Package"])]
    if not images:
        raise FeedError(f"Debian {suite} has no kernel of the version {version}")
    build = images[0]["Package"].removeprefix("linux-image-")
    stored = downloads.get(f"{DEBIAN}/{config[0]['Filename']}", MAX_PACKAGE, sha256=config[0]["SHA256"])
    settings = ""
    for name, body in packages.deb_files(downloads.path(stored), lambda n: n.endswith("/config.amd64_none_amd64.xz")):
        settings = lzma.decompress(body).decode("utf-8", "replace")
    downloads.forget(stored)
    listing = downloads.get(f"{DEBIAN}/dists/{suite}/main/Contents-amd64.gz", MAX_LIST, every=timedelta(days=30))
    real = []
    with gzip.open(downloads.path(listing), "rt", encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if f"lib/modules/{build}/kernel/" in line:
                real.append(line.split(None, 1)[0])
    downloads.forget(listing)
    return check(tree, "debian", release, version, settings, modules_in(real))


def ubuntu_build(downloads: Downloads, tree: Tree, release: str, suite: str) -> Check:
    """One build: Ubuntu publishes the settings and the names of the parts in a package of their own."""
    text = _debian_packages(downloads, UBUNTU, suite)
    found = [e for e in _entries(text, rf"linux-buildinfo-{re.escape(tree.name)}\.0-[0-9]+-generic")]
    if not found:
        raise FeedError(f"Ubuntu {suite} has no kernel {tree.name}")
    newest = max(found, key=lambda e: [int(n) for n in re.findall(r"[0-9]+", e["Package"])])
    stored = downloads.get(f"{UBUNTU}/{newest['Filename']}", MAX_PACKAGE, sha256=newest["SHA256"])
    texts = {posixpath.basename(n): b.decode("utf-8", "replace") for n, b in packages.deb_files(downloads.path(stored), lambda n: re.search(r"/(config|modules)$", n) is not None)}
    downloads.forget(stored)
    if set(texts) != {"config", "modules"}:
        raise FeedError(f"{newest['Package']} has not the two files that are needed")
    return check(tree, "ubuntu", release, newest["Version"], texts["config"], {module_name(m) for m in texts["modules"].split()})


# Which builds are looked at: tree, distribution, release, the part of the archive.
BUILDS = (
    ("5.10", "debian", "11", "bullseye"), ("6.1", "debian", "12", "bookworm"), ("6.12", "debian", "13", "trixie"),
    ("5.4", "ubuntu", "20.04", "focal-updates"), ("5.15", "ubuntu", "20.04", "focal-updates"),
    ("5.15", "ubuntu", "22.04", "jammy-updates"), ("6.8", "ubuntu", "24.04", "noble-updates"), ("6.11", "ubuntu", "24.04", "noble-updates"),
    ("6.14", "ubuntu", "24.04", "noble-updates"), ("6.17", "ubuntu", "24.04", "noble-updates"), ("7.0", "ubuntu", "26.04", "resolute-updates"),
    ("7.3", "ubuntu", "26.04", "resolute-updates"),
)
