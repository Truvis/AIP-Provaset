"""Reader for SUSE and openSUSE: one OVAL file in, statements for several distributions and service packs out.

What a group of a file means is in feeds/suse_oval.py. Here is what its
products mean for a host, and what is done when groups contradict each other.

Products. A host is told by its os-release: "sles" and "15.7". SUSE names the
base product, "SUSE Linux Enterprise Server 15 SP7", in every group about a
module that belongs to it. A few modules and extensions stand alone (Real Time,
Package Hub). They count when the base product has no statement about the
package. An update that names the variant with long-term support and no module
is out for its subscribers only.

Contradictions. A statement without a version is about the source package, and
SUSE repeats it for every module that holds a part of it. So a group can say
"kernel-default is affected" because the module has only kernel-azure, while
the next one has the fixed version of kernel-default. A fixed version goes
first, then "affected", then "not affected".

Names. "libexif is affected" is about the source package, and libexif12 is what
a host has. Both kinds of names look the same, so such a statement gets a line
for the source package and one for the binary package. The scanner asks the line
of the binary package first (internal/rows).

Kernels. The open flaws of all kernels stand under the name kernel-source,
which no host has. They are written for the kernels that are built from it.
Modules, headers and tools of a kernel get no lines: they do not run on their
own, and the scanner does not look at them.
"""

from __future__ import annotations

import bz2
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Iterable

from .. import config, versions
from ..feeds import BINARY, suse_oval
from ..feeds.suse_oval import AFFECTED, NOT_AFFECTED as UNTOUCHED, OvalError
from .model import FIXED, NOT_AFFECTED, SUBSCRIPTION, UNFIXED, FeedData, FeedError, ReleaseRows, Statement, short_id

# About a quarter of the definitions that the smallest file had in December 2026.
LEAST_DEFINITIONS = 2_500

_TITLES = {
    "sles": "SUSE Linux Enterprise Server {}",
    "sled": "SUSE Linux Enterprise Desktop {}",
    "sles_sap": "SUSE Linux Enterprise Server for SAP Applications {}",
    "opensuse-leap": "openSUSE Leap {}",
    "opensuse-tumbleweed": "openSUSE Tumbleweed",
    "sl-micro": "SUSE Linux Micro {}",
    "sle-micro": "SUSE Linux Enterprise Micro {}",
}
_EXTENSIONS = ("suse linux enterprise module for ", "suse linux enterprise workstation extension ", "suse linux enterprise high availability extension ", "suse real time module ")
_WITH_MODULES = ("sles", "sled", "sles_sap")


@dataclass(frozen=True)
class Host:
    """A distribution and release, and the products whose statements hold for it. Titles in lower case."""

    distro: str
    release: str
    base: str
    paid: frozenset[str]
    suffixes: tuple[str, ...]  # of the titles of modules and extensions, () when there are none

    @classmethod
    def of(cls, distro: str, release: str) -> "Host":
        major, _, pack = release.partition(".")
        name = f"{major} SP{pack}" if major in ("12", "15") and distro in _WITH_MODULES and pack not in ("", "0") else release
        base = _TITLES[distro].format(name).lower()
        paid = [f"{base}-ltss", f"{base}-espos", f"suse linux enterprise server ltss extended security {name.lower()}"] if distro in _WITH_MODULES else []
        # The modules of SLES 12 are for all its service packs.
        suffixes = tuple(f" {n.lower()}" for n in dict.fromkeys((name, major) if major == "12" else (name,))) if distro in _WITH_MODULES else ()
        return cls(distro, release, base, frozenset(paid), suffixes)

    def place(self, products: Iterable[str]) -> str:
        """How a group with these products concerns the host: base, paid, more (an extension) or ""."""
        titles = set(products)
        paid = not self.paid.isdisjoint(titles)
        more = any(t.startswith(_EXTENSIONS) and t.endswith(self.suffixes) for t in titles) if self.suffixes else False
        if self.base in titles:
            # Any variant with a contract of its own, also "-TERADATA", tells that the updates for everybody are over.
            contract = paid or bool(self.suffixes) and any(t.startswith(self.base + "-") for t in titles)
            return _PAID if contract and not more else _BASE
        return _PAID if paid else _MORE if more else ""


_BASE, _PAID, _MORE = "base", "paid", "more"

# --- kernels ----------------------------------------------------------------------------

_IMAGE = re.compile(r"kernel-(?:default|default-base|64kb|azure|debug|kvmsmall|pae|preempt|rt|rt_debug|vanilla|vanilla-base|xen|zfcpdump)")
_PART = re.compile(r"kernel-.+|(?:cluster-md|dlm|gfs2|ocfs2|reiserfs|kselftests)-kmp-.+|dtb-.+")
_ALWAYS = ("kernel-default", "kernel-default-base", "kernel-64kb", "kernel-zfcpdump")


def _kernel_source(image: str, known: set[str]) -> str:
    """The name that the feed uses for the source of a kernel."""
    for flavour in ("azure", "rt"):
        if image.startswith("kernel-" + flavour) and "kernel-source-" + flavour in known:
            return "kernel-source-" + flavour
    return "kernel-source"


# --- merging ----------------------------------------------------------------------------


def _merge(said: dict[str, dict[str, set[str]]]) -> Statement | None:
    """One statement for a name, from place -> status -> versions."""
    for places in ((_BASE, _PAID), (_MORE,)):
        found = [(place, version) for place in places for version in said.get(place, {}).get(suse_oval.FIXED, ())]
        if found:
            best = versions.highest(versions.RPM, sorted({version for _, version in found}))
            return (SUBSCRIPTION if all(place == _PAID for place, version in found if version == best) else FIXED, best)
        for status, out in ((AFFECTED, UNFIXED), (UNTOUCHED, NOT_AFFECTED)):
            if any(status in said.get(place, {}) for place in places):
                return (out, "")
    return None


def _write(rows: ReleaseRows, cve: str, names: dict[str, dict[str, dict[str, set[str]]]], known: set[str], images: set[str]) -> None:
    merged = {name: statement for name, said in names.items() if (statement := _merge(said)) is not None}
    for name, statement in merged.items():
        if _PART.fullmatch(name):
            continue
        rows.add(BINARY + name, cve, statement)
        if statement[0] in (UNFIXED, NOT_AFFECTED):
            rows.add(name, cve, statement)
    if any(name.startswith("kernel-") for name in merged):
        for image in images:
            if (statement := merged.get(image) or merged.get(_kernel_source(image, known))) is not None:
                rows.add(BINARY + image, cve, statement)


# --- reading ----------------------------------------------------------------------------


class _Capped:
    """Unpacks a bz2 file and stops at a limit."""

    def __init__(self, handle: BinaryIO, limit: int) -> None:
        self._handle, self._left = handle, limit

    def read(self, size: int) -> bytes:
        data = self._handle.read(size)
        self._left -= len(data)
        if self._left < 0:
            raise FeedError("unpacks to more than the cap")
        return data


_SEVERITY = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


def read_suse(path: Path, hosts: Iterable[tuple[str, str]], *, least: int | None = None) -> FeedData:
    """The statements of one OVAL file for the given distributions and releases."""
    label = Path(path).name
    try:
        with bz2.open(path) as handle:
            document = suse_oval.read(_Capped(handle, config.MAX_SUSE_OVAL_UNPACKED_BYTES))  # type: ignore[arg-type]
    except (OSError, EOFError, OvalError, FeedError) as exc:
        raise FeedError(f"suse: {label} is no readable OVAL file: {exc}") from None
    targets = [(Host.of(distro, release), ReleaseRows(distro, release)) for distro, release in hosts]
    data = FeedData(rows=[rows for _, rows in targets])
    places: dict[tuple[str, ...], list[str]] = {}  # products -> place per target. A few hundred sets for half a million groups
    known = {package for _, package, _ in document.tests.values()}
    images = {name for name in known if _IMAGE.fullmatch(name)} | set(_ALWAYS)
    shared: dict[Statement, Statement] = {}
    for definition in document.definitions:
        data.entries += 1
        cve = short_id(definition.title)
        if cve is None:
            data.notes.add("no CVE id", definition.title or "definition without a title")
            continue
        # target -> name -> place -> status -> versions
        found: list[dict[str, dict[str, dict[str, set[str]]]]] = [{} for _ in targets]
        for group in suse_oval.statements(document, definition):
            if isinstance(group, str):
                data.unusable.add(group, definition.title)
                continue
            key = tuple(sorted({p.lower() for p in group.products}))
            if (where := places.get(key)) is None:
                where = places[key] = [host.place(key) for host, _ in targets]
            for index, place in enumerate(where):
                if place:
                    for package, status, version in group.packages:
                        if version and not versions.usable(versions.RPM, version):
                            data.unusable.add("version that is no rpm version", f"{definition.title} {package} {version[:60]}")
                            continue
                        found[index].setdefault(package, defaultdict(lambda: defaultdict(set)))[place][status].add(version)
        for (_, rows), names in zip(targets, found):
            if names:
                _write(rows, cve, names, known, images)
        if definition.description:
            data.meta[cve] = _summary(definition)
    for rows in data.rows:
        for cves in rows.packages.values():
            for cve, statement in cves.items():
                cves[cve] = shared.setdefault(statement, statement)
    data.check(f"suse {label}", LEAST_DEFINITIONS if least is None else least)
    return data


def _summary(definition: suse_oval.Definition) -> dict[str, Any]:
    out: dict[str, Any] = {"title": definition.description[:1000]}
    if severity := _SEVERITY.get(definition.severity.lower()):
        out["severity"] = severity
    return out
