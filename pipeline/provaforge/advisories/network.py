"""Put the notices of the makers of network systems beside the records of the CVE List.

The CVE List comes first. Where a record gives every version an answer, the notice
changes nothing and is only compared with it. Where the record is silent or says
nothing about some versions, the notice fills the gap (devices.Reader.merge).
"""

from __future__ import annotations

import copy
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from ..bundles.model import STRANGE, Notes, strange
from ..cvelist import devices, vmware
from ..cvelist.schemes import SCHEMES, compare
from ..util import parse_json
from . import cisco, cvrf, document, f5, fortinet, nvd, paloalto, sonicwall
from .shelf import Shelf

Said = tuple[devices.System, str, devices.Said]


@dataclass
class Merged:
    """What the notices of one maker did, for the report."""

    feed: str
    documents: int = 0
    unusable: Notes = field(default_factory=Notes)
    did: Counter[str] = field(default_factory=Counter)  # new, filled, same, kept
    compared: int = 0  # versions that both sources judge
    differ: Notes = field(default_factory=Notes)


def _cisco(shelf: Shelf, reader: devices.Reader, out: Merged) -> Iterator[Said]:
    for url, raw in shelf.documents("cisco"):
        out.documents += 1
        try:
            yield from cisco.read(cvrf.read(raw) if url.endswith(".xml") else document.read(parse_json(raw)))
        except STRANGE as exc:
            out.unusable.add(str(exc)[:80] if isinstance(exc, ValueError) else strange(exc)[:80], url)


def _paloalto(shelf: Shelf, reader: devices.Reader, out: Merged) -> Iterator[Said]:
    for url, raw in shelf.documents("panw"):
        out.documents += 1
        try:
            yield from paloalto.read(parse_json(raw))
        except STRANGE as exc:
            out.unusable.add(str(exc)[:80] if isinstance(exc, ValueError) else strange(exc)[:80], url)


def _fortinet(shelf: Shelf, reader: devices.Reader, out: Merged) -> Iterator[Said]:
    apart: set[str] = set()  # notices about several flaws that are in different versions
    for url, raw in shelf.documents("fortinet"):
        if "/cvrf/" in url:
            try:
                advisory = cvrf.read(raw)
            except STRANGE:
                continue
            if len({frozenset((p.name, p.version) for p in flaw.products(*document.AFFECTED)) for flaw in advisory.flaws}) > 1:
                apart.add(url.rpartition("/")[2])
    for url, raw in shelf.documents("fortinet"):
        out.documents += 1
        try:
            if url.endswith(".json"):
                yield from fortinet.from_csaf(document.read(fortinet.mend(parse_json(raw))), reader)
            elif "/cvrf/" not in url:
                if url.rpartition("/")[2] in apart:
                    raise ValueError("a page about several flaws that are in different versions")
                # The page of FG-IR-24-535 names two flaws, and the document for programs only the second one.
                about = fortinet.about(raw)
                for identifier, said in fortinet.from_page(raw).items():
                    for cve in about:
                        # One table for two flaws: FG-IR-25-647 is about CVE-2025-59718 in FortiOS and CVE-2025-59719 in FortiWeb. The records say which is which.
                        if said.ranges and (len(about) == 1 or cve in reader.said[identifier]):
                            yield devices.BY_ID[identifier], cve, copy.deepcopy(said)
            else:
                yield from fortinet.from_notice(cvrf.read(raw), reader)
        except STRANGE as exc:
            out.unusable.add(str(exc)[:80] if isinstance(exc, ValueError) else strange(exc)[:80], url)


def _sonicwall(shelf: Shelf, reader: devices.Reader, out: Merged) -> Iterator[Said]:
    for url, raw in shelf.documents("sonicwall"):
        out.documents += 1
        try:
            yield from sonicwall.read(parse_json(raw), out.unusable)
        except STRANGE as exc:
            out.unusable.add(str(exc)[:80] if isinstance(exc, ValueError) else strange(exc)[:80], url)


def _nvd(shelf: Shelf, reader: devices.Reader, out: Merged) -> Iterator[Said]:
    for url, raw in shelf.documents("nvd"):
        out.documents += 1
        try:
            for system, cve, said in nvd.read(parse_json(raw)):
                old = reader.said[system.id].get(cve)
                if old is None or not (old.ranges or old.listed):  # only where nobody else names a version
                    yield system, cve, said
        except STRANGE as exc:
            out.unusable.add(str(exc)[:80] if isinstance(exc, ValueError) else strange(exc)[:80], url)


PUBLISHER = {f5.FEED: "f5", cisco.FEED: "cisco", paloalto.FEED: "panw", fortinet.FEED: "fortinet", sonicwall.FEED: "sonicwall", nvd.FEED: "nvd"}
_MAKERS = {cisco.FEED: _cisco, paloalto.FEED: _paloalto, fortinet.FEED: _fortinet, sonicwall.FEED: _sonicwall, nvd.FEED: _nvd}  # the NVD last


def _edges(*said: devices.Said) -> list[str]:
    """Versions at which two statements can differ: every one that either names."""
    out: set[str] = set()
    for one in said:
        out |= one.listed | {v for limits in one.ranges for v in limits if v} | {v for v, _ in one.repaired}
    return sorted(out)


def compare_with(reader: devices.Reader, system: devices.System, cve: str, more: devices.Said, out: Merged) -> None:
    """Judge every version that one of the two names by both, and note where one says affected and the other good."""
    old = reader.said[system.id].get(cve)
    if old is None or not (old.ranges or old.listed) or not (more.ranges or more.listed):
        return
    if not SCHEMES[system.scheme].ordered:
        # Both only list what is affected. A version that one lists and the other does not is no contradiction, but it says how complete the lists are.
        both = old.listed & more.listed
        out.compared += len(old.listed | more.listed)
        for only, words in ((old.listed - both, "only the CVE List"), (more.listed - both, "only the maker")):
            for version in sorted(only):
                out.differ.add(f"{system.id}: {words} names an affected version", f"CVE-{cve} {version}")
        return
    lines = []
    for one in (old, more):
        alone = devices.Reader()
        alone.said[system.id][cve] = one
        lines.append(alone.line(system))
    for version in _edges(old, more):
        a, b = (devices.judge(line, system.scheme, version).get(cve, devices.UNKNOWN) for line in lines)
        if devices.UNKNOWN in (a, b):
            continue
        out.compared += 1
        if a != b:
            out.differ.add(f"{system.id}: {a} by the CVE List, {b} by the maker", f"CVE-{cve} {version}")


def builds(shelf: Shelf) -> vmware.Builds:
    """The names and builds of VMware's releases, empty when the lists were not fetched."""
    files = {url: raw for url, raw in shelf.documents("virten")}
    return vmware.read(files[vmware.VCENTER_URL], files[vmware.ESXI_URL]) if len(files) == 2 else vmware.Builds()


def merge(shelf: Shelf, reader: devices.Reader, feeds: Iterable[str] = (*_MAKERS, f5.FEED)) -> list[Merged]:
    """Fill the gaps of reader with every notice on the shelf."""
    done = []
    for feed in feeds:
        out = Merged(feed)
        if feed == f5.FEED:  # it only says where a repair is, for flaws that another source has told by now
            if pages := [raw for _, raw in shelf.documents("f5")]:
                out.documents = len(pages)
                try:
                    out.did.update(f5.put(reader, f5.read(pages)))
                except STRANGE as exc:  # A piece of a repair can stand on one page only, so without one of them the others say too much
                    out.unusable.add(str(exc)[:80] if isinstance(exc, ValueError) else strange(exc)[:80], "the release notes of BIG-IP")
                done.append(out)
            continue
        # A flaw can stand in several notices, and each is about some versions. All of them are put together first.
        whole: dict[tuple[str, str], devices.Said] = {}
        for system, cve, said in _MAKERS[feed](shelf, reader, out):
            one = whole.setdefault((system.id, cve), said)
            if one is not said:
                one.ranges |= said.ranges
                one.listed |= said.listed
                one.repaired = _both(system.scheme, one.repaired, said.repaired)
                one.unsure |= said.unsure
                one.doubts |= said.doubts
                one.open |= said.open
        for (identifier, cve), said in sorted(whole.items()):
            system = devices.BY_ID[identifier]
            compare_with(reader, system, cve, said, out)
            # The record on the site of Palo Alto is the same record, and newer: it names repairs for more maintenance releases.
            out.did[reader.merge(system, cve, said, feed, instead=feed == paloalto.FEED and not said.doubts)] += 1
        done.append(out)
    return done


def told(shelf: Shelf, merged: Iterable[Merged]) -> tuple[dict[str, Any], dict[str, str]]:
    """(what each source did, for the summary of a run; feed -> when it was last asked)."""
    said, times = {}, {vmware.FEED: shelf.time("virten")}
    for item in merged:
        times[item.feed] = shelf.time(PUBLISHER[item.feed])
        said[item.feed] = {"documents": item.documents, "unusable": item.unusable.as_list(), "did": dict(sorted(item.did.items())), "compared": item.compared, "differ": item.differ.as_list()}
    return said, times


def _both(scheme: str, a: set[tuple[str, str]], b: set[tuple[str, str]]) -> set[tuple[str, str]]:
    """Two notices about one flaw: a version is good when both say so, and in a line that one does not name when the other says so.

    The first repair is not always the whole one, and then a second notice names a higher version.
    """
    out = set()
    for one, other in ((a, b), (b, a)):
        for start, below in one:
            against = [s for s, _ in other if compare(scheme, s, start) is not None]
            if not against or scheme == "panos" or all(compare(scheme, s, start) != 1 for s in against):
                out.add((start, below))
    return out
