"""The notices of Fortinet: CVRF documents (XML) at an address with the number of the notice, and CSAF at one with its title.

The CVRF document is there for every notice since 2012. Since about 2022 it lists
every affected version. The older ones have two notes in its place, "Affected
Products" and "Solutions", whose line breaks are lost: "FortiOS 6.0.0 to
6.0.4FortiOS 5.6.0 to 5.6.8". These notes are read as sentences.

The CSAF document has ranges and the first good versions. No list names these
files, but their address is made of the title and the number, and the CVRF
document has both.
"""

from __future__ import annotations

import re
import xml.parsers.expat
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from ..cvelist import devices, sentences
from ..cvelist.schemes import compare, parse
from . import spans
from .document import AFFECTED, Advisory
from .shelf import Listed

FEED = "fortinet-psirt"
CVRF_URL = "https://fortiguard.fortinet.com/psirt/cvrf/{number}"
CSAF_URL = "https://filestore.fortinet.com/fortiguard/psirt/csaf_{title}_{number}.json"
_NUMBER = re.compile(r"fg-ir-[0-9]{2,4}-[0-9]{1,4}", re.IGNORECASE)
_NOTES = ("Affected Products", "Solutions")


def numbers(texts: Iterable[str]) -> list[str]:
    """The numbers of notices, "FG-IR-18-384", in addresses or lines of text."""
    return sorted({match.upper() for text in texts for match in _NUMBER.findall(text)})


def wanted(names: Iterable[str]) -> list[Listed]:
    return [Listed(CVRF_URL.format(number=number)) for number in reversed(numbers(names))]


@dataclass
class Notice:
    number: str = ""
    title: str = ""
    affected: str = ""
    solution: str = ""
    changed: str = ""  # day of the last change
    flaws: list[tuple[str, frozenset[str]]] = field(default_factory=list)  # (CVE, "FortiOS-7.4.2", ...)

    @property
    def csaf(self) -> Listed | None:
        """Where the CSAF document should be. 49 of the 50 in the RSS feed of 2026-12-26 stand at the address made like this."""
        title = re.sub(r"[^a-z0-9]+", "-", self.title.lower()).strip("-")
        return Listed(CSAF_URL.format(title=title, number=self.number.lower()), self.changed) if title and self.number else None


class _Reader:
    def __init__(self) -> None:
        self.notice, self.path, self.note = Notice(), [], ""
        self.cve, self.ids, self.known = "", set(), False
        self.text: list[str] = []
        parser = xml.parsers.expat.ParserCreate()
        parser.buffer_text = True
        parser.StartElementHandler, parser.EndElementHandler = self.start, self.end
        parser.CharacterDataHandler, parser.StartDoctypeDeclHandler = self.data, self.doctype
        self.parser = parser

    def doctype(self, *_: object) -> None:
        raise ValueError("the file declares a document type")

    def data(self, text: str) -> None:
        if len(self.text) < 200:
            self.text.append(text)

    def start(self, name: str, attrs: dict[str, str]) -> None:
        name = name.rpartition(":")[2]
        if not self.path and name != "cvrfdoc":
            raise ValueError("no CVRF document")
        if len(self.path) > 50:
            raise ValueError("nested too deeply")
        self.path.append(name)
        self.text = []
        if name == "Note":
            self.note = attrs.get("Title", "")
        elif name == "Vulnerability":
            self.cve, self.ids = "", set()
        elif name == "Status":
            self.known = attrs.get("Type") == "Known Affected"

    def end(self, name: str) -> None:
        name = name.rpartition(":")[2]
        text, self.text = " ".join("".join(self.text).split()), []
        self.path.pop()
        if name == "ID" and self.path[-1:] == ["Identification"]:
            self.notice.number = text
        elif name == "DocumentTitle":
            self.notice.title = text
        elif name == "CurrentReleaseDate":
            self.notice.changed = text
        elif name == "Note" and self.note == _NOTES[0]:
            self.notice.affected = text
        elif name == "Note" and self.note == _NOTES[1]:
            self.notice.solution = text
        elif name == "CVE":
            self.cve = text
        elif name == "ProductID" and self.known:
            self.ids.add(text)
        elif name == "Vulnerability" and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", self.cve):
            self.notice.flaws.append((self.cve, frozenset(self.ids)))


def read_cvrf(raw: bytes) -> Notice:
    reader = _Reader()
    try:
        reader.parser.Parse(raw, True)
    except xml.parsers.expat.ExpatError as exc:
        raise ValueError(f"not well-formed XML: {exc}") from None
    if not _NUMBER.fullmatch(reader.notice.number):
        raise ValueError("the document has no number of a notice")
    return reader.notice


def csaf_wanted(documents: Iterable[tuple[str, bytes]]) -> list[Listed]:
    """The CSAF documents of the notices on the shelf that list versions of a system that we have, the newest first."""
    out = {}
    spoken = {name for system in _systems() for name in system.spoken}
    for url, raw in documents:
        if url.endswith(".json"):
            continue
        try:
            notice = read_cvrf(raw)
        except ValueError:
            continue
        if notice.csaf and any(one.rpartition("-")[0].lower() in spoken for _, ids in notice.flaws for one in ids):
            out[notice.number] = notice.csaf
    return [out[number] for number in sorted(out, key=lambda n: [int(part) for part in n.split("-")[2:]], reverse=True)]


def _about(text: str, cve: str) -> str:
    """The part of a note for one flaw. "CVE-2019-6693: FortiOS 6.2.0 ... CVE-2020-9289: FortiManager" is cut in front of each number."""
    parts = re.split(r"(CVE-[0-9]{4}-[0-9]{4,})\s*:", text)
    if len(parts) == 1:
        return text
    return " ".join(b for a, b in zip(parts[1::2], parts[2::2]) if a == cve)


def _systems() -> list[devices.System]:
    return [system for system in devices.SYSTEMS if "fortinet" in system.cnas]


def from_notice(notice: Notice, reader: devices.Reader) -> Iterator[tuple[devices.System, str, devices.Said]]:
    """What the CVRF document says about the systems that we have."""
    several = len({cve for cve, _ in notice.flaws}) > 1
    for cve, ids in notice.flaws:
        for system in _systems():
            said = devices.Said(open=True)
            for one in ids:
                name, _, version = one.rpartition("-")
                if name.lower() not in system.spoken:
                    continue
                if parse(system.scheme, version) is not None:
                    said.listed.add(version)
                    said.unsure.add(reader.behind(system, version))
                else:
                    said.doubts.add(devices.NOT_READ)
            text = _about(notice.affected, cve)
            if not ids and text and not (several and text == notice.affected):
                reader.spoken(system, said, _parts(text, system))
                solution = _about(notice.solution, cve)
                if not _MORE.search(solution):
                    good = sentences.good(solution, system.spoken, devices.PRODUCTS["fortinet"])
                    said.repaired |= devices.good_after(system.scheme, {v for v in good if parse(system.scheme, v)})
            if said.listed or said.ranges:
                yield system, cve.removeprefix("CVE-"), said


# "Upgrade to 7.0.6 and above. AND Set the admin-host": the version alone repairs nothing.
_MORE = re.compile(r"(?<![A-Z])AND(?=\s|[A-Z][a-z])|\bnot suffice\b|must (?:also )?be (?:enabled|disabled|set|changed)")


def _parts(text: str, system: devices.System) -> list[str]:
    """The sentences about a system in a note. One without any name of a product says nothing here."""
    products = devices.PRODUCTS["fortinet"]
    return sentences.segments(text, system.spoken, products) if products.search(text) else []


def from_csaf(advisory: Advisory, reader: devices.Reader) -> Iterator[tuple[devices.System, str, devices.Said]]:
    """What the CSAF document says: ranges, and "known_not_affected" for the first good version of each branch."""
    for flaw in advisory.flaws:
        for system in _systems():
            said = devices.Said(open=True)
            for product in flaw.products(*AFFECTED):
                if product.name.lower() not in system.spoken or not product.version:
                    continue
                version = re.sub(rf"^{re.escape(product.name)}[/ ]*", "", product.version, flags=re.IGNORECASE)
                if whole := re.fullmatch(r"([0-9]+\.[0-9]+)(?:[ .](?:all versions?|x|\*))", version, re.IGNORECASE):
                    said.ranges.add((f"{whole.group(1)}.0", ""))
                    continue
                for span in spans.read(version, is_range=product.is_range) or [spans.Span("", "")]:
                    if span.one and parse(system.scheme, span.low):
                        said.listed.add(span.low)
                        said.unsure.add(reader.behind(system, span.low))
                    elif span.with_high and compare(system.scheme, span.low, span.high) in (-1, 0):
                        said.ranges.add((span.low, reader.behind(system, span.high)))
                        said.unsure.add(reader.behind(system, span.high))
                    elif compare(system.scheme, span.low, span.high) == -1:
                        said.ranges.add((span.low, span.high))
                    else:
                        said.doubts.add(devices.NOT_READ)
            good = {re.sub(rf"^{re.escape(p.name)}[/ -]*", "", p.version, flags=re.IGNORECASE) for p in flaw.products("known_not_affected") if p.name.lower() in system.spoken and not p.is_range}
            said.repaired |= devices.good_after(system.scheme, {v for v in good if parse(system.scheme, v)})
            if flaw.cve and (said.ranges or said.listed):
                yield system, flaw.cve.removeprefix("CVE-"), said
