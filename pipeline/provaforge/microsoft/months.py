"""The monthly documents of Microsoft (CVRF), one compact file for each month.

https://api.msrc.microsoft.com/cvrf/v3.0/updates lists the documents and when
each one changed last. One has up to 40 MB, most of it repeated, so it is read
once, reduced to what the rows need, and deleted. It is asked for again only
when the list names another day for it.

What stays of a flaw: its updates (KB number, build, kind, what each replaces,
restart, products), the products without an update, whether it was attacked,
and Microsoft's words about mitigations and workarounds. Azure Linux has a
source of its own and is left out here.
"""

from __future__ import annotations

import gzip
import html
import json
import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterator

from ..bundles import files
from ..bundles.download import Downloads
from ..bundles.model import FeedError, Notes, short_id
from ..util import info, now_at, parse_json, write_bytes_atomic

INDEX_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
DOCUMENT_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"
MAX_INDEX_BYTES, MAX_DOCUMENT_BYTES = 4 * 1024 * 1024, 256 * 1024 * 1024
JSON = "application/json"  # without this header the site sends XML
FORMAT = 1
LEAST = 120  # fewer documents in the list mean that it has another structure
_ID = re.compile(r"[A-Za-z0-9-]{4,20}", re.ASCII)
_LINUX = re.compile(r"(azl[0-9]|cbl[0-9]|cm[0-9]|azure linux|cbl mariner|mariner)\b", re.IGNORECASE)
_KB = re.compile(r"(?:KB)?([0-9]{6,7})", re.ASCII | re.IGNORECASE)
_TAG = re.compile(r"<[^>]{0,2000}>")

# The numbers that the documents use for the kinds of a remedy, a threat and a note.
WORKAROUND, MITIGATION, UPDATE = 0, 1, 2
EXPLOITED, TAG, WRITER, FAQ = 1, 7, 8, 4
AFFECTED = 3


@dataclass
class Update:
    """One remedy of one flaw."""

    kb: str  # "5134635", "" when the remedy has no such number
    build: str  # as it is written, "" when none is named
    kind: str  # Microsoft's own word: "Security Update", "Security Hotpatch Update", "Monthly Rollup"
    replaces: tuple[str, ...]
    restart: str  # "yes", "no", "maybe" or ""
    products: tuple[str, ...]  # names


@dataclass
class Flaw:
    id: str  # without "CVE-"
    month: str  # "2026-12", the month of the document
    title: str = ""
    part: str = ""  # Microsoft's name for the part of the system, for example "Windows Kernel"
    writer: str = ""  # who wrote the record: "Microsoft", "Chrome", "GitHub_M"
    published: str = ""  # the first day in the history of the record
    changed: str = ""
    exploited: bool | None = None
    disclosed: bool | None = None
    expected: str = ""  # "Exploitation More Likely"
    updates: list[Update] = field(default_factory=list)
    without: tuple[str, ...] = ()  # products that are named as affected and have no update
    mitigations: tuple[str, ...] = ()
    workarounds: tuple[str, ...] = ()
    answers: tuple[str, ...] = ()  # the questions and answers of the page


def _value(item: Any) -> str:
    """The text of {"Value": ...}, or of a plain value."""
    if isinstance(item, dict):
        item = item.get("Value")
    return " ".join(item.split()) if isinstance(item, str) else ""


def plain(text: str) -> str:
    """The words of a piece of HTML in one line."""
    return " ".join(html.unescape(_TAG.sub(" ", text)).replace("\u200b", "").replace("\xa0", " ").split())


def _numbers(text: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(m.group(1) for part in re.split(r"[\s,;]+", text) if (m := _KB.fullmatch(part))))


def _products(remedy: dict[str, Any], names: dict[str, str]) -> tuple[str, ...]:
    return tuple(sorted({names[p] for p in remedy.get("ProductID") or [] if p in names}))


def _flaw(entry: dict[str, Any], month: str, names: dict[str, str]) -> Flaw | None:
    """One entry of a document, None when it is about Azure Linux only."""
    short = short_id(entry.get("CVE"))
    if short is None:
        raise ValueError(f"no CVE id: {str(entry.get('CVE'))[:40]}")
    flaw = Flaw(short, month, title=_value(entry.get("Title"))[:300])
    affected = {names[p] for s in entry.get("ProductStatuses") or [] if s.get("Type") == AFFECTED for p in s.get("ProductID") or [] if p in names}
    if not affected and any(s.get("ProductID") for s in entry.get("ProductStatuses") or []):
        return None
    texts: dict[int, list[str]] = {WORKAROUND: [], MITIGATION: []}
    served: set[str] = set()
    for remedy in entry.get("Remediations") or []:
        kind, products = remedy.get("Type"), _products(remedy, names)
        if kind in texts:
            words = plain(_value(remedy.get("Description")))
            if words and words not in texts[kind]:
                texts[kind].append(words)
        if kind != UPDATE or not products:
            continue
        said = _value(remedy.get("Description"))
        numbers = _numbers(said)
        flaw.updates.append(Update(
            numbers[0] if len(numbers) == 1 else "", _value(remedy.get("FixedBuild")), _value(remedy.get("SubType")), _numbers(_value(remedy.get("Supercedence"))),
            _value(remedy.get("RestartRequired")).lower(), products,
        ))
        served.update(products)
    flaw.updates.sort(key=lambda u: (u.products, u.kb, u.build, u.kind))
    flaw.without = tuple(sorted(affected - served))
    flaw.mitigations, flaw.workarounds = tuple(texts[MITIGATION]), tuple(texts[WORKAROUND])
    for threat in entry.get("Threats") or []:
        if threat.get("Type") == EXPLOITED:
            said = {k.strip().lower(): v.strip() for k, _, v in (part.partition(":") for part in _value(threat.get("Description")).split(";"))}
            flaw.exploited = {"yes": True, "no": False}.get(said.get("exploited", "").lower(), flaw.exploited)
            flaw.disclosed = {"yes": True, "no": False}.get(said.get("publicly disclosed", "").lower(), flaw.disclosed)
            flaw.expected = said.get("latest software release", flaw.expected)
    answers = []
    for note in entry.get("Notes") or []:
        if note.get("Type") == TAG:
            flaw.part = flaw.part or _value(note)
        elif note.get("Type") == WRITER:
            flaw.writer = flaw.writer or _value(note)
        elif note.get("Type") == FAQ and (words := plain(_value(note))):
            answers.append(words)
    flaw.answers = tuple(dict.fromkeys(answers))
    days = sorted(str(r.get("Date") or "")[:10] for r in entry.get("RevisionHistory") or [])
    days = [d for d in days if re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", d)]
    if days:
        flaw.published, flaw.changed = days[0], days[-1]
    return flaw


def reduce(document: Any, unusable: Notes) -> tuple[dict[str, Any], list[Flaw]]:
    """(header, flaws) of one document."""
    try:
        tracking = document["DocumentTracking"]
        identifier = tracking["Identification"]["ID"]["Value"]
        month = tracking["InitialReleaseDate"][:7]
        names = {p["ProductID"]: " ".join(p["Value"].split()) for p in document["ProductTree"].get("FullProductName") or []}
        entries = document.get("Vulnerability") or []
        if entries and not names:  # the document of 2017-05-08 holds neither
            raise KeyError("FullProductName")
        changed = tracking["CurrentReleaseDate"]
        if not isinstance(entries, list):
            raise TypeError("Vulnerability is no list")
    except (KeyError, TypeError, AttributeError) as exc:
        raise FeedError(f"a monthly document of Microsoft has another structure: {exc}") from None
    names = {k: v for k, v in names.items() if not _LINUX.match(v)}
    flaws = []
    for entry in entries:
        try:
            flaw = _flaw(entry, month, names)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            if not isinstance(entry, dict) or not str(entry.get("CVE")).upper().startswith("ADV"):  # an advisory without a CVE is no flaw of its own
                unusable.add("an entry that cannot be read", f"{identifier}: {exc}")
            continue
        if flaw:
            flaws.append(flaw)
    return {"format": FORMAT, "id": identifier, "month": month, "changed": changed, "entries": len(entries)}, flaws


def listed(raw: bytes) -> dict[str, str]:
    """Document -> day and time of its last change, without the release notes of Azure Linux."""
    try:
        found = {item["ID"]: item["CurrentReleaseDate"] for item in parse_json(raw)["value"] if "mariner" not in item["DocumentTitle"].lower() and _ID.fullmatch(item["ID"])}
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FeedError(f"the list of Microsoft's monthly documents has another structure: {exc}") from None
    if len(found) < LEAST:
        raise FeedError(f"Microsoft lists only {len(found)} monthly documents, at least {LEAST} are expected")
    return found


class Store:
    """A directory with one compact file for each month."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)

    def path(self, identifier: str) -> Path:
        return self.directory / f"{identifier}.jsonl.gz"

    def header(self, identifier: str) -> dict[str, Any] | None:
        try:
            with gzip.open(self.path(identifier), "rb") as handle:
                head = json.loads(handle.readline(1 << 16))
            return head if head["format"] == FORMAT else None
        except (OSError, EOFError, ValueError, KeyError):
            return None

    def write(self, head: dict[str, Any], flaws: list[Flaw]) -> None:
        lines = [files.dump(head)]
        for flaw in sorted(flaws, key=lambda f: f.id):
            updates = [[u.kb, u.build, u.kind, list(u.replaces), u.restart, list(u.products)] for u in flaw.updates]
            lines.append(files.dump({**{k: v for k, v in vars(flaw).items() if v not in ("", None, ()) and k not in ("updates", "month")}, "updates": updates}))
        self.directory.mkdir(parents=True, exist_ok=True)
        write_bytes_atomic(self.path(head["id"]), files.pack(b"\n".join(lines) + b"\n"))

    def read(self, identifier: str) -> tuple[dict[str, Any], list[Flaw]]:
        try:
            with gzip.open(self.path(identifier), "rb") as handle:
                head, *lines = map(json.loads, handle.read().splitlines())
        except (OSError, EOFError, ValueError) as exc:
            raise FeedError(f"{self.path(identifier)} cannot be read: {exc}") from None
        flaws = []
        for line in lines:
            updates = [Update(kb, build, kind, tuple(replaces), restart, tuple(products)) for kb, build, kind, replaces, restart, products in line.pop("updates")]
            flaws.append(Flaw(**{k: tuple(v) if isinstance(v, list) else v for k, v in line.items()}, month=head["month"], updates=updates))
        return head, flaws

    def all(self) -> Iterator[Flaw]:
        """Every flaw of every month, the oldest document first."""
        heads = [h for p in self.directory.glob("*.jsonl.gz") if (h := self.header(p.name.removesuffix(".jsonl.gz")))]
        for head in sorted(heads, key=lambda h: (h["month"], h["id"])):
            yield from self.read(head["id"])[1]

    def newest(self) -> str:
        """When the newest change was made that this directory holds."""
        return max((h["changed"] for p in self.directory.glob("*.jsonl.gz") if (h := self.header(p.name.removesuffix(".jsonl.gz")))), default="")

    def bring_up_to_date(self, downloads: Downloads, *, unusable: Notes, limit: int | None = None) -> list[str]:
        """Fetch what changed since the last time. Returns the documents that were read.

        limit ends the run after so many documents, for work in parts.
        """

        index = downloads.get(INDEX_URL, MAX_INDEX_BYTES, every=timedelta(hours=20), accept=JSON)
        wanted = listed(downloads.path(index).read_bytes())
        stale = [i for i, changed in sorted(wanted.items()) if (self.header(i) or {}).get("listed") != changed]
        done = []
        for number, identifier in enumerate(stale[:limit], 1):
            now_at(f"document {number} of {len(stale[:limit])}")
            stored = downloads.get(DOCUMENT_URL + identifier, MAX_DOCUMENT_BYTES, accept=JSON)
            raw = downloads.path(stored).read_bytes()
            downloads.forget(stored)  # one document at a time lies on the disk
            head, flaws = reduce(parse_json(raw), unusable)
            if head["id"].lower() != identifier.lower():
                raise FeedError(f"asked for {identifier}, and Microsoft sent {head['id']}")
            self.write({**head, "id": identifier, "listed": wanted[identifier]}, flaws)
            info(f"{identifier}: {head['entries']} entries, {len(flaws)} of them kept")
            done.append(identifier)
        return done
