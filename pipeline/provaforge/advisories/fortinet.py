"""The notices of Fortinet: CVRF documents (XML) at an address with the number of the notice, and CSAF at one with its title.

The CVRF document is there for every notice since 2012. Since about 2022 it lists
every affected version. The older ones have two notes in its place, "Affected
Products" and "Solutions", whose line breaks are lost: "FortiOS 6.0.0 to
6.0.4FortiOS 5.6.0 to 5.6.8". These notes are read as sentences.

The CSAF document has ranges and the first good versions. No list names these
files, but their address is made of the title and the number, and the CVRF
document has both. For about one notice in twenty it does not, and then only
the page for people says which branches are good and which version has the repair:

    FortiOS 7.0   7.0.0 through 7.0.16   Upgrade to 7.0.17 or above
    FortiOS 6.4   Not affected           Not Applicable
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Iterator

from ..cvelist import devices, sentences
from ..cvelist.schemes import compare, parse
from ..htmltext import cells
from . import cvrf, document, spans
from .document import AFFECTED, Advisory
from .shelf import Listed

FEED = "fortinet-psirt"
CVRF_URL = "https://fortiguard.fortinet.com/psirt/cvrf/{number}"
CSAF_URL = "https://filestore.fortinet.com/fortiguard/psirt/csaf_{title}_{number}.json"
PAGE_URL = "https://fortiguard.fortinet.com/psirt/{number}"
_NUMBER = re.compile(r"fg-ir-[0-9]{2,4}-[0-9]{1,4}", re.IGNORECASE)
_NOTES = ("Affected Products", "Solutions")


def numbers(texts: Iterable[str]) -> list[str]:
    """The numbers of notices, "FG-IR-18-384", in addresses or lines of text."""
    return sorted({match.upper() for text in texts for match in _NUMBER.findall(text)})


def wanted(names: Iterable[str]) -> list[Listed]:
    return [Listed(CVRF_URL.format(number=number)) for number in reversed(numbers(names))]


def csaf_address(advisory: Advisory) -> Listed | None:
    """Where the CSAF document should be. 49 of the 50 in the RSS feed of 2026-12-26 stand at the address made like this."""
    title = re.sub(r"[^a-z0-9]+", "-", advisory.title.lower()).strip("-")
    return Listed(CSAF_URL.format(title=title, number=advisory.id.lower()), advisory.released) if title and _NUMBER.fullmatch(advisory.id) else None


def csaf_wanted(documents: Iterable[tuple[str, bytes]]) -> list[Listed]:
    """The CSAF documents of the notices on the shelf that list versions of a system that we have, the newest first."""
    out = {}
    spoken = {name for system in _systems() for name in system.spoken}
    for url, raw in documents:
        if url.endswith(".json"):
            continue
        try:
            advisory = cvrf.read(raw)
        except ValueError:
            continue
        address = csaf_address(advisory)
        if address and any(product.name.lower() in spoken for flaw in advisory.flaws for product in flaw.products(*AFFECTED)):
            out[advisory.id] = address
    return [out[number] for number in sorted(out, key=lambda n: [int(part) for part in n.split("-")[2:]], reverse=True)]


def _about(text: str, cve: str) -> str:
    """The part of a note for one flaw. "CVE-2019-6693: FortiOS 6.2.0 ... CVE-2020-9289: FortiManager" is cut in front of each number."""
    parts = re.split(r"(CVE-[0-9]{4}-[0-9]{4,})\s*:", text)
    if len(parts) == 1:
        return text
    return " ".join(b for a, b in zip(parts[1::2], parts[2::2]) if a == cve)


def from_page(raw: bytes) -> dict[str, devices.Said]:
    """System -> what the table of a page says. A page with several tables, one for each flaw, is not read."""
    text = raw.decode("utf-8", "replace")
    if len(re.findall(r"<th>\s*Affected\s*</th>", text)) != 1:
        raise ValueError("the page has no table of versions, or several")
    out: dict[str, devices.Said] = {}
    names = {name: system for system in _systems() for name in system.spoken}
    for row in cells(text):
        match = re.fullmatch(r"(Forti[A-Za-z]+) ([0-9]+\.[0-9]+)", row[0]) if len(row) == 3 else None
        system = names.get(match.group(1).lower()) if match else None
        if match is None or system is None:
            continue
        said = out.setdefault(system.id, devices.Said(open=True))
        first = f"{match.group(2)}.0"
        if re.fullmatch(r"not affected", row[1], re.IGNORECASE):
            said.repaired.add((first, ""))
        elif re.fullmatch(rf"{re.escape(match.group(2))} all versions", row[1], re.IGNORECASE):
            said.ranges.add((first, ""))
        elif span := re.fullmatch(r"([0-9.]+)(?: through ([0-9.]+))?", row[1]):
            low, high = span.group(1), span.group(2) or span.group(1)
            fixed = re.fullmatch(r"Upgrade to (?:upcoming +)?([0-9.]+) or above", row[2])
            end = fixed.group(1) if fixed else ""
            if parse(system.scheme, low) is None or parse(system.scheme, high) is None or compare(system.scheme, low, high) not in (-1, 0) or (end and compare(system.scheme, high, end) != -1):
                raise ValueError(f"a line of the table cannot be read: {' | '.join(row)[:80]}")
            said.ranges.add((low, end or behind(high)))
            if end:
                said.repaired.add((end, ""))
            else:
                said.unsure.add(behind(high))
        else:
            raise ValueError(f"a line of the table cannot be read: {' | '.join(row)[:80]}")
    return out


def about(raw: bytes) -> list[str]:
    """The flaws that a page is about, without "CVE-"."""
    return sorted(set(re.findall(r'data-cveid="CVE-([0-9]{4}-[0-9]{4,})"', raw.decode("utf-8", "replace"))))


def behind(last: str) -> str:
    return re.sub(r"[0-9]+$", lambda m: str(int(m.group(0)) + 1), last)


def _systems() -> list[devices.System]:
    return [system for system in devices.SYSTEMS if "fortinet" in system.cnas]


def from_notice(advisory: Advisory, reader: devices.Reader) -> Iterator[tuple[devices.System, str, devices.Said]]:
    """What the CVRF document says about the systems that we have."""
    affected, solution = (next((" ".join(text.split()) for title, text in advisory.notes if title == name), "") for name in _NOTES)
    several = len({flaw.cve for flaw in advisory.flaws}) > 1
    alike = len({frozenset((p.name, p.version) for p in flaw.products(*AFFECTED)) for flaw in advisory.flaws}) == 1
    for flaw in advisory.flaws:
        if not flaw.cve:
            continue
        listed = list(flaw.products(*AFFECTED))
        for system in _systems():
            said = devices.Said(open=True)
            for product in listed:
                if product.name.lower() not in system.spoken:
                    continue
                if parse(system.scheme, product.version) is not None:
                    said.listed.add(product.version)
                    said.unsure.add(reader.behind(system, product.version))
                else:
                    said.doubts.add(devices.NOT_READ)
            text = _about(affected, flaw.cve)
            if not listed and text and not (several and text == affected):
                reader.spoken(system, said, _parts(text, system))
            repair = _about(solution, flaw.cve)
            # Beside a list of versions the text counts too: of 222 repairs that it names 207 stand right behind the last
            # affected version. Five are called affected in the same notice, and then the version is affected.
            if said.listed or said.ranges:
                if not _MORE.search(repair) and (not several or repair != solution or alike):
                    good = sentences.good(repair, system.spoken, devices.PRODUCTS["fortinet"])
                    good = {v for v in good if parse(system.scheme, v)}
                    said.repaired |= devices.good_after(system.scheme, good)
                    if good and system.id == "fortios" and re.search(r"\b(?:and|or) (?:above|later|higher|newer)\b", repair):
                        top = max((parse(system.scheme, v) or ((),))[0] for v in good)
                        said.repaired |= {(f"{b}.0", "") for b in devices.FORTIOS if tuple(map(int, b.split("."))) > top}
            if said.listed or said.ranges:
                yield system, flaw.cve.removeprefix("CVE-"), said


# "Upgrade to 7.0.6 and above. AND Set the admin-host": the version alone repairs nothing.
_MORE = re.compile(r"(?<![A-Z])AND(?=\s|[A-Z][a-z])|\bnot suffice\b|must (?:also )?be (?:enabled|disabled|set|changed)")


def _parts(text: str, system: devices.System) -> list[str]:
    """The sentences about a system in a note. One without any name of a product says nothing here."""
    products = devices.PRODUCTS["fortinet"]
    return sentences.segments(text, system.spoken, products) if products.search(text) else []


def mend(raw: Any) -> Any:
    """Most CSAF documents of Fortinet name the first good versions by a number that their tree does not have, "FortiOS-7.4.3".

    That is an error in 440 of 445 documents. The number holds the product and the version, so it can be put into the tree.
    A number of another form stays missing, and then the document is refused as everywhere.
    """
    known = set(document.products(raw.get("product_tree")))
    missing = {
        i for flaw in raw.get("vulnerabilities") or [] for ids in (flaw.get("product_status") or {}).values() for i in ids if i not in known
    }  # fmt: skip
    found = [(i, match) for i in sorted(missing) if (match := re.fullmatch(r"(Forti[A-Za-z]+(?:[- ][A-Za-z0-9]+){0,3}?)-(?:upcoming +)?([0-9]+\.[0-9]+\.[0-9]+)", i))]
    if not found:
        return raw
    branches = [{"category": "product_family", "name": m.group(1), "branches": [{"category": "product_version", "name": m.group(2), "product": {"product_id": i, "name": i}}]} for i, m in found]
    tree = raw["product_tree"]
    return {**raw, "product_tree": {**tree, "branches": [*(tree.get("branches") or []), {"category": "vendor", "name": "Fortinet", "branches": branches}]}}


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
            # "FortiWeb/ 7.2 all versions": the page for people says "Not affected" beside this branch.
            whole = (re.search(r"\b([0-9]+\.[0-9]+) all versions$", p.version, re.IGNORECASE) for p in flaw.products("known_not_affected") if p.name.lower() in system.spoken)
            said.repaired |= {(f"{one.group(1)}.0", "") for one in whole if one}
            if flaw.cve and (said.ranges or said.listed):
                yield system, flaw.cve.removeprefix("CVE-"), said
