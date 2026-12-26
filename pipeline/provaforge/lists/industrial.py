"""industrial: flaws of controllers, building technology, plant software and medical devices, by maker and product.

A scan never touches these machines (docs/PLATFORMS.md 3.7). So the versions come
from a list of the operator, and this list answers it: which flaws has this
product in this version, what repairs them, and where is the notice.

Every source writes CSAF, and one reader reads them (advisories/document.py). The
documents of the maker itself count more than the copy of CISA: when both speak
about a flaw of a product, only the maker stands in the list, and the report says
how often the two disagree.

What a range says is kept as it is written. A text that is not understood, such as
"the first 5 digits of the serial number", is kept as a condition and never
turned into a version.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from ..advisories import document, spans
from ..advisories.publishers import INDUSTRIAL
from ..bundles.model import FeedError, Notes, short_id
from ..util import parse_json
from .model import Made, day, text, web

COPY = "cisaot"  # the authority that repeats the notices of the makers
MAX_FLAWS_PER_PRODUCT = 3000
_KINDS = {"vendor_fix": "update", "no_fix_planned": "none planned", "none_available": "none yet"}

# --- the order of versions -----------------------------------------------------------------

_WORDS = {"SP": 0, "FP": 1, "UPDATE": 2, "UPD": 2, "CU": 2, "RU": 3, "PATCH": 4, "P": 4, "HF": 5, "HOTFIX": 5, "BUILD": 6}
_ORDER = re.compile(rf"(?:FW|SW|SV|VC|UPS|AOS|MX|VX|LX|T)?[-_ ]*[VRvr]?([0-9]+(?:[._][0-9]+)*)((?:[ ._-]*(?:{'|'.join(sorted(_WORDS, key=len, reverse=True))})[ ._-]*[0-9]+)*)", re.IGNORECASE)


def order(version: str) -> tuple[int, ...] | None:
    """ "V7.1 SP2 Upd 4" as numbers that can be compared, None for any other form. Six numbers, then the words in their rank."""
    match = _ORDER.fullmatch(version.strip())
    if match is None:
        return None
    numbers = [int(part) for part in re.split(r"[._]", match.group(1))]
    if len(numbers) > 6:
        return None
    words = [0] * 7
    for word, count in re.findall(r"([A-Za-z]+)[ ._-]*([0-9]+)", match.group(2)):
        words[_WORDS[word.upper()]] = int(count)
    return (*numbers, *([0] * (6 - len(numbers))), *words)


def _finer(version: str, than: str) -> bool:
    """Whether a version is a more exact form of another one: "3.1.5" and "3.1 SP2" of "3.1"."""
    a, b = order(version), order(than)
    if a is None or b is None or a == b:
        return False
    written = len(re.findall(r"[0-9]+", _ORDER.fullmatch(than.strip()).group(1)))  # type: ignore[union-attr]
    return a[:written] == b[:written] and not any(b[written:6]) and all(y in (0, x) for x, y in zip(a[6:], b[6:]))


def inside(span: dict[str, Any], version: str) -> bool | None:
    """Whether a version is in a span of the list. None when that cannot be said.

    "Up to 3.1" does not say whether 3.1.5 is meant, and an operator who names "3.1" does not say
    whether the machine is at 3.1.2. A "no" there would be a guess, so the answer is None.
    """
    if span.get("all"):
        return True
    here = order(version)
    if "only" in span:
        there = order(span["only"])
        if version.strip() == span["only"] or (here is not None and here == there):
            return True
        return None if here is None or there is None or _finer(version, span["only"]) or _finer(span["only"], version) else False
    low, high = (next((order(span[k]) for k in keys if k in span), None) for keys in (("from", "after"), ("below", "to")))
    if here is None or (low and high and (low > high or (low == high and not {"from", "to"} <= span.keys()))):
        return None  # "from 4.04 below 4.3.17" (CVE-2024-8419) is a mistake in the notice. It holds no version, and that would look like "good"
    for key, good in (("from", lambda a, b: a >= b), ("after", lambda a, b: a > b), ("below", lambda a, b: a < b), ("to", lambda a, b: a <= b)):
        if key in span:
            bound = order(span[key])
            if bound is None:
                return None
            if not good(here, bound):
                return None if (key == "to" and _finer(version, span[key])) or (key in ("from", "after") and _finer(span[key], version)) else False
    return True


# --- reading ---------------------------------------------------------------------------------


@dataclass
class _Statement:
    """What one source says about one flaw of one product."""

    spans: set[tuple[tuple[str, Any], ...]] = field(default_factory=set)
    conditions: set[str] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    notice: str = ""
    url: str = ""
    released: str = ""
    by: str = ""


def _span(one: spans.Span) -> tuple[tuple[str, Any], ...]:
    if one.everything:
        return (("all", True),)
    if one.one:
        return (("only", one.low),)
    out: list[tuple[str, Any]] = []
    if one.low:
        out.append(("from" if one.with_low else "after", one.low))
    if one.high:
        out.append(("to" if one.with_high else "below", one.high))
    return tuple(out)


def _plain(value: str) -> str:
    return " ".join(re.sub(r"[®™©]|\((?:r|tm|c)\)", "", value, flags=re.IGNORECASE).lower().replace("\u2013", "-").split())


def key_of(vendor: str, product: str) -> str:
    """The same product from two sources gets the same id: "siemens / simatic s7-1500"."""
    return f"{_plain(vendor)} / {_plain(product)}"


def _documents(files: Iterable[tuple[str, bytes]], made: Made) -> Iterator[document.Advisory]:
    for url, raw in files:
        made.entries += 1
        try:
            advisory = document.read(parse_json(raw))
        except ValueError as exc:
            made.unusable.add(f"no document that can be read: {str(exc)[:60]}", url)
            continue
        advisory.url = advisory.url or url
        yield advisory


def _statements(identifier: str, advisory: document.Advisory, made: Made, products: dict[str, dict[str, Any]], out: dict[tuple[str, str], list[_Statement]]) -> None:
    for flaw in advisory.flaws:
        cve = short_id(flaw.cve)
        if cve is None:
            made.notes.add("flaw without a CVE number", advisory.id)
            continue
        found: dict[str, _Statement] = {}
        for product in flaw.products(*document.AFFECTED):
            vendor, name = text(product.vendor, 120), text(product.name, 240)
            if product.platform:
                name = text(f"{product.name} on {product.platform}", 240)
            if not vendor or not name:
                made.notes.add("product without a maker or a name", f"{advisory.id}: {product.title[:80]}")
                continue
            key = key_of(vendor, name)
            line = products.setdefault(key, {"vendor": vendor, "product": name, "models": set()})
            line["models"].update(m for m in (text(m, 80) for m in product.models) if m and "*" not in m)
            one = found.setdefault(key, _Statement(notice=text(advisory.id, 80), url=web(advisory.url) or "", released=advisory.released, by=identifier))
            read = spans.read(product.version, is_range=product.is_range) if product.version else None
            if read is None:
                one.conditions.add(text(product.version, 200) or "the notice names no version")
            else:
                one.spans.update(map(_span, read))
            one.kinds.update(kind for fix in flaw.fixes if (kind := _KINDS.get(fix.kind)) and (not fix.products or product.id in fix.products))
        for key, one in found.items():
            out[(key, cve)].append(one)


def _newest(said: list[_Statement]) -> list[_Statement]:
    """A maker can repeat a flaw in a second notice about the same product. Both ranges count, and the newest notice is named."""
    return sorted(said, key=lambda s: (s.released, s.notice), reverse=True)


def read(sources: dict[str, Iterable[tuple[str, bytes]]]) -> Made:
    """One line per product. sources: id of the register -> (address, document) of every document on the shelf."""
    if set(sources) != set(INDUSTRIAL):
        raise FeedError(f"the list needs the sources {', '.join(INDUSTRIAL)}")
    made = Made()
    products: dict[str, dict[str, Any]] = {}
    said: dict[tuple[str, str], list[_Statement]] = defaultdict(list)
    for identifier in INDUSTRIAL:
        before = made.entries
        for advisory in _documents(sources[identifier], made):
            _statements(identifier, advisory, made, products, said)
        if made.entries == before:
            raise FeedError(f"there is no document of {identifier}")
    lines: dict[str, dict[tuple[Any, ...], dict[str, Any]]] = defaultdict(dict)
    agree = Notes()
    for (key, cve), statements in sorted(said.items()):
        own = [s for s in statements if s.by != COPY]
        if own and len(own) < len(statements):
            copy = {span for s in statements if s.by == COPY for span in s.spans}
            mine = {span for s in own for span in s.spans}
            agree.add("CISA and the maker name the same versions" if copy == mine else "CISA and the maker name other versions, the maker stands", f"CVE-{cve}: {products[key]['product'][:60]}")
        chosen = _newest(own or statements)
        spans_ = frozenset(span for s in chosen for span in s.spans)
        conditions = tuple(sorted({c for s in chosen for c in s.conditions}))
        kinds = tuple(sorted({k for s in chosen for k in s.kinds}))
        first = chosen[0]
        group = (spans_, conditions, kinds, first.notice, first.by)
        entry = lines[key].get(group)
        if entry is None:
            entry = {"cve": [], "affected": [dict(span) for span in sorted(spans_, key=str)], "conditions": list(conditions), "repair": list(kinds), "notice": first.notice, "url": first.url, "changed": day(first.released) or "", "by": first.by}
            lines[key][group] = {k: v for k, v in entry.items() if v != [] and v != "" or k == "cve"}
        lines[key][group]["cve"].append(cve)
    for reason, count in agree.counts.items():
        for example in agree.examples[reason]:
            made.notes.add(reason, example)
        made.notes.counts[reason] = count
    for key, groups in sorted(lines.items()):
        product = products[key]
        flaws = sorted(groups.values(), key=lambda f: (f["cve"][0], f.get("notice", ""), str(f.get("affected"))))
        if len(flaws) > MAX_FLAWS_PER_PRODUCT:
            raise FeedError(f"{key} has {len(flaws)} entries")
        line = {"id": key, "vendor": product["vendor"], "product": product["product"], "flaws": flaws}
        if product["models"]:
            line["models"] = sorted(product["models"])
        made.add(line)
    return made


# --- asking ----------------------------------------------------------------------------------


def about(lines: dict[str, dict[str, Any]], words: str, version: str) -> list[dict[str, Any]]:
    """The products whose name or order number holds every word, and what is known about them in this version.

    "affected": the version is in a range. "unknown": the notice has a condition, or the versions cannot be compared.
    A flaw that is in neither is not said to be absent: the list only knows what was published.
    """
    wanted = _plain(words).split()
    out = []
    for key, line in lines.items():
        models = " ".join(line.get("models", [])).lower()
        if not wanted or not all(word in key or word in models for word in wanted):
            continue
        affected, unknown = [], []
        for flaw in line["flaws"]:
            answers = [inside(span, version) for span in flaw.get("affected", [])]
            if True in answers:
                affected.append(flaw)
            elif None in answers or flaw.get("conditions"):
                unknown.append(flaw)
        out.append({"vendor": line["vendor"], "product": line["product"], "models": line.get("models", []), "affected": affected, "unknown": unknown, "flaws": sum(len(f["cve"]) for f in line["flaws"])})
    return out
