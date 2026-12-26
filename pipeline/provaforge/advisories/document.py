"""The one reader for security notices in the CSAF format, version 2.0 and 2.1.

A document names its products in a tree and says about each flaw which of them
are affected, repaired or not affected. This reader turns that into plain
objects and decides nothing: which text is a version, and what a range means,
is the business of spans.py and of the readers per maker.

Only what the document says is kept. A product that a flaw names and the tree
does not have is an error, because the statement about it would be lost.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator

# The words of the format for a product and a flaw, and what they mean here.
AFFECTED = ("known_affected", "first_affected", "last_affected")
FIXED = ("fixed", "first_fixed")
STATUSES = (*AFFECTED, *FIXED, "known_not_affected", "under_investigation", "recommended")
MAX_DEPTH = 30
_VERSION = ("product_version", "product_version_range", "service_pack", "patch_level")
_PRODUCT = ("product_family", "product_name")


@dataclass(frozen=True)
class Product:
    """One leaf of the tree, or two that belong together: a program on a device."""

    id: str
    vendor: str
    name: str  # family and name, without the version
    version: str = ""  # as it is written. "" when the tree names none
    is_range: bool = False
    models: tuple[str, ...] = ()  # order numbers, the most exact name of a device
    platform: str = ""  # the device that a program runs on
    title: str = ""  # the full name in the document


@dataclass(frozen=True)
class Fix:
    """What the document says can be done."""

    kind: str  # vendor_fix, mitigation, workaround, none_available, no_fix_planned
    text: str
    url: str = ""
    products: frozenset[str] = frozenset()  # ids. Empty: it is about every product


@dataclass
class Flaw:
    cve: str  # "CVE-2026-0257", or "" for one without a number
    status: dict[str, list[Product]] = field(default_factory=dict)
    fixes: list[Fix] = field(default_factory=list)

    def products(self, *statuses: str) -> Iterator[Product]:
        for status in statuses:
            yield from self.status.get(status, ())


@dataclass
class Advisory:
    id: str
    title: str
    publisher: str
    released: str
    url: str
    flaws: list[Flaw] = field(default_factory=list)
    notes: list[tuple[str, str]] = field(default_factory=list)  # (title, text) of the whole document


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _tree(branches: Any, vendor: str, names: tuple[str, ...], version: tuple[str, bool], out: dict[str, Product], depth: int = 0) -> None:
    if not isinstance(branches, list) or depth > MAX_DEPTH:
        raise ValueError("the tree of products has another form")
    for branch in branches:
        kind, name = branch["category"], _text(branch["name"]).strip()
        here_vendor, here_names, here_version = vendor, names, version
        if kind == "vendor":
            here_vendor = name
        elif kind in _VERSION:
            here_version = (name, kind == "product_version_range")
        elif kind in _PRODUCT and name not in names:
            here_names = (*names, name)
        # Other levels (architecture, language, host_name, legacy, specification) say nothing that is used.
        if "product" in branch:
            product = branch["product"]
            _put(out, Product(_text(product["product_id"]), here_vendor, _joined(here_names) or _text(product.get("name")), *here_version, _models(product), "", _text(product.get("name"))))
        if branch.get("branches"):
            _tree(branch["branches"], here_vendor, here_names, here_version, out, depth + 1)


def _joined(names: tuple[str, ...]) -> str:
    """Family and name as one text. "SIMATIC" and "SIMATIC S7-1500" are one name."""
    out: list[str] = []
    for name in names:
        out = [part for part in out if not name.lower().startswith(part.lower())]
        out.append(name)
    return " ".join(out)


def _models(product: dict[str, Any]) -> tuple[str, ...]:
    helper = product.get("product_identification_helper") or {}
    return tuple(sorted({_text(m).strip() for key in ("model_numbers", "skus") for m in helper.get(key) or [] if _text(m).strip()}))


def _put(out: dict[str, Product], product: Product) -> None:
    if not product.id:
        raise ValueError("a product without an id")
    if product.id in out and out[product.id] != product:
        # Two products under one number. Palo Alto does this for "below X" and "from X on" of one service.
        # What a flaw says about the number could mean either, so neither is believed.
        product = Product(product.id, "", "")
    out[product.id] = product


def products(tree: Any) -> dict[str, Product]:
    """Id -> product of a whole tree, the relationships included."""
    out: dict[str, Product] = {}
    if not isinstance(tree, dict):
        return out
    _tree(tree.get("branches") or [], "", (), ("", False), out)
    for full in tree.get("full_product_names") or []:
        _put(out, Product(_text(full["product_id"]), "", _text(full["name"]), models=_models(full), title=_text(full["name"])))
    waiting = list(tree.get("relationships") or [])
    for _round in range(4):  # a relationship can name another one that stands behind it
        rest = []
        for one in waiting:
            part, whole = out.get(one["product_reference"]), out.get(one["relates_to_product_reference"])
            if part is None or whole is None:
                rest.append(one)
                continue
            full = one["full_product_name"]
            _put(out, Product(_text(full["product_id"]), part.vendor, part.name, part.version, part.is_range, whole.models or part.models, " ".join(filter(None, (whole.name, whole.platform))), _text(full.get("name"))))
        waiting = rest
        if not waiting:
            break
    return out


def read(document: Any) -> Advisory:
    """The advisory in a CSAF document. Raises ValueError when it has another form."""
    try:
        head = document["document"]
        if not str(head.get("csaf_version", "")).startswith("2."):
            raise ValueError(f"CSAF version {head.get('csaf_version')!r}")
        tracking = head["tracking"]
        links = [_text(r.get("url")) for r in head.get("references") or [] if r.get("category") == "self"]
        out = Advisory(
            id=_text(tracking["id"]), title=_text(head.get("title")), publisher=_text(head["publisher"]["name"]), released=_text(tracking["current_release_date"]),
            url=next((u for u in links if not u.endswith(".json")), links[0] if links else ""),
            notes=[(_text(note.get("title")), _text(note.get("text"))) for note in head.get("notes") or []],
        )
        tree = document.get("product_tree") or {}
        known = products(tree)
        groups = {group["group_id"]: frozenset(group["product_ids"]) for group in tree.get("product_groups") or []}
        for vulnerability in document.get("vulnerabilities") or []:
            flaw = Flaw(_text(vulnerability.get("cve")))
            for status, ids in (vulnerability.get("product_status") or {}).items():
                if status not in STATUSES:
                    raise ValueError(f"unknown status {status!r}")
                flaw.status[status] = [known[i] for i in ids]
            for fix in vulnerability.get("remediations") or []:
                about = frozenset(fix.get("product_ids") or ()).union(*(groups[g] for g in fix.get("group_ids") or ()))
                flaw.fixes.append(Fix(_text(fix["category"]), _text(fix.get("details")), _text(fix.get("url")), about))
            out.flaws.append(flaw)
        return out
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise ValueError(f"no CSAF document of the known form: {type(exc).__name__} {exc}") from None
