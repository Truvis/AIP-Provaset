"""The format before CSAF: CVRF 1.1 and 1.2, in XML. It says the same with other words.

This file turns a document into the form of a CSAF document, and document.py reads
that. Fortinet still writes CVRF for every notice, and Cisco has it for the ones of
2016 and 2017 that its CSAF directory lacks.
"""

from __future__ import annotations

import xml.parsers.expat
from typing import Any

from . import document

_KINDS = {"vendor": "vendor", "product name": "product_name", "product family": "product_family", "product version": "product_version", "service pack": "service_pack", "patch level": "patch_level"}
_MAX_DEPTH = 60
_MAX_TEXT = 400_000


class _Reader:
    def __init__(self) -> None:
        self.path: list[str] = []
        self.text: list[str] = []
        self.size = 0
        self.head: dict[str, Any] = {"csaf_version": "2.0", "title": "", "publisher": {"name": ""}, "tracking": {"id": "", "current_release_date": ""}, "notes": [], "references": []}
        self.tree: list[dict[str, Any]] = []
        self.open = [self.tree]  # the lists of branches from the outside in
        self.full: list[dict[str, Any]] = []
        self.flaws: list[dict[str, Any]] = []
        self.relation: dict[str, Any] | None = None
        self.relations: list[dict[str, Any]] = []
        self.attrs: dict[str, str] = {}
        self.status = ""
        parser = xml.parsers.expat.ParserCreate()
        parser.buffer_text = True
        parser.StartElementHandler, parser.EndElementHandler = self.start, self.end
        parser.CharacterDataHandler, parser.StartDoctypeDeclHandler = self.data, self.doctype
        self.parser = parser

    def doctype(self, *_: object) -> None:
        raise ValueError("the file declares a document type")

    def data(self, text: str) -> None:
        self.size += len(text)
        if self.size <= _MAX_TEXT:
            self.text.append(text)

    def start(self, name: str, attrs: dict[str, str]) -> None:
        name = name.rpartition(":")[2]
        if not self.path and name != "cvrfdoc":
            raise ValueError("no CVRF document")
        if len(self.path) >= _MAX_DEPTH:
            raise ValueError("nested too deeply")
        self.path.append(name)
        self.text, self.size = [], 0
        if name == "Branch":
            branch: dict[str, Any] = {"category": _KINDS.get(attrs.get("Type", "").lower(), "other"), "name": attrs.get("Name", ""), "branches": []}
            self.open[-1].append(branch)
            self.open.append(branch["branches"])
        elif name in ("FullProductName", "Note", "Revision"):
            self.attrs = attrs
        elif name == "Relationship":
            self.relation = {"category": attrs.get("RelationType", ""), "product_reference": attrs.get("ProductReference"), "relates_to_product_reference": attrs.get("RelatesToProductReference")}
        elif name == "Vulnerability":
            self.flaws.append({"cve": "", "product_status": {}})
        elif name == "Status" and self.flaws:
            self.status = attrs.get("Type", "").lower().replace(" ", "_")

    def end(self, name: str) -> None:
        name = name.rpartition(":")[2]
        words, self.text = "".join(self.text), []
        text = " ".join(words.split())
        self.path.pop()
        if name == "Branch":
            self.open.pop()
        elif name == "FullProductName":
            product = {"product_id": self.attrs.get("ProductID", ""), "name": text}
            if self.relation is not None:
                self.relations.append({**self.relation, "full_product_name": product})
            elif len(self.open) > 1:
                self.open[-2][-1]["product"] = product
            else:
                self.full.append(product)
        elif name == "Relationship":
            self.relation = None
        elif name == "DocumentTitle":
            self.head["title"] = text
        elif name == "ID" and self.path[-1:] == ["Identification"]:
            self.head["tracking"]["id"] = text
        elif name == "CurrentReleaseDate":
            self.head["tracking"]["current_release_date"] = text
        elif name == "Note" and "Vulnerability" not in self.path:
            # Two spaces and more are the only sign of a table in some notes, so the text stays as it is written.
            self.head["notes"].append({"title": self.attrs.get("Title", ""), "text": words.strip()})
        elif name == "CVE" and self.flaws:
            self.flaws[-1]["cve"] = text
        elif name == "ProductID" and self.path[-1:] == ["Status"] and self.status:
            self.flaws[-1]["product_status"].setdefault(self.status, []).append(text)


def read(raw: bytes) -> document.Advisory:
    """The advisory in a CVRF document. Raises ValueError when it has another form."""
    reader = _Reader()
    try:
        reader.parser.Parse(raw, True)
    except xml.parsers.expat.ExpatError as exc:
        raise ValueError(f"not well-formed XML: {exc}") from None
    if not reader.head["tracking"]["id"]:
        raise ValueError("the document has no number of a notice")
    tree = {"branches": reader.tree, "full_product_names": reader.full, "relationships": reader.relations}
    return document.read({"document": reader.head, "product_tree": tree, "vulnerabilities": reader.flaws})
