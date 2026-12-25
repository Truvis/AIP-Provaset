"""updateinfo.xml, the list of advisories in a repository of rpm packages.

The package managers use it to answer "dnf updateinfo". Rocky Linux names there
the source and the module of every package, which its OSV records leave out, and
its OSV records also lack advisories: 30 flaws that dnf offered to repair on the
image of 9.2 of 2023 were in none of them (December 2026).

Each advisory of Rocky Linux names its licence: "Advisory content derived from
Red Hat RHSA-... used under CC BY 4.0".
"""

from __future__ import annotations

import re
import xml.parsers.expat
from typing import Any, BinaryIO, Iterator

SOURCE_NAME = "rocky-updateinfo"
LICENCE = "CC-BY-4.0, attribution: Rocky Enterprise Software Foundation, derived from the advisories of Red Hat, Inc."

_CHUNK = 1 << 20
_REFERENCES = 5_000


class UpdateinfoError(ValueError):
    """The file does not have the known form."""


class _Reader:
    def __init__(self) -> None:
        self.done: list[dict[str, Any]] = []
        self.current: dict[str, Any] | None = None
        self.module = ""
        self.text: list[str] | None = None
        self.root = False
        parser = xml.parsers.expat.ParserCreate()
        parser.buffer_text = True
        parser.StartElementHandler = self.start
        parser.EndElementHandler = self.end
        parser.CharacterDataHandler = self.data
        parser.StartDoctypeDeclHandler = self.doctype
        self.parser = parser

    def doctype(self, *_: Any) -> None:
        raise UpdateinfoError("the file declares a document type")

    def data(self, text: str) -> None:
        if self.text is not None and len(self.text) < 100:
            self.text.append(text[:1000])

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if not self.root:
            if name != "updates":
                raise UpdateinfoError("the file is no list of advisories")
            self.root = True
        elif name == "update":
            self.current = {"id": "", "title": "", "cves": [], "packages": []}
        elif self.current is None:
            return
        elif name in ("id", "title"):
            self.text = []
        elif name == "reference" and attrs.get("type") == "cve" and len(self.current["cves"]) < _REFERENCES:
            self.current["cves"].append(attrs.get("id", ""))
        elif name == "module":
            self.module = f"{attrs.get('name', '')}:{attrs.get('stream', '')}"
        elif name == "package":
            self.current["packages"].append({**attrs, "epoch": attrs.get("epoch") or "0", "module": self.module})

    def end(self, name: str) -> None:
        if self.current is None:
            return
        if name in ("id", "title") and self.text is not None:
            self.current[name], self.text = "".join(self.text).strip(), None
        elif name == "collection":
            self.module = ""
        elif name == "update":
            self.done.append(self.current)
            self.current = None


def read(handle: BinaryIO) -> Iterator[dict[str, Any]]:
    """Every advisory as {"id", "title", "cves", "packages"}. A package has name, epoch, version, release, src and module."""
    reader = _Reader()
    try:
        while data := handle.read(_CHUNK):
            reader.parser.Parse(data, False)
            yield from reader.done
            reader.done.clear()
        reader.parser.Parse(b"", True)
    except xml.parsers.expat.ExpatError as exc:
        raise UpdateinfoError(f"not well-formed XML: {exc}") from None
    yield from reader.done


_LOCATION = re.compile(r'<data type="updateinfo">.*?<checksum type="sha256">([0-9a-f]{64})</checksum>.*?<location href="(repodata/[A-Za-z0-9._-]{1,200})"', re.DOTALL)


def location(repomd: str) -> tuple[str, str]:
    """(path of the advisories below the repository, their sha256) in the text of a repomd.xml."""
    match = _LOCATION.search(repomd)
    if match is None:
        raise UpdateinfoError("repomd.xml names no advisories")
    return match.group(2), match.group(1)
