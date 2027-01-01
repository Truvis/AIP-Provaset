"""The register of sources (sources/register.yaml): where data is from, who publishes it, under which licence.

Every list, feed and page that Provaset uses or knows has an entry there. The
entry is information: a file names its source from it, and a release prints the
sources that it passes on with their terms. Questions of permission belong to
the owner of the product and stop nothing here.

Two states do stop a fetch and a release: "not public" (a login, a payment, a
block) and "written by another scanner maker". A feed that no entry names is not
fetched either, because nothing could then say where its data is from.

This module only reads the register. "provaforge sources" checks the sources
against the network (sourcecheck.py) and writes docs/SOURCES.md.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from . import schemas
from .config import ENV_REGISTER, host_is_denied
from .util import PipelineError

USED, CONNECTED, OPEN = "used", "connected", "open"
NOT_PUBLIC, OTHER_SCANNER = "not public", "written by another scanner maker"
IN_USE, CLOSED = (USED, CONNECTED), (NOT_PUBLIC, OTHER_SCANNER)
FILE_NAME = "register.yaml"
# On these sites an address belongs to the account that its path begins with, not to the site.
GITHUB = {"github.com", "raw.githubusercontent.com", "codeload.github.com", "api.github.com"}

# The duties that the name of a licence brings with it. The test holds the register against this table.
DUTIES: dict[str, tuple[str, ...]] = {
    "CC-BY-4.0": ("name the source", "link the licence", "say what was changed"),
    "CC-BY-SA-4.0": ("name the source", "link the licence", "say what was changed", "share alike"),
    "MIT": ("keep the notice",),
    "BSD-2-Clause": ("keep the notice",),
    "BSD-2-Clause-Patent": ("keep the notice",),
    "BSD-3-Clause": ("keep the notice",),
    "ISC": ("keep the notice",),
    "Apache-2.0": ("keep the notice", "say what was changed"),
    "MPL-2.0": ("keep the notice", "share alike"),
    "Etalab-2.0": ("name the source", "name the date"),
    "OGL-UK-3.0": ("name the source", "link the licence"),
    "NIST data statement": ("name the source", "say what was changed", "say that nobody endorses us"),
    "MITRE terms of use": ("keep the notice",),
    "CVE Terms of Use": ("keep the notice",),
}


class NotAllowed(PipelineError):
    """The source is closed, or no entry names it."""


def _norm(url: str) -> str:
    """The address without its query and fragment, the host in lower case."""
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{(parts.hostname or '').lower()}{parts.path or '/'}"


def _place(url: str) -> str:
    """Whose address it is: the site, or the account at GitHub."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return "github.com/" + parts.path.lstrip("/").partition("/")[0].lower() if host in GITHUB else host


def _covers(pattern: str, url: str) -> bool:
    """A pattern is a whole address, or the start of one with "*" at its end."""
    return url.startswith(pattern[:-1]) if pattern.endswith("*") else url == pattern


@dataclass(frozen=True)
class Source:
    """One entry of the register."""

    data: dict[str, Any] = field(hash=False)

    @property
    def id(self) -> str:
        return self.data["id"]

    @property
    def state(self) -> str:
        return self.data["state"]

    @property
    def closed(self) -> bool:
        return self.state in CLOSED

    @property
    def addresses(self) -> tuple[str, ...]:
        """The addresses a program may ask for."""
        return tuple(self.data["fetch"].get("from", ()))

    @property
    def pages(self) -> tuple[str, ...]:
        """The addresses of pages that may be read as evidence for one flaw."""
        return tuple(self.data["fetch"].get("pages", ()))

    @property
    def feeds(self) -> tuple[str, ...]:
        """The names that files and rows carry for this source."""
        return tuple(self.data.get("feeds", ()))

    @property
    def licence(self) -> str:
        return self.data["licence"]["name"]

    def why_not(self) -> str:
        """Why a closed source is not used, for a person."""
        return f"{self.data['name']} is {self.state} ({FILE_NAME}, {self.id}): {self.data['reason']}"

    def owed(self) -> str:
        """What the licence asks for when the data is passed on, for a person."""
        return self.data.get("duty") or ", ".join(self.data["duties"]) or "nothing stated"

    def attribution(self) -> str:
        """The line that a file with data of this source carries."""
        return f"{self.data['publisher']}, {self.data['name']}, {self.data['address']}. Licence: {self.licence}, {self.data['licence']['address']}"


class Register:
    def __init__(self, document: dict[str, Any], origin: str) -> None:
        errors = schemas.schema_errors(schemas.SOURCES_REF, document)
        if errors:
            raise PipelineError(f"{origin} is not a register of sources: {errors[0]}")
        self.origin = origin
        self.groups: tuple[str, ...] = tuple(document["groups"])
        self.sources: tuple[Source, ...] = tuple(Source(entry) for entry in document["sources"])
        self._by_id: dict[str, Source] = {}
        self._by_feed: dict[str, Source] = {}
        for source in self.sources:
            if source.id in self._by_id:
                raise PipelineError(f"{origin}: the id {source.id} stands twice")
            self._by_id[source.id] = source
            if source.data["group"] not in self.groups:
                raise PipelineError(f"{origin}: {source.id} has the group {source.data['group']!r}, which is not in the list of groups")
            for name in source.feeds:
                if name in self._by_feed:
                    raise PipelineError(f"{origin}: the feed name {name} belongs to {self._by_feed[name].id} and to {source.id}")
                self._by_feed[name] = source
            for pattern in source.addresses + source.pages:
                if host_is_denied(urlsplit(pattern).hostname or ""):
                    raise PipelineError(f"{origin}: {source.id} names an address that the clean-room rule excludes")
        kept = {_place(s.data["address"]) for s in self.sources if not s.closed}
        self._closed = {_place(s.data["address"]): s for s in self.sources if s.closed and _place(s.data["address"]) not in kept}

    def get(self, identifier: str) -> Source:
        if identifier not in self._by_id:
            raise NotAllowed(f"{self.origin} has no source {identifier!r}")
        return self._by_id[identifier]

    def of_url(self, url: str) -> list[Source]:
        """Every source with an address that covers url. Several can share one file, for example a zip of OSV.

        The page with the terms belongs to a source too.
        """
        plain = _norm(url)
        return [s for s in self.sources if any(_covers(p, plain) for p in s.addresses) or (s.addresses and plain == _norm(s.data["licence"]["address"]))]

    def is_terms(self, url: str) -> bool:
        """The page with the terms of a source that is read. It may be on a site that has no feed."""
        plain = _norm(url)
        return any(s.addresses and plain == _norm(s.data["licence"]["address"]) for s in self.sources)

    def check_page(self, url: str) -> None:
        """Raise NotAllowed when the address belongs to a closed source."""
        closed = self._closed.get(_place(url))
        if closed is not None:
            raise NotAllowed(f"{url}: {closed.why_not()}")

    def check_fetch(self, url: str) -> None:
        """Raise NotAllowed for a feed of a closed source, and for one that no entry names."""
        self.check_page(url)
        if not self.of_url(url):
            raise NotAllowed(f"{url}: no source in {FILE_NAME} names this address. Add an entry, so that every file can say where its data is from")

    def of_feed(self, feed: str) -> Source:
        if feed not in self._by_feed:
            raise NotAllowed(f"no source in {FILE_NAME} has the feed name {feed!r}. Add it to an entry, so that the release can say where the data is from")
        return self._by_feed[feed]


def find_register(start: Path | None = None) -> Path:
    """The register of the repository, found like the schemas, or the file that PROVAFORGE_REGISTER names."""
    override = os.environ.get(ENV_REGISTER, "").strip()
    if override:
        return Path(override)
    path = schemas.find_schema_dir(start).parent / "sources" / FILE_NAME
    if not path.is_file():
        raise PipelineError(f"cannot find the register of sources: {path} does not exist")
    return path


_Loader: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@lru_cache(maxsize=4)
def _load(path: str, stamp: int) -> Register:
    try:
        document = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506  a safe loader
    except (OSError, yaml.YAMLError) as exc:
        raise PipelineError(f"cannot read the register of sources: {exc}") from exc
    return Register(document, path)


def load(path: Path | None = None) -> Register:
    """The register, read once per process and again when the file changes."""
    path = Path(path) if path is not None else find_register()
    try:
        stamp = path.stat().st_mtime_ns
    except OSError as exc:
        raise PipelineError(f"cannot read the register of sources: {exc}") from exc
    return _load(str(path), stamp)


def words(text: str) -> str:
    """Text reduced to its words, to find a sentence again when only its markup changed."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)  # a link in Markdown
    return re.sub(r"[^\w]+", " ", text).strip().lower()
