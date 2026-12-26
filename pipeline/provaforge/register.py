"""The register of sources (sources/register.yaml): what the pipeline may fetch, and what may be passed on.

Every list, feed and page that Provaset uses, could use or must not use has an
entry there with its terms, a colour and a state. The pipeline asks here
before it opens a connection to a feed, and the release step asks here before
it signs a file with data of a source. An address that no entry names is
refused, so a new source starts with a person who reads its terms.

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

GREEN, FACTS, ASK, NO = "green", "facts only", "ask first", "no"
USED, CONNECTED, CANDIDATE, WAITING, REFUSED = "used", "connected", "candidate", "waiting", "refused"
OPEN_STATES = (USED, CONNECTED)
FILE_NAME = "register.yaml"
DEV_KEY_PREFIX = "dev-"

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
    """The register does not allow this address or this use."""


def _norm(url: str) -> str:
    """The address without its query and fragment, the host in lower case."""
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{(parts.hostname or '').lower()}{parts.path or '/'}"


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
    def colour(self) -> str:
        return self.data["colour"]

    @property
    def state(self) -> str:
        return self.data["state"]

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

    def allows_fetch(self) -> bool:
        return self.state in OPEN_STATES and "robots" not in self.data["fetch"]

    def why_not(self) -> str:
        """Why the source is not fetched, for a person."""
        if "robots" in self.data["fetch"]:
            return f"robots.txt of {self.data['name']} refuses programs"
        return f"{self.data['name']} has the state {self.state!r} and the colour {self.colour!r}"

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
        # A site whose terms forbid the use is refused as a whole, unless it also carries something that is allowed.
        kept = {self._host(s.data["address"]) for s in self.sources if s.state != REFUSED}
        self._refused_hosts = {self._host(s.data["address"]): s for s in self.sources if s.state == REFUSED and self._host(s.data["address"]) not in kept}

    @staticmethod
    def _host(url: str) -> str:
        return (urlsplit(url).hostname or "").lower()

    def get(self, identifier: str) -> Source:
        if identifier not in self._by_id:
            raise NotAllowed(f"{self.origin} has no source {identifier!r}")
        return self._by_id[identifier]

    def of_url(self, url: str) -> list[Source]:
        """Every source with an address that covers url. Several can share one file, for example a zip of OSV.

        The page with the terms belongs to a source too: a list is made only while its terms still stand there.
        """
        plain = _norm(url)
        return [s for s in self.sources if any(_covers(p, plain) for p in s.addresses) or (s.addresses and plain == _norm(s.data["licence"]["address"]))]

    def check_fetch(self, url: str) -> None:
        """Raise NotAllowed unless a source with an open state names this address."""
        found = self.of_url(url)
        if not found:
            raise NotAllowed(f"{url}: no source in {FILE_NAME} names this address. Read the terms and add an entry first")
        if not any(source.allows_fetch() for source in found):
            raise NotAllowed(f"{url}: {found[0].why_not()} in {FILE_NAME}")

    def check_page(self, url: str, *, named: bool = False) -> None:
        """Raise NotAllowed unless an entry allows this page as evidence.

        named means that a person put the site into the scope file. Then an
        entry is not needed, but a site whose terms forbid the use stays shut,
        and so does one whose robots.txt refuses programs.
        """
        refused = self._refused_hosts.get(self._host(url))
        if refused is not None:
            raise NotAllowed(f"{url}: {refused.why_not()} in {FILE_NAME}")
        plain = _norm(url)
        shut = next((s for s in self.sources if "robots" in s.data["fetch"] and any(_covers(p, plain) for p in s.addresses)), None)
        if shut is not None:
            raise NotAllowed(f"{url}: {shut.why_not()} in {FILE_NAME}")
        if not named and not any(s.allows_fetch() and any(_covers(p, plain) for p in s.pages) for s in self.sources):
            raise NotAllowed(f"{url}: no source in {FILE_NAME} allows this page as evidence")

    def of_feed(self, feed: str) -> Source:
        if feed not in self._by_feed:
            raise NotAllowed(f"no source in {FILE_NAME} has the feed name {feed!r}")
        return self._by_feed[feed]

    def check_pass_on(self, feed: str, key_id: str = "") -> Source:
        """Raise NotAllowed unless data of this feed may go to customers.

        "test" allows it for a release that is signed with a development key,
        whose id starts with "dev-", and for nothing else. "facts" is for
        links and short quotes. Whoever calls this for such a feed ships no more.
        """
        source = self.of_feed(feed)
        answer = source.data["may"]["pass_on"]
        if answer == "no" or (answer == "test" and not key_id.startswith(DEV_KEY_PREFIX)):
            what = "only in a release for tests, signed with a development key" if answer == "test" else "not at all"
            raise NotAllowed(f"data of {source.data['name']} may be passed on {what} ({FILE_NAME}, {source.id})")
        return source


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
