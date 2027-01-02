"""The documents of makers and authorities on disk: which ones there are, fetching what is new, reading them again.

A publisher of CSAF names its documents in one of three ways, and this file
knows all three: a file "changes.csv" with a path and a time per line, a ROLIE
feed (JSON), or an archive of a whole directory at GitHub. Fortinet has none
for its older notices. For those the caller names the documents.

How a site is treated:

- One connection per site, one request after the other, with a pause.
- A document is asked for when the list says that it is new or has changed, and
  then with the validator of the last answer. A run that is repeated on the same
  day asks for the list and for nothing else.
- 401, 403, 407 and 451 end the run for this publisher at once. So do 429 and 503
  the second time, and a site that has become slow. What was fetched stays, and
  the next run goes on from there. Nothing is tried in another way.

The documents stay as they came, packed. So a better reader can go over them
again without a request.
"""

from __future__ import annotations

import gzip
import json
import re
import tarfile
import time
import zlib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from ..bundles.model import FeedError
from ..config import HTTP_MAX_REDIRECTS, HTTP_TIMEOUT_SECONDS, USER_AGENT, HostPolicy
from ..fetch import PURPOSE_FEED, FetchError, read_body, check_url
from ..util import info, now_at, parse_json, rfc3339, sha256_hex, utc_now, write_bytes_atomic, write_json

MAX_LIST_BYTES = 16 * 1024 * 1024
MAX_DOCUMENT_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_WAIT_SECONDS = 120
BROKEN_WAIT_SECONDS = 30
SLOW_SECONDS, SLOW_TIMES = 15.0, 4  # so many answers in a row that took so long: the site has enough
MISSING_TIMES = 10  # so many documents in a row that the list names and the site does not have
KNOWN = "known.json"
REFUSED = (401, 403, 407, 451)
GONE = (400, 404, 410, 422)  # there is no such document. Fortinet answers 422 to a number that is none
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._()+-]{0,240}")


@dataclass(frozen=True)
class Listed:
    """One document that a publisher names."""

    url: str
    time: str = ""  # as the publisher writes it. "" when it does not say: then the document is fetched once


@dataclass(frozen=True)
class Publisher:
    """Where a publisher keeps its documents. id is the id in sources/register.yaml."""

    id: str
    lists: tuple[str, ...]  # addresses of changes.csv or of ROLIE feeds
    archive: str = ""  # or one archive, and the part of the path that the documents have
    inside: str = ""
    pause: float = 1.0
    by_day: bool = False  # the times of the list are those of the server that answers and differ by minutes
    address: Callable[[str], str | None] = lambda url: url  # the document that is wanted for an address of the list, None for one that is not


class Stopped(FeedError):
    """The site has had enough. What was fetched stays."""


@dataclass
class Filled:
    """What one run did."""

    listed: int = 0
    asked: int = 0
    new: int = 0
    same: int = 0
    missing: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)  # came in a form that nobody can read, and the older copy could be read: that one stays
    left: int = 0  # named by the list and not fetched yet
    stopped: str = ""


def name_of(url: str) -> str:
    """The name of a document on disk: the last two parts of its path. "2026/cve-2026-0257.json" becomes "2026--cve-2026-0257.json"."""
    asked = re.search(r"[?&]cveId=(CVE-[0-9]{4}-[0-9]{4,})$", url)  # the interface of the NVD
    parts = [part for part in unquote(urlsplit(url).path).split("/") if part][-2:] if asked is None else ["cves", asked.group(1)]
    name = "--".join(parts)
    if not _NAME.fullmatch(name):
        raise FeedError(f"{url!r} is no usable address of a document")
    return name


def read_changes(text: str, address: str) -> list[Listed]:
    """changes.csv: "path","time" per line, with or without quotes. Paths are relative to the file."""
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r'\s*"?([^",]+?\.json)"?\s*,\s*"?([^",]*)"?\s*', line)
        if match is None:
            raise FeedError(f"{address}: a line of another form: {line[:120]!r}")
        out.append(Listed(urljoin(address, match.group(1)), match.group(2)))
    return out


def read_feed(document: Any, address: str) -> list[Listed]:
    """A ROLIE feed: entries with links, the one with rel "self" is the document."""
    try:
        entries = document["feed"]["entry"]
        out = []
        for entry in entries:
            links = [link["href"] for link in entry.get("link", []) if link.get("rel") == "self"] or [entry["content"]["src"]]
            out.append(Listed(urljoin(address, links[0]), str(entry.get("updated") or "")))
        return out
    except (KeyError, TypeError, AttributeError) as exc:
        raise FeedError(f"{address} is no ROLIE feed: {type(exc).__name__} {exc}") from None


class Shelf:
    """A directory with one directory per publisher."""

    def __init__(self, directory: Path, *, policy: HostPolicy | None = None, offline: bool = False, transport: httpx.BaseTransport | None = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], datetime] = utc_now, stopwatch: Callable[[], float] = time.monotonic) -> None:
        self.directory = Path(directory)
        self._policy, self._offline = policy or HostPolicy(), offline
        self._sleep, self._clock, self._stopwatch = sleep, clock, stopwatch
        self._client = httpx.Client(
            timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=False, transport=transport, limits=httpx.Limits(max_connections=1),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json, text/csv;q=0.9, */*;q=0.8", "Accept-Encoding": "gzip"},
        )

    def close(self) -> None:
        self._client.close()

    # -- the disk ----------------------------------------------------------------

    def _known(self, publisher: str) -> dict[str, dict[str, Any]]:
        path = self.directory / publisher / KNOWN
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise FeedError(f"{path} cannot be read: {exc}. Delete the directory, and the documents are fetched again") from None

    def documents(self, publisher: str, *, only: Callable[[str], bool] = lambda name: True) -> Iterator[tuple[str, bytes]]:
        """(address, content) of every document on disk, in the order of the names. A damaged one raises FeedError."""
        for name, entry in sorted(self._known(publisher).items()):
            if not entry.get("sha256") or not only(name):
                continue
            path = self.directory / publisher / f"{name}.gz"
            try:
                raw = gzip.decompress(path.read_bytes())
            except (OSError, EOFError, ValueError, zlib.error) as exc:
                raise FeedError(f"{path} cannot be read: {exc}") from None
            if sha256_hex(raw) != entry["sha256"]:
                raise FeedError(f"{path} is not the file that was fetched")
            yield entry["url"], raw

    def heal(self, publisher: str) -> int:
        """Forget every document whose file is damaged or gone, after a power cut for example. The next run fetches it again. Returns how many."""
        known = self._known(publisher)
        bad = []
        for name, entry in known.items():
            try:
                if entry.get("sha256") and sha256_hex(gzip.decompress((self.directory / publisher / f"{name}.gz").read_bytes())) != entry["sha256"]:
                    bad.append(name)
            except (OSError, EOFError, ValueError, zlib.error):
                bad.append(name)
        if bad:
            write_json(self.directory / publisher / KNOWN, {name: entry for name, entry in known.items() if name not in bad})
        return len(bad)

    def count(self, publisher: str) -> int:
        """How many documents of a publisher are on disk."""
        return sum(1 for entry in self._known(publisher).values() if entry.get("sha256"))

    def time(self, publisher: str) -> str:
        """When a document of this publisher was last fetched."""
        return max((entry.get("fetched_at", "") for entry in self._known(publisher).values()), default="")

    # -- the network ---------------------------------------------------------------

    def _ask(self, url: str, limit: int, etag: str = "") -> tuple[int, bytes, str]:
        """(status, body, etag). Follows redirects inside the policy, waits once when asked to, raises Stopped when the site refuses.

        A connection that breaks or stays silent gets one more try after a pause: in an hour of some thousand questions one
        does, and the run would leave the rest of the list for the next day."""
        waited = broke = False
        while True:
            current, hops = url, 0
            while True:
                try:
                    check_url(current, self._policy, PURPOSE_FEED, redirect=current != url)
                    with self._client.stream("GET", current, headers={"If-None-Match": etag} if etag else {}) as response:
                        status, headers = response.status_code, response.headers
                        if status in (301, 302, 303, 307, 308) and headers.get("location") and hops < HTTP_MAX_REDIRECTS:
                            current, hops = str(httpx.URL(current).join(headers["location"])), hops + 1
                            continue
                        body = read_body(response, url, limit) if status == 200 else b""
                except FetchError as exc:
                    raise FeedError(str(exc)) from None
                except httpx.HTTPError as exc:
                    if broke:
                        raise Stopped(f"{current}: {type(exc).__name__}: {exc}") from None
                    broke = True
                    self._sleep(BROKEN_WAIT_SECONDS)
                    current, hops = url, 0
                    continue
                break
            if status in REFUSED:
                raise Stopped(f"{url}: the site refuses with HTTP {status}")
            if status in (429, 503) and not waited:
                asked = headers.get("retry-after", "")
                wait = int(asked) if asked.isdigit() else 60
                if wait > MAX_WAIT_SECONDS:
                    raise Stopped(f"{url}: HTTP {status}, the site asks to wait {wait} s")
                self._sleep(wait)
                waited = True
                continue
            if status in (200, 304, *GONE):
                return status, body, headers.get("etag", "")
            raise Stopped(f"{url}: HTTP {status}")

    def listed(self, publisher: Publisher) -> list[Listed]:
        """Every document that the lists of a publisher name, the newest first."""
        out: dict[str, Listed] = {}
        for number, address in enumerate(publisher.lists):
            if number:
                self._sleep(publisher.pause)
            status, body, _ = self._ask(address, MAX_LIST_BYTES)
            if status != 200:
                raise FeedError(f"{address}: HTTP {status}")
            found = read_changes(body.decode("utf-8", "replace"), address) if address.endswith(".csv") else read_feed(parse_json(body), address)
            for one in found:
                url = publisher.address(one.url)
                if url is not None:
                    out.setdefault(url, Listed(url, one.time[:10] if publisher.by_day else one.time))
        return sorted(out.values(), key=lambda one: (one.time, one.url), reverse=True)

    def fill(self, publisher: Publisher, wanted: Iterable[Listed], *, limit: int | None = None, readable: Callable[[str, bytes], bool] | None = None, guessed: bool = False) -> Filled:
        """Fetch what is new among wanted, in that order, at most limit documents.

        readable says whether a reader understands a document. guessed: the addresses are made by a rule and not named by a
        list, so that many of them can be missing.
        """
        known, done = self._known(publisher.id), Filled()
        home = self.directory / publisher.id
        home.mkdir(parents=True, exist_ok=True)
        slow = gone = 0
        wanted = list(wanted)
        missing = sum(known.get(name_of(one.url), {}).get("time") != one.time for one in wanted)
        began_at = self._stopwatch()
        try:
            for one in wanted:
                done.listed += 1
                name = name_of(one.url)
                entry = known.get(name, {})
                if entry.get("url", one.url) != one.url:
                    raise FeedError(f"{one.url} and {entry['url']} have the same name on disk")
                if entry and entry.get("time") == one.time:
                    continue
                if self._offline or done.stopped or (limit is not None and done.asked >= limit):
                    done.left += 1
                    continue
                if done.asked:
                    self._sleep(publisher.pause)
                began = self._stopwatch()
                done.asked += 1
                if done.asked % 10 == 1:
                    left = (began - began_at) / max(done.asked - 1, 1) * (missing - done.asked + 1)
                    now_at(f"{done.asked - 1:,} of {missing:,}" + (f", some {max(round(left / 60), 1)} minutes more" if done.asked > 20 else ""))
                try:
                    status, body, etag = self._ask(one.url, MAX_DOCUMENT_BYTES, entry.get("etag", "") if entry.get("sha256") else "")
                except Stopped as exc:
                    done.stopped, done.left = str(exc), done.left + 1
                    continue
                slow = slow + 1 if self._stopwatch() - began > SLOW_SECONDS else 0
                gone = gone + 1 if status in GONE else 0
                now = rfc3339(self._clock())
                if status == 304:
                    known[name] = {**entry, "time": one.time}
                    done.same += 1
                elif status == 200 and readable and entry.get("sha256") and not readable(one.url, body) and self._was(publisher.id, name, one.url, readable):
                    done.refused.append(one.url)  # asked for again by the next run
                elif status == 200:
                    write_bytes_atomic(home / f"{name}.gz", gzip.compress(body, 6, mtime=0))
                    known[name] = {"url": one.url, "time": one.time, "etag": etag, "sha256": sha256_hex(body), "fetched_at": now}
                    done.new += 1
                else:
                    # Named by the list and not there. An older copy stays, and the next change is asked for again.
                    known[name] = {**entry, "url": one.url, "time": one.time, "missing_at": now}
                    done.missing.append(one.url)
                if slow >= SLOW_TIMES:
                    done.stopped = f"the last {slow} answers took more than {SLOW_SECONDS:.0f} s each"
                elif gone >= MISSING_TIMES and not guessed:
                    done.stopped = f"the last {gone} documents of the list are not there"
                if done.asked % 25 == 0:
                    write_json(home / KNOWN, known)
                    info(f"{publisher.id}: {done.asked} asked, {done.new} new")
        finally:
            write_json(home / KNOWN, known)
        return done

    def _was(self, publisher: str, name: str, url: str, readable: Callable[[str, bytes], bool]) -> bool:
        """Whether the copy on disk can be read."""
        try:
            return readable(url, gzip.decompress((self.directory / publisher / f"{name}.gz").read_bytes()))
        except (OSError, EOFError, ValueError, zlib.error):
            return False

    def keep(self, publisher: Publisher, listed: Iterable[Listed]) -> int:
        """Forget the documents that the lists no longer name: the publisher has taken them back. Returns how many.

        A list that has lost more than a tenth of what it had is not believed.
        """
        known, names = self._known(publisher.id), {name_of(one.url) for one in listed}
        gone = known.keys() - names
        if len(gone) > max(3, len(known) // 10):
            raise FeedError(f"{publisher.id}: the list names {len(names)} documents, and {len(gone)} of the {len(known)} from before are not among them")
        for name in gone:
            (self.directory / publisher.id / f"{name}.gz").unlink(missing_ok=True)
        if gone:
            write_json(self.directory / publisher.id / KNOWN, {name: entry for name, entry in known.items() if name not in gone})
        return len(gone)

    def fill_from_archive(self, publisher: Publisher) -> Filled:
        """Fetch the archive as a stream and keep the documents in it. Nothing of the archive itself is written."""
        known, done = self._known(publisher.id), Filled(asked=1)
        home = self.directory / publisher.id
        home.mkdir(parents=True, exist_ok=True)
        now = rfc3339(self._clock())
        try:
            check_url(publisher.archive, self._policy, PURPOSE_FEED)
        except FetchError as exc:
            raise FeedError(str(exc)) from None
        inside = re.compile(publisher.inside)
        base = "https://raw.githubusercontent.com/" + "/".join(urlsplit(publisher.archive).path.split("/")[1:3]) + "/" + publisher.archive.rpartition("/heads/")[2] + "/"
        fresh: dict[str, dict[str, Any]] = {}
        try:
            with self._client.stream("GET", publisher.archive, headers={"Accept-Encoding": "identity"}) as response:
                if response.status_code != 200:
                    raise FeedError(f"{publisher.archive}: HTTP {response.status_code}")
                with tarfile.open(fileobj=_Stream(response.iter_raw(), MAX_ARCHIVE_BYTES), mode="r|gz") as archive:
                    for member in archive:
                        path = member.name.partition("/")[2]
                        if not member.isfile() or not inside.fullmatch(path) or member.size > MAX_DOCUMENT_BYTES:
                            continue
                        content = archive.extractfile(member)
                        assert content is not None
                        raw = content.read()
                        done.listed += 1
                        name, digest = name_of(base + path), sha256_hex(raw)
                        if name in fresh:
                            raise FeedError(f"{path} and {fresh[name]['url']} have the same name on disk")
                        if known.get(name, {}).get("sha256") == digest:
                            fresh[name], done.same = known[name], done.same + 1
                            continue
                        write_bytes_atomic(home / f"{name}.gz", gzip.compress(raw, 6, mtime=0))
                        fresh[name] = {"url": base + path, "time": "", "etag": "", "sha256": digest, "fetched_at": now}
                        done.new += 1
        except (tarfile.TarError, EOFError, httpx.HTTPError, OSError) as exc:
            raise FeedError(f"{publisher.archive} is damaged or cut off: {exc}") from None
        if len(fresh) < 0.9 * len(known):
            raise FeedError(f"{publisher.archive}: only {len(fresh)} documents, {len(known)} were there before")
        write_json(home / KNOWN, fresh)
        return done


class _Stream:
    """The read side of a body that comes in pieces, for tarfile, with a cap."""

    def __init__(self, pieces: Iterator[bytes], cap: int) -> None:
        self._pieces, self._cap, self._rest, self._total = pieces, cap, b"", 0

    def read(self, size: int = -1) -> bytes:
        parts, have = [self._rest], len(self._rest)
        while size < 0 or have < size:
            piece = next(self._pieces, None)
            if piece is None:
                break
            self._total += len(piece)
            if self._total > self._cap:
                raise OSError(f"the archive is over the cap of {self._cap} bytes")
            parts.append(piece)
            have += len(piece)
        whole = b"".join(parts)
        if size < 0:
            size = len(whole)
        self._rest = whole[size:]
        return whole[:size]
