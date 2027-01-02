"""Large feed files on disk: conditional requests, resuming, size caps.

A file is written as it arrives and never held in memory. A transfer that
breaks off keeps what it has, and the next request asks for the rest. The
server is asked with the validators of the last answer, so a file that did
not change is not sent again. For a file that its publisher makes anew once a day
the caller can say so, and a second run on that day asks for nothing.

What this does not do: try again when a site refuses. An answer such as 401,
403 or 404 ends the attempt with a message, and the old bundles stay.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Iterable

import httpx

from ..config import HTTP_MAX_REDIRECTS, HTTP_TIMEOUT_SECONDS, USER_AGENT, HostPolicy
from ..fetch import PURPOSE_FEED, FetchError, check_url, normalise_url
from ..util import info, parse_rfc3339, rfc3339, sha256_hex, utc_now, write_json
from .model import FeedError

ATTEMPTS = 4
LONGEST_WAIT_SECONDS = 120


@dataclass(frozen=True)
class Stored:
    """A complete file and what the server said about it."""

    url: str
    file: str
    sha256: str
    size: int
    etag: str
    last_modified: str  # as the server wrote it, for the next conditional request
    fetched_at: str
    asked_at: str = field(default="", compare=False)  # when the server last said that this is the current file

    @property
    def time(self) -> str:
        """When the data was last changed, RFC 3339. The time of the download when the server does not say."""
        try:
            return rfc3339(parsedate_to_datetime(self.last_modified))
        except (TypeError, ValueError):
            return self.fetched_at


class _Again(Exception):
    """Worth another attempt, after wait seconds."""

    def __init__(self, message: str, wait: float) -> None:
        super().__init__(message)
        self.wait = wait


def _digest(path: Path) -> str:
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


class Downloads:
    """A directory of feed files, one per URL.

    offline answers from the directory only, whatever the age of a file.
    """

    def __init__(
        self,
        directory: Path,
        *,
        policy: HostPolicy | None = None,
        offline: bool = False,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        pause_seconds: float = 0,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        """pause_seconds is waited between two requests to one site. A caller with many small files on one site sets it."""
        self.directory = Path(directory)
        self._pause = pause_seconds
        self._last_host = ""
        self._policy = policy or HostPolicy()
        self._offline = offline
        self._used: set[str] = set()  # when the files that were handed out were fetched
        self._sleep = sleep
        self._clock = clock
        self._transport = transport
        self._client = httpx.Client(
            timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=False, transport=transport,
            # Without a coding, so that a transfer can be resumed at a byte.
            headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"},
        )

    def close(self) -> None:
        self._client.close()

    @property
    def offline(self) -> bool:
        return self._offline

    def path(self, stored: Stored) -> Path:
        return self.directory / stored.file

    def asked_on(self, now: str) -> str:
        """The time for which the files speak: now, or offline the oldest day on which one of those that were used was fetched."""
        return min([now, *self._used]) if self._offline else now

    # -- the directory ---------------------------------------------------------------

    @staticmethod
    def file_name(url: str) -> str:
        """A name with the end of the URL in it, for people and for the reader that looks at the suffix."""
        tail = re.sub(r"[^A-Za-z0-9._-]+", "-", "-".join(url.split("/")[-2:]))[-80:].lstrip(".-")
        return f"{sha256_hex(url.encode('utf-8'))[:12]}-{tail}"

    def _stored(self, url: str) -> Stored | None:
        name = self.file_name(url)
        try:
            known = Stored(**json.loads((self.directory / f"{name}.json").read_text(encoding="utf-8")))
            path = self.directory / name
            if known.url == url and known.file == name and path.stat().st_size == known.size and _digest(path) == known.sha256:
                return known
        except (OSError, ValueError, TypeError):
            pass
        return None

    # -- the network -------------------------------------------------------------------

    def get(self, url: str, max_bytes: int, *, sha256: str | None = None, every: timedelta | None = None, accept: str = "*/*") -> Stored:
        """The current file at url.

        sha256 is the digest the publisher states, when it states one. every is
        how long an answer of the server holds. Before that it is not asked again.
        A file with a digest may come under the name of a coding: Launchpad sends
        x.diff.gz as a text that is packed with gzip, and the bytes are the file.
        accept is for a site that has several forms of a file at one address.
        """
        url = normalise_url(url)
        known = self._stored(url)
        if known is not None and every is not None and not self._offline and self._fresh(known, every):
            return known
        if self._offline:
            if known is None:
                raise FeedError(f"{url} is not in {self.directory}, and offline mode opens no connection")
        else:
            self.directory.mkdir(parents=True, exist_ok=True)
            known = self._patiently(lambda: self._request(url, max_bytes, known, accept, sha256 is not None))
        assert known is not None
        self._used.add(known.fetched_at)
        if known.size > max_bytes:
            raise FeedError(f"{url}: {known.size} bytes is over the cap of {max_bytes}")
        if sha256 is not None and known.sha256 != sha256.lower():
            self.forget(known)
            raise FeedError(f"{url}: the file has sha256 {known.sha256} and its publisher states {sha256}")
        return known

    def first(self, url: str, size: int) -> bytes:
        """The first bytes of a file, for one that begins with a list of what is in it. Nothing is stored."""
        url = normalise_url(url)
        if self._offline:
            raise FeedError(f"{url} is read in part, and offline mode opens no connection")

        def ask() -> bytes:
            check_url(url, self._policy, PURPOSE_FEED)
            if self._pause and httpx.URL(url).host == self._last_host:
                self._sleep(self._pause)
            self._last_host = httpx.URL(url).host
            try:
                with self._client.stream("GET", url, headers={"Range": f"bytes=0-{size - 1}"}) as response:
                    if response.status_code in (429, 500, 502, 503, 504):
                        raise _Again(f"{url}: HTTP {response.status_code}", 30)
                    if response.status_code not in (200, 206):
                        raise FeedError(f"{url}: HTTP {response.status_code}")
                    parts, have = [], 0
                    for chunk in response.iter_raw():  # a server can ignore the range and send everything
                        parts.append(chunk)
                        have += len(chunk)
                        if have >= size:
                            break
                    return b"".join(parts)[:size]
            except httpx.HTTPError as exc:
                raise _Again(f"{url}: {type(exc).__name__}: {exc}", 5) from None

        return self._patiently(ask)

    def _patiently(self, ask: Callable[[], Any]) -> Any:
        for attempt in range(1, ATTEMPTS + 1):
            try:
                return ask()
            except FetchError as exc:
                raise FeedError(str(exc)) from None
            except _Again as exc:
                if attempt == ATTEMPTS:
                    raise FeedError(f"{exc}. Gave up after {ATTEMPTS} attempts") from None
                info(f"{exc}. Trying again in {exc.wait:.0f} s")
                self._sleep(exc.wait)
        raise AssertionError("not reached")

    def _fresh(self, stored: Stored, every: timedelta) -> bool:
        try:
            return timedelta(0) <= self._clock() - parse_rfc3339(stored.asked_at) < every
        except ValueError:
            return False  # a note from before asked_at existed

    def forget(self, stored: Stored) -> None:
        """Delete a download that cannot be used, so that the next run asks for the whole file and not only for changes."""
        for name in (stored.file, f"{stored.file}.json"):
            (self.directory / name).unlink(missing_ok=True)

    def text(self, url: str, max_bytes: int = 64 * 1024) -> str:
        """A small text file."""
        try:
            return self.path(self.get(url, max_bytes)).read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            raise FeedError(f"{url} is not text") from None

    def drop_older(self, current: Stored, same_series: str, *, keep: Iterable[Stored] = ()) -> list[str]:
        """Delete the downloads that current replaces, and return their names.

        For a file whose name changes with every edition: without this each
        one would stay on disk. same_series is a pattern for the end of the
        URL. Only files that this class made are looked at, by the form of
        their name. keep are other files of the series that are current too.
        """
        name = re.compile(rf"[0-9a-f]{{12}}-[A-Za-z0-9_-]*{same_series}(?:\.sha256)?(?:\.part)?(?:\.json)?")
        tails = {stored.file.partition("-")[2] for stored in (current, *keep)}
        gone = sorted(p.name for p in self.directory.iterdir() if p.is_file() and name.fullmatch(p.name) and not any(tail in p.name for tail in tails))
        for old in gone:
            (self.directory / old).unlink()
        return gone

    def drop_same_name(self, current: str, below: str) -> list[str]:
        """Delete older editions of a file whose directory has a new name every time, and what was read beside them.

        current is an address of the edition that stays. below is the start of the address that all editions share, up to the name of the directory. The notes beside the
        files name their addresses. A file directly below that start belongs to no edition.
        """
        gone = []
        keep = below + current.removeprefix(below).partition("/")[0]
        for note in sorted(self.directory.glob("*.json")):
            try:
                known = Stored(**json.loads(note.read_text(encoding="utf-8")))
            except (OSError, ValueError, TypeError):
                continue
            if known.url.startswith(below) and "/" in known.url[len(below):] and not known.url.startswith(f"{keep}/") and note.name == f"{known.file}.json":
                self.forget(known)
                gone.append(known.file)
        return gone

    def _request(self, url: str, max_bytes: int, known: Stored | None, accept: str, checked: bool = False) -> Stored:
        part = self.directory / f"{self.file_name(url)}.part"
        note = self.directory / f"{self.file_name(url)}.part.json"
        headers = {} if accept == "*/*" else {"Accept": accept}
        have = 0
        try:
            begun = json.loads(note.read_text(encoding="utf-8"))
            validator = begun["etag"] if begun["etag"].startswith('"') else begun["last_modified"]
            if part.stat().st_size and validator:
                have = part.stat().st_size
                headers.update({"Range": f"bytes={have}-", "If-Range": validator})
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass
        if not have and known is not None:
            if known.etag:
                headers["If-None-Match"] = known.etag
            if known.last_modified:
                headers["If-Modified-Since"] = known.last_modified

        host = httpx.URL(url).host
        if self._pause and host == self._last_host:
            self._sleep(self._pause)
        self._last_host = host
        current = url
        for _hop in range(HTTP_MAX_REDIRECTS + 1):
            check_url(current, self._policy, PURPOSE_FEED, redirect=current != url)
            try:
                with self._client.stream("GET", current, headers=headers) as response:
                    if response.status_code in (301, 302, 303, 307, 308) and response.headers.get("location"):
                        current = normalise_url(str(httpx.URL(current).join(response.headers["location"])))
                        continue
                    return self._answer(url, response, have, part, note, max_bytes, known, checked)
            except httpx.InvalidURL as exc:
                raise FeedError(f"{current}: redirect to an unusable address: {exc}") from None
            except httpx.HTTPError as exc:
                raise _Again(f"{current}: {type(exc).__name__}: {exc}", 5) from None
        raise FeedError(f"{url}: more than {HTTP_MAX_REDIRECTS} redirects")

    def _answer(self, url: str, response: httpx.Response, have: int, part: Path, note: Path, max_bytes: int, known: Stored | None, checked: bool = False) -> Stored:
        status, headers = response.status_code, response.headers
        if status == 304 and known is not None and not have:
            known = replace(known, asked_at=rfc3339(self._clock()))
            write_json(self.directory / f"{known.file}.json", asdict(known))
            return known
        if status == 416 and have:
            part.unlink(missing_ok=True)
            raise _Again(f"{url}: the server cannot continue the transfer, it starts again", 1)
        if status in (429, 503):
            wait = headers.get("retry-after", "")
            seconds = int(wait) if wait.isdigit() else 30
            if seconds > LONGEST_WAIT_SECONDS:
                raise FeedError(f"{url}: HTTP {status}, the site asks to wait {seconds} s. Run again later")
            raise _Again(f"{url}: HTTP {status}", max(seconds, 1))
        if status in (500, 502, 504):
            raise _Again(f"{url}: HTTP {status}", 10)
        if status not in (200, 206):
            raise FeedError(f"{url}: HTTP {status}")
        if headers.get("content-encoding", "identity").strip().lower() not in ("", "identity") and not checked:
            raise FeedError(f"{url}: content coding {headers['content-encoding'][:40]!r} was not asked for")

        total: int | None = None
        if status == 206:
            match = re.fullmatch(r"bytes ([0-9]+)-[0-9]+/([0-9]+)", headers.get("content-range", "").strip())
            if not have or match is None or int(match.group(1)) != have:
                part.unlink(missing_ok=True)
                raise _Again(f"{url}: the server sent another part than the one asked for, the transfer starts again", 1)
            total = int(match.group(2))
        else:
            have = 0
            if headers.get("content-length", "").isdigit():
                total = int(headers["content-length"])
        if total is not None and total > max_bytes:
            raise FeedError(f"{url}: {total} bytes is over the cap of {max_bytes}")
        if status == 200:
            write_json(note, {"etag": headers.get("etag", ""), "last_modified": headers.get("last-modified", "")})
        with open(part, "ab" if have else "wb") as handle:
            for chunk in response.iter_raw():
                have += len(chunk)
                if have > max_bytes:
                    break
                handle.write(chunk)
        if have > max_bytes:
            part.unlink(missing_ok=True)
            raise FeedError(f"{url}: the body is over the cap of {max_bytes} bytes")
        if total is not None and have != total:
            raise _Again(f"{url}: {have} of {total} bytes arrived", 5)
        begun = json.loads(note.read_text(encoding="utf-8"))
        name = self.file_name(url)
        stored = Stored(url=url, file=name, sha256=_digest(part), size=have, etag=begun["etag"], last_modified=begun["last_modified"], fetched_at=rfc3339(self._clock()), asked_at=rfc3339(self._clock()))
        part.replace(self.directory / name)
        write_json(self.directory / f"{name}.json", asdict(stored))
        note.unlink(missing_ok=True)
        return stored
