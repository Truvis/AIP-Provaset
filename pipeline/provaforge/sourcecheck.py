""""provaforge sources check": do the sources still answer, with the same terms and the same form?

For each source at most three requests are made: robots.txt of a site once,
the page with the terms, and the first 64 KB of the list. Between two requests
to one site there are at least two seconds, or as many as its robots.txt asks
for. Nothing is tried twice, no login is used, and an address that robots.txt
closes for programs is not asked for. The answer is a report. Nothing in the
register changes: a person reads what is new and changes the entry.

robots.txt is read as RFC 9309 says: a missing file (4xx) closes nothing, one
that cannot be read (5xx, no answer) closes everything for now.
"""

from __future__ import annotations

import html
import re
import time
import zlib
from dataclasses import asdict, dataclass
from typing import Any, Callable, Iterable
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import httpx

from .config import HTTP_MAX_REDIRECTS, HTTP_TIMEOUT_SECONDS, USER_AGENT, host_is_denied
from .register import GREEN, OPEN_STATES, Register, Source, words

PAUSE_SECONDS = 2.0
LONGEST_PAUSE_SECONDS = 30.0
MAX_TERMS_BYTES = 4 * 1024 * 1024
MAX_SAMPLE_BYTES = 64 * 1024
MAX_ROBOTS_BYTES = 512 * 1024  # RFC 9309 asks for at least 500 KiB

OK, CHANGED, GONE, SHUT, FAILED, SKIPPED = "ok", "changed", "gone", "shut", "failed", "not asked"
_MAGIC = {"zip": b"PK\x03\x04", "gzip": b"\x1f\x8b", "xz": b"\xfd7zXZ\x00", "zstd": b"\x28\xb5\x2f\xfd"}


@dataclass(frozen=True)
class Answer:
    status: str
    detail: str = ""
    body: bytes = b""


@dataclass(frozen=True)
class Finding:
    """What one run saw of one source."""

    id: str
    state: str
    data: str
    data_detail: str
    terms: str
    terms_detail: str

    @property
    def fine(self) -> bool:
        return self.data in (OK, SKIPPED) and self.terms in (OK, SKIPPED)


def plain_text(raw: bytes) -> str:
    """The text of a page, with the text of comments: some lists state their licence in one."""
    text = raw.decode("utf-8", "replace")
    if "<" in text:
        text = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", text)
        text = re.sub(r"<[A-Za-z/!?][^<>]*>", lambda m: " " + m.group(0)[4:-1] + " " if m.group(0).startswith("<!--") else " ", text)
    return html.unescape(text)


def says(page: bytes, sentence: str) -> list[str]:
    """The parts of the deciding sentence that the page no longer has. Empty when all are there."""
    have = f" {words(plain_text(page))} "
    raw = f" {words(html.unescape(page.decode('utf-8', 'replace')))} "
    parts = [part.strip() for part in re.split(r"\s\.\.\.\s|\s\.\.\.$|^\.\.\.\s", sentence)]
    return [part for part in parts if words(part) and f" {words(part)} " not in have and f" {words(part)} " not in raw]


def shape_problem(head: bytes, form: str, has: Iterable[str]) -> str:
    """Why the start of a file is not the expected one, or an empty text."""
    if form in _MAGIC:
        return "" if head.startswith(_MAGIC[form]) else f"the file does not begin like {form}"
    text = head.decode("utf-8", "replace").lstrip("\ufeff \t\r\n")
    page = bool(re.match(r"(?is)(<!--.*?-->\s*)?<(!doctype html|html\b)", text))
    if form in ("json", "json lines") and not text.startswith(("{", "[")):
        return "the file does not begin like JSON"
    if form == "html" and not page:
        return "the answer is no page"
    if form == "text" and page:
        return "a web page came in place of the file"
    missing = [word for word in has if word not in text]
    return f"these words are gone: {', '.join(missing)}" if missing else ""


class Visitor:
    """Asks politely: robots.txt first, pauses per site, every address once."""

    def __init__(self, *, transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> None:
        self._client = httpx.Client(
            timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=False, transport=transport,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html, application/json, */*;q=0.8", "Accept-Encoding": "identity"},
        )
        self._sleep, self._clock = sleep, clock
        self._last: dict[str, float] = {}
        self._pause: dict[str, float] = {}
        self._robots: dict[str, RobotFileParser | Answer] = {}
        self._seen: dict[tuple[str, int], Answer] = {}

    def close(self) -> None:
        self._client.close()

    def _request(self, url: str, limit: int, headers: dict[str, str]) -> tuple[int, str, bytes]:
        """(status, address of a redirect, first limit bytes)."""
        host = (urlsplit(url).hostname or "").lower()
        if host in self._last:
            wait = self._last[host] + self._pause.get(host, PAUSE_SECONDS) - self._clock()
            if wait > 0:
                self._sleep(wait)
        try:
            with self._client.stream("GET", url, headers=headers) as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    return response.status_code, urljoin(url, response.headers.get("location", "")), b""
                coding = response.headers.get("content-encoding", "identity").strip().lower() or "identity"
                if coding not in ("identity", "gzip"):
                    raise httpx.DecodingError(f"content coding {coding[:40]!r} was not asked for")
                unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS) if coding == "gzip" else None
                body = b""
                for chunk in response.iter_raw():
                    body += unpacker.decompress(chunk, limit - len(body) + 1) if unpacker else chunk
                    if len(body) >= limit:
                        break
                return response.status_code, "", body[:limit]
        finally:
            self._last[host] = self._clock()

    def _closed(self, url: str) -> Answer | None:
        """Why this address is not asked for, or None when robots.txt leaves it open."""
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if host not in self._robots:
            address, status, body = f"https://{host}/robots.txt", 0, b""
            try:
                for _hop in range(HTTP_MAX_REDIRECTS + 1):
                    status, target, body = self._request(address, MAX_ROBOTS_BYTES, {})
                    if not target or not target.startswith("https://") or host_is_denied(urlsplit(target).hostname or ""):
                        break
                    address = target
            except (httpx.HTTPError, httpx.InvalidURL, zlib.error) as exc:
                self._robots[host] = Answer(FAILED, f"robots.txt of {host} cannot be read ({type(exc).__name__}), so nothing was asked. Look again later")
                return self._robots[host]  # type: ignore[return-value]
            if status >= 500 or status == 429:
                self._robots[host] = Answer(FAILED, f"robots.txt of {host} answers HTTP {status}, so nothing was asked. Look again later")
            else:
                rules = RobotFileParser()
                rules.parse(body.decode("utf-8", "replace").splitlines() if status == 200 else [])
                self._robots[host] = rules
                asked = rules.crawl_delay(USER_AGENT)
                self._pause[host] = min(max(PAUSE_SECONDS, float(asked or 0)), LONGEST_PAUSE_SECONDS)
        rules = self._robots[host]
        if isinstance(rules, Answer):
            return rules
        return None if rules.can_fetch(USER_AGENT, url) else Answer(SHUT, f"robots.txt of {host} closes this address for programs")

    def get(self, url: str, limit: int) -> Answer:
        """The first limit bytes at url, and what happened."""
        if (url, limit) not in self._seen:
            self._seen[(url, limit)] = self._get(url, limit)
        return self._seen[(url, limit)]

    def _get(self, url: str, limit: int) -> Answer:
        headers = {"Range": f"bytes=0-{limit - 1}"} if limit == MAX_SAMPLE_BYTES else {}
        current = url
        for _hop in range(HTTP_MAX_REDIRECTS + 1):
            parts = urlsplit(current)
            if parts.scheme != "https" or parts.username or parts.port not in (None, 443):
                return Answer(SKIPPED, f"{current} is not an https address")
            if host_is_denied(parts.hostname or ""):
                return Answer(SHUT, "the clean-room rule excludes this site")
            closed = self._closed(current)
            if closed is not None:
                return closed
            try:
                status, target, body = self._request(current, limit, headers)
            except (httpx.HTTPError, httpx.InvalidURL, zlib.error) as exc:
                return Answer(FAILED, f"{type(exc).__name__}: {str(exc)[:160]}")
            if target:
                current = target
                continue
            if status in (200, 206):
                return Answer(OK, f"moved to {current}" if urlsplit(current)[1:3] != urlsplit(url)[1:3] else "", body)
            if status in (404, 410):
                return Answer(GONE, f"HTTP {status}")
            if status in (401, 403, 407, 451):
                return Answer(SHUT, f"HTTP {status}")
            return Answer(FAILED, f"HTTP {status}")
        return Answer(FAILED, f"more than {HTTP_MAX_REDIRECTS} redirects")


def look_at(source: Source, visitor: Visitor) -> Finding:
    """Ask for the terms and for the start of one list."""
    licence, sample = source.data["licence"], source.data.get("check")
    answer = visitor.get(licence["address"], MAX_TERMS_BYTES)
    terms, terms_detail = answer.status, answer.detail
    if answer.status == OK and "sentence" in licence:
        missing = says(answer.body, licence["sentence"])
        if missing:
            terms, terms_detail = CHANGED, f"no longer on the page: {missing[0][:160]!r}"
    if sample is None or "robots" in source.data["fetch"]:
        return Finding(source.id, source.state, SKIPPED, "no program reads this list", terms, terms_detail)
    answer = visitor.get(sample["address"], MAX_SAMPLE_BYTES)
    data, data_detail = answer.status, answer.detail
    if answer.status == OK:
        problem = shape_problem(answer.body, sample["form"], sample.get("has", ()))
        if problem:
            data, data_detail = CHANGED, problem
    return Finding(source.id, source.state, data, data_detail, terms, terms_detail)


def choose(known: Register, *, ids: Iterable[str] = (), every_green: bool = False) -> list[Source]:
    """The sources to look at: the named ones, or those in use, and with every_green the free ones too."""
    if ids:
        return [known.get(identifier) for identifier in ids]
    return [s for s in known.sources if s.state in OPEN_STATES or (every_green and s.colour == GREEN)]


def check(sources: Iterable[Source], visitor: Visitor, *, each: Callable[[Finding], None] = lambda finding: None) -> dict[str, Any]:
    """Look at every source in turn. Returns a report for people and programs."""
    findings = []
    for source in sources:
        finding = look_at(source, visitor)
        findings.append(finding)
        each(finding)
    return {
        "looked_at": len(findings),
        "fine": sum(f.fine for f in findings),
        "to_look_at": [asdict(f) for f in findings if not f.fine],
        "moved": {f.id: f"{f.terms_detail} {f.data_detail}".strip() for f in findings if f.fine and "moved to" in f.terms_detail + f.data_detail},
    }
