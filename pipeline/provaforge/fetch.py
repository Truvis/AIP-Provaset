"""Fetching with a host policy, size caps and an on-disk cache.

Every network read of the pipeline goes through a Fetcher. The HTTP
implementation refuses hosts outside the policy before it connects, follows
redirects by hand so each hop is checked, reads at most the stated number of
bytes, and keeps bodies in a cache directory so a stage can be re-run without
fetching again.
"""

from __future__ import annotations

import json
import re
import zlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Protocol
from urllib.parse import unquote, urljoin

import httpx

from . import register
from .config import (
    HTTP_CACHE_TTL_SECONDS,
    HTTP_MAX_REDIRECTS,
    HTTP_TIMEOUT_SECONDS,
    USER_AGENT,
    HostPolicy,
    host_is_denied,
)
from .util import parse_rfc3339, rfc3339, sha256_hex, split_url, utc_now, write_bytes_atomic, write_json

PURPOSE_FEED = "feed"
PURPOSE_ADVISORY = "advisory"


class FetchError(Exception):
    """A fetch failed. kind is a short code that ends up in the evidence bundle."""

    def __init__(self, kind: str, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.status = status


@dataclass(frozen=True)
class FetchResult:
    url: str
    final_url: str
    status: int
    content_type: str
    body: bytes
    fetched_at: str
    sha256: str
    from_cache: bool = False


class Fetcher(Protocol):
    def get(self, url: str, *, max_bytes: int, purpose: str) -> FetchResult:
        """Return the body at url or raise FetchError. Never returns a partial body."""
        ...


def normalise_url(url: str) -> str:
    """Trim a URL and move plain http to https. The pipeline never fetches over plain http."""
    url = url.strip()
    if url.lower().startswith("http://"):
        url = "https://" + url[len("http://") :]
    return url


def check_url(url: str, policy: HostPolicy, purpose: str, *, redirect: bool = False) -> None:
    """Raise FetchError unless the policy allows this URL for this purpose.

    The path is judged as the HTTP client will send it. A path with "." or
    ".." segments, plain or percent-encoded, is refused: the client resolves
    them after the check, and a rule for one mailing list would let another
    one through.
    """
    parts = split_url(url)
    if parts is None or re.search(r"[\x00-\x20\x7f\\]", url):
        raise FetchError("url", f"{url!r} is not a usable URL")
    if parts.scheme != "https":
        raise FetchError("scheme", f"{url}: only https is fetched")
    if parts.username or parts.password:
        raise FetchError("userinfo", f"{url}: a URL with credentials is refused")
    host = (parts.hostname or "").lower()
    if not host:
        raise FetchError("host", f"{url}: no host")
    if parts.port not in (None, 443):
        raise FetchError("port", f"{url}: only the default port is fetched")
    if host_is_denied(host):
        raise FetchError("denied_host", f"{host} is excluded by the clean-room rule")
    try:
        sent = httpx.URL(url)
        path = sent.raw_path.decode("ascii").partition("?")[0]
    except (httpx.InvalidURL, ValueError):
        raise FetchError("url", f"{url!r} is not a usable URL") from None
    decoded = unquote(unquote(parts.path))
    if any(segment in (".", "..") for segment in re.split(r"[/\\]", decoded)) or (sent.host or "").lower() != host:
        raise FetchError("url", f"{url}: a path with . or .. segments is refused")
    if purpose == PURPOSE_FEED:
        if not policy.allows_feed(host):
            kind, what = ("redirect_host", "redirect to ") if redirect else ("host_not_allowed", "")
            raise FetchError(kind, f"{what}{host} is not a feed host")
        try:
            register.load().check_fetch(url)
        except register.NotAllowed as exc:
            raise FetchError("not_registered", str(exc)) from None
    elif purpose == PURPOSE_ADVISORY:
        if policy.advisory_rank(host, path) is None:
            if redirect:
                raise FetchError("redirect_host", f"redirect to {url} is outside the advisory allowlist")
            raise FetchError("host_not_allowed", f"{url} is not on the advisory allowlist")
        try:
            register.load().check_page(url, named=host in policy.extra_advisory_hosts)
        except register.NotAllowed as exc:
            raise FetchError("not_registered", str(exc)) from None
    else:
        raise FetchError("purpose", f"unknown fetch purpose {purpose!r}")


def _read_body(response: httpx.Response, url: str, max_bytes: int) -> bytes:
    """The decoded body, never more than max_bytes of it in memory.

    The body is read as it comes over the wire and decompressed here in
    pieces that cannot pass the cap. The client library would decode every
    coding a server names and hold a whole decoded chunk, so a few kilobytes
    could grow to gigabytes before a cap is looked at. One layer of gzip is
    what the request asks for and all that is accepted.
    """
    coding = response.headers.get("content-encoding", "").strip().lower()
    if coding not in ("", "identity", "gzip", "x-gzip"):
        raise FetchError("encoding", f"{url}: content coding {coding[:60]!r} was not asked for")
    declared = response.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise FetchError("too_large", f"{url}: {declared} bytes is over the cap of {max_bytes}")
    over = FetchError("too_large", f"{url}: body is over the cap of {max_bytes} bytes")

    def new_decoder():
        return zlib.decompressobj(16 + zlib.MAX_WBITS)

    decoder = new_decoder() if coding in ("gzip", "x-gzip") else None
    parts: list[bytes] = []
    received = total = 0
    for chunk in response.iter_raw():
        received += len(chunk)
        if received > max_bytes:
            raise over
        if decoder is None:
            total += len(chunk)
            parts.append(chunk)
            continue
        while chunk:
            if decoder.eof:
                decoder = new_decoder()  # a gzip body may have several members
            try:
                out = decoder.decompress(chunk, max_bytes - total + 1)
            except zlib.error as exc:
                raise FetchError("encoding", f"{url}: the gzip body is damaged: {exc}") from None
            total += len(out)
            if total > max_bytes:
                raise over
            parts.append(out)
            chunk = decoder.unused_data if decoder.eof else decoder.unconsumed_tail
    if decoder is not None and received and not decoder.eof:
        raise FetchError("encoding", f"{url}: the gzip body ends early")
    return b"".join(parts)


class HttpFetcher:
    """Fetcher over HTTPS with policy checks, size caps and a cache directory.

    With offline set, only the cache answers, whatever the age of an entry,
    and a URL that is not in it fails with the kind "offline".
    """

    def __init__(
        self,
        policy: HostPolicy,
        cache_dir: Path | None = None,
        *,
        ttl_seconds: int = HTTP_CACHE_TTL_SECONDS,
        refresh: bool = False,
        offline: bool = False,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._policy = policy
        self._cache_dir = cache_dir
        self._ttl = ttl_seconds
        if offline and refresh:
            raise ValueError("offline and refresh exclude each other")
        self._refresh = refresh
        self._offline = offline
        self._clock = clock
        self._client = httpx.Client(
            timeout=HTTP_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json, text/html;q=0.9, text/plain;q=0.8",
                     "Accept-Encoding": "gzip"},
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    # -- cache ---------------------------------------------------------------

    def _cache_paths(self, url: str) -> tuple[Path, Path] | None:
        if self._cache_dir is None:
            return None
        key = sha256_hex(url.encode("utf-8"))
        return self._cache_dir / f"{key}.body", self._cache_dir / f"{key}.meta.json"

    def _from_cache(self, url: str, max_bytes: int) -> FetchResult | None:
        paths = self._cache_paths(url)
        if paths is None or self._refresh:
            return None
        body_path, meta_path = paths
        if not (body_path.is_file() and meta_path.is_file()):
            return None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            age = (self._clock() - parse_rfc3339(meta["fetched_at"])).total_seconds()
            if meta.get("url") != url:
                return None
            if not self._offline and (age > self._ttl or age < -300):
                return None
            if body_path.stat().st_size > max_bytes:
                return None
            body = body_path.read_bytes()
            if sha256_hex(body) != meta["sha256"]:
                return None
        except (OSError, ValueError, KeyError):
            return None
        return FetchResult(
            url=url,
            final_url=meta.get("final_url", url),
            status=int(meta.get("status", 200)),
            content_type=meta.get("content_type", ""),
            body=body,
            fetched_at=meta["fetched_at"],
            sha256=meta["sha256"],
            from_cache=True,
        )

    def _to_cache(self, result: FetchResult) -> None:
        paths = self._cache_paths(result.url)
        if paths is None:
            return
        body_path, meta_path = paths
        write_bytes_atomic(body_path, result.body)
        write_json(
            meta_path,
            {
                "url": result.url,
                "final_url": result.final_url,
                "status": result.status,
                "content_type": result.content_type,
                "fetched_at": result.fetched_at,
                "sha256": result.sha256,
                "bytes": len(result.body),
            },
        )

    # -- network -------------------------------------------------------------

    def get(self, url: str, *, max_bytes: int, purpose: str) -> FetchResult:
        url = normalise_url(url)
        check_url(url, self._policy, purpose)
        cached = self._from_cache(url, max_bytes)
        if cached is not None:
            if cached.final_url != url:
                # The policy may have changed since the redirect was followed.
                check_url(cached.final_url, self._policy, purpose, redirect=True)
            return cached
        if self._offline:
            raise FetchError("offline", f"{url}: not in the HTTP cache, and offline mode opens no connection")

        current = url
        for _hop in range(HTTP_MAX_REDIRECTS + 1):
            try:
                with self._client.stream("GET", current) as response:
                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("location", "")
                        if not location:
                            raise FetchError("redirect", f"{current}: redirect without a location")
                        target = normalise_url(urljoin(current, location))
                        check_url(target, self._policy, purpose, redirect=True)
                        current = target
                        continue
                    if response.status_code != 200:
                        raise FetchError(
                            "http_status", f"{current}: HTTP {response.status_code}", status=response.status_code
                        )
                    body = _read_body(response, current, max_bytes)
                    result = FetchResult(
                        url=url,
                        final_url=current,
                        status=200,
                        content_type=response.headers.get("content-type", ""),
                        body=body,
                        fetched_at=rfc3339(self._clock()),
                        sha256=sha256_hex(body),
                    )
            except (httpx.InvalidURL, ValueError) as exc:
                raise FetchError("url", f"{current!r} is not a usable URL: {exc}") from exc
            except httpx.HTTPError as exc:
                raise FetchError("network", f"{current}: {type(exc).__name__}: {exc}") from exc
            self._to_cache(result)
            return result
        raise FetchError("redirect", f"{url}: more than {HTTP_MAX_REDIRECTS} redirects")
