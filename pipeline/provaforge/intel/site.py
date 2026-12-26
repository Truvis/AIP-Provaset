"""A polite reader for one site, with a cache.

What it does for the site:

- it asks for robots.txt first and leaves out what that forbids;
- one request at a time, with a pause between two;
- it asks again only for a report that the site map says has changed, and then with the
  validators of the last answer, so that an unchanged report is not sent again;
- when the site says that it is too much, or fails several times, it asks for nothing
  more in this run.

What it does for us: only https, only one host and only the kinds of addresses that this
stage needs, no redirect, size caps on every answer and on the run.

The cache holds the head lines of a report and the CVE ids below them, and never the
report: the terms of the site ask not to copy it.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable
from xml.etree import ElementTree

import httpx

from .. import config
from ..fetch import PURPOSE_FEED, FetchError, check_url, read_body
from ..util import PipelineError, info, parse_json, parse_rfc3339, pretty_json, rfc3339, sha256_hex, utc_now, warn, write_bytes_atomic
from .addresses import REPORT_ID, page_of, report_of
from .head import Head, parse_head

ROBOTS, INDEX, FEED, SITE_MAP = "robots.txt", "llms.txt", "feed.xml", "sitemap.xml"
PAGES = (ROBOTS, INDEX, FEED, SITE_MAP)
CACHE_FILE = "cache.json"
# Goes up when parse_head sees more than before: a head in the cache has only what it saw then.
CACHE_FORMAT = 2
MAX_FAILURES_IN_A_ROW = 5
LONGEST_PAUSE_SECONDS = 30.0
CLOCK_SKEW = timedelta(hours=1)

_SOURCE_RE = re.compile(rf"[ \t]*- \[({REPORT_ID}) markdown source\]\(([^()\s]{{1,2000}})\)", re.ASCII)
_PAGE_RE = re.compile(rf"- \[({REPORT_ID}) [^\n]*?\]\((https?:[^()\s]{{1,2000}})\)", re.ASCII)


class SiteStopped(Exception):
    """The site asked for a rest, or it does not answer. No more requests in this run."""


@dataclass(frozen=True)
class Listed:
    """A report of the index."""

    report: str
    source: str
    page: str
    changed_on: date | None  # from the site map, None when it does not say


@dataclass(frozen=True)
class Read:
    """The head of a report, and when it was read from the site."""

    head: Head
    read_at: str
    # new: sent by the site in this run. same: asked again, and it has not changed.
    # known: from the cache. The site map names no change since the last time, or the run is offline.
    how: str


class Robots:
    """robots.txt after RFC 9309: the longest rule that fits decides, and a tie allows.

    The parser of the standard library takes the first rule that fits. With "Allow: /"
    on top, as on this site, it would allow everything below.
    """

    def __init__(self, text: str) -> None:
        name = config.USER_AGENT.partition("/")[0].lower()
        groups: dict[str, list[tuple[str, str]]] = {}
        agents: list[str] = []
        in_rules = False
        for line in text.splitlines():
            field, colon, value = line.partition("#")[0].partition(":")
            field, value = field.strip().lower(), value.strip()
            if not colon:
                continue
            if field == "user-agent":
                if in_rules:
                    agents, in_rules = [], False
                agents.append(value.lower())
                groups.setdefault(value.lower(), [])
            else:
                in_rules = True
                for agent in agents:
                    groups[agent].append((field, value))
        rules = groups.get(name, groups.get("*", []))
        self._rules = [(field == "allow", value) for field, value in rules if field in ("allow", "disallow") and value]
        delays = [float(value) for field, value in rules if field == "crawl-delay" and re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,3})?", value, re.ASCII)]
        self.pause = max(delays, default=0.0)

    def allows(self, url: str) -> bool:
        path = "/" + url.split("/", 3)[3]
        best = (-1, True)
        for allowed, rule in self._rules:
            if self._fits(rule, path):
                best = max(best, (len(rule), allowed))
        return best[1]

    @staticmethod
    def _fits(rule: str, path: str) -> bool:
        """"*" stands for any text, "$" at the end for the end of the path."""
        first, *others = rule.removesuffix("$").split("*")
        if not path.startswith(first):
            return False
        at, last = len(first), others.pop() if others and rule.endswith("$") else None
        for part in others:
            found = path.find(part, at)
            if found < 0:
                return False
            at = found + len(part)
        if last is not None:
            return path.endswith(last) and len(path) - len(last) >= at
        return not rule.endswith("$") or at == len(path)


class Site:
    def __init__(
        self,
        cache: Path,
        *,
        offline: bool = False,
        refresh: bool = False,
        pause: float = config.TTI_PAUSE_SECONDS,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if offline and refresh:
            raise PipelineError("--offline and --refresh exclude each other")
        self._cache = Path(cache)
        self._offline, self._refresh = offline, refresh
        self._pause, self._sleep, self.clock = max(pause, 0.0), sleep, clock
        self._policy = config.HostPolicy(advisory_rules=(), feed_hosts=(config.TTI_HOST,))
        self._robots: Robots | None = None
        self._entries = self._load()
        self._failures = 0
        self._stopped = ""
        self.requests = 0
        self.received = 0
        self._client = httpx.Client(
            timeout=config.HTTP_TIMEOUT_SECONDS, follow_redirects=False, transport=transport,
            headers={"User-Agent": config.USER_AGENT, "Accept": "text/markdown, text/plain, text/xml, */*;q=0.1", "Accept-Encoding": "gzip"},
        )

    def close(self) -> None:
        self._client.close()

    # -- the cache -------------------------------------------------------------------------

    def _load(self) -> dict[str, dict[str, Any]]:
        try:
            document = parse_json((self._cache / CACHE_FILE).read_bytes())
            if document["format"] == CACHE_FORMAT and all(isinstance(e, dict) for e in document["entries"].values()):
                return document["entries"]
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass
        warn(f"intel: {self._cache / CACHE_FILE} cannot be used. Everything is read again")
        return {}

    def save(self) -> None:
        """Write the cache. Also called when a run stops early, so that the next one goes on from there."""
        write_bytes_atomic(self._cache / CACHE_FILE, pretty_json({"format": CACHE_FORMAT, "entries": dict(sorted(self._entries.items()))}))

    def forget_others(self, sources: set[str]) -> None:
        """Drop the reports that the index does not list any more."""
        self._entries = {url: entry for url, entry in self._entries.items() if "head" not in entry or url in sources}

    def remember(self, url: str, body: bytes, *, read_at: datetime, etag: str = "", last_modified: str = "") -> dict[str, Any]:
        """Keep what is needed of an answer. Only the head of a report is."""
        entry: dict[str, Any] = {"read_at": rfc3339(read_at), "asked_at": rfc3339(read_at), "etag": etag, "last_modified": last_modified, "sha256": sha256_hex(body)}
        if report_of(url, "md"):
            entry["head"] = parse_head(body).as_dict()
        else:
            entry["text"] = body.decode("utf-8", "replace")
        self._entries[url] = entry
        return entry

    # -- the network -------------------------------------------------------------------------

    def _allowed(self, url: str) -> None:
        check_url(url, self._policy, PURPOSE_FEED)
        if url not in {config.TTI_URL + name for name in PAGES} and report_of(url, "md") is None:
            raise FetchError("url", f"{url} is no page that this stage reads")
        if self._robots is not None and not self._robots.allows(url):
            raise FetchError("robots", f"robots.txt of the site does not allow {url}")

    def _ask(self, url: str, max_bytes: int) -> tuple[dict[str, Any], bool]:
        """(cache entry for a URL after asking the site for it, whether the site sent something new)."""
        self._allowed(url)
        known = self._entries.get(url)
        if self._offline:
            if known is None:
                raise FetchError("offline", f"{url} is not in the cache, and offline mode opens no connection")
            return known, False
        if self._stopped:
            raise SiteStopped(self._stopped)
        headers = {}
        if known:
            if known.get("etag"):
                headers["If-None-Match"] = known["etag"]
            if known.get("last_modified"):
                headers["If-Modified-Since"] = known["last_modified"]
        if self.requests:
            self._sleep(self._pause)
        self.requests += 1
        try:
            with self._client.stream("GET", url, headers=headers) as answer:
                status = answer.status_code
                if status == 304 and headers:
                    self._failures = 0
                    known["asked_at"] = rfc3339(self.clock())  # type: ignore[index]
                    return known, False  # type: ignore[return-value]
                if status in (429, 503):
                    self._stopped = f"the site answered with HTTP {status} and asks for a rest"
                    raise SiteStopped(self._stopped)
                if status != 200:
                    what = "a redirect, and none is followed" if 300 <= status < 400 else f"HTTP {status}"
                    raise FetchError("gone" if status in (404, 410) else "http_status", f"{url}: {what}", status=status)
                body = read_body(answer, url, min(max_bytes, config.MAX_TTI_RUN_BYTES - self.received))
                etag, last_modified = answer.headers.get("etag", "")[:200], answer.headers.get("last-modified", "")[:100]
        except httpx.HTTPError as exc:
            self._fail(FetchError("network", f"{url}: {type(exc).__name__}"))
        except FetchError as exc:
            if exc.status is not None and exc.status >= 500:
                self._fail(exc)
            raise
        self._failures = 0
        self.received += len(body)
        return self.remember(url, body, read_at=self.clock(), etag=etag, last_modified=last_modified), True

    def _fail(self, exc: FetchError) -> None:
        self._failures += 1
        if self._failures >= MAX_FAILURES_IN_A_ROW:
            self._stopped = f"{self._failures} requests in a row failed, the last one with: {exc}"
        raise exc

    # -- the pages ------------------------------------------------------------------------------

    def _page(self, name: str) -> str:
        try:
            return self._ask(config.TTI_URL + name, config.MAX_TTI_PAGE_BYTES)[0]["text"]
        except (FetchError, SiteStopped) as exc:
            raise PipelineError(f"{config.TTI_URL}{name} cannot be read, so nothing was changed: {exc}") from None

    def open(self) -> None:
        """Read robots.txt. A site without one allows everything."""
        try:
            text = self._ask(config.TTI_URL + ROBOTS, config.MAX_TTI_PAGE_BYTES)[0]["text"]
        except FetchError as exc:
            if exc.kind != "gone":
                raise PipelineError(f"{config.TTI_URL}{ROBOTS} cannot be read, so nothing else was asked for: {exc}") from None
            text = ""
        except SiteStopped as exc:
            raise PipelineError(f"{exc}, so nothing was read") from None
        self._robots = Robots(text)
        self._pause = min(max(self._pause, self._robots.pause), LONGEST_PAUSE_SECONDS)

    def feed(self) -> tuple[str, set[str]]:
        """(when the site was built last, the addresses of the report pages in the feed)."""
        root = _xml(self._page(FEED), FEED)
        built = root.findtext("./channel/lastBuildDate") or ""
        try:
            moment = parsedate_to_datetime(built.strip())
            if moment.tzinfo is None:
                raise ValueError("no time zone")
        except (TypeError, ValueError):
            raise PipelineError(f"{FEED} does not say when the site was built ({built.strip()[:60]!r}), so nothing was changed") from None
        now = self.clock()
        if moment > now + CLOCK_SKEW:
            raise PipelineError(f"{FEED} says that the site was built at {rfc3339(moment)}, and that is in the future. Nothing was changed")
        links = {(item.findtext("link") or "").strip() for item in root.iterfind("./channel/item")}
        return rfc3339(min(moment, now)), {link for link in links if report_of(link, "html")}

    def reports(self) -> tuple[list[Listed], list[str]]:
        """(the reports of the index in order of their id, what in the index cannot be used)."""
        changed: dict[str, date | None] = {}
        for entry in _xml(self._page(SITE_MAP), SITE_MAP).iterfind("{*}url"):
            page = (entry.findtext("{*}loc") or "").strip()
            try:
                changed[page] = date.fromisoformat((entry.findtext("{*}lastmod") or "").strip()[:10])
            except ValueError:
                changed[page] = None
        problems: list[str] = []
        pages: dict[str, set[str]] = {}
        sources: dict[str, set[str]] = {}
        for line in self._page(INDEX).splitlines():
            if match := _SOURCE_RE.match(line):
                sources.setdefault(match.group(1), set()).add(match.group(2))
            elif match := _PAGE_RE.match(line):
                pages.setdefault(match.group(1), set()).add(match.group(2))
        if len(sources) > config.MAX_TTI_REPORTS:
            raise PipelineError(f"{INDEX} lists {len(sources)} reports, over the cap of {config.MAX_TTI_REPORTS}. Nothing was changed")
        out = []
        for report in sorted(sources.keys() | pages.keys(), key=_order):
            listed = sources.get(report, set())
            source = next(iter(listed)) if len(listed) == 1 else ""
            if len(listed) != 1:
                problems.append(f"{report}: the index names {len(listed) or 'no'} source{'s' if len(listed) != 1 else ''}")
            elif report_of(source, "md") != report:
                problems.append(f"{report}: the address of the source is not one of this report on {config.TTI_HOST} over https")
            elif pages.get(report) != {page_of(source)}:
                problems.append(f"{report}: the index names another page than the one that belongs to the source")
            else:
                out.append(Listed(report, source, page_of(source), changed.get(page_of(source))))
        if not out:
            raise PipelineError(f"{INDEX} lists no report that can be read. It may have another form now. Nothing was changed")
        return out, problems

    def report(self, listed: Listed) -> Read:
        """The head of one report. Raises FetchError or SiteStopped."""
        known = self._entries.get(listed.source)
        if known and "head" in known and not self._refresh and self._unchanged(known, listed.changed_on):
            self._allowed(listed.source)
            return Read(Head.from_dict(known["head"]), known["read_at"], "known")
        entry, new = self._ask(listed.source, config.MAX_TTI_REPORT_BYTES)
        return Read(Head.from_dict(entry["head"]), entry["read_at"], "new" if new else "known" if self._offline else "same")

    def last(self, listed: Listed) -> Read | None:
        """What the cache has of a report that cannot be asked for now."""
        known = self._entries.get(listed.source)
        return Read(Head.from_dict(known["head"]), known["read_at"], "known") if known and "head" in known else None

    @staticmethod
    def _unchanged(known: dict[str, Any], changed_on: date | None) -> bool:
        """The site map knows days and no hours, in a time zone it does not name. So a report counts as
        unchanged only when the site was asked more than a day after the day of its last change."""
        try:
            return changed_on is not None and parse_rfc3339(known["asked_at"]).date() > changed_on + timedelta(days=1)
        except (KeyError, ValueError):
            return False


def _order(report: str) -> tuple[str, int]:
    _, day, number = report.split("-")
    return day, int(number)


def _xml(text: str, name: str) -> ElementTree.Element:
    """An XML document without a document type: entities could make it grow or read files."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise PipelineError(f"{name} has a document type definition. It is not read, and nothing was changed")
    try:
        return ElementTree.fromstring(text.encode("utf-8"))
    except (ElementTree.ParseError, ValueError, RecursionError) as exc:
        raise PipelineError(f"{name} is not XML, so nothing was changed: {exc}") from None


def report_requests(site: Site) -> None:
    info(f"intel: {site.requests} requests, {site.received / 1e6:.1f} MB")


