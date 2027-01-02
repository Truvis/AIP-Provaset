"""Stage 2, research: the evidence bundle for one CVE.

The bundle is a directory of files plus bundle.json, which lists every item
with its URL, fetch time and sha256. Structured feeds are kept as trimmed
JSON for the rows stage. Text for the model and for quote checks is kept as
plain text files. Fetched text is data: it is stored, hashed and read, never
executed, and links inside it are never followed.
"""

from __future__ import annotations

import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import __version__, config, repairs
from .config import HostPolicy
from .feeds import alpine, debian, kev, osv, redhat, redhat_vex
from .feeds import cve as cve_feed
from .fetch import PURPOSE_ADVISORY, PURPOSE_FEED, FetchError, Fetcher, FetchResult, normalise_url
from .htmltext import body_to_text, decode_body, hidden_text
from .scope import Scope
from .util import (
    PipelineError,
    canonical_json,
    host_of,
    normalize_ws,
    parse_json,
    read_json,
    require_cve_id,
    rfc3339,
    sha256_hex,
    split_url,
    utc_now,
    write_json,
    write_text,
)
from .workdir import WorkDir

KIND_CVE = "cve_record"
KIND_KEV = "kev"
KIND_DEBIAN = "debian_tracker"
KIND_ELTS = "debian_elts"
KIND_REDHAT = "redhat"
KIND_REDHAT_VEX = "redhat_vex"
KIND_ALPINE = "alpine_secdb"
KIND_OSV = "osv_ubuntu"
KIND_ADVISORY = "advisory"
KIND_REPAIR = "repair"  # the change in the source that ended the flaw (repairs.py)
KIND_LIST = "list"

# The feeds a detection is built from. When one of them fails, a missing row or
# "kev": false says nothing about the vulnerability.
REQUIRED_FEEDS = (KIND_KEV, KIND_DEBIAN, KIND_REDHAT, KIND_ALPINE, KIND_OSV)

# Red Hat's majors whose rows come from the VEX document. It has the module
# streams, which the Security Data API names without the version of a package.
VEX_MAJORS = ("8", "9", "10")

# Stands where text of a long page was left out. A quote may not run over it.
OMISSION_MARK = "[... text left out by the pipeline ...]"


def select_text(text: str, cve_id: str, limit: int) -> tuple[str, str]:
    """At most about limit characters of a page, and how they were chosen.

    A security page of a large project lists years of flaws, and the one that
    matters can be anywhere in it. When a page is too long the passages around
    each mention of the CVE id are kept, with the start of the page before
    them for its headings. A page that never names the CVE is cut at the end.
    Returns (text, "whole" | "mentions" | "start").
    """
    if len(text) <= limit:
        return text, "whole"
    mentions = [m.start() for m in re.finditer(re.escape(cve_id) + r"(?![0-9])", text, re.IGNORECASE)]
    if not mentions:
        return text[:limit] + "\n" + OMISSION_MARK, "start"
    head = min(1000, limit // 10)
    budget = limit - head
    # The text after a mention describes it more often than the text before.
    before, after = 2000, 8000
    while True:
        spans: list[list[int]] = [[0, head]]
        for position in mentions:
            start, end = max(0, position - before), min(len(text), position + after)
            if start <= spans[-1][1]:
                spans[-1][1] = max(spans[-1][1], end)
            else:
                spans.append([start, end])
        # 800: both edges of a passage may move by up to 400 characters below.
        if sum(end - start + 800 for start, end in spans) <= budget + head or after <= 400:
            break
        before, after = before * 3 // 4, after * 3 // 4
    parts: list[str] = []
    used = 0
    for start, end in spans:
        # Whole lines, so that no word is cut in two at an edge.
        if start > 0:
            start = text.rfind("\n", 0, start) + 1 if start - text.rfind("\n", 0, start) < 400 else start
        if end < len(text):
            newline = text.find("\n", end)
            end = newline if 0 <= newline - end < 400 else end
        if used + end - start > limit and len(parts) > 1:
            break  # more mentions than fit even as short passages
        parts.append(text[start:end].strip("\n"))
        used += end - start
    return ("\n" + OMISSION_MARK + "\n").join(parts) + "\n" + OMISSION_MARK, "mentions"


class _Bundle:
    """Collects evidence items and writes their files."""

    def __init__(self, directory: Path, cve_id: str) -> None:
        self.directory = directory
        self.cve_id = cve_id
        self.items: list[dict[str, Any]] = []

    def _next_id(self) -> str:
        return f"e{len(self.items) + 1:02d}"

    def add(
        self,
        kind: str,
        url: str,
        result: FetchResult | None,
        *,
        status: str = "ok",
        error: str = "",
        data: Any = None,
        text: str | None = None,
    ) -> dict[str, Any]:
        item_id = self._next_id()
        item: dict[str, Any] = {"id": item_id, "kind": kind, "url": url, "status": status}
        if error:
            item["error"] = error
        if result is not None:
            item.update(
                final_url=result.final_url,
                fetched_at=result.fetched_at,
                sha256=result.sha256,
                bytes=len(result.body),
                content_type=result.content_type,
            )
        if data is not None:
            name = f"{item_id}.json"
            write_json(self.directory / name, data)
            item["data_file"] = name
        if text is not None and text.strip():
            total = len(text)
            text, selection = select_text(text, self.cve_id, config.MAX_ITEM_TEXT_CHARS)
            name = f"{item_id}.txt"
            write_text(self.directory / name, text)
            item["text_file"] = name
            item["text_chars"] = len(text)
            item["truncated"] = selection != "whole"
            if selection != "whole":
                item["text_total_chars"] = total
                item["text_selection"] = selection
        self.items.append(item)
        return item


def _fetch_json(fetcher: Fetcher, url: str, max_bytes: int) -> tuple[FetchResult, Any]:
    result = fetcher.get(url, max_bytes=max_bytes, purpose=PURPOSE_FEED)
    try:
        return result, parse_json(result.body)
    except ValueError as exc:
        raise FetchError("not_json", f"{url}: not JSON: {exc}") from exc


# The Debian dump is about 100 MB of JSON. One parsed copy is kept per process,
# keyed by the body hash, so a run over many CVEs parses it once.
_DEBIAN_PARSED: dict[str, Any] = {}


def _fetch_debian(fetcher: Fetcher) -> tuple[FetchResult, Any]:
    url = config.DEBIAN_TRACKER_DATA_URL
    result = fetcher.get(url, max_bytes=config.MAX_DEBIAN_TRACKER_BYTES, purpose=PURPOSE_FEED)
    if result.sha256 not in _DEBIAN_PARSED:
        try:
            document = parse_json(result.body)
        except ValueError as exc:
            raise FetchError("not_json", f"{url}: not JSON: {exc}") from exc
        _DEBIAN_PARSED.clear()
        _DEBIAN_PARSED[result.sha256] = document
    return result, _DEBIAN_PARSED[result.sha256]


# The tracker for Debian 9, 10 and 11 has 162 MB. It is read package by package and never held as a whole: what it says about the
# three releases is kept in a short form, keyed by the body hash, so that a run over many flaws reads it once.
_ELTS_READ: dict[str, dict[str, dict[str, dict[str, tuple[str, ...]]]]] = {}
_ELTS_SAYS = ("status", "fixed_version", "urgency")


def _fetch_elts(fetcher: Fetcher, cve_id: str) -> tuple[FetchResult, dict[str, Any]]:
    """What the tracker for Debian 9, 10 and 11 says about one flaw, in the form of Debian's own."""
    from .bundles import elts
    from .bundles.model import FeedError

    url = config.ELTS_TRACKER_DATA_URL
    result = fetcher.get(url, max_bytes=config.MAX_DEBIAN_TRACKER_BYTES, purpose=PURPOSE_FEED)
    if result.sha256 not in _ELTS_READ:
        flaws: dict[str, dict[str, dict[str, tuple[str, ...]]]] = {}
        with tempfile.NamedTemporaryFile(prefix="provaforge-elts-") as file:
            file.write(result.body)
            file.flush()
            try:
                for package, entries in elts.members(Path(file.name), config.MAX_ARCHIVE_MEMBER_BYTES):
                    for name, entry in entries.items() if isinstance(entries, dict) else ():
                        releases = entry.get("releases") if isinstance(entry, dict) else None
                        said = {code: tuple(sys.intern(str(releases[code].get(k) or "")) for k in _ELTS_SAYS) for code in debian.OLDER if isinstance(releases.get(code), dict)} if isinstance(releases, dict) else {}
                        if said:
                            flaws.setdefault(name, {})[package] = said
            except FeedError as exc:
                raise FetchError("not_json", f"{url}: {exc}") from exc
        _ELTS_READ.clear()
        _ELTS_READ[result.sha256] = flaws
    found = _ELTS_READ[result.sha256].get(cve_id, {})
    return result, {package: {"releases": {code: {k: v for k, v in zip(_ELTS_SAYS, words) if v} for code, words in said.items()}} for package, said in found.items()}


def advisory_candidates(urls: list[str], policy: HostPolicy) -> list[str]:
    """Choose which referenced pages to fetch.

    Only URLs the host policy allows are kept. They are ordered by the
    policy's priority, then by first appearance, and capped per host and in
    total so one record with a hundred references cannot cause a hundred
    fetches.
    """
    ranked: list[tuple[int, int, str]] = []
    seen: set[str] = set()
    for position, raw in enumerate(urls):
        url = normalise_url(raw)
        parts = split_url(url)
        if parts is None or parts.scheme != "https" or not parts.hostname:
            continue
        rank = policy.advisory_rank(parts.hostname, parts.path)
        key = url.split("#", 1)[0]
        if rank is None or key in seen:
            continue
        seen.add(key)
        ranked.append((rank, position, key))
    ranked.sort()
    chosen: list[str] = []
    per_host: dict[str, int] = {}
    for _rank, _position, url in ranked:
        host = host_of(url)
        if per_host.get(host, 0) >= config.MAX_ADVISORY_PAGES_PER_HOST:
            continue
        if len(chosen) >= config.MAX_ADVISORY_PAGES:
            break
        per_host[host] = per_host.get(host, 0) + 1
        chosen.append(url)
    return chosen


def _add_repairs(bundle: _Bundle, fetcher: Fetcher, repair: Callable[[repairs.Address], FetchResult], references: list[str]) -> None:
    """The changes in the source that ended the flaw. They stand last, so that the ids of all other items stay."""
    page = config.DEBIAN_TRACKER_CVE_URL.format(id=bundle.cve_id)
    notes = ""
    try:
        result = fetcher.get(page, max_bytes=config.MAX_SMALL_FEED_BYTES, purpose=PURPOSE_FEED)
        notes = decode_body(result.body, result.content_type)
    except FetchError as exc:
        if exc.status != 404:  # its notes name the repair, so somebody has to know that nobody has seen them
            bundle.add(KIND_REPAIR, page, None, status="failed", error=f"the notes that name the repair: {exc}")
    read = [(str(item["url"]), (bundle.directory / item["text_file"]).read_text(encoding="utf-8")) for item in bundle.items if item["kind"] == KIND_ADVISORY and item.get("text_file")]
    found, failed = repairs.gather(repairs.named(references, notes, read), repair)
    for change in found:
        bundle.add(KIND_REPAIR, change.url, change, text=repairs.text(change))
    for wanted, error in failed if not found else []:  # one of several branches is enough
        bundle.add(KIND_REPAIR, wanted.page, None, status="failed", error=str(error))


def research(
    work: Path,
    cve_id: str,
    *,
    fetcher: Fetcher,
    scope: Scope,
    policy: HostPolicy | None = None,
    extra_urls: list[str] | None = None,
    lists: Path | None = None,
    now: datetime | None = None,
    repair: Callable[[repairs.Address], FetchResult] | None = None,
) -> dict[str, Any]:
    """Build <work>/<id>/evidence/ and return the bundle index.

    repair fetches the change that ended the flaw, by the addresses that the
    record, the feeds and Debian's tracker name. Without it none is looked for.

    lists is a directory made by "provaforge lists build". What the lists say
    about the CVE is added as data for the reviewer. The model does not see it.

    A feed that has nothing for the CVE (HTTP 404) is recorded as absent. A
    feed or page that fails is recorded as failed with the reason. Only a
    missing or unpublished CVE record stops the stage.
    """
    require_cve_id(cve_id)
    layout = WorkDir(Path(work)).cve(cve_id)
    policy = policy or HostPolicy(extra_advisory_hosts=scope.advisory_hosts)
    bundle = _Bundle(layout.evidence, cve_id)
    layout.evidence.mkdir(parents=True, exist_ok=True)
    for stale in layout.evidence.glob("e[0-9][0-9].*"):
        stale.unlink()
    moment = now or utc_now()
    reference_urls: list[str] = []

    # 1. The CVE record. Without it there is nothing to research.
    cve_url = config.CVE_RECORD_URL.format(id=cve_id)
    try:
        result, document = _fetch_json(fetcher, cve_url, config.MAX_CVE_RECORD_BYTES)
    except FetchError as exc:
        raise PipelineError(f"{cve_id}: cannot fetch the CVE record: {exc}") from exc
    record = cve_feed.parse_cve_record(document)
    if record.id != cve_id:
        raise PipelineError(f"{cve_id}: the CVE record names {record.id!r}")
    if record.state != "PUBLISHED":
        raise PipelineError(f"{cve_id}: the CVE record is in state {record.state!r}, not PUBLISHED")
    bundle.add(KIND_CVE, cve_url, result, data=document, text=cve_feed.record_text(record))
    reference_urls.extend(record.references)
    dropped = record.dropped_references

    # 2. CISA KEV.
    kev_entry = None
    try:
        result, document = _fetch_json(fetcher, config.KEV_URL, config.MAX_SMALL_FEED_BYTES)
        kev_entry = kev.find(document, cve_id)
        bundle.add(KIND_KEV, config.KEV_URL, result, data={"listed": kev_entry is not None, "entry": kev_entry})
    except FetchError as exc:
        bundle.add(KIND_KEV, config.KEV_URL, None, status="failed", error=str(exc))

    # 3. Debian security tracker.
    try:
        result, document = _fetch_debian(fetcher)
        entries = debian.extract_cve(document, cve_id) if isinstance(document, dict) else {}
        bundle.add(KIND_DEBIAN, config.DEBIAN_TRACKER_DATA_URL, result, status="ok" if entries else "absent", data=entries or None)
    except FetchError as exc:
        bundle.add(KIND_DEBIAN, config.DEBIAN_TRACKER_DATA_URL, None, status="failed", error=str(exc))

    # 4. Red Hat Security Data API.
    redhat_url = config.REDHAT_CVE_URL.format(id=cve_id)
    redhat_cvss = None
    try:
        result, document = _fetch_json(fetcher, redhat_url, config.MAX_SMALL_FEED_BYTES)
        if not isinstance(document, dict):
            raise FetchError("not_json", f"{redhat_url}: not a JSON object")
        urls, removed = cve_feed.clean_urls(redhat.references(document))
        reference_urls.extend(urls)
        dropped += removed
        redhat_cvss = redhat.cvss(document)
        bundle.add(KIND_REDHAT, redhat_url, result, data=document, text=redhat.text_for_model(document))
    except FetchError as exc:
        absent = exc.status == 404
        bundle.add(KIND_REDHAT, redhat_url, None, status="absent" if absent else "failed", error="" if absent else str(exc))

    # 5. Alpine secdb, one file per release and repository.
    for release in scope.alpine_releases:
        for repo in config.ALPINE_REPOS:
            url = config.ALPINE_SECDB_URL.format(release=release, repo=repo)
            try:
                result, document = _fetch_json(fetcher, url, config.MAX_SMALL_FEED_BYTES)
                trimmed = alpine.trim(document, [cve_id]) if isinstance(document, dict) else {"packages": []}
                has_fix = bool(trimmed.get("packages"))
                bundle.add(KIND_ALPINE, url, result, status="ok" if has_fix else "absent", data=trimmed if has_fix else None)
            except FetchError as exc:
                absent = exc.status == 404
                bundle.add(KIND_ALPINE, url, None, status="absent" if absent else "failed", error="" if absent else str(exc))

    # 6. OSV record for Ubuntu.
    osv_url = config.OSV_UBUNTU_URL.format(id=cve_id)
    try:
        result, document = _fetch_json(fetcher, osv_url, config.MAX_SMALL_FEED_BYTES)
        if not isinstance(document, dict):
            raise FetchError("not_json", f"{osv_url}: not a JSON object")
        urls, removed = cve_feed.clean_urls(osv.references(document))
        reference_urls.extend(urls)
        dropped += removed
        bundle.add(KIND_OSV, osv_url, result, data=document)
    except FetchError as exc:
        absent = exc.status == 404
        bundle.add(KIND_OSV, osv_url, None, status="absent" if absent else "failed", error="" if absent else str(exc))

    # 7. Referenced advisory pages from the allowlist, as text.
    extras, removed = cve_feed.clean_urls(list(scope.extra_advisories.get(cve_id, ())) + list(extra_urls or []))
    dropped += removed
    pages: set[str] = set()
    for url in advisory_candidates(reference_urls + extras, policy):
        try:
            result = fetcher.get(url, max_bytes=config.MAX_ADVISORY_BYTES, purpose=PURPOSE_ADVISORY)
            # The evidence is what the page at the end of a redirect says, so
            # that address is the one a quote names.
            page = result.final_url or url
            if page in pages:
                continue
            pages.add(page)
            text = body_to_text(result.body, result.content_type)
            if not text.strip():
                item = bundle.add(KIND_ADVISORY, page, result, status="failed", error="no text in the page")
            else:
                item = bundle.add(KIND_ADVISORY, page, result, text=text)
                unseen = hidden_text(result.body, result.content_type)
                if unseen:
                    item["hidden_text"] = unseen
            if page != url:
                item["requested_url"] = url
        except FetchError as exc:
            bundle.add(KIND_ADVISORY, url, None, status="failed", error=str(exc))

    # 8. Red Hat's VEX document, for the rows only. It stands last so that the
    # ids of the text documents above, which a recorded draft names, stay.
    vex_url = config.REDHAT_VEX_URL.format(year=cve_id[4:8], name=cve_id.lower())
    try:
        result, document = _fetch_json(fetcher, vex_url, config.MAX_VEX_DOCUMENT_BYTES)
        try:
            if redhat_vex.cve_of(document) != cve_id:
                raise redhat_vex.NotVex(f"it names {redhat_vex.cve_of(document)}")
            redhat_vex.statements(document, VEX_MAJORS)
            trimmed = redhat_vex.trim(document, VEX_MAJORS)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise FetchError("not_vex", f"{vex_url}: not a VEX document of the known form: {exc}") from exc
        bundle.add(KIND_REDHAT_VEX, vex_url, result, data=trimmed)
    except FetchError as exc:
        absent = exc.status == 404
        bundle.add(KIND_REDHAT_VEX, vex_url, None, status="absent" if absent else "failed", error="" if absent else str(exc))

    # 9. Debian 9, 10 and 11, which Debian's own tracker has dropped. For the rows only, and at the end for the same reason.
    try:
        result, entries = _fetch_elts(fetcher, cve_id)
        bundle.add(KIND_ELTS, config.ELTS_TRACKER_DATA_URL, result, status="ok" if entries else "absent", data=entries or None)
    except FetchError as exc:
        bundle.add(KIND_ELTS, config.ELTS_TRACKER_DATA_URL, None, status="failed", error=str(exc))

    # 10. What the lists say. Nothing is fetched for it.
    if lists is not None:
        from .lists.use import Lists

        for name, part in Lists(lists).about(cve_id).items():
            if name != "id":
                bundle.add(KIND_LIST, part["sources"][0]["url"], None, data={"list": name, **part})

    if repair is not None:
        _add_repairs(bundle, fetcher, repair, reference_urls)

    references, _ = cve_feed.clean_urls(reference_urls + extras)
    index = {
        "cve": cve_id,
        "created_at": rfc3339(moment),
        "pipeline_version": __version__,
        "summary": {
            "title": record.title,
            "description": record.description,
            "assigner": record.assigner,
            "date_published": record.date_published,
            "cvss": record.cvss or redhat_cvss,
            "kev": kev_entry is not None,
            "references": references,
        },
        "dropped_references": dropped,
        "items": bundle.items,
    }
    write_json(layout.bundle, index)
    return index


# --- reading a bundle -----------------------------------------------------------


class Evidence:
    """A bundle loaded from disk, as the later stages use it."""

    def __init__(self, directory: Path, index: dict[str, Any]) -> None:
        self.directory = directory
        self.index = index

    @property
    def cve(self) -> str:
        return self.index["cve"]

    @property
    def summary(self) -> dict[str, Any]:
        return self.index.get("summary", {})

    def items(self, kind: str | None = None, status: str | None = "ok") -> list[dict[str, Any]]:
        return [
            item
            for item in self.index.get("items", [])
            if (kind is None or item["kind"] == kind) and (status is None or item["status"] == status)
        ]

    def data(self, item: dict[str, Any]) -> Any:
        name = item.get("data_file")
        return read_json(self.directory / name) if name else None

    def text(self, item: dict[str, Any]) -> str:
        name = item.get("text_file")
        return (self.directory / name).read_text(encoding="utf-8") if name else ""

    def documents(self) -> list[dict[str, Any]]:
        """The text items a model may read, in bundle order: [{id, kind, url, text, total_chars}].

        total_chars is the length of the page before it was cut to excerpts.
        """
        out = []
        for item in self.items():
            if item.get("text_file"):
                text = self.text(item)
                out.append({"id": item["id"], "kind": item["kind"], "url": item["url"], "text": text,
                            "total_chars": item.get("text_total_chars", len(text))})
        return out

    def documents_sha256(self) -> str:
        """A digest of the text documents. A draft belongs to the evidence with the digest it recorded."""
        return sha256_hex(canonical_json([[d["url"], normalize_ws(d["text"])] for d in self.documents()]))

    def failed_feeds(self) -> list[str]:
        """The structured feeds that could not be read, each with its error."""
        return [
            f"{item['kind']} ({item['url']}): {item.get('error', 'failed')}"
            for item in self.items(status="failed")
            if item["kind"] in REQUIRED_FEEDS
        ]

    def gaps(self) -> list[str]:
        """What a reviewer has to know about pages that were not read or not read as a whole."""
        out = [f"{item['url']} could not be read: {item.get('error', 'failed')}"
               for item in self.items(status="failed") if item["kind"] in (KIND_ADVISORY, KIND_REPAIR)]
        for item in self.items():
            if item.get("truncated"):
                how = "the passages around mentions of the CVE" if item.get("text_selection") == "mentions" else "its start"
                out.append(f"{item['url']} was not read as a whole: {how}, {item['text_chars']} of {item.get('text_total_chars')} characters")
        return out

    def sources(self) -> list[dict[str, Any]]:
        """Provenance entries for every item that contributed data or text."""
        out = []
        seen: set[str] = set()
        for item in self.items():
            # An item of a list is a part that was cut out before. Its file says where it is from.
            if not (item.get("data_file") or item.get("text_file")) or item["url"] in seen or item["kind"] == KIND_LIST:
                continue
            seen.add(item["url"])
            out.append({"url": item["url"], "sha256": item.get("sha256"), "fetched_at": item.get("fetched_at")})
        return out


def load_evidence(work: Path, cve_id: str) -> Evidence:
    layout = WorkDir(Path(work)).cve(cve_id)
    if not layout.bundle.is_file():
        raise PipelineError(f"{layout.bundle} does not exist; run provaforge research first")
    return Evidence(layout.evidence, read_json(layout.bundle))
