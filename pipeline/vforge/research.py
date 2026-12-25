"""Stage 2, research: the evidence bundle for one CVE.

The bundle is a directory of files plus bundle.json, which lists every item
with its URL, fetch time and sha256. Structured feeds are kept as trimmed
JSON for the rows stage. Text for the model and for quote checks is kept as
plain text files. Fetched text is data: it is stored, hashed and read, never
executed, and links inside it are never followed.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__, config
from .config import HostPolicy
from .feeds import alpine, debian, kev, osv, redhat
from .feeds import cve as cve_feed
from .fetch import PURPOSE_ADVISORY, PURPOSE_FEED, FetchError, Fetcher, FetchResult, normalise_url
from .htmltext import body_to_text
from .scope import Scope
from .util import PipelineError, read_json, require_cve_id, rfc3339, utc_now, write_json, write_text
from .workdir import WorkDir

KIND_CVE = "cve_record"
KIND_KEV = "kev"
KIND_DEBIAN = "debian_tracker"
KIND_REDHAT = "redhat"
KIND_ALPINE = "alpine_secdb"
KIND_OSV = "osv_ubuntu"
KIND_ADVISORY = "advisory"


class _Bundle:
    """Collects evidence items and writes their files."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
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
            truncated = len(text) > config.MAX_ITEM_TEXT_CHARS
            if truncated:
                text = text[: config.MAX_ITEM_TEXT_CHARS]
            name = f"{item_id}.txt"
            write_text(self.directory / name, text)
            item["text_file"] = name
            item["text_chars"] = len(text)
            item["truncated"] = truncated
        self.items.append(item)
        return item


def _fetch_json(fetcher: Fetcher, url: str, max_bytes: int) -> tuple[FetchResult, Any]:
    result = fetcher.get(url, max_bytes=max_bytes, purpose=PURPOSE_FEED)
    try:
        return result, json.loads(result.body.decode("utf-8"))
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
            document = json.loads(result.body.decode("utf-8"))
        except ValueError as exc:
            raise FetchError("not_json", f"{url}: not JSON: {exc}") from exc
        _DEBIAN_PARSED.clear()
        _DEBIAN_PARSED[result.sha256] = document
    return result, _DEBIAN_PARSED[result.sha256]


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
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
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
        host = urlsplit(url).hostname or ""
        if per_host.get(host, 0) >= config.MAX_ADVISORY_PAGES_PER_HOST:
            continue
        if len(chosen) >= config.MAX_ADVISORY_PAGES:
            break
        per_host[host] = per_host.get(host, 0) + 1
        chosen.append(url)
    return chosen


def research(
    work: Path,
    cve_id: str,
    *,
    fetcher: Fetcher,
    scope: Scope,
    policy: HostPolicy | None = None,
    extra_urls: list[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build <work>/<id>/evidence/ and return the bundle index.

    A feed that has nothing for the CVE (HTTP 404) is recorded as absent. A
    feed or page that fails is recorded as failed with the reason. Only a
    missing or unpublished CVE record stops the stage.
    """
    require_cve_id(cve_id)
    layout = WorkDir(Path(work)).cve(cve_id)
    policy = policy or HostPolicy(extra_advisory_hosts=scope.advisory_hosts)
    bundle = _Bundle(layout.evidence)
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
    for url in advisory_candidates(reference_urls + extras, policy):
        try:
            result = fetcher.get(url, max_bytes=config.MAX_ADVISORY_BYTES, purpose=PURPOSE_ADVISORY)
            text = body_to_text(result.body, result.content_type)
            if not text.strip():
                bundle.add(KIND_ADVISORY, url, result, status="failed", error="no text in the page")
            else:
                bundle.add(KIND_ADVISORY, url, result, text=text)
        except FetchError as exc:
            bundle.add(KIND_ADVISORY, url, None, status="failed", error=str(exc))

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

    def documents(self) -> list[dict[str, str]]:
        """The text items a model reads, in bundle order: [{id, kind, url, text}]."""
        out = []
        for item in self.items():
            if item.get("text_file"):
                out.append({"id": item["id"], "kind": item["kind"], "url": item["url"], "text": self.text(item)})
        return out

    def sources(self) -> list[dict[str, Any]]:
        """Provenance entries for every item that contributed data or text."""
        out = []
        seen: set[str] = set()
        for item in self.items():
            if not (item.get("data_file") or item.get("text_file")) or item["url"] in seen:
                continue
            seen.add(item["url"])
            out.append({"url": item["url"], "sha256": item.get("sha256"), "fetched_at": item.get("fetched_at")})
        return out


def load_evidence(work: Path, cve_id: str) -> Evidence:
    layout = WorkDir(Path(work)).cve(cve_id)
    if not layout.bundle.is_file():
        raise PipelineError(f"{layout.bundle} does not exist; run vforge research first")
    return Evidence(layout.evidence, read_json(layout.bundle))
