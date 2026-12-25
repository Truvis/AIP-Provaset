"""Stage 1, discover: candidate CVE ids from the delta log, the KEV feed or the command line."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from . import config
from .feeds import cve as cve_feed
from .feeds import deltalog, kev
from .fetch import PURPOSE_FEED, FetchError, Fetcher
from .scope import Scope
from .util import PipelineError, parse_json, read_json, require_cve_id, rfc3339, utc_now, write_json
from .workdir import WorkDir

SOURCES = ("ids", "kev", "delta")
DEFAULT_MAX_RECORDS = 300


def _load_json(fetcher: Fetcher, url: str, max_bytes: int) -> Any:
    try:
        result = fetcher.get(url, max_bytes=max_bytes, purpose=PURPOSE_FEED)
    except FetchError as exc:
        raise PipelineError(f"cannot fetch {url}: {exc}") from exc
    try:
        return parse_json(result.body)
    except ValueError as exc:
        raise PipelineError(f"{url}: not JSON: {exc}") from exc


def _delta_batch(
    changed: list[dict[str, str]], max_records: int, *, bootstrap: bool
) -> tuple[list[dict[str, str]], str | None, str]:
    """Choose which delta log changes to examine now and where to leave the mark.

    changed is newest first. Returns (batch, mark, note). mark is the fetch
    time up to which every change has been examined; the next run starts
    after it.

    With no earlier mark (bootstrap) the newest max_records changes are taken
    and the mark jumps to the newest run, so history is not replayed. With a
    mark, a backlog larger than max_records is worked through oldest first
    and the mark only moves past runs that were examined completely.
    """
    if not changed:
        return [], None, ""
    if bootstrap:
        note = ""
        if len(changed) > max_records:
            note = (
                f"no earlier mark: examined the newest {max_records} of {len(changed)} changed records "
                "and skipped the older ones"
            )
        return changed[:max_records], changed[0]["fetch_time"], note
    ordered = list(reversed(changed))
    batch, remaining = ordered[:max_records], ordered[max_records:]
    if not remaining:
        return batch, max(c["fetch_time"] for c in batch), ""
    boundary = remaining[0]["fetch_time"]
    complete = [c["fetch_time"] for c in batch if c["fetch_time"] < boundary]
    note = f"backlog: examined the oldest {len(batch)} of {len(changed)} changed records; run again to continue"
    return batch, (max(complete) if complete else None), note


def discover(
    work: Path,
    *,
    source: str,
    scope: Scope,
    ids: list[str] | None = None,
    fetcher: Fetcher | None = None,
    since: str | None = None,
    limit: int | None = None,
    max_records: int = DEFAULT_MAX_RECORDS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Write <work>/candidates.json and return its content.

    ids: explicit ids are taken as given, the scope does not filter them.
    kev: catalogue entries whose vendor or product matches the scope.
    delta: records the delta log lists as new or updated, whose affected
    products match the scope. Each one costs a CVE record fetch, so at most
    max_records are examined per run (_delta_batch says which). A record that
    could not be fetched is listed under errors and is not tried again by the
    next delta run.
    """
    if source not in SOURCES:
        raise PipelineError(f"unknown discover source {source!r}; use one of {', '.join(SOURCES)}")
    layout = WorkDir(Path(work))
    moment = now or utc_now()
    candidates: list[dict[str, Any]] = []
    examined = 0
    out_of_scope = 0
    errors: list[dict[str, str]] = []
    notes: list[str] = []
    state: dict[str, Any] = read_json(layout.state) if layout.state.is_file() else {}

    if source == "ids":
        seen: set[str] = set()
        for raw in ids or []:
            cve_id = require_cve_id(raw.strip().upper())
            if cve_id not in seen:
                seen.add(cve_id)
                candidates.append({"id": cve_id, "source": "ids", "matched": []})
        examined = len(candidates)
        if not candidates:
            raise PipelineError("discover --source ids needs at least one --id")

    elif source == "kev":
        if fetcher is None:
            raise PipelineError("discover --source kev needs network access")
        document = _load_json(fetcher, config.KEV_URL, config.MAX_SMALL_FEED_BYTES)
        listed = sorted(kev.entries(document), key=lambda e: str(e.get("dateAdded", "")), reverse=True)
        for entry in listed:
            examined += 1
            matched = scope.matched(kev.terms(entry))
            if not matched:
                out_of_scope += 1
                continue
            candidates.append(
                {"id": entry["cveID"], "source": "kev", "matched": matched, "date_added": str(entry.get("dateAdded", ""))}
            )

    else:
        if fetcher is None:
            raise PipelineError("discover --source delta needs network access")
        effective_since = since if since is not None else state.get("delta_last_fetch_time")
        document = _load_json(fetcher, config.DELTA_LOG_URL, config.MAX_DELTA_LOG_BYTES)
        changed = deltalog.changes(document, effective_since)
        batch, mark, note = _delta_batch(changed, max_records, bootstrap=effective_since is None)
        if note:
            notes.append(note)
        for change in batch:
            examined += 1
            url = config.CVE_RECORD_URL.format(id=change["id"])
            try:
                record = cve_feed.parse_cve_record(_load_json(fetcher, url, config.MAX_CVE_RECORD_BYTES))
            except PipelineError as exc:
                errors.append({"id": change["id"], "error": str(exc)})
                continue
            except Exception as exc:  # one odd record must not stop the feed for good
                errors.append({"id": change["id"], "error": f"unexpected {type(exc).__name__}: {exc}"[:500]})
                continue
            if record.state != "PUBLISHED":
                out_of_scope += 1
                continue
            matched = scope.matched(cve_feed.affected_terms(record))
            if not matched:
                out_of_scope += 1
                continue
            candidates.append(
                {"id": change["id"], "source": "delta", "matched": matched, "change": change["change"],
                 "date_updated": change["date_updated"]}
            )
        if mark is not None:
            state["delta_last_fetch_time"] = mark
            write_json(layout.state, state)

    if limit is not None:
        kept = max(0, limit)
        left_out = [c["id"] for c in candidates[kept:]]
        candidates = candidates[:kept]
        if left_out:
            notes.append(f"limit {kept}: {len(left_out)} more candidates were found and not taken: {', '.join(left_out)}")
    result = {
        "generated_at": rfc3339(moment),
        "source": source,
        "since": since,
        "scope_file": scope.path,
        "examined": examined,
        "out_of_scope": out_of_scope,
        "errors": errors,
        "notes": notes,
        "candidates": candidates,
    }
    write_json(layout.candidates, result)
    return result


def load_candidates(work: Path) -> list[str]:
    layout = WorkDir(Path(work))
    if not layout.candidates.is_file():
        raise PipelineError(f"{layout.candidates} does not exist; run provaforge discover first")
    return [c["id"] for c in read_json(layout.candidates).get("candidates", [])]
