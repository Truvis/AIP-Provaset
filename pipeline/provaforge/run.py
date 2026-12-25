"""provaforge run: the stages in order for a batch of candidates.

Each CVE goes through research, rows, extract, assemble and publish. A CVE
that fails or is blocked is recorded with the reason and the batch goes on.
Only a failure that would repeat for every CVE (no credentials, an unknown
model) stops the batch.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from .assemble import assemble, require_feeds
from .config import HostPolicy
from .discover import discover
from .extract import STATUS_AGREED, extract
from .fetch import Fetcher
from .model import ModelBackend, ModelFatalError
from .publish import publish
from .research import load_evidence, research
from .rows import rows
from .scope import Scope
from .util import PipelineError, info, rfc3339, utc_now, write_json
from .workdir import WorkDir


def run(
    work: Path,
    *,
    source: str,
    scope: Scope,
    fetcher: Fetcher,
    backend: ModelBackend | None,
    model: str,
    effort: str,
    max_tokens: int,
    ids: list[str] | None = None,
    since: str | None = None,
    limit: int | None = None,
    dry_run: bool = False,
    rows_only: bool = False,
    repo: Path | None = None,
    base: str | None = None,
    push: bool = True,
    pull_request: bool = True,
    provaset_bin: str | None = None,
    require_provaset: bool = False,
    allow_missing_feeds: bool = False,
    allow_unlinted: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run the pipeline and write <work>/run.json.

    limit caps the number of candidates taken from discover. With dry_run
    every stage up to assemble runs and nothing is committed, pushed or
    proposed. With rows_only no model is called and T2 detections are built.
    """
    if not dry_run and repo is None:
        raise PipelineError("run needs --repo to publish to, or --dry-run")
    if not rows_only and backend is None:
        raise PipelineError("run needs a model backend, or --rows-only")
    work = Path(work)
    moment = now or utc_now()
    found = discover(work, source=source, scope=scope, ids=ids, fetcher=fetcher, since=since, limit=limit, now=now)
    policy = HostPolicy(extra_advisory_hosts=scope.advisory_hosts)
    results: list[dict[str, Any]] = []
    fatal = ""

    for candidate in found["candidates"]:
        cve_id = candidate["id"]
        entry: dict[str, Any] = {"id": cve_id, "status": "failed", "stage": "research"}
        results.append(entry)
        if fatal:
            entry.update(status="not_attempted", stage="", detail="the batch stopped on a fatal model error")
            continue
        try:
            info(f"{cve_id}: research")
            bundle = research(work, cve_id, fetcher=fetcher, scope=scope, policy=policy, now=now)
            entry["evidence_items"] = len(bundle["items"])
            # Before a model is asked, not after: the answer would be thrown away.
            require_feeds(load_evidence(work, cve_id), allow_missing_feeds)

            entry["stage"] = "rows"
            built = rows(work, cve_id, scope=scope)
            entry["rows"] = len(built["rows"])
            if not built["rows"]:
                entry.update(status="no_rows", detail="the structured feeds gave no applicability rows")
                continue

            if not rows_only:
                entry["stage"] = "extract"
                info(f"{cve_id}: extract")
                status = extract(work, cve_id, backend=backend, model=model, effort=effort, max_tokens=max_tokens)
                entry["extract"] = status["status"]
                if status["status"] != STATUS_AGREED:
                    entry.update(status="blocked", detail="; ".join(status["reasons"][:3]))
                    continue

            entry["stage"] = "assemble"
            report = assemble(
                work, cve_id, scope=scope, rows_only=rows_only, provaset_bin=provaset_bin, require_provaset=require_provaset,
                allow_missing_feeds=allow_missing_feeds,
            )
            entry.update(tier=report["tier"], provaset=report["provaset"]["status"], warnings=len(report["warnings"]))

            if dry_run:
                entry.update(status="assembled", stage="assemble", detail="dry run: not published")
                continue
            entry["stage"] = "publish"
            published = publish(work, cve_id, repo=repo, base=base, push=push, pull_request=pull_request,
                                allow_unlinted=allow_unlinted, now=now)
            entry.update(
                status="published",
                branch=published["branch"],
                pushed=published["pushed"],
                pull_request=published["pull_request"],
            )
        except ModelFatalError as exc:
            fatal = str(exc)
            entry.update(status="failed", detail=fatal)
        except PipelineError as exc:
            entry.update(status="failed", detail=str(exc))
        except Exception as exc:  # whatever one CVE's documents do, the others get their turn
            entry.update(status="failed", detail=f"unexpected {type(exc).__name__}: {exc}"[:500])

    summary = {
        "started_at": rfc3339(moment),
        "source": source,
        "dry_run": dry_run,
        "rows_only": rows_only,
        "candidates": len(found["candidates"]),
        "discover_notes": found["notes"],
        "discover_errors": found["errors"],
        "fatal": fatal,
        "counts": {},
        "results": results,
    }
    for entry in results:
        summary["counts"][entry["status"]] = summary["counts"].get(entry["status"], 0) + 1
    write_json(WorkDir(work).run_summary, summary)
    return summary
