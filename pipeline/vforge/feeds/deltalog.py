"""CVE List delta log (cves/deltaLog.json in CVEProject/cvelistV5).

The log is a list of fetch runs, newest first. Each run names the CVE
records that were new or updated since the run before it.
"""

from __future__ import annotations

from typing import Any

from ..util import is_cve_id


def changes(document: Any, since: str | None = None) -> list[dict[str, str]]:
    """Changed CVE ids, newest first, each once.

    since is an RFC 3339 time. Runs fetched at or before it are left out.
    The comparison is on the text, which is safe because every fetchTime in
    the log has the same UTC format.
    """
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    if not isinstance(document, list):
        return out
    for run in document:
        if not isinstance(run, dict):
            continue
        fetch_time = str(run.get("fetchTime", ""))
        if since and fetch_time <= since:
            continue
        for kind in ("new", "updated"):
            for item in run.get(kind) or []:
                cve_id = item.get("cveId") if isinstance(item, dict) else None
                if isinstance(cve_id, str) and is_cve_id(cve_id) and cve_id not in seen:
                    seen.add(cve_id)
                    out.append(
                        {
                            "id": cve_id,
                            "change": kind,
                            "date_updated": str(item.get("dateUpdated", "")),
                            "fetch_time": fetch_time,
                        }
                    )
    return out


def trim(document: Any, runs: int) -> list[Any]:
    return list(document[:runs]) if isinstance(document, list) else []
