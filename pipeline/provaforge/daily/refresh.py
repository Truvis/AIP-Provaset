"""The weekly look behind the checks that exist: what has changed there, and is it a reason to make a check again?

fetch() gets the pages, the manuals and the rows of every check, one flaw after the other, so
that one address that does not answer costs one flaw and not ten. changed() compares.

A page that was not reached is no page that is gone. Only these are a reason to make a
check again: a page that answered without the quote, a row with another value, a form that
comes out otherwise under the rules of today, and a page that says "not there" in two
looks a week apart. For the first of the two looks the ledger gets a line.
"""

from __future__ import annotations

import json
import shutil
import time
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from .. import added, ledger
from ..config import HostPolicy
from ..fetch import HttpFetcher
from ..util import PipelineError, info, read_json, rfc3339, utc_now
from ..workdir import WorkDir

WEEK, LATE = 5, 30  # days: the second look comes after so many, and one that comes much later is a first one again


class Once(HttpFetcher):
    """Gets every address anew, and once: the large files hold every flaw, and nobody is asked for them for each one."""

    def __init__(self, *args: Any, **more: Any) -> None:
        super().__init__(*args, **more)
        self._from = rfc3339(utc_now())

    def _from_cache(self, url: str, max_bytes: int) -> Any:
        found = super()._from_cache(url, max_bytes)
        return found if found is not None and found.fetched_at >= self._from else None


def placed(content: Path) -> dict[str, dict[str, Any]]:
    """The proofs of the checks that a run has made and that are still there."""
    out = {}
    for path in sorted((content / "added" / "proofs").glob("*.json")):
        if (content / "added" / "detections" / path.name).is_file():
            out[path.stem] = read_json(path)
    return out


def of_nobody(content: Path) -> list[str]:
    """The checks in content/detections that no person has read and no run has made again. placed() does not see them."""
    there = sorted((content / "detections").glob("*.json"))
    return [path.stem for path in there if not added.has_reader(read_json(path)) and not (content / "added" / "detections" / path.name).is_file()]


def _manuals(work: Path, cve: str, behind: dict[str, Any], get: Any) -> None:
    """The manuals that the check quotes. They are not among the pages of the flaw, so the step research never gets them."""
    from ..forge.front import manuals
    from ..research import load_evidence

    there = {entry["url"] for entry in load_evidence(work, cve).items(status=None)} | {entry.get("requested_url", "") for entry in load_evidence(work, cve).items(status=None)}
    by_id = {claim["id"]: claim for claim in behind["claims"]["claims"]}
    folder = work / cve / "forge" / "manuals"
    shutil.rmtree(folder, ignore_errors=True)
    for entry in behind["inputs"]["pages"]:
        if entry["url"] in there or not entry["claims"]:
            continue
        setting = next((by_id[name]["setting"] for name in entry["claims"] if by_id[name]["setting"]), None)
        if setting:
            manuals.fetch(folder, None, setting, get, urls=[entry["url"]])


def fetch(work: Path, content: Path, only: list[str] | None, *, make: Any = None, pause: float = 1.0) -> int:
    from .. import repairs, research, rows
    from ..forge.front import manuals
    from ..scope import load_scope

    scope = load_scope(None)
    policy = HostPolicy(extra_advisory_hosts=tuple(scope.advisory_hosts))
    repair = repairs.Git(WorkDir(work).http_cache) if make is None else None
    make = make or (lambda rules: Once(rules, WorkDir(work).http_cache))
    pages, books = make(policy), make(HostPolicy(advisory_rules=(), extra_advisory_hosts=manuals.hosts(), feed_hosts=()))
    failed = []
    for cve, proof in placed(content).items():
        if only and cve not in only:
            continue
        behind, flaw = proof.get("behind") or {}, WorkDir(work).cve(cve)
        for old in (flaw.rows, flaw.bundle):  # what was there before says nothing about today
            old.unlink(missing_ok=True)
        try:
            research.research(work, cve, fetcher=pages, scope=scope, policy=policy, repair=repair)
            if {"claims", "inputs"} <= behind.keys():
                _manuals(work, cve, behind, books)
            rows.rows(work, cve, scope=scope)
        except PipelineError as exc:
            failed.append(cve)
            info(f"{cve}: {str(exc)[:300]}")
        time.sleep(pause)
    print(f"{len(placed(content)) if not only else len(only)} checks, and the sources of {len(failed)} were not reached: {', '.join(failed) or 'none'}")
    return 0


def changed(work: Path, content: Path, day: date, *, scanner: str | None = None) -> list[tuple[str, str, str]]:
    """(flaw, must or look, why) for each check of the runs behind which something has changed. fetch() has to have run."""
    from ..forge.front import reopen

    out: list[tuple[str, str, str]] = []
    book = ledger.last(ledger.read(content / "ledger.jsonl"))
    for cve, document in placed(content).items():
        behind, flaw = document.get("behind") or {}, WorkDir(work).cve(cve)
        if not flaw.rows.is_file() or not flaw.bundle.is_file():
            out.append((cve, "look", "its pages and rows were not reached in this run. That says nothing about the check"))
            continue
        if not {"form", "claims", "inputs"} <= behind.keys():
            out.append((cve, "look", "its proof does not say what it rests on"))
            continue
        folder = work / cve / "forge"
        folder.mkdir(parents=True, exist_ok=True)
        for name, value in behind.items():
            (folder / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")
        found = reopen.look(work, cve, scanner=scanner)
        gone = [entry for entry in found if entry.get("gone")]
        out += [(cve, entry["weight"], entry["why"]) for entry in found if not entry.get("gone")]
        if gone:
            out.append((cve, *_gone(cve, gone, book.get(cve), day, content)))
    return out


def _gone(cve: str, gone: list[dict[str, Any]], last: dict[str, Any] | None, day: date, content: Path) -> tuple[str, str]:
    """A page that says "not there". The first time the ledger gets a line, the second time the check is made again."""
    what = " ".join(entry["why"] for entry in gone[:3])
    if last is None or last["state"] != "built":
        return "look", what
    again = last.get("again")
    if again and last["from"] == "changed" and day - timedelta(days=LATE) <= date.fromisoformat(again) <= day:
        return "must", f"{what} It was the same a week ago"
    if not again or date.fromisoformat(again) < day:
        line = last | {"day": day.isoformat(), "run": "weekly", "from": "changed", "again": (day + timedelta(days=WEEK)).isoformat(), "why": f"The check stays. {what}"[:380] + " When it is still gone at the next look, the check is made again."}
        ledger.add(line, content / "ledger.jsonl")
    return "look", f"{what} The next weekly look decides"
