"""One more page when nobody says what holds without a setting: the manual of the program (contract, section 6).

The pages are kept apart from the evidence of the stage research, in
forge/manuals/, so that nothing that rests on that evidence changes. A manual
never names the flaw. It can only answer what a setting does, and the readers
get it as one more document with a number of its own, behind all others.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ... import config
from ...config import HostPolicy
from ...fetch import PURPOSE_ADVISORY, FetchError, HttpFetcher
from ...htmltext import body_to_text
from ...research import select_text
from ...util import host_of, read_json, write_json, write_text
from . import names


@lru_cache(maxsize=1)
def table() -> dict[str, list[str]]:
    return yaml.safe_load((Path(__file__).resolve().parent / "manuals.yaml").read_text(encoding="utf-8"))["manuals"]


def hosts() -> tuple[str, ...]:
    return tuple(sorted({host_of(url.replace("{setting}", "x")) for urls in table().values() for url in urls}))


def fetcher(cache: Path, *, offline: bool = False) -> HttpFetcher:
    return HttpFetcher(HostPolicy(advisory_rules=(), extra_advisory_hosts=hosts(), feed_hosts=()), cache_dir=cache, offline=offline)


def load(directory: Path) -> list[dict[str, Any]]:
    """The manuals that were fetched for this flaw, as documents."""
    index = directory / "index.json"
    if not index.is_file():
        return []
    return [entry | {"text": (directory / entry["file"]).read_text(encoding="utf-8")} for entry in read_json(index)["pages"]]


def tried(directory: Path, setting: str) -> bool:
    index = directory / "index.json"
    return index.is_file() and setting in read_json(index)["asked"]


def fetch(directory: Path, program: str | None, setting: str, get: Any) -> bool:
    """Fetches the manual for one setting, once. True when a page that names the setting came back."""
    index = directory / "index.json"
    known = read_json(index) if index.is_file() else {"asked": {}, "pages": []}
    bare = names.bare(names.setting(setting) or setting)
    found, notes = False, []
    if not re.fullmatch(r"[A-Za-z0-9_. -]{1,80}", bare):
        notes.append("the name of the setting cannot stand in an address")
    for url in table().get(program or "", []) if not notes else []:
        address = url.replace("{setting}", bare.replace(" ", ""))
        try:
            got = get.get(address, max_bytes=config.MAX_ADVISORY_BYTES, purpose=PURPOSE_ADVISORY)
        except FetchError as exc:
            notes.append(str(exc)[:300])
            continue
        whole = body_to_text(got.body, got.content_type)
        if bare.lower() not in whole.lower():
            notes.append(f"{address} does not name {bare}")
            continue
        text, _ = select_text(whole, bare, config.MAX_ITEM_TEXT_CHARS)
        name = f"m{len(known['pages']) + 1:02d}"
        write_text(directory / f"{name}.txt", text)
        known["pages"] = [p for p in known["pages"] if p["url"] != got.final_url]
        known["pages"].append({"id": name, "kind": "manual", "url": got.final_url, "file": f"{name}.txt", "total_chars": len(whole), "sha256": got.sha256, "fetched_at": got.fetched_at})
        found = True
        break
    if program not in table():
        notes.append(f"no manual is known for {program}")
    known["asked"][setting] = notes
    write_json(index, known)
    return found
