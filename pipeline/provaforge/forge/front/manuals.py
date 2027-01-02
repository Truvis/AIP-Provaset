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
def _file() -> dict[str, Any]:
    return yaml.safe_load((Path(__file__).resolve().parent / "manuals.yaml").read_text(encoding="utf-8"))


def table() -> dict[str, list[str]]:
    return _file()["manuals"]


def hosts() -> tuple[str, ...]:
    return tuple(sorted({host_of(url.replace("{setting}", "x").replace("{module}", "x")) for part in ("manuals", "modules") for urls in _file()[part].values() for url in urls}))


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


def of_module(directory: Path, program: str | None, module: str, get: Any) -> bool:
    """Fetches the page of a module, once, for the names of its directives. True when there is one."""
    word = re.sub(r"[^a-z0-9_]", "", module.lower())
    if program == "httpd" and word.endswith("_module"):
        word = f"mod_{word.removesuffix('_module')}"
    urls = [url.replace("{module}", word) for url in _file()["modules"].get(program or "", [])]
    return bool(word) and fetch(directory, program, module, get, urls=urls, named=word)


def unknown(directory: Path, asked: list[tuple[str | None, str]], get: Any) -> list[dict[str, str]]:
    """The settings of claims that the manual of their program does not name: [{setting, manual}]. asked: (program, setting).

    Two readers write down what a page says, and a page can invent a setting. Only a
    manual that names every setting can say so, and only of its own version, so
    this takes "not exposed" away and leaves the rest to a person.
    """
    path = directory / "names.json"
    known = read_json(path) if path.is_file() else {}
    out = []
    for program, setting in asked:
        bare = names.bare(names.setting(setting) or setting)
        if program not in _file()["names_all"] or not re.fullmatch(r"[A-Za-z0-9_. -]{1,80}", bare):
            continue  # fruit:metadata belongs to a module of Samba with a manual of its own
        key = f"{program} {bare}"
        if key not in known:
            known[key] = {"manual": None, "named": None}
            for url in table()[program]:
                address = url.replace("{setting}", bare.replace(" ", ""))
                try:
                    got = get.get(address, max_bytes=config.MAX_ADVISORY_BYTES, purpose=PURPOSE_ADVISORY)
                except FetchError as exc:
                    if getattr(exc, "status", None) == 404 and "{setting}" in url:
                        known[key] = {"manual": address, "named": False}
                    continue
                whole = re.sub(r"\s+", " ", body_to_text(got.body, got.content_type)).lower()
                known[key] = {"manual": got.final_url, "named": bool(re.search(rf"(?<![a-z0-9_]){re.escape(bare)}(?![a-z0-9_])", whole))}
                break
        if known[key]["named"] is False:
            out.append({"setting": setting, "manual": known[key]["manual"]})
    if known:
        write_json(path, known)
    return out


def fetch(directory: Path, program: str | None, setting: str, get: Any, *, urls: list[str] | None = None, named: str | None = None) -> bool:
    """Fetches the manual for one setting, once. True when a page that names the setting came back. urls, named: other
    pages, and the word that they have to hold (of_module)."""
    index = directory / "index.json"
    known = read_json(index) if index.is_file() else {"asked": {}, "pages": []}
    bare = names.bare(names.setting(setting) or setting)
    found, notes = False, []
    if not re.fullmatch(r"[A-Za-z0-9_. -]{1,80}", bare):
        notes.append("the name of the setting cannot stand in an address")
    if named:
        bare = named
    pages_ = table().get(program or "", []) if urls is None else urls
    for url in pages_ if not notes else []:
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
    if not pages_:
        notes.append(f"no manual is known for {program}")
    known["asked"][setting] = notes
    write_json(index, known)
    return found
