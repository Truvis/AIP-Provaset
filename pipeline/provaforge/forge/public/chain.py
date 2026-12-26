"""From a CVE id to public.json: find, take, read twice, compare, forget.

The texts of others stay in <forge>/public-temporary while somebody reads them. The
folder is deleted as soon as public.json is written, and when a run is ended with
forget(). public.json holds quotes, addresses, days, hashes and ranks.
"""

from __future__ import annotations

import shutil
from datetime import datetime
from pathlib import Path
from typing import Any

from ... import config
from ...research import load_evidence, select_text
from ...util import PipelineError, read_json, rfc3339, utc_now, write_json
from .. import packets
from ..front.chain import Waiting, forge_dir, keep
from ..front.compare import Got
from . import claims, find, take
from .take import Refused, Source

NOTE = """Texts of others about one flaw, for the readers of this run. Hostile until shown otherwise.
Do not run, install, import, copy or pass on anything of it. This folder is deleted when public.json is written.
"""


def collect(work: Path, cve: str, get: Any, *, urls: list[str] = (), lists: bool = True) -> dict[str, Any]:  # type: ignore[assignment]
    """Finds and fetches. Returns what the temporary folder holds: the sources, what was refused, and how many repositories there are."""
    folder = forge_dir(work, cve)
    forget(work, cve)
    leads = [find.named(u) for u in urls]
    had: set[str] = set()
    maker_says: list[str] = []
    try:
        evidence = load_evidence(work, cve)
        leads += find.from_records(evidence.summary.get("references") or [])
        had = {item["url"] for item in evidence.items() if item.get("text_file")}
        maker_says = [evidence.text(item) for item in evidence.items() if item.get("text_file") and take.rank_of(item["url"]) == "vendor"]
    except PipelineError:
        pass  # without the stage research there are only the lists and what somebody names
    count = 0
    if lists:
        found, numbers = find.repositories(cve, get)
        leads, count = leads + found, numbers["found"]
    known = take.table()
    sources: list[Source] = []
    refused: list[dict[str, str]] = []
    seen: set[str] = set()
    counted, tried = dict.fromkeys(find.ORDER, 0), dict.fromkeys(find.ORDER, 0)
    more = 0
    for lead in find.choose(leads, had):
        most = known["most"][lead.what]
        if len(sources) >= known["max_sources"] or lead.by != "person" and (counted[lead.what] >= most or tried[lead.what] >= 3 * most):
            more += 1
            continue
        tried[lead.what] += lead.by != "person"
        try:
            source = take.take(lead.url, lead.what, get)
        except Refused as exc:
            refused.append({"url": lead.url[:2048], "why": str(exc)[:300]})
            continue
        if source.sha256 in seen:
            continue
        seen.add(source.sha256)
        counted[lead.what] += 1
        maker_says += [source.text] if source.rank == "vendor" else []
        source.text, _ = select_text(source.text, lead.word or cve, config.MAX_ITEM_TEXT_CHARS)
        sources.append(source)
    for source in sources:  # a change that nobody could ask about is the project's when a page of the maker names it
        change = take.change_of(source.url)
        if source.rank == "unknown" and change and take.named_by_the_maker(change, maker_says):
            source.rank, source.signs = "repair", [s for s in source.signs if s != take.BY_NUMBER]
    folder.public_texts.mkdir(parents=True, exist_ok=True)
    (folder.public_texts / "README").write_text(NOTE, encoding="utf-8")
    kept = {"cve": cve, "found": count, "more": more, "refused": refused, "sources": [vars(s) for s in sources]}
    write_json(folder.public_texts / "texts.json", kept, mode=0o600)
    return kept


def forget(work: Path, cve: str) -> None:
    """Deletes the texts of others."""
    folder = forge_dir(work, cve).public_texts
    if folder.is_symlink():
        raise PipelineError(f"{folder} is a link and is not deleted")
    if folder.is_dir():
        shutil.rmtree(folder)


def run(work: Path, cve: str, reader: Any, *, now: datetime | None = None) -> Path:
    """Both readings, a third one when they see other signs, and public.json. Raises Waiting when an answer is missing."""
    folder = forge_dir(work, cve)
    texts = folder.public_texts / "texts.json"
    if not texts.is_file():
        raise PipelineError(f"{cve}: there are no texts to read. Run public --find first")
    kept = read_json(texts)
    sources = [Source(**s) for s in kept["sources"]]
    documents = [s.document() for s in sources]
    readings: list[Got] = []
    if documents:
        readings = _ask(folder.readings, cve, reader, documents, packets.READERS)
        read = packets.pages(documents)[0]
        names = [f"s{n:02d}" for n in range(1, len(read) + 1)]
        if claims.differ(readings, read, names):
            readings += _ask(folder.readings, cve, reader, documents, ("third",))
    keep(folder.public, claims.document(cve, sources, kept["refused"], readings, made_at=rfc3339(now or utc_now()), found=kept["found"], more=kept["more"]))
    forget(work, cve)
    for got in readings:  # folders of the hand-off that stand somewhere else hold the same texts
        given = reader.folder(got.packet) if hasattr(reader, "folder") else None
        if given is not None and given.is_dir() and not given.is_symlink():
            shutil.rmtree(given)
    return folder.public


def _ask(readings: Path, cve: str, reader: Any, documents: list[dict[str, Any]], labels: tuple[str, ...]) -> list[Got]:
    asked = [packets.public(cve, documents, label) for label in labels]
    answers = reader.ask(asked)
    if any(a.status == "waiting" for a in answers):
        raise Waiting(cve, asked, answers)
    for packet, answer in zip(asked, answers):  # an answer holds quotes and no page, so it stays
        write_json(readings / f"public-{packet.label}.json", {"key": packet.key(), "way": reader.way, "status": answer.status, "model": answer.model, "detail": answer.detail, "output": answer.output})
    return [Got(p, a, reader.way) for p, a in zip(asked, answers)]


def settle(work: Path, cve: str, claim: str) -> dict[str, Any]:
    """A person looked at a claim and it does not count. It stays in the file with that word."""
    path = forge_dir(work, cve).public
    if not path.is_file():
        raise PipelineError(f"{path} does not exist")
    document = read_json(path)
    entry = next((c for c in document["claims"] if c["id"] == claim), None)
    if entry is None:
        raise PipelineError(f"{cve}: no claim is called {claim}")
    entry["state"] = "void"
    entry["readers"] = [*[r for r in entry["readers"] if r != "person"], "person"]
    write_json(path, document)
    return entry
