"""Addresses for one flaw, in the order in which they are read: the repair and its tests, the maker, write-ups, public checkers.

They come from the CVE record and the other records of the stage research, from a
public list of repositories, from a search by the CVE id, and from a person or an
agent that has looked around (--url). Nothing on a page is followed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable

from ...fetch import PURPOSE_ADVISORY, FetchError, normalise_url
from . import take

LISTED = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
SEARCH = "https://api.github.com/search/repositories?q={cve}&sort=stars&order=desc&per_page=30"
MAX_LIST_BYTES = 2 * 1024 * 1024

# In the few words with which a repository describes itself.
CHECKS = re.compile(r"\b(?:check(?:er|s|ing)?|detect(?:or|ion|s)?|scan(?:ner|s|ning)?|test(?:er|s)?|safe|non-?intrusive|vulnerable or not|version)\b", re.IGNORECASE)
ATTACKS = re.compile(r"\b(?:rce|reverse ?shell|shell|weaponi[sz]ed|exploit(?:s|ation)?|payloads?|0-?day|pwn\w*|mass|auto-?root)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Lead:
    url: str
    what: str  # repair, advisory, write-up, checker
    by: str  # who named it: record, list, search, person
    word: str = ""  # a long text is read around this word, and around the id of the flaw without one


def patch_of(url: str) -> str:
    """The text form of a commit or a pull request: the change with its tests, without the page around it."""
    found = re.match(r"^(https://github\.com/[\w.-]+/[\w.-]+/(?:commit/[0-9a-f]{7,64}|pull/[0-9]+))(?:[/?#].*)?$", url)
    return f"{found.group(1)}.patch" if found else url


def named(address: str) -> Lead:
    """An address from a person or an agent. "#find=smtp_banner" behind it says around which word a long file is read."""
    url, _, word = address.partition("#find=")
    url = patch_of(normalise_url(url).split("#", 1)[0])
    return Lead(url, what_of(url), "person", word.strip()[:80])


def from_records(urls: Iterable[str]) -> list[Lead]:
    out = []
    for raw in urls:
        url = normalise_url(raw).split("#", 1)[0]
        what = what_of(url)
        # The change of another project that has the same flaw is no repair of this one.
        ours = take.rank_of(url) == "repair" or take.change_of(url) is not None
        out.append(Lead(patch_of(url), "write-up" if what == "repair" and not ours else what, "record"))
    return out


def _json(url: str, get: Any) -> Any:
    try:
        return json.loads(get.get(url, max_bytes=MAX_LIST_BYTES, purpose=PURPOSE_ADVISORY).body.decode("utf-8", errors="replace"))
    except (FetchError, ValueError, RecursionError):
        return None


def repositories(cve: str, get: Any) -> tuple[list[Lead], dict[str, int]]:
    """Public repositories that name the flaw, those first that say they check something. Only what they say about themselves is looked at here."""
    listed = _json(LISTED.format(year=cve.split("-")[1], cve=cve), get)
    found = _json(SEARCH.format(cve=cve), get)
    entries = [*(listed if isinstance(listed, list) else []), *((found or {}).get("items") or [] if isinstance(found, dict) else [])]
    seen: dict[str, tuple[tuple[int, int], str]] = {}
    for entry in entries[:400]:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("full_name") or "")
        if not re.fullmatch(r"[\w.-]{1,100}/[\w.-]{1,100}", name) or name in seen:
            continue
        words = f"{name.split('/')[1]} {entry.get('description') or ''}".replace("_", " ").replace("-", " ")
        address = f"https://raw.githubusercontent.com/{name}/HEAD/README.md"
        known = take.rank_of(address) == "research"
        stars = entry.get("stargazers_count")
        score = 4 * known + 2 * bool(CHECKS.search(words)) - bool(ATTACKS.search(words))
        seen[name] = ((-score, -(stars if isinstance(stars, int) else 0)), address)
    ordered = [address for _, address in sorted(seen.values())]
    return [Lead(address, "checker", "list") for address in ordered], {"found": len(ordered)}


ORDER = {"repair": 0, "advisory": 1, "write-up": 2, "checker": 3}


def what_of(url: str) -> str:
    """What stands at an address, as far as the address tells."""
    if take.rank_of(url) == "repair" or take.change_of(url) or re.search(r"/(?:commit|pull)/", url) or url.endswith((".patch", ".diff")):
        return "repair"
    return "advisory" if take.rank_of(url) == "vendor" else "checker" if take.repository(url) else "write-up"


def _place(lead: Lead) -> tuple[int, int, int]:
    """What a person named comes first, then the repair, then by who wrote it. Of the makers the project comes before the distributions."""
    parts = lead.url.removeprefix("https://")
    vendors = take.table()["vendors"]
    at = next((n for n, v in enumerate(vendors) if parts.startswith(v)), len(vendors))
    return (0 if lead.by == "person" else 1 + ORDER[lead.what], take.RANKS.index(take.rank_of(lead.url)), at)


def choose(leads: list[Lead], had: set[str] = frozenset()) -> list[Lead]:  # type: ignore[assignment]
    """The addresses in the order in which they are asked, each once. What the front half has read already is left to it, unless the maker's own project says it."""
    known, out, seen = take.table(), [], set()
    for lead in sorted(leads, key=_place):
        parts = lead.url.removeprefix("https://")
        if lead.url in seen or lead.by != "person" and any(re.search(pattern, parts) for pattern in known["skip"]):
            continue
        if lead.by != "person" and lead.url in had and take.rank_of(lead.url) == "vendor" and re.match(r"(?:ubuntu\.com|lists\.debian\.org|security-tracker\.debian\.org|access\.redhat\.com)/", parts):
            continue
        seen.add(lead.url)
        out.append(lead)
    return out
