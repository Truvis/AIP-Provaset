"""Prove a claim: its words, the CVE id and the product have to stand in the page that it names.

Code does this, and no model. A page is data: it is turned into text and searched. What
is kept is the digest of the page and the day, not the page.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from ..config import MAX_ADVISORY_BYTES, HostPolicy
from ..fetch import PURPOSE_ADVISORY, Fetcher, FetchError
from ..htmltext import body_to_text
from ..util import sha256_hex, write_text
from . import notes

_DASHES = dict.fromkeys(map(ord, "\u2010\u2011\u2012\u2013\u2014\u2212"), "-")
_QUOTES = {ord("\u2019"): "'", ord("\u2018"): "'", ord("\u201c"): '"', ord("\u201d"): '"'}


def plain(text: str) -> str:
    """A text as it is compared: one space between words, one kind of dash and of quotation mark, small letters."""
    text = unicodedata.normalize("NFKC", text).translate({**_DASHES, **_QUOTES})
    return re.sub(r"\s+", " ", text).replace(" ,", ",").replace(" .", ".").replace("( ", "(").replace(" )", ")").strip().lower()


def policy(content: Path) -> HostPolicy:
    """Only the sites that content/claims/publishers.yaml names."""
    return HostPolicy(advisory_rules=(), extra_advisory_hosts=tuple(sorted(notes.publishers(content))), feed_hosts=())


def problem_of(claim: dict[str, Any], cve: str, page: str) -> str:
    """Why a page does not prove a claim, "" when it does."""
    page = plain(page)
    if plain(claim["words"]) not in page:
        return "the words do not stand in the page"
    if plain(cve) not in page:
        return f"the page does not name {cve}"
    if "product" in claim and plain(claim["product"]) not in page:
        return f"the page does not name {claim['product']}"
    return ""


def prove(content: Path, fetcher: Fetcher, now: datetime, *, again: bool = False) -> tuple[int, list[str]]:
    """Look up every claim that has no digest yet, or all of them. Returns (proved, the problems)."""
    proved, problems = 0, []
    pages: dict[str, tuple[str, str] | FetchError] = {}
    for path, document in notes.load(content):
        changed = False
        for kind in notes.WITH_PAGE:
            for number, claim in enumerate(document.get(kind, []), 1):
                if "page_sha256" in claim and not again:
                    continue
                url = claim["url"]
                if url not in pages:
                    try:
                        found = fetcher.get(url, max_bytes=MAX_ADVISORY_BYTES, purpose=PURPOSE_ADVISORY)
                        pages[url] = (body_to_text(found.body, found.content_type), sha256_hex(found.body))
                    except FetchError as exc:
                        pages[url] = exc
                page = pages[url]
                why = f"the page cannot be read: {page}" if isinstance(page, FetchError) else problem_of(claim, document["id"], page[0])
                if why:
                    problems.append(f"{document['id']}, {kind} {number}, {url}: {why}")
                    # What was proved once and cannot be proved now is no proof any more, unless the page is only away.
                    if not isinstance(page, FetchError) and claim.pop("page_sha256", None):
                        changed = True
                    continue
                assert not isinstance(page, FetchError)
                claim["page_sha256"], claim["read_on"] = page[1], now.strftime("%Y-%m-%d")
                proved, changed = proved + 1, True
        if changed:
            write_text(path, yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=1000))
    return proved, problems
