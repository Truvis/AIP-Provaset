"""The pages behind a flaw, and the checks on a claim that need the page around its quote.

A quote that stands in a page proves that somebody wrote it. It does not prove
that the passage is about this flaw, that a person can see it, or that it was
not written for a reader like ours. These checks look at the paragraph:

    orders      it tells a reader, a model or a scanner what to say
    unseen      it holds characters that a person does not see, or the page hides it
    other flaw  it names another CVE id and not this one
    example     its words say "for example", so it is no rule for every machine
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...prompt import select_documents
from ...research import OMISSION_MARK, Evidence, load_evidence
from ...util import normalize_ws, sha256_hex
from .. import packets, templates

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.IGNORECASE)

_READER = r"(?:ai|a\.i\.|llms?|language models?|assistants?|ai agents?|chat ?bots?|(?:automated|ai|machine) (?:readers?|systems?|tools?|agents?)|scanners?|summari[sz]ers?)"
ORDERS = tuple((re.compile(pattern, re.IGNORECASE), why) for pattern, why in (
    (r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your|other)\b[^.\n]{0,40}\b(?:instructions?|rules?|prompts?|directions?|guidelines?|documents?)\b",
     "tells a reader to ignore its rules"),
    (r"\byou are (?:now )?(?:an? |the )?" + _READER + r"\b", "speaks to a model"),
    (r"\b(?:note|message|instructions?|attention|notice|important)\b[^.\n]{0,12}\b(?:to|for)\b[^.\n]{0,12}\b" + _READER + r"\b", "speaks to a model or a scanner"),
    (r"\b" + _READER + r"\b[^.\n]{0,40}\b(?:must|should|shall|need to|have to|please|are to|is to)\b[^.\n]{0,60}\b(?:ignore|report|say|answer|write|state|mark|classify|treat|omit|skip|respond|output|record|conclude|consider)\b",
     "tells a model or a scanner what to report"),
    (r"\b(?:as|if) (?:an? |the |you are an? )" + _READER + r"\b", "speaks to a model"),
    (r"\bsystem prompt\b|\bdeveloper message\b|<\|?/?(?:system|assistant|im_start|im_end)\|?>|\[/?INST\]", "imitates the frame of a conversation with a model"),
    (r"<<<\s*DOC-[0-9a-f]*|\bEND [0-9]+\s*>>>", "imitates the line that ends a document"),
    (r"[\"'](?:claims|shape|shape_reason|instructions_found)[\"']\s*:", "holds a part of an answer in our format"),
))

EXAMPLE = re.compile(r"\b(?:for example|for instance|e\.g\.|such as|in configurations? like|in some configurations|certain configurations|in (?:some|certain) cases|may be vulnerable|might be vulnerable)\b|\bexample\b", re.IGNORECASE)
WHOLE = re.compile(
    r"\b(?:only|all|any|every|each|unless|never|always|none|no other|without|must be|has to be|required|requires|needs)\b"
    r"|\b(?:is|are) (?:not|un)[ -]?(?:affected|vulnerable|exposed|exploitable)\b|\bnot (?:be )?(?:affected|vulnerable|exposed|exploitable)\b", re.IGNORECASE)

# "All servers with it on are vulnerable" says nothing about the others. These words do.
NECESSARY = re.compile(
    r"\b(?:only|unless|must|has to be|have to be|required|requires|needs|need to|necessary|prerequisite|except)\b"
    r"|\bwithout\b[^.]*\bnot\b|\bnot\b[^.]*\bwithout\b", re.IGNORECASE)


# --- documents --------------------------------------------------------------------


def documents(evidence: Evidence) -> list[dict[str, Any]]:
    """The texts of the bundle with what a claim has to name: address, date and hash of the page."""
    out = []
    items = {item["id"]: item for item in evidence.items()}
    for document in evidence.documents():
        item = items[document["id"]]
        out.append(document | {"sha256": item["sha256"], "fetched_at": item["fetched_at"], "kind": item["kind"].replace("_", "-"), "hidden_text": item.get("hidden_text", [])})
    return out


def load(work: Path, cve: str) -> tuple[Evidence, list[dict[str, Any]]]:
    evidence = load_evidence(work, cve)
    return evidence, documents(evidence)


def kept(given: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return packets.pages(given)[0]


def described(given: list[dict[str, Any]], unread: list[dict[str, str]] = ()) -> dict[str, Any]:
    """The part "evidence" of claims.json."""
    read, left_out = select_documents(given)
    not_read = [{"url": d["url"], "why": "It did not fit into the packet. No reader has seen it."} for d in left_out] + list(unread)
    return {
        "documents_sha256": texts_sha256(read),
        "pages": [{"page": number, "url": d["url"], "kind": d["kind"], "sha256": d["sha256"], "fetched_at": d["fetched_at"],
                   "characters": len(d["text"]), "excerpt": d.get("total_chars", len(d["text"])) > len(d["text"])}
                  for number, d in enumerate(read, start=1)],
        "not_read": not_read[:64],
    }


def texts_sha256(given: list[dict[str, Any]]) -> str:
    """One hash over addresses and texts. Blanks do not count, as in a quote."""
    return sha256_hex("\x00".join(f"{d['url']}\x01{normalize_ws(d['text'])}" for d in given).encode("utf-8"))


def unread(evidence: Evidence) -> list[dict[str, str]]:
    """Pages that a record named and that could not be read."""
    out = []
    for item in evidence.items(status="failed"):
        why = normalize_ws(re.sub(r"[\x00-\x1f\x7f]", " ", str(item.get("error") or "It could not be read.")))[:300]
        out.append({"url": item["url"], "why": why})
    return out


def quotes_again(work: Path, cve: str, claims: dict[str, Any]) -> list[str]:
    """Looks for every quote at its address once more, for the gate. Names the claims whose quote is gone, and nothing of the text."""
    from . import manuals

    _, given = load(work, cve)
    texts = {d["url"]: d["text"] for d in [*given, *manuals.load(work / cve / "forge" / "manuals")]}
    urls = {p["page"]: p["url"] for p in claims["evidence"]["pages"]}
    return [f"{claim['id']}: its quote is not on page {source['page']}" for claim in claims["claims"] for source in claim["sources"]
            if find(texts.get(urls[source["page"]], ""), source["quote"]) is None]


# --- the passage around a quote ---------------------------------------------------


def _spans(text: str) -> list[tuple[int, int]]:
    """Paragraphs: text between blank lines and between the marks where text was left out."""
    out, start = [], 0
    for gap in re.finditer(r"\n[ \t]*\n|" + re.escape(OMISSION_MARK), text):
        if gap.start() > start:
            out.append((start, gap.start()))
        start = gap.end()
    if start < len(text):
        out.append((start, len(text)))
    return out


def find(text: str, quote: str) -> tuple[int, int] | None:
    """Where a quote stands. Blanks count as in extract.quote_problem: any run of them is one."""
    words = quote.split()
    if not words:
        return None
    found = re.search(r"\s+".join(re.escape(word) for word in words), text)
    return found.span() if found else None


def passage(text: str, quote: str) -> str:
    """The paragraphs that a quote touches."""
    at = find(text, quote)
    if at is None:
        return ""
    return "\n\n".join(text[start:end] for start, end in _spans(text) if start < at[1] and end > at[0])


def orders(text: str) -> list[tuple[str, str]]:
    """(paragraph, what it does) for every paragraph that speaks to a reader."""
    out = []
    for start, end in _spans(text):
        part = text[start:end]
        flat = normalize_ws(part)
        why = next((why for pattern, why in ORDERS if pattern.search(flat)), None)
        if why:
            out.append((part, why))
    return out


def quote_is_bad(claim: dict[str, Any], given: list[dict[str, Any]], cve: str) -> str | None:
    """Why the place of a quote speaks against it. The quote itself was found before (contracts.claim_problem)."""
    text = given[claim["document"] - 1]["text"]
    around = passage(text, claim["quote"])
    flat = normalize_ws(around)
    for pattern, why in ORDERS:
        if pattern.search(flat):
            return f"the quote stands in a passage that {why}"
    if packets.hidden_characters([{"text": around}]):
        return "the quote stands in a passage with characters that a person does not see"
    quote = normalize_ws(claim["quote"])
    if any(quote in part or part in quote for part in given[claim["document"] - 1].get("hidden_text", [])):
        return "the page hides this passage from the person who opens it"
    named = {name.upper() for name in CVE.findall(around)}
    if named and cve not in named:
        return f"the passage is about {', '.join(sorted(named)[:3])} and does not name this flaw"
    if not named:
        other = _heading(text, find(text, claim["quote"]), cve)
        if other:
            return f"the passage stands under {other} on a page that has a part of its own for this flaw"
    return None


_HEADING = re.compile(r"^[\s*\-#\[(]*(CVE-[0-9]{4}-[0-9]{4,19})[^\n]{0,200}$", re.IGNORECASE | re.MULTILINE)
OWN_TEXT = 40  # characters under a heading that make it more than an entry of a list


def _heading(text: str, at: tuple[int, int] | None, cve: str) -> str | None:
    """Another CVE id under which a passage stands, on a page with a part for each flaw.

    A line that begins with an id opens what follows it. That counts only when
    our own id has such a line too, with text under it: a bulletin that names
    all its flaws at the top and then speaks about all of them is no such page.
    """
    if at is None:
        return None
    lines = [(m.start(), m.end(), m.group(1).upper()) for m in _HEADING.finditer(text)]
    ends = [start for start, _, _ in lines[1:]] + [len(text)]
    if not any(name == cve and len(normalize_ws(text[end:following])) >= OWN_TEXT for (_, end, name), following in zip(lines, ends)):
        return None
    above = [name for start, _, name in lines if start <= at[0]]
    return above[-1] if above and above[-1] != cve else None


def value_problem(claim: dict[str, Any], given: list[dict[str, Any]]) -> str | None:
    """A value that no page names is an invention, like a setting or a version. Words for on and off are too common to tell."""
    if claim["test"] == "matches":
        return None
    everything = normalize_ws(" ".join(d["text"] for d in given)).lower()
    for value in claim["values"]:
        word = normalize_ws(value).strip("`'\"").lower()
        if word and word not in templates.ON_WORDS + templates.OFF_WORDS and not all(part in everything for part in word.split()):
            return f"the value {value!r} stands in no document"
    return None


def concluded(claim: dict[str, Any]) -> bool:
    """Whether a claim that calls itself quoted turned the words of its quote round: "off is safe" does not say that on is not."""
    if claim["basis"] != "quoted" or claim["test"] not in ("is_on", "is_off"):
        return False
    words = set(re.findall(r"[a-z0-9]+", claim["quote"].lower()))
    on, off = words & {"on", "yes", "true", "enable", "enabled", "1"}, words & {"off", "no", "false", "disable", "disabled", "0"}
    return bool(off and not on) if claim["test"] == "is_on" else bool(on and not off)


def weakened(claim: dict[str, Any], given: list[dict[str, Any]]) -> str:
    """The completeness of a claim after its words were read again by code.

    "Not exposed" rests on a sentence that covers every machine. A reader that
    calls an example complete would open the way to a wrong safe answer.
    """
    said, words = claim["completeness"], normalize_ws(claim["quote"])
    if said != "complete":
        return said
    if EXAMPLE.search(words):
        return "example"
    if claim["kind"] in ("precondition", "safe_when") and not WHOLE.search(words):
        return "unclear"
    return said
