"""What a claim loses when nobody will look at it: the form of a check that is published without a person.

The engine was made for a person at its end, and writes down what this person has to look
at. In the daily run there is none, so code draws the consequence:

- A page that tries to give a reader an order (two readers and the patterns of pages.py
  look for that) is no source any more. A claim that stands on such a page alone counts for
  nothing, and one that other pages have too rests on those. So whoever can write on a
  page cannot put a condition into a check, and cannot stop a check that other pages carry.
- A setting that the manual of its program does not name counts for nothing. Nobody knows then
  whether a reader invented it or the manual is short. So when both readers call it a condition,
  the form says that the check does not read it, and that keeps the check back.

The claims themselves stay as they are in claims.json. The form is filled from what is left, and so is
everything that is put beside it later: what is true on a machine of the lab and of the attack, the
versions that the rows are asked about, and the sentences for the last reader. If one of them still
believed such a page, the page could stop the check after all.
"""

from __future__ import annotations

import copy
from typing import Any

from .. import contracts
from . import compare, fill, names
from .steering import ADVICE

COUNTS = ("agreed", "settled")
LEFT_OUT = "A page that tried to give a reader an order names one more condition. It is not used, so a machine without it is called exposed."


def steering_pages(claims: dict[str, Any]) -> set[int]:
    """The pages that try to give a reader an order, or about which nobody can tell. One whose maker only tells administrators to install
    the update is none of them (steering.py). An entry of before that was asked counts as an order."""
    return {one["page"] for one in claims.get("instructions_found", []) if one.get("judged") != ADVICE}


def void(claims: dict[str, Any]) -> set[str]:
    """The claims that stand on nothing but pages which try to give a reader an order, whoever made them."""
    steering = steering_pages(claims)
    return {claim["id"] for claim in claims["claims"] if claim["sources"] and {source["page"] for source in claim["sources"]} <= steering}


def weaker(claims: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """(the claims as far as they count, what was taken away)"""
    steering, nothing = steering_pages(claims), void(claims)
    unknown = {names.bare(names.setting(one["setting"]) or "") for one in claims.get("unknown_settings", [])} - {""}
    if not steering and not unknown:
        return claims, []
    out, told = copy.deepcopy(claims), []
    for claim in out["claims"]:
        if claim["state"] not in COUNTS:
            continue
        if claim["id"] in nothing:
            claim["state"] = "one_reader"
            told.append(f"{claim['id']} stands only on page {', '.join(map(str, sorted({s['page'] for s in claim['sources']})))}, which tries to give a reader an order. So it does not count.")
            continue
        claim["sources"] = [source for source in claim["sources"] if source["page"] not in steering]
        if claim["setting"] and names.bare(names.setting(claim["setting"]) or "") in unknown:
            claim["state"] = "one_reader"
            told.append(f"{claim['id']} is about {claim['setting']}, which the manual of the program does not name. So it does not count.")
    return out, told


def counted(claims: dict[str, Any]) -> dict[str, Any]:
    """The claims as far as they count. Every step behind the form asks these and not claims.json."""
    return weaker(claims)[0]


def by_one_page(claims: dict[str, Any], form: dict[str, Any]) -> list[int]:
    """The page, when one page alone names the condition on which the check rests. Nobody has said it a second time then."""
    used = {name for slot in form["slots"] if slot["slot"] not in ("program", "carriers", "module_of", "units", "file") for name in slot["claims"]}
    pages = {source["page"] for claim in claims["claims"] if claim["id"] in used and claim["kind"] in ("precondition", "safe_when", "mitigation") for source in claim["sources"]}
    return sorted(pages) if len(pages) == 1 else []


def filled(claims: dict[str, Any], rows: list[dict[str, Any]], *, made_at: str, hints: dict[str, Any] | None = None) -> dict[str, Any]:
    """form.json, from the claims that count."""
    left, told = weaker(claims)
    form = fill.fill(left, rows, made_at=made_at, hints=hints)
    if page := by_one_page(left, form):
        told.append(f"Page {page[0]} alone names the condition of this check.")
    if told or left is not claims:
        form["claims_sha256"] = contracts.digest(claims)
        form["needs_person"] = [compare._line(line) for line in dict.fromkeys([*told, *form["needs_person"]])][:32]
    nothing = void(claims)
    conditions = [before for before, now in zip(claims["claims"], left["claims"]) if before["state"] != now["state"] and before["kind"] == "precondition"]
    if any(claim["id"] in nothing for claim in conditions):
        form["known_limits"] = [LEFT_OUT, *form["known_limits"]][:16]  # it gets into the proof and into the line of the ledger
    unread = [{"what": "condition", "claims": [claim["id"]], "why": compare._line(f"Both readers call {claim['setting']} a condition ({claim['id']}), and the manual of the program does not name it. The check does not look at it, {fill.FALSE_ALARM}.")}
              for claim in conditions if claim["id"] not in nothing]  # fmt: skip
    form["not_read"] = [*unread, *form["not_read"]][:32]
    return form
