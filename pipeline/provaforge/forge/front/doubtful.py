"""What a claim loses when nobody will look at it: the form of a check that is published without a person.

The engine was made for a person at its end, and writes down what this person has to look
at. In the daily run there is none, so code draws the consequence:

- A page that tries to give a reader an order (two readers and the patterns of pages.py
  look for that) is no source any more. A claim that stands on such a page alone counts for
  nothing, and one that other pages have too rests on those. So whoever can write on a
  page cannot put a condition into a check, and cannot stop a check that other pages carry.
- A setting that the manual of its program does not name counts for nothing.

The claims themselves stay as they are in claims.json. The form is filled from what is left.
"""

from __future__ import annotations

import copy
from typing import Any

from .. import contracts
from . import compare, fill, names

COUNTS = ("agreed", "settled")


def weaker(claims: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """(the claims as far as they count, what was taken away)"""
    steering = {one["page"] for one in claims.get("instructions_found", [])}
    unknown = {names.bare(names.setting(one["setting"]) or "") for one in claims.get("unknown_settings", [])} - {""}
    if not steering and not unknown:
        return claims, []
    out, told = copy.deepcopy(claims), []
    for claim in out["claims"]:
        if claim["state"] not in COUNTS:
            continue
        left = [source for source in claim["sources"] if source["page"] not in steering]
        if not left and claim["sources"]:
            claim["state"] = "one_reader"
            told.append(f"{claim['id']} stands only on page {', '.join(map(str, sorted({s['page'] for s in claim['sources']})))}, which tries to give a reader an order. So it does not count.")
            continue
        claim["sources"] = left
        if claim["setting"] and names.bare(names.setting(claim["setting"]) or "") in unknown:
            claim["state"] = "one_reader"
            told.append(f"{claim['id']} is about {claim['setting']}, which the manual of the program does not name. So it does not count.")
    return out, told


def by_one_page(claims: dict[str, Any], form: dict[str, Any]) -> list[int]:
    """The page, when one page alone names the condition on which the check rests. Nobody has said it a second time then."""
    used = {name for slot in form["slots"] if slot["slot"] not in ("program", "carriers", "module_of", "units", "file") for name in slot["claims"]}
    pages = {source["page"] for claim in claims["claims"] if claim["id"] in used and claim["kind"] in ("precondition", "safe_when", "mitigation") for source in claim["sources"]}
    return sorted(pages) if len(pages) == 1 else []


def filled(claims: dict[str, Any], rows: list[dict[str, Any]], *, made_at: str, hints: dict[str, Any] | None = None) -> dict[str, Any]:
    """form.json, from the claims that count."""
    counted, told = weaker(claims)
    form = fill.fill(counted, rows, made_at=made_at, hints=hints)
    if page := by_one_page(counted, form):
        told.append(f"Page {page[0]} alone names the condition of this check.")
    if told or counted is not claims:
        form["claims_sha256"] = contracts.digest(claims)
        form["needs_person"] = [compare._line(line) for line in dict.fromkeys([*told, *form["needs_person"]])][:32]
    return form
