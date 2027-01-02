"""What changed behind a check since its form was filled (F12).

inputs.json says what the form rests on: the pages and which claims quote them,
the rows, the rules of the readers and of the form, the shape. This compares it with what is
there now. A new run of the stages research and rows brings the new pages, and
nothing is fetched here.

    must   something the check rests on has other words or another value. It must
           not be used until it was made again
    look   a page or a rule changed, and every quote still stands. Read again.
           Or a page was not reached: nobody knows whether it has changed. When its
           server said that there is no such page, the reason also has "gone"
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...util import canonical_json, read_json
from .. import contracts, library, packets
from . import compare, doubtful, fill, manuals, pages, vendor_rows
from .chain import base_rows, forge_dir, of_the_maker, rows_sha256, text_sha256
from .other_builds import is_second


def _why(weight: str, text: str) -> dict[str, str]:
    return {"weight": weight, "why": compare._line(text)}


def look(work: Path, cve: str, *, scanner: str | None = None) -> list[dict[str, Any]]:
    """The reasons to open a flaw again, the heavy ones first. Empty when nothing changed or nothing was made yet."""
    folder = forge_dir(work, cve)
    if not folder.inputs.is_file() or not folder.claims.is_file() or not folder.form.is_file():
        return []
    inputs, claims, form = read_json(folder.inputs), read_json(folder.claims), read_json(folder.form)
    out = []
    if inputs["form_sha256"] != contracts.digest(form) or form["claims_sha256"] != contracts.digest(claims):
        out.append(_why("must", "The form or the claims were changed after they were made."))
    out += _pages(work, cve, folder, inputs, claims) + _rows(work, cve, folder, inputs)
    shape = library.shape(inputs["shape"]["id"])
    if inputs["shape"]["sha256"] != library.shape_sha256(shape["id"]):
        out.append(_why("must", f"The shape {shape['id']} has changed, so the condition would be another one."))
    if inputs.get("filled_by") != fill.RULES:
        out.append(_filled_again(work, cve, claims, form, str(inputs.get("filled_by") or "an older one")))
    for kind in ("reader", "question"):
        version = packets.rules(kind).version
        if inputs["rules"][kind] != version:
            out.append(_why("look", f"The rules for a {kind} are now version {version}. The answers were given under version {inputs['rules'][kind]}."))
    if scanner and inputs["scanner"] and scanner != inputs["scanner"]:
        out.append(_why("look", f"The scanner is now {scanner}. The check was tried with {inputs['scanner']}."))
    return sorted(out, key=lambda entry: entry["weight"] != "must")[:32]


def _decides(form: dict[str, Any]) -> bytes:
    """What of a form makes the check, without its texts and its times."""
    return canonical_json([form["shape"]["id"], [[s["slot"], s["value"]] for s in form["slots"]], form["complete_statement"]["value"]])


def _filled_again(work: Path, cve: str, claims: dict[str, Any], form: dict[str, Any], by: str) -> dict[str, str]:
    """New rules for filling a form. The claims are kept with the check, so the rules of today fill it once more, and only another form is a reason."""
    rows = base_rows(work, cve)
    maker, _ = of_the_maker(pages.load(work, cve)[0], cve)
    now = doubtful.filled(claims, vendor_rows.add(rows["rows"], maker), made_at=form["made_at"], hints=rows.get("hints"))
    if _decides(now) == _decides(form):
        return _why("look", f"The rules by which code fills a form are now version {fill.RULES}, and this form was filled by {by}. Filled again from its claims it comes out the same.")
    return _why("must", f"The rules by which code fills a form are now version {fill.RULES}. Filled again from its claims the form of version {by} comes out otherwise, with the shape {now['shape']['id']}.")


def _not_reached(work: Path, cve: str, folder: contracts.ForgeDir, url: str) -> tuple[bool, str]:
    """(whether the server said that there is no such page, what came back)"""
    evidence, _ = pages.load(work, cve)
    said = [str(item.get("error", "")) for item in evidence.items(status="failed") if url in (item["url"], item.get("requested_url"))]
    index = folder.root / "manuals" / "index.json"
    if index.is_file():
        said += [note for notes in read_json(index)["asked"].values() for note in notes if note.startswith(url)]
    return any("HTTP 404" in text or "HTTP 410" in text for text in said), "; ".join(said)[:160] or "nobody asked for it"


def _pages(work: Path, cve: str, folder: contracts.ForgeDir, inputs: dict[str, Any], claims: dict[str, Any]) -> list[dict[str, Any]]:
    _, given = pages.load(work, cve)
    now = {d["url"]: d for d in [*pages.kept(given), *manuals.load(folder.root / "manuals")]}
    by_id = {c["id"]: c for c in claims["claims"]}
    out = []
    for number, entry in enumerate(inputs["pages"], start=1):
        quotes = [(name, s["quote"]) for name in entry["claims"] for s in by_id[name]["sources"] if s["page"] == number]
        document = now.pop(entry["url"], None)
        if document is None:
            gone, said = _not_reached(work, cve, folder, entry["url"])
            by = f", and {', '.join(sorted({n for n, _ in quotes}))} quote it" if quotes else ""
            out.append(_why("look", f"The page {entry['url']} {'is gone' if gone else 'was not reached'} ({said}){by}.") | ({"gone": entry["url"]} if gone and quotes else {}))
            continue
        if text_sha256(document["text"]) == entry["text_sha256"]:
            continue
        gone = sorted({name for name, quote in quotes if pages.find(document["text"], quote) is None})
        if gone:
            out.append(_why("must", f"The page {entry['url']} no longer says what {', '.join(gone)} quote."))
        else:
            out.append(_why("look", f"The page {entry['url']} has another text. Every quote that the check rests on still stands."))
    out += [_why("look", f"There is a new page: {url}") for url in now]
    return out


def _rows(work: Path, cve: str, folder: contracts.ForgeDir, inputs: dict[str, Any]) -> list[dict[str, str]]:
    current = base_rows(work, cve)
    if rows_sha256(current) == inputs["rows"]["sha256"]:
        return []
    old = {r["id"]: r for r in read_json(folder.rows)["rows"] if not is_second(r)} if folder.rows.is_file() else {}
    new = {r["id"]: r for r in current["rows"]}
    changed = [f"{name}: {_bound(old.get(name))} is now {_bound(new.get(name))}" for name in [*old, *(n for n in new if n not in old)]
               if _bound(old.get(name)) != _bound(new.get(name))]
    return [_why("must", "The feeds say something else. " + ("; ".join(changed[:4]) + (f"; and {len(changed) - 4} more" if len(changed) > 4 else "") if changed else "The rows differ in their sources or packages."))]


def _bound(row: dict[str, Any] | None) -> str:
    if row is None:
        return "no row"
    text = {"fixed": f"fixed in {row['fixed']}", "unfixed": "no fix", "not_affected": "never affected"}[row["status"]]
    return f"{text} from {row['introduced']}" if row["introduced"] else text
