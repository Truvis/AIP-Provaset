"""end-of-support: until when each line of a product gets fixes, from endoflife.date.

One line per product. For every release line the day of the last free security
fix, the end of active work, the end of paid fixes, and the newest version.
A source of its own for operating systems is content/platforms.json, which a
person maintains and the scanner uses. use.py compares the two.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..bundles.model import FeedError
from ..util import parse_json, parse_rfc3339, rfc3339
from .model import Made, day, put, text, version, web

_NAME = re.compile(r"[a-z0-9][a-z0-9._+-]{0,79}", re.ASCII)
_CPE = re.compile(r"cpe:2\.3:[aoh]:[!-~]{1,200}", re.ASCII)


def _release(item: dict[str, Any]) -> dict[str, Any] | None:
    name = version(item.get("name"))
    ended = item.get("isEol")
    if name is None or not isinstance(ended, bool):
        return None
    latest = item.get("latest") if isinstance(item.get("latest"), dict) else {}
    # "ended" is what the source says on the day it was read. A reader with a day in "end" must use the day.
    return put(
        {"name": name}, released=day(item.get("releaseDate")), end=day(item.get("eolFrom")), ended=ended,
        active_until=day(item.get("eoasFrom")), paid_until=day(item.get("eoesFrom")), lts=True if item.get("isLts") is True else None,
        latest=version(latest.get("name")), latest_on=day(latest.get("date")),
    )


def read(path: Path) -> Made:
    try:
        document = parse_json(Path(path).read_bytes())
        products, made_at = document["result"], rfc3339(parse_rfc3339(document["generated_at"]))
    except (ValueError, KeyError, TypeError) as exc:
        raise FeedError(f"endoflife.date: the answer does not have the known form: {exc}") from None
    if not isinstance(products, list) or document.get("total") != len(products):
        raise FeedError("endoflife.date: total is not the number of products")
    made = Made(time=made_at)
    for product in products:
        made.entries += 1
        name = product.get("name") if isinstance(product, dict) else None
        if not isinstance(name, str) or not _NAME.fullmatch(name) or not isinstance(product.get("releases"), list):
            made.unusable.add("product without a usable name or releases", str(name))
            continue
        releases, seen = [], set()
        for item in product["releases"]:
            release = _release(item) if isinstance(item, dict) else None
            if release is None or release["name"] in seen:
                made.notes.add("release without a usable name or state", f"{name} {str(item)[:80]}")
                continue
            seen.add(release["name"])
            releases.append(release)
        if not releases:
            made.notes.add("product without a usable release", name)
            continue
        identifiers = [i for i in product.get("identifiers") or [] if isinstance(i, dict)]
        links = product.get("links") if isinstance(product.get("links"), dict) else {}
        made.add(put(
            {"id": name, "label": text(product.get("label"), 120) or name}, category=text(product.get("category"), 40),
            cpe=sorted({i["id"] for i in identifiers if i.get("type") == "cpe" and isinstance(i.get("id"), str) and _CPE.fullmatch(i["id"])}),
            purl=sorted({i["id"] for i in identifiers if i.get("type") == "purl" and isinstance(i.get("id"), str) and i["id"].startswith("pkg:") and version(i["id"])}),
            url=web(links.get("html")), policy=web(links.get("releasePolicy")), releases=releases,
        ))
    return made
