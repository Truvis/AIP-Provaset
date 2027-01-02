"""oracle-patches: which patch update of Oracle repairs a flaw, for every product that has it.

Oracle publishes one page that names, for every CVE, the products and the
advisory. The records of the CVE List say which versions of a product have the
flaw, and never which patch repairs it: Oracle keeps the version and adds a
patch. WebLogic Server 12.2.1.4.0 is the same before and after. The month of the
update is what a machine can be compared with, because its patches carry a date.

The page is a table where one cell with the CVE stands beside several rows.
"""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Iterable

from ..bundles.model import FeedError, short_id
from .model import Made, put, text

_ROW = re.compile(r"<tr[^>]*>(.*?)</tr>", re.DOTALL | re.IGNORECASE)
_CELL = re.compile(r"<td([^>]*)>(.*?)</td>", re.DOTALL | re.IGNORECASE)
_SPAN = re.compile(r'rowspan="([0-9]{1,4})"', re.IGNORECASE)
_LINK = re.compile(r'<a\s[^>]*href="(?:https://www\.oracle\.com)?/security-alerts/([a-z0-9-]{4,60})(?: [^"]{0,60})?\.html(?:#[^"]*)?"', re.IGNORECASE)
_PRODUCT = re.compile(r"(.{1,200}?)\s*\[([0-9]{1,7})\]")
_NAME = re.compile(r"(?:cpu|cspu)([a-z]{3})([0-9]{4})")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")


def month_of(advisory: str) -> str | None:
    """"cpuoct2023" -> "2023-10". An alert for one flaw has no month in its name."""
    match = _NAME.fullmatch(advisory)
    return f"{match[2]}-{_MONTHS.index(match[1]) + 1:02d}" if match and match[1] in _MONTHS else None


def _plain(cell: str) -> str:
    return text(html.unescape(re.sub(r"<[^>]*>", " ", cell)), 300)


def read_patches(pages: Iterable[Path]) -> Made:
    made = Made()
    found: dict[str, dict[str, set[str]]] = {}  # CVE -> advisory -> products
    for page in pages:
        raw = Path(page).read_text(encoding="utf-8", errors="replace")
        cve, left, rows = None, 0, 0
        for match in _ROW.finditer(raw):
            cells = _CELL.findall(match[1])
            if not cells:
                continue  # the names of the columns
            rows += 1
            made.entries += 1
            if len(cells) == 3:
                if left:
                    raise FeedError(f"oracle: {cve} should have {left} more rows")
                span = _SPAN.search(cells[0][0])
                label = _plain(cells[0][1])
                cve, left = short_id(label), int(span[1]) if span else 1
                if cve is None:
                    made.unusable.add("row without a CVE", label[:60])
            elif len(cells) != 2 or not left:
                raise FeedError(f"oracle: a row with {len(cells)} cells that belongs to no CVE")
            left -= 1
            if cve is None:
                continue
            product, link = _PRODUCT.fullmatch(_plain(cells[-2][1])), _LINK.search(cells[-1][1])
            if product is None or link is None:
                made.unusable.add("row without a product or an advisory", f"{cve} {_plain(cells[-2][1])[:60]}")
                continue
            found.setdefault(cve, {}).setdefault(link[1].lower(), set()).add(product[1])
        if left or not rows:
            raise FeedError("oracle: the table is cut off or has another form")
    for cve, advisories in found.items():
        # An alert has no month. It stands first, because it comes before the regular update.
        ordered = sorted(advisories, key=lambda name: (month_of(name) or "", name))
        made.add({"id": cve, "advisories": [put({"name": name}, month=month_of(name), products=sorted(advisories[name])) for name in ordered]})
    return made
