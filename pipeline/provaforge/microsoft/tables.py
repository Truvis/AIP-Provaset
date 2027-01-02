"""Tables of Microsoft's pages: Markdown from learn.microsoft.com, HTML from support.microsoft.com."""

from __future__ import annotations

import re
from datetime import datetime
from html import unescape
from html.parser import HTMLParser
from typing import Iterator

from ..bundles.model import FeedError

_LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]*)[^)]*\)")
_RULE = re.compile(r"\|(?:\s*:?-+:?\s*\|)+")

Row = dict[str, str]


def _split(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _plain(cell: str) -> str:
    """The words of a cell, without marks for bold text and without the address of a link."""
    return " ".join(_LINK.sub(r"\1", cell).replace("**", "").replace("^\\*^", "*").replace("<br>", " ").replace("\u200b", "").split())


def markdown(text: str) -> Iterator[tuple[str, list[Row]]]:
    """(last heading before it, rows) of every table. A row is column -> text, "link:column" -> the first address in the cell."""
    lines = text.splitlines()
    heading = ""
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        bold = re.fullmatch(r"\*\*(.+?)\*\*.*", line)
        if line.startswith("#") or bold:
            heading = _plain(bold.group(1) if bold else line.lstrip("#"))
        if line.startswith("|") and i + 1 < len(lines) and _RULE.fullmatch(lines[i + 1].strip()):
            names = [_plain(c).lower() for c in _split(line)]
            rows = []
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = _split(lines[i])
                row = {name: _plain(cell) for name, cell in zip(names, cells)}
                row.update({f"link:{name}": m.group(2) for name, cell in zip(names, cells) if (m := _LINK.search(cell))})
                rows.append(row)
                i += 1
            yield heading, rows
            continue
        i += 1


class _Html(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[tuple[str, list[Row]]] = []
        self._heading: list[str] | None = None
        self._last = ""
        self._names: list[str] = []
        self._cells: list[str] | None = None
        self._links: dict[int, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("h1", "h2", "h3", "h4"):
            self._heading = []
        elif tag == "table":
            self.tables.append((self._last, []))
            self._names = []
        elif tag == "tr":
            self._cells, self._links = [], {}
        elif tag in ("td", "th") and self._cells is not None:
            self._cells.append("")
        elif tag == "a" and self._cells:
            self._links.setdefault(len(self._cells) - 1, dict(attrs).get("href") or "")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("h1", "h2", "h3", "h4") and self._heading is not None:
            self._last, self._heading = " ".join("".join(self._heading).split()), None
        elif tag == "tr" and self._cells is not None:
            cells, self._cells = [" ".join(c.replace("\u200b", "").split()) for c in self._cells], None
            if not self._names:
                self._names = [c.lower() for c in cells]
            elif self.tables:
                row = dict(zip(self._names, cells))
                row.update({f"link:{self._names[i]}": href for i, href in self._links.items() if i < len(self._names)})
                self.tables[-1][1].append(row)

    def handle_data(self, data: str) -> None:
        if self._heading is not None:
            self._heading.append(data)
        elif self._cells:
            self._cells[-1] += data


def html(text: str) -> list[tuple[str, list[Row]]]:
    """The same for a page in HTML."""
    parser = _Html()
    parser.feed(text)
    parser.close()
    return parser.tables


def menu(text: str) -> list[tuple[str, list[str]]]:
    """The chapters and entries of the menu that support.microsoft.com shows beside the articles of a series."""
    out = []
    for part in text.split('class="learnRenderLeftNavCategoryTitle"')[1:]:
        title = re.search(r"<a\b[^>]*>(.*?)</a>", part, re.DOTALL)
        items = re.findall(r'<li class="learnRenderLeftNavArticle">(.*?)</li>', part, re.DOTALL)
        out.append((_words(title.group(1)) if title else "", [_words(item) for item in items]))
    return out


def _words(piece: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]*>", "", piece)).replace("\u200b", "").split())


def day(words: str) -> str:
    """"2026-12-08", "December 08, 2026", "Dec 8, 2026" as a calendar day, "" when it is none."""
    words = " ".join(words.replace("Sept ", "Sep ").split())
    for form in ("%Y-%m-%d", "%B %d, %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(words, form).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return ""


def kb(words: str) -> str:
    """The digits of a KB number, "" when there is none."""
    match = re.search(r"\bKB\s?([0-9]{6,7})\b", words, re.ASCII | re.IGNORECASE)
    return match.group(1) if match else ""


def expect(name: str, found: int, least: int) -> None:
    if found < least:
        raise FeedError(f"{name}: only {found} lines were read, at least {least} are expected. The page has another structure")
