"""Reduce an HTML page to plain text with the standard library.

The text is evidence for a model and the haystack for quote checks. Nothing
in the page is executed or followed: scripts and styles are dropped, links
are not resolved, and only character data survives.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

_SKIP = {"script", "style", "noscript", "svg", "template", "head", "iframe", "object"}
_BLOCK = {
    "address", "article", "aside", "blockquote", "br", "dd", "div", "dl", "dt", "fieldset",
    "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header",
    "hr", "li", "main", "nav", "ol", "p", "pre", "section", "table", "td", "th", "tr", "ul",
}


_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
_UNSEEN = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|opacity\s*:\s*0(?:\.0+)?(?![.0-9])|font-size\s*:\s*0(?:\.0+)?(?![.0-9])|color\s*:\s*transparent"
    r"|(?:left|top|text-indent)\s*:\s*-[0-9]{4,}", re.IGNORECASE)


class _HiddenText(HTMLParser):
    """Collects text inside of elements that say of themselves that nobody sees them. Rules of a style sheet are not looked at."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._open: list[tuple[str, bool]] = []
        self.found: list[str] = []

    def _hides(self, attrs) -> bool:
        given = dict(attrs)
        return "hidden" in given or bool(_UNSEEN.search(given.get("style") or ""))

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in _VOID:
            return
        inside = bool(self._open) and self._open[-1][1]
        hides = inside or self._hides(attrs)
        if hides and not inside:
            self.found.append("")
        self._open.append((tag, hides))

    def handle_endtag(self, tag: str) -> None:
        for position in range(len(self._open) - 1, -1, -1):
            if self._open[position][0] == tag:
                del self._open[position:]
                return

    def handle_data(self, data: str) -> None:
        if self._open and self._open[-1][1] and not any(name in _SKIP for name, _ in self._open):
            self.found[-1] += data


def hidden_text(body: bytes, content_type: str) -> list[str]:
    """Passages of a page that a browser does not show, as far as the elements themselves say so.

    They stay in the text of the page, because a fold that opens with a click is
    written the same way. A quote from them needs a second look.
    """
    decoded = decode_body(body, content_type)
    if "html" not in (content_type or "").lower() and not decoded.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        return []
    parser = _HiddenText()
    parser.feed(decoded)
    parser.close()
    found = [" ".join(text.split()) for text in parser.found]
    return [text[:4000] for text in found if len(text) >= 12][:100]


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in _SKIP:
            self._skip_depth += 1
        elif tag in _BLOCK:
            self._parts.append("\n")

    def handle_startendtag(self, tag: str, attrs) -> None:
        if tag in _BLOCK:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP:
            self._skip_depth = max(0, self._skip_depth - 1)
        elif tag in _BLOCK:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def text(self) -> str:
        return "".join(self._parts)


def tidy_text(text: str) -> str:
    """Trim every line, drop control characters and collapse runs of blank lines."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    lines = [re.sub(r"[ \t\u00a0]+", " ", line).strip() for line in text.split("\n")]
    out: list[str] = []
    blank = False
    for line in lines:
        if line == "":
            blank = True
            continue
        if blank and out:
            out.append("")
        blank = False
        out.append(line)
    return "\n".join(out)


def html_to_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    parser.close()
    return tidy_text(parser.text())


# The charsets a page may name. Python knows many more codecs, and some of
# them raise on input they do not like ("idna") or transform it ("rot13").
_CHARSETS = {
    "utf-8": "utf-8", "utf8": "utf-8", "us-ascii": "ascii", "ascii": "ascii",
    "iso-8859-1": "windows-1252", "latin1": "windows-1252", "windows-1252": "windows-1252", "cp1252": "windows-1252",
}


def decode_body(body: bytes, content_type: str) -> str:
    """Decode a response body using the charset of its content type when it is a common one, UTF-8 otherwise."""
    match = re.search(r"charset=[\"']?([A-Za-z0-9._-]+)", content_type or "", re.IGNORECASE)
    encoding = _CHARSETS.get(match.group(1).lower(), "utf-8") if match else "utf-8"
    return body.decode(encoding, errors="replace")


def body_to_text(body: bytes, content_type: str) -> str:
    """Text of a fetched advisory page: HTML is reduced, anything else is taken as text."""
    decoded = decode_body(body, content_type)
    lowered = (content_type or "").lower()
    looks_html = "html" in lowered or decoded.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
    if looks_html:
        return html_to_text(decoded)
    return tidy_text(decoded)


class _Rows(HTMLParser):
    """The rows of tables. A table inside of a cell ends the row around it: nobody writes data like that."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[list[str]] = []
        self._row: list[str] | None = None
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag == "tr":
            self._row, self._cell = [], None
        elif tag == "td" and self._row is not None:
            self._end()
            self._cell = []
        elif tag == "br" and self._cell is not None:
            self._cell.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag == "td":
            self._end()
        elif tag == "tr" and self._row is not None:
            self._end()
            if self._row:
                self.rows.append(self._row)
            self._row = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data)

    def _end(self) -> None:
        if self._cell is not None and self._row is not None:
            self._row.append(" ".join("".join(self._cell).split()))
        self._cell = None


def cells(html: str) -> list[list[str]]:
    """The text of the cells of every row of every table, without the head."""
    parser = _Rows()
    parser.feed(html)
    parser.close()
    return parser.rows
