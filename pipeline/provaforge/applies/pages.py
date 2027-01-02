"""What public lists say about one flaw: its text, their remarks, its state today, and the addresses of its repair.

Debian has a page for each flaw. It is asked for once, with a pause. Ubuntu's state comes from its archive of OSV records, one
file for all flaws. Where they name a mail to oss-security, its sentences are taken too. A mail can have a working attack in
it, so no piece of code is taken from there.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field, fields
from datetime import timedelta
from pathlib import Path
from typing import Any

from .. import config
from ..bundles import archive
from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..feeds import osv
from ..util import info, parse_json

DEBIAN = "https://security-tracker.debian.org/tracker/{cve}"
POSTS = re.compile(r"https?://www\.openwall\.com/lists/oss-security/(20\d\d/\d\d/\d\d/\d+)")
POST = "https://www.openwall.com/lists/oss-security/{at}"
# These pages are small, and only this module asks for them.
POLICY = config.HostPolicy(feed_hosts=(*config.FEED_HOSTS, "www.openwall.com"))
MAX_PAGE = 4 * 1024 * 1024
MAX_UNPACKED = 64 * 1024 * 1024 * 1024  # 16 GB in December 2026, mostly lists of versions
MOST_POST = 1600  # characters of a mail
RELEASES = ("22.04", "24.04")
UNKNOWN = re.compile(r"^\s*(?:\[?unknown description\]?|\*\* ?reserved ?\*\*.*|rejected reason.*)?\s*$", re.I | re.S)
_ADDRESS = re.compile(r"https?://[^\s<>\"')\]]+")
_RECORD = re.compile(r"osv/cve/(?:[0-9]{4}/)?UBUNTU-CVE-([0-9]{4}-[0-9]+)\.json$")


@dataclass
class Page:
    """Everything about one flaw that a reader may need beside the code."""

    cve: str
    text: str = ""
    severity: str = ""
    notes: list[str] = field(default_factory=list)  # remarks of Debian, with their addresses
    posts: dict[str, str] = field(default_factory=dict)  # the address of a mail to its sentences
    addresses: list[str] = field(default_factory=list)
    debian: dict[str, str] = field(default_factory=dict)  # "package/suite" to "open", or "fixed" and its version
    ubuntu: dict[str, str] = field(default_factory=dict)  # "package/release" to unfixed, "fixed VERSION" and so on
    failed: list[str] = field(default_factory=list)


def of(work: Path, downloads: Downloads, cves: Iterable[str]) -> dict[str, Page]:
    """The pages of some flaws (without their first four letters), from the work directory when they were asked for before."""
    cves, out, missing = list(cves), {}, []
    for cve in cves:
        kept = work / "pages" / f"{cve}.json"
        if kept.is_file():
            known = parse_json(kept.read_bytes())
            out[cve] = Page(**{f.name: known[f.name] for f in fields(Page) if f.name in known})
        else:
            missing.append(cve)
    records = _ubuntu_records(downloads, set(missing)) if missing else {}
    for cve in missing:
        page = out[cve] = Page(cve)
        try:
            _debian(page, _get(downloads, DEBIAN.format(cve=f"CVE-{cve}")))
        except (FeedError, ValueError) as exc:
            page.failed.append(f"Debian: {str(exc)[:200]}")
            info(f"CVE-{cve}: {str(exc)[:200]}")
        if cve in records:
            _ubuntu(page, records[cve])
        page.addresses = list(dict.fromkeys(page.addresses))
        for at in list(dict.fromkeys(POSTS.findall(" ".join(page.addresses))))[:2]:
            try:
                mail = _get(downloads, POST.format(at=at)).decode("utf-8", "replace")
                page.addresses += [url for url in dict.fromkeys(_ADDRESS.findall(mail)) if re.search(r"/(?:pull|commit)/", url) and url not in page.addresses]
                if words := prose(mail):
                    page.posts[POST.format(at=at)] = words
            except (FeedError, ValueError) as exc:
                info(f"CVE-{cve}: {str(exc)[:200]}")
        if not downloads.offline and not page.failed:
            kept = work / "pages" / f"{cve}.json"
            kept.parent.mkdir(parents=True, exist_ok=True)
            kept.write_text(json.dumps(asdict(page)), encoding="utf-8")
    return {cve: out[cve] for cve in cves}


def _get(downloads: Downloads, url: str) -> bytes:
    stored = downloads.get(url, MAX_PAGE)
    raw = downloads.path(stored).read_bytes()
    downloads.forget(stored)
    return raw


def _flat(text: Any) -> str:
    return " ".join(str(text or "").split())


def prose(page: str) -> str:
    """The sentences of a mail to oss-security, and none of its code."""
    found = re.search(r"^Subject: (.*?)</pre>", page, re.S | re.M)
    if not found:
        return ""
    subject, _, rest = html.unescape(re.sub(r"<[^>]+>", "", found[1])).partition("\n")
    out = [_flat(subject)]
    for part in re.split(r"\n\s*\n", rest):
        flat = _flat(part)
        letters = sum(c.isalpha() or c in " ,.'" for c in flat)
        if len(flat) < 25 or letters < 0.85 * len(flat) or re.match(r"(?:>|On .* wrote:|-----|Credit|We thank|Hi\b|Hello)", flat) or not re.search(r"[a-z]{2,} [a-z]{2,} [a-z]{2,}", flat):
            continue
        if sum(map(len, out)) + len(flat) > MOST_POST:
            break
        out.append(flat)
    return " ".join(out) if len(out) > 1 else ""


def _debian(page: Page, raw: bytes) -> None:
    text = raw.decode("utf-8", "replace")
    bare = lambda part: _flat(html.unescape(re.sub(r"<[^>]+>", "", part)))  # noqa: E731
    if (found := re.search(r"<b>Description</b></td><td>(.*?)</td>", text, re.S)) and not UNKNOWN.match(said := bare(found[1])):
        page.text = said
    package = ""
    table = re.search(r"Vulnerable and fixed packages</h2>.*?<table>(.*?)</table>", text, re.S)
    for row in re.findall(r"<tr>(.*?)</tr>", table[1], re.S) if table else ():
        cells = [bare(cell) for cell in re.findall(r"<td>(.*?)</td>", row, re.S)]
        if len(cells) == 4:
            package = re.sub(r" \(PTS\)$", "", cells[0]) or package
            page.debian[f"{package}/{cells[1]}"] = f"fixed {cells[2]}" if cells[3] == "fixed" else "open"
    if notes := re.search(r"<h2>Notes</h2><pre>(.*?)</pre>", text, re.S):
        for line in re.split(r"<br/?>", notes[1]):
            if said := bare(line):
                page.notes.append(said)
                page.addresses += _ADDRESS.findall(said)


def _ubuntu_records(downloads: Downloads, cves: set[str]) -> dict[str, dict[str, Any]]:
    """The records of Ubuntu about some flaws, out of its archive. It is asked for once a day, and read as a stream."""
    stored = downloads.get(config.UBUNTU_OSV_ARCHIVE_URL, config.MAX_OSV_ARCHIVE_BYTES, every=timedelta(days=1))
    wanted = lambda name: (found := _RECORD.search(name)) is not None and found[1] in cves  # noqa: E731
    out: dict[str, dict[str, Any]] = {}
    for name, raw in archive.members(downloads.path(stored), MAX_UNPACKED, wanted=wanted):
        found = _RECORD.search(name)
        assert found is not None
        out[found[1]] = parse_json(raw)
        if len(out) == len(cves):
            break
    return out


def _ubuntu(page: Page, record: dict[str, Any]) -> None:
    said = osv.summary(record)
    text = _flat(said["title"])
    if not UNKNOWN.match(text) and len(text) > len(page.text):
        page.text = text
    page.severity = page.severity or said.get("vector", "")
    page.addresses += [url for url in said["references"] if "ubuntu.com/" not in url and "cve.org/" not in url]
    for (release, package), (state, version) in osv.statements(record, RELEASES)[0].items():
        page.ubuntu[f"{package}/{release}"] = f"{state} {version}" if version else state
