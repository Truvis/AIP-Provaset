"""Titles, severities and references of the CVEs in the rows.

The texts come from the feeds the rows come from. Red Hat has the best ones: a
short title, a CVSS vector and an impact for most CVEs. For the others the
first sentence of the description in Debian's tracker is the title. That is
the text of the CVE record. SUSE rates and describes the flaws that only its
products have: without it one title in six would be missing for its rows.

Ubuntu's records would fill more gaps, mostly severities. Their licence is
share-alike, and one such text makes the whole file share-alike. They are
used only when somebody asks for it (--meta-from redhat,debian,ubuntu), and
then the licence of the files says so.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from .. import config
from ..util import host_of, split_url, truncate

REDHAT, DEBIAN, UBUNTU, SUSE = "redhat", "debian", "ubuntu", "suse"
DEFAULT_SOURCES = (REDHAT, DEBIAN, SUSE)
LICENCES = {
    REDHAT: "CC-BY-4.0, attribution: Red Hat, Inc.",
    DEBIAN: "CVE descriptions from the Debian security tracker: CVE Terms of Use",
    UBUNTU: "CC-BY-SA-4.0 (share-alike), Canonical",
    SUSE: "CC-BY-4.0, attribution: SUSE LLC",
}
FEEDS = {REDHAT: "redhat-csaf-vex", DEBIAN: "debian-security-tracker", UBUNTU: "ubuntu-osv", SUSE: "suse-oval"}
URL = config.CVE_ORG_URL


def before(feed: str, other: str) -> bool:
    """Whether the titles of one feed are better than those of another: it stands before it in DEFAULT_SOURCES."""
    order = [FEEDS[s] for s in DEFAULT_SOURCES]
    return feed in order and (other not in order or order.index(feed) < order.index(other))


MAX_TITLE = 200
MAX_REFERENCES = 4
_HIDDEN = {"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"}
_VECTOR_RE = re.compile(r"CVSS:[0-9]+\.[0-9]+/[A-Za-z0-9:./-]{1,240}", re.ASCII)


def one_line(text: str) -> str:
    """The text on one line, without control characters and characters that hide or reorder text."""
    spaced = "".join(" " if c.isspace() else c for c in text)
    return " ".join("".join(c for c in spaced if unicodedata.category(c) not in _HIDDEN and c != "\ufffd").split())


def title_of(text: str) -> str:
    """A title: the text itself when it is short, else its first sentence, cut at a word."""
    line = one_line(text)
    if len(line) <= MAX_TITLE:
        return line
    sentence = re.match(r"^(.{20,}?[.!?])(?=\s)", line)
    return truncate(sentence.group(1) if sentence else line, MAX_TITLE)


def level(score: float) -> str:
    """The qualitative band of a CVSS 3 base score."""
    for least, name in ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low")):
        if score >= least:
            return name
    return "info"


def _references(urls: list[str]) -> list[dict[str, str]]:
    """Pages of vendors and distributions the pipeline knows: no news and no exploit archives. The policy also refuses the excluded vendors."""
    policy = config.HostPolicy()
    out: list[dict[str, str]] = []
    for url in urls:
        parts = split_url(url) if isinstance(url, str) and url.isascii() and url.isprintable() and " " not in url else None
        if parts is None or parts.scheme != "https" or len(url) > 300:
            continue
        if policy.advisory_rank(host_of(url), parts.path) is None or any(r["url"] == url for r in out):
            continue
        out.append({"url": url, "kind": "advisory"})
        if len(out) == MAX_REFERENCES:
            break
    return out


def _has_score(known: dict[str, Any]) -> bool:
    return isinstance(known.get("cvss_v3"), float) and _VECTOR_RE.fullmatch(str(known.get("vector"))) is not None


def merge(cves: set[str], sources: list[dict[str, dict[str, Any]]]) -> dict[str, dict[str, Any]]:
    """CVE id -> line of a meta file. The first source that has a field gives it."""
    out: dict[str, dict[str, Any]] = {}
    for cve in cves:
        known = [source[cve] for source in sources if cve in source]
        title = next((t for k in known if (t := title_of(str(k.get("title") or "")))), "")
        if not title:
            continue  # the scanner shows the id
        line: dict[str, Any] = {"id": cve, "title": title}
        scored = next((k for k in known if _has_score(k)), None)
        # The impact of the vendor goes before the band of the score: Red Hat
        # rates what it ships, and the score is the worst case of the CVE. A
        # source behind says nothing about a flaw that has a score already: the
        # word of SUSE is that of a whole update, "critical" for each flaw of a
        # Chromium, also for one with 3.1.
        rated = next((k for k in known if k.get("severity") or _has_score(k)), None)
        if rated:
            line["severity"] = rated.get("severity") or level(rated["cvss_v3"])
        if scored:
            line.update(cvss_v3=scored["cvss_v3"], vector=scored["vector"])
        references = _references([url for k in known for url in k.get("references") or []])
        if references:
            line["references"] = references
        out[cve] = line
    return out
