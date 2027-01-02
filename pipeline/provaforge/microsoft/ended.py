"""Which attacked flaws name a release of Windows or a program that gets no repairs any more.

    python -m provaforge.microsoft ended known_exploited_vulnerabilities.json cvelist.tar.gz

prints, for every release of Windows and every program of ENDED, the ids of the flaws on CISA's list whose record names
it. They go into "attacked" of content/platforms.json and content/retired.json, where the scanner takes their number from.
Nobody judges a flaw with it: a machine with such a release gets one line that says how many there are.

A record names a release in a field ("Windows Server 2012 R2", "Windows 10 Version 1909 for x64-based Systems") or, in
older ones, in its sentence ("Windows 7 SP1, Windows 8.1, Windows Server 2012 Gold and R2, Windows 10 Gold, 1511").
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable

from ..cvelist.record import Record, text

# Name of a program -> the words of a record that mean it. Only programs whose maker has given them up.
ENDED: dict[str, re.Pattern[str]] = {
    "flash-player": re.compile(r"\bFlash Player\b"),
    "silverlight": re.compile(r"\bSilverlight\b"),
    "internet-explorer-10": re.compile(r"\bInternet Explorer\b[^.;(]{0,60}?(?:\b10\b|\b(?:[6-9]) through 1[01]\b|\b9 and 1[01]\b)"),
    "office-xp": re.compile(r"\bOffice (?:XP|[^.;]{0,60}\bXP\b)"),
    "office-2003": re.compile(r"\b(?:Office|Word|Excel|PowerPoint)\b[^.;]{0,80}\b2003\b"),
    "office-2007": re.compile(r"\b(?:Office|Word|Excel|PowerPoint)\b[^.;]{0,120}\b2007\b"),
    "office-2010": re.compile(r"\b(?:Office|Word|Excel|PowerPoint)\b[^.;]{0,160}\b2010\b"),
    "office-2013": re.compile(r"\b(?:Office|Word|Excel|PowerPoint)\b[^.;]{0,200}\b2013\b"),
    "office-2016": re.compile(r"\b(?:Office|Word|Excel|PowerPoint)\b[^.;]{0,240}\b2016\b"),
}
_READER = re.compile(r"\b(?:Adobe )?(?:Reader|Acrobat)\b")
# "Adobe Reader and Acrobat 9.x before 9.3.4", "Reader and Acrobat 10.x through 10.1.1"
_READER_LINE = re.compile(r"\b([5-9]|10|11)\.(?:x|[0-9])")

_FIELD = re.compile(
    r"Windows (?:(Server (?:2003|2008|2012)(?: R2)?)|(Vista|XP|2000|7|8\.1|8)\b|(10)(?: Version ([0-9]{4}|[0-9]{2}H[12]))?|(Server),? (?:version|Version) ([0-9]{4}|[0-9]{2}H[12]))", re.IGNORECASE
)
_SENTENCE_10 = re.compile(r"Windows 10((?:(?:,| and|,? and)? (?:Gold|1507|1511|1607|1703|1709|1803|1809|1903|1909|2004|20H2|21H1))+)")
_SENTENCE_2012 = re.compile(r"Windows Server 2012(?: Gold and R2| R2)?")


def releases(words: str) -> set[tuple[str, str]]:
    """The releases of Windows that a text names, with the names of content/platforms.json."""
    out: set[tuple[str, str]] = set()
    for server, client, ten, version, sac, sac_version in _FIELD.findall(words):
        if server:
            number = server.lower().replace("server ", "")
            out.add(("windows-server", number.replace(" ", "-")))
        elif client:
            out.add(("windows-client", client.lower()))
        elif ten and version:
            out.add(("windows-client", f"10-{version.lower()}"))
        elif sac:
            out.add(("windows-server", sac_version.lower()))
    for found in _SENTENCE_10.finditer(words):
        out |= {("windows-client", "10-" + {"gold": "1507"}.get(v.lower(), v.lower())) for v in re.findall(r"Gold|[0-9]{2}H[12]|[0-9]{4}", found.group(1))}
    for found in _SENTENCE_2012.finditer(words):
        out |= {("windows-server", r) for r in (("2012", "2012-r2") if "Gold and R2" in found.group(0) else ("2012-r2",) if found.group(0).endswith("R2") else ("2012",))}
    return out


def programs(record: Record, words: str) -> set[str]:
    out = {name for name, form in ENDED.items() if form.search(words)}
    if record.cna in ("adobe", "mitre") and _READER.search(words):
        out |= {f"acrobat-{n}" if n in ("10", "11") else "acrobat-9" for n in _READER_LINE.findall(words)}
    return out


def attacked(listed: Iterable[str], records: Iterable[Record]) -> dict[str, list[str]]:
    """"windows-server 2012-r2" or the name of a program -> the ids of the attacked flaws that name it."""
    wanted, out = set(listed), defaultdict(set)
    for record in records:
        if record.id not in wanted:
            continue
        fields = [f"{text(e.get('product'))} {text(v.get('version')) if isinstance(v, dict) else ''}" for e in record.affected for v in (e.get("versions") or [{}])]
        fields += [str(p) for e in record.affected for p in e.get("platforms") or []]
        words = " ; ".join([*fields, record.words])
        for distro, release in releases(words):
            out[f"{distro} {release}"].add(record.id)
        for name in programs(record, words):
            out[name].add(record.id)
    return {name: sorted(ids) for name, ids in sorted(out.items())}
