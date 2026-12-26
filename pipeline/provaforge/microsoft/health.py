"""Every build of Windows, from Microsoft's pages about release health and its release notes for hotpatches.

A page of release health lists for each version the builds with their day, KB
number and kind, and in a second kind of table the hotpatches of each month.
The build names the version. Only the page tells a server from a client: 26100
is both Windows 11 24H2 and Server 2025, with other numbers since 2026.

The menu of the release notes for hotpatches is the only full list of them. It
has those outside of the calendar, the months in which a machine has to install
the full update (a baseline), and the packages that a machine with hotpatches
needs beside them, for example for PowerShell. Such a package leaves the build
alone, so only its KB number shows that a machine has it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from ..bundles.model import FeedError
from . import tables

FEED, NOTES_FEED = "windows-release-health", "windows-hotpatch-notes"
BASE = "https://learn.microsoft.com/en-us/windows/release-health/"
QUERY = "?accept=text/markdown"
SERVER, CLIENT = "server", "client"
PAGES = {"windows-server-release-info": SERVER, "release-information": CLIENT, "windows11-release-information": CLIENT}
LEAST = {"windows-server-release-info": 550, "release-information": 1100, "windows11-release-information": 350, "notes": 80}

NOTES_URL = "https://support.microsoft.com/en-us/servicing/os/hotpatch/windows-11/2026/release-notes-for-hotpatch-updates-on-windows-11-enterprise-version-26h2"
# Chapters of the menu -> whose they are, and the build line that a day without a build ("Baseline") is about.
_CHAPTERS = (
    (re.compile(r"windows 11\b.*\b26h2\b"), CLIENT, 26300),
    (re.compile(r"windows 11\b.*\b25h2\b"), CLIENT, 26200),
    (re.compile(r"windows 11\b.*\b24h2\b"), CLIENT, 26100),
    (re.compile(r"windows server 2025\b"), SERVER, 26100),
    (re.compile(r"windows server 2022\b"), SERVER, 20348),
    (re.compile(r"azure automanage for windows server$"), SERVER, 17784),  # a trial of 2021 on a release that is gone
)

# The kinds of an update. All but a hotpatch are cumulative: they hold everything before them.
FIRST, MONTHLY, PREVIEW, EXTRA, HOTPATCH = "first", "monthly", "preview", "out-of-band", "hotpatch"
_LETTERS = {"A": FIRST, "B": MONTHLY, "C": PREVIEW, "D": PREVIEW, "E": PREVIEW, "OOB": EXTRA}
_BUILD = re.compile(r"([0-9]{5})\.([0-9]{1,6})", re.ASCII)
_TYPE = re.compile(r"(20[0-9]{2})[-.]([0-9]{2}) (A|B|C|D|E|OOB)\s*\*?", re.ASCII)


@dataclass(frozen=True)
class Build:
    family: str  # "server" or "client"
    line: int  # 26100
    number: int  # 34029
    kind: str
    day: str = ""
    month: str = ""  # "2026-12", the month that Microsoft counts it to
    kbs: tuple[str, ...] = ()
    hot: bool = False  # the number of a hotpatch. Some numbers are a cumulative update and a hotpatch
    baseline: bool = False  # machines with hotpatches install this one in full

    @property
    def key(self) -> tuple[str, int, int]:
        return self.family, self.line, self.number


def read(page: str, text: str) -> dict[tuple[str, int, int], Build]:
    """The builds of one page."""
    family = PAGES[page]
    out: dict[tuple[str, int, int], Build] = {}
    lines = 0
    for _, rows in tables.markdown(text):
        for row in rows:
            match, said = _BUILD.fullmatch(row.get("build", "")), row.get("update type")
            if not match or said is None:
                continue
            lines += 1
            line, number = int(match.group(1)), int(match.group(2))
            typed = _TYPE.fullmatch(said)
            if not typed and said:
                raise FeedError(f"{page}: {line}.{number} has a kind that is not known: {said[:60]!r}")
            kind = _LETTERS[typed.group(3)] if typed else FIRST
            calendar = row.get("type")
            baseline = False
            if calendar is not None:
                if calendar == "Hotpatch":
                    kind = HOTPATCH
                elif calendar == "Baseline (Restart)":
                    baseline = True
                else:
                    raise FeedError(f"{page}: the hotpatch calendar has a type that is not known: {calendar[:60]!r}")
            number_kb = tables.kb(row.get("kb article", ""))
            build = Build(family, line, number, kind, tables.day(row.get("availability date", "")), f"{typed.group(1)}-{typed.group(2)}" if typed else "", (number_kb,) if number_kb else (), kind == HOTPATCH, baseline)
            known = out.get(build.key)
            out[build.key] = _join(page, known, build) if known else build
    tables.expect(page, lines, LEAST[page])
    return out


def _join(page: str, a: Build, b: Build) -> Build:
    """Two lines about one build: the one of the history and the one of the calendar, or one build with two KB numbers."""
    if (a.kind == HOTPATCH) != (b.kind == HOTPATCH):
        raise FeedError(f"{page}: {a.line}.{a.number} is a hotpatch and a cumulative update")
    return replace(a, day=min(filter(None, (a.day, b.day)), default=""), kbs=tuple(sorted({*a.kbs, *b.kbs})), baseline=a.baseline or b.baseline)


@dataclass
class Notes:
    """The release notes for hotpatches."""

    builds: dict[tuple[str, int, int], Build]
    baselines: set[tuple[str, int, str]]  # (family, line, day)
    beside: dict[tuple[str, int], dict[str, str]]  # (family, line) -> KB number of a package beside the hotpatches -> its name


def read_notes(text: str) -> Notes:
    out = Notes({}, set(), {})
    for title, items in tables.menu(text):
        lower = title.lower()
        if "hotpatch" not in lower:
            continue
        chapter = next(((family, line) for form, family, line in _CHAPTERS if form.search(lower)), None)
        if chapter is None:
            raise FeedError(f"the release notes for hotpatches have a chapter that is not known: {title[:120]!r}")
        family, line = chapter
        for item in items:
            head, dash, rest = item.partition("\u2014")
            day = tables.day(head) if dash else ""
            number = tables.kb(item)
            if day and rest.startswith("Baseline"):
                out.baselines.add((family, line, day))
            elif "security update for" in item.lower() or item.lower().endswith(")") and "security update (" in item.lower():
                out.beside.setdefault(chapter, {})[number] = item
            elif "hotpatch" in item.lower() and number and _BUILD.search(item):
                for found in _BUILD.finditer(item):
                    build = Build(family, int(found.group(1)), int(found.group(2)), HOTPATCH, day, day[:7], (number,), hot=True)
                    known = out.builds.get(build.key)
                    out.builds[build.key] = _join("release notes", known, build) if known else build
            elif item != "Release notes":
                raise FeedError(f"the release notes for hotpatches have a line that is not known: {item[:120]!r}")
    tables.expect("release notes for hotpatches", len(out.builds), LEAST["notes"])
    return out


def read_all(texts: dict[str, str], notes: Notes) -> dict[tuple[str, int, int], Build]:
    """The builds of all pages. 20348.587, 770 and 1251 are the number of a cumulative update and of a hotpatch: they keep
    the kind of the first and are marked. On a machine that gets hotpatches the second one counts."""
    out: dict[tuple[str, int, int], Build] = {}
    for page, text in texts.items():
        out.update(read(page, text))
    for key, build in notes.builds.items():
        known = out.get(key)
        out[key] = replace(known, hot=True, kbs=tuple(sorted({*known.kbs, *build.kbs}))) if known else build
    for key, build in out.items():
        if build.kind == MONTHLY and (build.family, build.line, build.day) in notes.baselines:
            out[key] = replace(build, baseline=True)
    return out
