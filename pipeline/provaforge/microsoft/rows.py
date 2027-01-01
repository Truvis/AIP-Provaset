"""Rows about Windows from three sources that check each other.

1. The records of Microsoft in the CVE List (cvelist/windows.py).
2. Its monthly documents: KB numbers, hotpatches, packages of their own.
3. Its pages with every build of a release (health.py).

The third is written apart from the other two and decides which numbers are
builds. The rules:

* Both name the same build: it counts. Two builds: the later one counts.
* The CVE List names a number that is no cumulative update of the release: the
  documents decide. Without them the flaw stays open.
* The documents name only a package of its own: the flaw stays open, whatever
  the CVE List says, and the line names the KB number.
* Only the CVE List names a kind of installation: its build counts when it is a
  cumulative update of the release.
* A flaw without a usable build for one kind of installation gets the one of the
  others: there is one cumulative update for all of them.
* A flaw that an update alone does not end, by Microsoft's words, is marked. Its
  build shows who lacks the update, and never that a machine is safe.
* No source has a build, the documents have the update of the flaw for other
  releases, and only the CVE List names this one: the file has the day of the flaw
  and of every update, and the engine compares the days (internal/windows/day.go).
  A flaw that Microsoft names without an update for this release gets no day, as
  CVE-2020-1040, and neither does one whose update is a package of its own or
  belongs to another release.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..bundles import files
from ..bundles.model import FIXED, UNDETERMINED, Notes, ReleaseRows
from ..cvelist import windows as names
from ..cvelist.write import FORMAT, LICENCE, URL, check_directory
from .builds import SEPARATE_STACK, History, Place, Repair, repairs
from .health import HOTPATCH, Build
from .months import Flaw
from .steps import needs_stack, step

FEED = "msrc-cvrf"

# How a statement came about. The words stand in the report.
EQUAL = "both sources name this build"
SETTLED = "the CVE List has no usable build, the documents have one"
ADDED = "only the documents name the flaw for this installation"
KEPT = "only the CVE List names the flaw for this installation"
NO_BUILD = "the CVE List names a number that is no cumulative update, the documents have the build"
LATER = "two builds: the later one counts"
OTHERS = "the build of another installation of the same release"
PACKAGE = "a package of its own repairs it: no build shows that"
OPEN = "no source names a usable build"


@dataclass
class Row:
    fixed: int | None  # the first cumulative update with the repair
    how: str
    hot: int | None = None  # the first hotpatch with the repair
    beside: tuple[str, ...] = ()  # a machine with hotpatches needs one of these packages
    packages: tuple[str, ...] = ()  # every machine needs one of these packages
    day: str = ""  # when the flaw was published. Only without a build, for the rule of the day


@dataclass
class ReleaseResult:
    release: names.Release
    history: History | None
    months: dict[int, str]
    rows: dict[tuple[str, str], Row] = field(default_factory=dict)
    steps: set[str] = field(default_factory=set)  # flaws that need more than the update
    contradictions: list[dict[str, Any]] = field(default_factory=list)

    def counts(self) -> Counter[str]:
        return Counter(row.how for row in self.rows.values())


def _build(text: str) -> int:
    return int(text.rpartition(".")[2])


class _Release:
    """Settles the statements about one release."""

    def __init__(self, release: names.Release, history: History | None, reviewed: names.ReleaseResult) -> None:
        self.history = history
        self.out = ReleaseResult(release, history, history.months() if history else {_build(b): m for b, m in reviewed.months.items()})
        self.doubted = {_build(b) for b in (*reviewed.rare, *reviewed.out_of_order)}

    def usable(self, number: int) -> bool:
        """Whether a number of the CVE List is a cumulative update. Without a page about the release its own rules decide."""
        if self.history is None:
            return number not in self.doubted
        build = self.history.by_number.get(number)
        return build is not None and build.kind != HOTPATCH

    def _full(self, repair: Repair) -> int | None:
        if repair.full:
            return max(repair.full)
        if self.history is None or not (repair.hot or repair.beside):
            return None
        # Only a hotpatch is named, or the package beside it. The monthly update of that month holds both.
        numbers = [b for b in self.history.builds if b.number in repair.hot or repair.beside & {*b.kbs}]
        months = {b.month for b in numbers}
        later = [self.history.next_full(max(repair.hot), month) for month in months] if repair.hot else []
        return max((b.number for b in later if b), default=None)

    def settle(self, key: tuple[str, str], said: names._Said | None, repair: Repair | None) -> Row:
        bounds = sorted(_build(b) for b in said.bounds) if said else []
        clean = bounds and not said.doubts  # type: ignore[union-attr]
        listed = bounds[-1] if clean else None
        if repair is None:
            return Row(listed, KEPT) if listed is not None and self.usable(listed) else Row(None, OPEN)
        full = self._full(repair)
        beside = tuple(sorted(repair.beside))
        hot = max(repair.hot) if repair.hot and not beside else None
        if repair.packages:
            return Row(None, PACKAGE, packages=tuple(sorted(repair.packages)))
        if full is None and beside and listed is not None and self.history:
            # The CVE List has the number of the package, and that is below the monthly update of the same month.
            later = self.history.next_full(listed)
            full = later.number if later else None
        if full is None:
            return Row(listed, KEPT, hot, beside) if listed is not None and not repair.unread and self.usable(listed) else Row(None, OPEN, hot, beside)
        if said is None:
            how = ADDED
        elif listed is None:
            how = SETTLED
        elif listed == full:
            how = EQUAL
        elif not self.usable(listed):
            how = NO_BUILD
        else:
            how = LATER
            self.out.contradictions.append({"cve": key[1], "installation": key[0], "cve_list": listed, "documents": full})
            full = max(full, listed)
        return Row(full, how, hot, beside)

    def run(self, said: dict[tuple[str, str], names._Said], found: dict[tuple[str, str], Repair]) -> ReleaseResult:
        rows = self.out.rows
        for key in sorted(said.keys() | found.keys()):
            rows[key] = self.settle(key, said.get(key), found.get(key))
        known: dict[str, set[int]] = defaultdict(set)
        for (_, cve), row in rows.items():
            if row.fixed is not None:
                known[cve].add(row.fixed)
        for (package, cve), row in rows.items():
            if row.how == OPEN and cve in known:
                rows[(package, cve)] = Row(max(known[cve]), OTHERS, row.hot, row.beside)
        return self.out


def join(reader: names.Reader, flaws: Iterable[Flaw], histories: dict[tuple[str, int], History], notes: Notes) -> list[ReleaseResult]:
    flaws = list(flaws)
    found = repairs(flaws, histories, notes)
    by_id = {f.id: f for f in flaws}
    steps = {f.id for f in flaws if step(f)}
    stacked = steps | {f.id for f in flaws if needs_stack(f)}
    # A package of its own repairs it elsewhere, as Secure Boot in CVE-2020-0689. No cumulative update has that repair.
    apart = {cve for by_key in found.values() for (_, cve), repair in by_key.items() if repair.packages or repair.beside or not repair.full}
    out = []
    for reviewed in reader.result().releases:
        release = reviewed.release
        history = histories.get(Place(release, ()).where)
        result = _Release(release, history, reviewed).run(reader.said[release.key], found[release.key])
        for key, row in result.rows.items():
            flaw = by_id.get(key[1])
            if row.how == OPEN and history and key not in found[release.key] and flaw and flaw.updates and key[1] not in steps | apart:
                row.day = flaw.published
        result.steps = {cve for _, cve in result.rows} & (stacked if Place(release, ()).where[1] == SEPARATE_STACK else steps)
        out.append(result)
    return out


# --- files -------------------------------------------------------------------------------


def _numbers(rows: dict[str, Row], pick: Any, line: str) -> dict[str, list[str]]:
    out: dict[Any, list[str]] = defaultdict(list)
    for cve in sorted(rows):
        for value in pick(rows[cve]):
            out[value].append(cve)
    return {f"{line}.{value}" if isinstance(value, int) else value: out[value] for value in sorted(out)}


def package_line(package: str, rows: dict[str, Row], line: str, steps: set[str]) -> dict[str, Any]:
    """One line of a rows file. The members between the first and the last one are new (docs/research/platforms/microsoft.md)."""
    said = {
        FIXED: _numbers(rows, lambda r: [r.fixed] if r.fixed is not None else [], line),
        "hotpatch": _numbers(rows, lambda r: [r.hot] if r.hot is not None else [], line),
        "hotpatch_kb": _numbers(rows, lambda r: r.beside, line),
        "package_kb": _numbers(rows, lambda r: r.packages, line),
        "step": [cve for cve in sorted(rows) if cve in steps and rows[cve].fixed is not None],
        "day": _numbers(rows, lambda r: [r.day] if r.day else [], line),
        UNDETERMINED: [cve for cve in sorted(rows) if rows[cve].fixed is None],
    }
    return {"package": package, **{k: v for k, v in said.items() if v}}


def hotpatches(history: History | None) -> dict[int, int]:
    """Hotpatch -> the last update before it that such a machine has in full."""
    return {b.number: history.baseline(b.number) for b in history.builds if b.hot and history.baseline(b.number) >= 0} if history else {}


def header(result: ReleaseResult, feed_time: str) -> dict[str, Any]:
    release, line = result.release, result.release.line
    head: dict[str, Any] = {
        "kind": "rows", "schema_version": FORMAT, "distro": release.distro, "release": release.release,
        "ecosystem": "windows", "package_kind": "binary", "feed": FEED, "feed_time": feed_time, "url": URL, "licence": LICENCE,
        "completed_from": ["cve-list", *(("windows-release-health",) if result.history else ())],
        "line": line, "months": {f"{line}.{n}": m for n, m in sorted(result.months.items())},
    }  # fmt: skip
    if result.history:
        full: list[Build] = [b for b in result.history.builds if b.kind != HOTPATCH]
        head["updates"] = [b.number for b in full]
        if found := hotpatches(result.history):
            head["completed_from"].append("windows-hotpatch-notes")
            head["hotpatches"] = {str(n): base for n, base in sorted(found.items())}
        if any(row.day for row in result.rows.values()):
            head["days"] = {f"{line}.{b.number}": b.day for b in full if b.day}
    return head


def write(directory: Path, results: list[ReleaseResult], feed_time: str) -> dict[str, Any]:
    """Write one file for each release and return what a report needs."""
    directory = check_directory(directory)
    summary: dict[str, Any] = {}
    for result in results:
        release = result.release
        by_package: dict[str, dict[str, Row]] = defaultdict(dict)
        for (package, cve), row in result.rows.items():
            by_package[package][cve] = row
        if not by_package:
            continue
        head = header(result, feed_time)
        lines = [files.dump(head), *(files.dump(package_line(p, by_package[p], release.line, result.steps)) for p in sorted(by_package))]
        files.write(directory, ReleaseRows(release.distro, release.release).path, b"\n".join(lines) + b"\n", len(lines) - 1, head)
        summary[release.key] = {"rows": len(result.rows), "more than the update is needed": len(result.steps), **dict(sorted(result.counts().items())), "contradictions": result.contradictions}
    return summary
