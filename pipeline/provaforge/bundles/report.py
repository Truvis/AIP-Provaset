"""The change report: what a person reads before a batch of rows is signed, and the gate.

Nobody can read two million rows. The first part (summary.py) is enough to
decide. Behind it the report names every row that was taken away or lowered,
every fix that looks wrong, every CVE that got less severe and every entry that
left the list of exploited ones, and draws a few rows by lot with the address of
the page they come from. The last block is for programs: signing.py reads there
which files the report is about and what is over a limit.

A feed that is wrong or was tampered with can hide findings in more ways than
by removing rows. A fix in a version that machines already have ends a finding
just as well, a row for a minor release goes before the one of the major
release, and a lower severity moves a finding to the end of the list. So each
kind of change that can hide a flaw is counted on its own, has a limit of its
own for each release, and stands on the first page beside the number that is
usual (summary.py, KINDS).

It is a pure function of the manifest, the new files and the files in use. The
release step makes it again and signs only when the bytes are the ones that
were approved. So neither the files nor the manifest can change after the
approval without being noticed.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from typing import Any

from .. import config, signing, versions
from ..feeds import split_kind
from ..applies import carry
from ..applies import debian as kernels
from ..applies import write as applies
from ..gather.kinds import KINDS, kind_of
from ..kernelparts import write as kernelparts
from ..util import parse_json, sha256_hex
from . import attacks, files, makers, meta, sizes, summary, told
from .model import FIXED, NOT_AFFECTED, RANGE, SUBSCRIPTION, UNDETERMINED, UNFIXED, ReleaseRows, Statement
from .summary import (
    FIRST_FIX, GONE, KERNEL, KNOWN_FIX, LEVELS, LIMITED, LOST_LIST, LOWER, NO_ANSWER, OLDER_LISTED, OTHER, SAYS_CLEAN, WAS_OPEN, WEAKER,
    Counted, Move, Suspect, cell, package_name, part_of, says, system,
)

MAX_MOVE = 0.10
# A first file about Windows, a device or a program. The rules that make it are typed by hand, and a new one can take rows away.
MAX_LESS = 0.25
# Changes that are rare in ordinary work and make findings vanish or fade have a
# limit for each kind and each release: a few rows. Three habits of publishers
# need more (docs/research/version_data_changes.md has what was counted):
#   Debian says "not affected" when it has looked at a flaw, up to 61 times in a week
#   Ubuntu has no such words and takes the row away, up to 410 times in a week, and 904 times in a new release
#   an upload to sid closes flaws under a version that the list knows already
FEW_SUSPICIOUS = 20
# The same for the flaws of one file about Windows, a device or programs. In five weeks no file had more than six of a kind.
FEW_OF_OTHERS = 10
LIMITS = {("debian", SAYS_CLEAN): 100, ("ubuntu", GONE): 500}
LIMIT_KNOWN_IN_SID = 200
# Ubuntu has a hundred packages of the kernel, and one flaw stands in most of
# them. There, and where nobody has counted, the limit for kernels is a share of
# the release. Debian has one kernel, and it is a program like any other.
MAX_SUSPICIOUS = 0.01
DRAWN = 50
MAX_NAMED = 200  # of what a list about attacks says less than before
FEW_MOVED = 200  # so many rows of a file about something else than packages may come or change, however small the file is
NEW = "new"  # --accept-move new: every file that the release in use does not have

ADDED, REMOVED, LOWERED, RAISED, GOT_FIX, REOPENED, DECIDED, SAME_ANSWER = (
    "added", "removed", "lowered", "raised", "got a fix", "reopened", "decided", "now in the major release",
)
FIXES = (FIXED, SUBSCRIPTION)


def classify(ecosystem: str, old: Statement, new: Statement) -> str:
    """What a changed statement means for the hosts that had a finding.

    "lowered" is every change after which a version that was affected may be
    called clean, except the ordinary one: a fix came out. An affected package
    that becomes undetermined counts too, because its finding gets weaker.
    """
    if old[0] == UNDETERMINED:
        return DECIDED
    if old[0] == NOT_AFFECTED:
        return REOPENED
    if new[0] in (NOT_AFFECTED, UNDETERMINED):
        return LOWERED
    if RANGE in (old[0], new[0]):
        return LOWERED if new[0] != UNFIXED else RAISED
    if old[0] == UNFIXED:
        return GOT_FIX
    if new[0] == UNFIXED:
        return REOPENED
    return RAISED if versions.compare(ecosystem, new[1], old[1]) >= 0 else LOWERED


class Change:
    """The difference between two rows files of one release.

    major and old_major are the rows of the major release that a minor release
    of Red Hat belongs to, now and before. The scanner asks the minor release
    first and then the major one, CVE by CVE. So what a machine was told before
    and what it is told now is looked at, and not only the two files.
    """

    def __init__(
        self, path: str, ecosystem: str, old: ReleaseRows | None, new: ReleaseRows | None,
        major: ReleaseRows | None = None, old_major: ReleaseRows | None = None,
    ) -> None:
        self.path, self.ecosystem = path, ecosystem
        self.old = len(old) if old else 0
        self.new = len(new) if new else 0
        self.development = path in DEVELOPMENT
        self.counts: Counter[str] = Counter()
        self.quiet = 0  # removed rows that said "not affected"
        self.new_fixes = 0  # in a version above everything that the package had before: the ordinary change
        # Fixes in a version that the package had before: not above the highest
        # one that already fixed something, or already published by the release.
        # A new fix comes in a new build. Publishers do find out later that an
        # old build had it, a few at a time. (..., cve, version, what it had)
        self.known_fix: list[tuple[str, str, str, str, str]] = []
        # Those of them that are above every earlier fix, and in the archive since before the last batch. A publisher can
        # name the flaws a day after the build, all at once, and only for the program that has just been mended.
        self.named_late: set[tuple[str, str, str]] = set()
        # The first fixed version of a package whose versions nobody told has nothing to be compared with.
        self.first_fix: list[tuple[str, str, str, str]] = []
        self.removed: list[tuple[str, str, str, Statement]] = []
        self.lowered: list[tuple[str, str, str, Statement, Statement]] = []
        self.was_open: list[tuple[str, str, str]] = []  # nobody knew, and now the list says "not affected"
        self.against_major: list[tuple[str, str, str, Statement, Statement]] = []  # rows of a minor release that take back what the major one says
        # Versions that the release is now said to have published, below the newest one that it had. The scanner believes
        # "not affected" only about such versions, so a wrong one can hide a flaw.
        self.older_published: list[tuple[str, str]] = []
        # Packages without their list of versions. The scanner then believes "not affected" for a build from anywhere.
        self.lost_lists: list[str] = []
        self.how = (old.how, new.how) if old and new else ("", "")
        self.flaws: set[str] = set()  # with a change that is more than a "not affected" that came or went
        self.packages: set[str] = set()
        self._before = old
        self._cache: dict[tuple[str, str], tuple[str, str]] = {}
        before, after = old.packages if old else {}, new.packages if new else {}
        for key in sorted(before.keys() | after.keys()):
            was, now = before.get(key, {}), after.get(key, {})
            above = major.packages.get(key, {}) if major else {}
            above_before = old_major.packages.get(key, {}) if old_major else {}
            for cve in sorted(was.keys() | now.keys()):
                x, y = was.get(cve), now.get(cve)
                if x == y:
                    continue
                told, tells = x or above_before.get(cve), y or above.get(cve)
                if {told or tells, tells or told} != {(NOT_AFFECTED, "")} and told != tells:
                    self.flaws.add(cve)
                    self.packages.add(split_kind(key[0])[0])
                if x is None:
                    self.counts[ADDED] += 1
                elif y is None:
                    self.counts[SAME_ANSWER if tells == x else REMOVED] += 1
                    if tells is None and x[0] == NOT_AFFECTED:
                        self.quiet += 1
                    elif tells is None:
                        self.removed.append((*key, cve, x))
                if told and tells and told != tells:
                    self._changed(key, cve, told, tells, own=x is not None and y is not None, from_major=x is None)
        if old and new:
            self._for_subscribers(ecosystem, old, new)
            self._published(ecosystem, old, new)
        self._before = None

    def _changed(self, key: tuple[str, str], cve: str, told: Statement, tells: Statement, *, own: bool, from_major: bool) -> None:
        """A machine was told one thing and is told another now. own is False when a minor release got the row, or lost it."""
        kind = classify(self.ecosystem, told, tells)
        if from_major and kind == LOWERED and tells[0] in FIXES:
            # Red Hat mends an older minor release in a lower version of its own. That is its ordinary way, and the
            # version is compared with what this minor release had.
            self._fix(key, cve, tells[1])
            return
        if own or kind == LOWERED:
            self.counts[kind] += 1
        if kind == LOWERED:
            (self.against_major if from_major else self.lowered).append((*key, cve, told, tells))
        elif kind == DECIDED and tells[0] == NOT_AFFECTED:
            self.was_open.append((*key, cve))
        elif kind in (GOT_FIX, DECIDED) and tells[0] in FIXES:
            self._fix(key, cve, tells[1])

    def _had(self, key: tuple[str, str]) -> tuple[str, str]:
        """(the highest version that fixed something in the package before, the highest one that the release had published), "" for none."""
        if self._before is None:
            return "", ""
        known = self._cache.get(key)
        if known is None:
            fixed = {version for status, version in self._before.packages.get(key, {}).values() if status in FIXES}
            listed = self._before.published.get(key[0], []) if not key[1] else []
            known = self._cache[key] = (versions.highest(self.ecosystem, sorted(fixed)) if fixed else "", versions.highest(self.ecosystem, listed) if listed else "")
        return known

    def _fix(self, key: tuple[str, str], cve: str, version: str) -> None:
        fixed, listed = self._had(key)
        if fixed and versions.compare(self.ecosystem, version, fixed) <= 0:
            self.known_fix.append((*key, cve, version, fixed))
        elif listed and not self.development and versions.compare(self.ecosystem, version, listed) <= 0:
            # In a development line the list of packages is ahead of the list of flaws every day.
            self.known_fix.append((*key, cve, version, listed))
            self.named_late.add((*key, cve))
        elif fixed or listed:
            self.new_fixes += 1
        else:
            self.first_fix.append((*key, cve, version))

    def _for_subscribers(self, ecosystem: str, old: ReleaseRows, new: ReleaseRows) -> None:
        """The versions that brought a fix to subscribers stand beside the statement of a row, and end findings like it.

        Such a version is lower than the one for everybody, so it is compared with what subscribers had: a new one that is
        not above the highest of them is no new build. Without any, it is a first fix with nothing to compare.
        """
        for package, now in sorted(new.subscribers.items()):
            was, rows = old.subscribers.get(package, {}), old.packages.get((package, ""), {})
            had = set(was.values()) | {version for status, version in rows.values() if status == SUBSCRIPTION}
            highest = versions.highest(ecosystem, sorted(had)) if had else ""
            for cve, version in sorted(now.items()):
                before, told = was.get(cve), rows.get(cve)
                if before is None and told is not None and told[0] != NOT_AFFECTED and told != (SUBSCRIPTION, version):
                    if told == new.packages[(package, "")][cve]:  # else the row itself is counted
                        self.counts[GOT_FIX] += 1
                    if highest and versions.compare(ecosystem, version, highest) <= 0:
                        self.known_fix.append((package, "", cve, version, highest))
                    elif highest:
                        self.new_fixes += 1
                    else:
                        self.first_fix.append((package, "", cve, version))
                elif before is not None and versions.compare(ecosystem, version, before) < 0:
                    self.counts[LOWERED] += 1
                    self.lowered.append((package, "", cve, (SUBSCRIPTION, before), (SUBSCRIPTION, version)))
                else:
                    continue
                self.flaws.add(cve)
                self.packages.add(split_kind(package)[0])

    def _published(self, ecosystem: str, old: ReleaseRows, new: ReleaseRows) -> None:
        still = {package for package, _ in new.packages}
        self.lost_lists = sorted(package for package in old.published.keys() - new.published.keys() if package in still)
        for package, listed in sorted(new.published.items()):
            if known := old.published.get(package):
                highest = versions.highest(ecosystem, known)
                self.older_published += [(package, v) for v in listed if v not in known and versions.compare(ecosystem, v, highest) < 0]


class MakerChange(Change):
    """The difference between two files of format 1.3: Windows, a system, programs or libraries.

    "lowered" is every row after which some version is told less than before (told.py), and "raised" every other change
    but a repair that came out.
    """

    def __init__(self, path: str, old: makers.Statements | None, new: makers.Statements | None) -> None:
        super().__init__(path, "", None, None)
        self.old, self.new = len(old) if old else 0, len(new) if new else 0
        self.less: list[tuple[told.Less, str, str]] = []  # with what the line said and says
        self.tables = told.tables(old, new) if old and new else []
        before, after = old.said() if old else {}, new.said() if new else {}
        fixes: Counter[str] = Counter()
        found = {(one.package, one.cve): one for one in told.less(old, new, fixes=fixes)} if old and new and (self.tables or before != after or old.header != new.header) else {}
        self.new_fixes = fixes[FIXED]
        for key in sorted(before.keys() | after.keys()):
            package, cve = key
            was, now, one = before.get(key), after.get(key), found.get(key)
            if was == now and one is None:
                continue
            self.flaws.add(cve)
            self.packages.add(package)
            if was is None:
                self.counts[ADDED] += 1
            elif now is None:
                self.counts[REMOVED] += 1
                self.removed.append((package, "", cve, makers.says(was)))
            elif one is not None:
                self.counts[DECIDED if one.kind == WAS_OPEN else LOWERED] += 1
                self.less.append((one, makers.says(was), makers.says(now)))
            else:
                self.counts[DECIDED if set(was) == {UNDETERMINED} else RAISED] += 1
        # The ordinary news are the repairs that came out. Each one is also a raised row.
        self.counts[GOT_FIX] = min(self.new_fixes, self.counts[RAISED])
        self.counts[RAISED] -= self.counts[GOT_FIX]


class Titles:
    """The difference between the meta files of two batches: what makes a finding look less urgent."""

    def __init__(self, old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]]) -> None:
        self.faded: list[tuple[str, str, str]] = []  # (CVE, before, now)
        self.removed = sorted(old.keys() - new.keys())
        self.changed = self.gained = 0  # gained: what stood there before is the same, and something was missing
        for cve in sorted(old.keys() & new.keys()):
            was, now = old[cve], new[cve]
            if was == now:
                continue
            self.changed += 1
            self.gained += all(now.get(field) == value for field, value in was.items())
            before, after = LEVELS.get(was.get("severity", ""), 0), LEVELS.get(now.get("severity", ""), 0)
            if after < before or now.get("cvss_v3", 0) < was.get("cvss_v3", 0):
                self.faded.append((cve, _rating(was), _rating(now)))


def _rating(line: dict[str, Any]) -> str:
    return f"{line.get('severity', 'no severity')} {line.get('cvss_v3', '')}".strip()


class Exploited:
    """The difference between two copies of the list of exploited CVEs."""

    def __init__(self, old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]]) -> None:
        self.removed = sorted(old.keys() - new.keys())
        self.no_ransomware = sorted(cve for cve in old.keys() & new.keys() if old[cve]["ransomware"] and not new[cve]["ransomware"])


TOO_MUCH = "The limit is 10%, because less changes in an ordinary week. A list that was cut off or damaged, or that somebody has changed, looks like this. So does a day on which the publisher worked through many entries"
TOO_NEW = "There is no older data for it. That is right when this system was added on purpose"
TOO_FEW = "Machines with this system get no findings from this data any more. That is right only when it was taken out on purpose"
TOO_SMALL = "The limit is 10% below the size that the list had when this program was made, and lists only grow. A list that was cut off looks like this"
TOO_FEW_OTHERS = "The limit is a quarter below the size that the file had when this program was made. A list that was cut off looks like this"
TOO_MILD = "The limit is 1%. When many flaws get milder at once, a mistake in the list is more likely than a change of mind"
TOO_QUIET = "The limit is 1%. An entry hardly ever leaves this list, and a flaw without its mark is dealt with later"
OTHER_TABLES = "Every answer of this file rests on these tables. An update that came out adds to them and changes nothing that stood there"
NOT_MAJOR = (
    "The scanner asks the minor release first, so these findings end on its machines. Red Hat has only ever named fixes for a minor release and never said \"not affected\" there"
)
NO_LISTS = "The scanner believes \"not affected\" only about a version that the system has published. Without the lists it believes it about a build from anywhere"


def _suspicious(group: str, count: int, total: int, what: str, why: str, accepted: list[str]) -> list[Move]:
    if count <= max(FEW_SUSPICIOUS, total * MAX_SUSPICIOUS):
        return []
    return [Move(group, f"{count} of {total} entries: {what}", f"{why}.", group in accepted)]


DEVELOPMENT = frozenset(f"rows/{distro}-{release}.jsonl.gz" for distro, release in config.DEVELOPMENT.items())


def limit(group: str, kind: str, part: str, size: int) -> int:
    """How many rows of a release may change in one suspicious way. size is the number of its rows."""
    distro = group.removeprefix("rows/").rpartition("-")[0]
    if part == KERNEL and (distro != "debian" or group in DEVELOPMENT):
        return max(FEW_SUSPICIOUS, int(size * MAX_SUSPICIOUS))
    if group in DEVELOPMENT and kind == KNOWN_FIX:
        return LIMIT_KNOWN_IN_SID
    return LIMITS.get((distro, kind), FEW_SUSPICIOUS)


def _by_kind(suspects: list[Suspect]) -> dict[tuple[str, str], list[Suspect]]:
    out: dict[tuple[str, str], list[Suspect]] = defaultdict(list)
    for suspect in suspects:
        out[(suspect.kind, part_of(suspect))].append(suspect)
    return out


def _kinds(group: str, changes: list[Change], suspects: list[Suspect], size: int, accepted: list[str]) -> list[Move]:
    """Every kind of change that could hide a flaw, against its own limit in one release with its minor releases."""
    out: list[Move] = []

    def over(what: str, why: str, kind: tuple[str, str] = ("", "")) -> None:
        out.append(Move(group, what, f"{why}.", group in accepted, kind))

    if against := sum(len(c.against_major) for c in changes):
        over(f"{against} rows of a minor release say less than the ones of its major release", NOT_MAJOR)
    if any(c.how[0] != c.how[1] for c in changes):
        before, now = next(c.how for c in changes if c.how[0] != c.how[1])
        over(f"the lists of published versions have another form, {before or 'none'} before and {now or 'none'} now", NO_LISTS)
    # Of a program whose flaws were named after its build, all rows count as one. A reader that is wrong is so for hundreds
    # of programs. For kernels this is the way of Ubuntu only.
    late = {(c.path, *row) for c in changes for row in c.named_late}
    many_kernels = group.startswith("rows/ubuntu-")
    for (kind, part), found in sorted(_by_kind(suspects).items(), key=lambda item: (list(summary.KINDS).index(item[0][0]), item[0][1])):
        once = {(s.path, s.package) for s in found if (s.path, s.package, s.module, s.cve) in late} if kind == KNOWN_FIX and (many_kernels or part != KERNEL) else set()
        counted = len(once) + sum((s.path, s.package, s.module, s.cve) not in late for s in found) if once else len(found)
        most = limit(group, kind, part, size)
        if counted > most:
            known = summary.KINDS[kind]
            over(f"{len(found)} times{' in packages of the kernel' if part == KERNEL else ''}: {known.one}", f"The limit is {most} for this release. {known.reason}", (kind, part))
    return out


def _kinds_of_others(path: str, change: MakerChange, suspects: list[Suspect], accepted: list[str]) -> list[Move]:
    """The same for one file about Windows, a system, programs or libraries.

    Flaws are counted there and not rows: a flaw of Windows stands in up to three rows of a release, and one of Exchange
    in those of thirty updates. The limit is the same for a large file as for a small one, because nobody corrects more
    when his list is long, and a tenth of a small file is a limit as well (_gate).
    """
    out = [Move(path, f"the tables by which versions are compared are others: {cell('; '.join(change.tables[:3]))}", f"{OTHER_TABLES}.", path in accepted, ("", OTHER))] if change.tables else []
    for (kind, part), found in sorted(_by_kind(suspects).items(), key=lambda item: list(summary.KINDS).index(item[0][0])):
        if (flaws := len({s.cve for s in found})) > FEW_OF_OTHERS:
            known = summary.KINDS[kind]
            out.append(Move(path, f"{flaws} flaws: {known.other or known.one}", f"The limit is {FEW_OF_OTHERS} flaws for one file about Windows, a device or programs. {known.reason}.", path in accepted, (kind, part)))
    return out


def group_of(path: str) -> str:
    """The unit the gate looks at: a release with all its minor releases, or all meta files."""
    if path.startswith("meta/"):
        return "meta"
    return re.sub(r"^(rows/rhel-[0-9]+)\.[0-9]+\.jsonl\.gz$", r"\1.jsonl.gz", path)


def _gate(old: Counter[str], new: Counter[str], churn: Counter[str], accepted: list[str], first: bool, others: set[str], weaker: Counter[str]) -> list[Move]:
    """Every group that moved more than MAX_MOVE. One without older data is compared with the size that it should have.

    others are the files about Windows, systems, programs and libraries. Many have a few dozen rows, and one new flaw is a
    tenth of them, so what is new or worse than before does not count there until it is many. weaker is what could take a
    finding away, and counts from a tenth on. A new file takes none away: a version is affected when one file says so,
    whatever another one says.
    """
    out = []
    for group in sorted(old.keys() | new.keys()):
        if not old[group]:
            expected = sizes.expected(group)
            if group == "meta" and any(path.startswith("rows/") and path not in new for path in sizes.table()):
                expected = None  # the titles are those of the files in the batch, and some of them are not in it
            if expected and new[group] < expected * (1 - (MAX_LESS if group in others else MAX_MOVE)):
                out.append(Move(group, f"{new[group]} entries, and about {expected} are expected", f"{TOO_FEW_OTHERS if group in others else TOO_SMALL}.", group in accepted))
            elif not first and group not in others:
                out.append(Move(group, f"new, {new[group]} entries, nothing to compare with", f"{TOO_NEW}.", group in accepted or NEW in accepted))
            continue
        if not new[group]:
            out.append(Move(group, f"gone, it had {old[group]} entries", f"{TOO_FEW}.", group in accepted))
            continue
        moved, changed = abs(new[group] - old[group]) / old[group], churn[group] / old[group]
        if group == "meta" and new[group] > old[group]:
            moved = 0.0  # more titles hide nothing. They come with every new kind of rows
        if group in others and new[group] >= old[group] * (1 - MAX_MOVE) and weaker[group] <= old[group] * MAX_MOVE and max(new[group] - old[group], churn[group]) <= FEW_MOVED:
            continue
        if moved > MAX_MOVE:
            out.append(Move(group, f"from {old[group]} to {new[group]} entries, {moved:.1%}", f"{TOO_MUCH}.", group in accepted))
        elif changed > MAX_MOVE:
            out.append(Move(group, f"{churn[group]} of {old[group]} entries were removed or changed, {changed:.1%}", f"{TOO_MUCH}.", group in accepted))
    return out


def _quotas(entries: list[dict[str, Any]]) -> dict[str, int]:
    """How many rows are drawn from each file: one from each, then the complete ones in turn."""
    out: Counter[str] = Counter()
    paths = [e["path"] for e in entries if e["complete"]] + [e["path"] for e in entries if not e["complete"]]
    complete = [e["path"] for e in entries if e["complete"]] or paths
    turn = paths
    while paths and sum(out.values()) < DRAWN:
        for path in turn[: DRAWN - sum(out.values())]:
            out[path] += 1
        turn = complete
    return dict(out)


def _draw(rows: ReleaseRows | makers.Statements, seed: str, number: int) -> list[tuple[str, str, str, Any]]:
    """Rows by lot. The digests of the files are the seed: nobody can choose them, and anybody can repeat the draw."""
    total = len(rows)
    chosen: set[int] = set()
    counter = 0
    while len(chosen) < min(number, total):
        chosen.add(int(sha256_hex(f"{seed}:{rows.path}:{counter}".encode()), 16) % total)
        counter += 1
    if isinstance(rows, makers.Statements):
        return [(package, "", cve, makers.says(said)) for index, ((package, cve), said) in enumerate(sorted(rows.said().items(), key=lambda kv: kv[0])) if index in chosen]
    return [row for index, row in enumerate(rows) if index in chosen]


def _flaws(rows: ReleaseRows | None) -> set[str]:
    """The CVEs that can become a finding: some row calls them affected or undetermined."""
    return {cve for cves in rows.packages.values() for cve, statement in cves.items() if statement[0] != NOT_AFFECTED} if rows else set()


def _names(distro: str, rows: ReleaseRows | None) -> set[tuple[str, str]]:
    return {(distro, split_kind(package)[0]) for (package, _), cves in rows.packages.items() if any(s[0] != NOT_AFFECTED for s in cves.values())} if rows else set()


def _lines_of(distro: str, rows: makers.Statements | None) -> set[tuple[str, str]]:
    """The same for a file about something else than packages: its systems, programs and libraries."""
    return {(distro, line["package"]) for line in rows.lines} if rows else set()


def _suspects(change: Change, url: str) -> list[Suspect]:
    """The changes of one file after which a finding ends or gets weaker."""
    def page(cve: str) -> str:
        return url.replace("{id}", "CVE-" + cve)

    if isinstance(change, MakerChange):
        out = [Suspect(GONE, change.path, page(cve), package, "", cve, str(was), "", other=True) for package, _, cve, was in change.removed]
        return out + [Suspect(one.kind, change.path, page(one.cve), one.package, "", one.cve, was, now, other=True, example=one.version) for one, was, now in change.less]

    kinds = {NOT_AFFECTED: SAYS_CLEAN, UNDETERMINED: NO_ANSWER, RANGE: LIMITED}
    where = change.path
    out = [Suspect(GONE, where, page(cve), package, module, cve, says(was), "") for package, module, cve, was in change.removed]
    out += [Suspect(kinds.get(now[0], LOWER), where, page(cve), package, module, cve, says(was), says(now)) for package, module, cve, was, now in change.lowered + change.against_major]
    out += [Suspect(WAS_OPEN, where, page(cve), package, module, cve, says((UNDETERMINED, "")), says((NOT_AFFECTED, ""))) for package, module, cve in change.was_open]
    out += [Suspect(KNOWN_FIX, where, page(cve), package, module, cve, had, f"fixed in {version}") for package, module, cve, version, had in change.known_fix]
    out += [Suspect(FIRST_FIX, where, page(cve), package, module, cve, "", f"fixed in {version}") for package, module, cve, version in change.first_fix]
    out += [Suspect(LOST_LIST, where, "", package, "", "", "", "") for package in change.lost_lists]
    return out + [Suspect(OLDER_LISTED, where, "", package, "", "", "", version) for package, version in change.older_published]


def _applies(entries: list[dict[str, Any]], in_use: list[dict[str, Any]], directory: Path, previous: Path | None) -> list[str]:
    """What the files about what flaws take say now. A condition that is proven now can call a flaw Protected or Not in use."""
    listed = [e for e in entries if e["kind"] == "applies"]
    if not listed:
        return []
    old = {e["path"]: e for e in in_use if e["kind"] == "applies"}
    lines = ["", "## What flaws take", "", "These files put flaws in an order and never say that a machine does not have one. Look at every condition that is proven now and was not before: without it a flaw is called Protected or Not in use."]
    for entry in listed:
        now = applies.read(files.raw_of(directory, entry), entry["path"])
        then = applies.read(files.raw_of(previous, old[entry["path"]]), entry["path"]) if entry["path"] in old and previous else None
        lines += ["", f"### {entry['path']}", "", f"{len(now)} flaws, {len(now.conditions)} conditions, {len(now.proven())} of them proven." + ("" if then else " There is no earlier file.")]
        before = then.proven() if then else set()
        for what, names in (("proven now", now.proven() - before), ("not proven any more", before - now.proven())):
            if names:
                lines.append(f"- {what}: " + ", ".join(sorted(names)))
        if then:
            other = sorted(name for name in now.conditions.keys() & then.conditions.keys() if {k: v for k, v in now.conditions[name].items() if k != "proven"} != {k: v for k, v in then.conditions[name].items() if k != "proven"})
            moved = sorted(f"CVE-{cve} ({pkg})" for (pkg, cve) in now.takes.keys() & then.takes.keys() if now.takes[pkg, cve] != then.takes[pkg, cve])
            gone = sorted(f"CVE-{cve} ({pkg})" for (pkg, cve) in then.takes.keys() - now.takes.keys())
            lines.append(f"- {len(now.takes.keys() - then.takes.keys())} flaws are new")
            for what, names_ in (("conditions that changed", other), ("flaws that take something else", moved), ("flaws that are gone", gone)):
                if names_:
                    lines.append(f"- {what}: " + ", ".join(names_[:50]) + (f" and {len(names_) - 50} more" if len(names_) > 50 else ""))
    return lines


def _builds(entries: list[dict[str, Any]], in_use: list[dict[str, Any]], directory: Path, previous: Path | None) -> tuple[list[tuple[str, str, bool]], list[str]]:
    """What became of the answers about the kernel in each of its builds.

    Returns (system, what to say, whether somebody has to do something) for each build that is new, and the lines of the
    full list. All of it comes from the files: what was read for which build, and which flaws the rows call open in it.
    """
    told: list[tuple[str, str, bool]] = []
    lines: list[str] = []
    old = {e["path"]: e for e in in_use if e["kind"] == "applies"}
    for entry in entries:
        rows = next((e for e in entries if e["path"] == f"rows/{entry.get('distro')}-{entry.get('release')}.jsonl.gz"), None)
        if entry["kind"] != "applies" or entry["distro"] != "debian" or rows is None:
            continue
        read, then = ([parse_json(line) for line in files.raw_of(where, e).splitlines()] if e and where else None for e, where in ((entry, directory), (old.get(entry["path"]), previous)))
        statements = files.read_rows(directory, rows).packages.get((kernels.PACKAGE, ""), {})
        assert read is not None
        known = sorted(carry.known_of(read, kernels.PACKAGE), key=kernels.order)
        if not known:
            continue
        before = carry.known_of(then, kernels.PACKAGE) if then else set()
        where = f"The kernel of {system(rows['path'])}"
        fixed = [version for status, version in statements.values() if status == FIXED and kernels.series(version) == kernels.series(known[-1])]
        latest = max(fixed, key=kernels.order, default=known[-1])
        if kernels.order(latest) > kernels.order(known[-1]):
            told.append((where, f"{latest} is out, and no answer was carried to it yet", True))
        for build in known[1:]:
            text = carry.line_of(build, read, statements)
            if build not in before and (then or build == known[-1]):
                told.append((where, text, False))
            waits = carry.waiting(read, statements, build)
            lines.append(f"- {where}, {text}" + (": " + ", ".join("CVE-" + cve for cve in waits) if waits else ""))
    return told, lines


def _calmer(entries: list[dict[str, Any]], in_use: list[dict[str, Any]], directory: Path, previous: Path | None) -> tuple[int, list[str]]:
    """How many flaws can be called Protected or Not in use now and could not before, or not for this reason, and the proven conditions behind them.

    A flaw has to be checked, and the condition has to be one that it cannot do without (internal/applies/judge.go).
    """
    def shutting(listed: list[dict[str, Any]], where: Path | None) -> dict[tuple[str, str, str, str], set[tuple[str, str]]]:
        out: dict[tuple[str, str, str, str], set[tuple[str, str]]] = {}
        for entry in listed:
            if entry["kind"] != "applies" or where is None:
                continue
            read = applies.read(files.raw_of(where, entry), entry["path"])
            what = {name: json.dumps([c.get(key) for key in ("fact", "open", "shut", "loose", "word")], sort_keys=True) for name, c in read.conditions.items() if c["proven"] and c.get("word") != "only_if"}
            for package, cve, (versions, needs, checked) in ((package, cve, one) for (package, cve), text in read.takes.items() for one in json.loads(text)):
                if not checked:
                    continue
                for names in needs:
                    many = [names] if isinstance(names, str) else names
                    if all(name in what for name in many):
                        for name in many:
                            for version in versions:
                                out.setdefault((entry["path"], package, cve, version), set()).add((name, what[name]))
        return out

    now, then = shutting(entries, directory), shutting(in_use, previous)
    # What was carried to another build of the kernel has a line of its own (_builds), and nothing about it is new.
    carried: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    for (path, package, cve, _), names in then.items():
        if package == kernels.PACKAGE:
            carried[path, cve] |= names
    new = {}
    for key, names in now.items():
        if left := names - then.get(key, set()) - (carried.get((key[0], key[2]), set()) if key[1] == kernels.PACKAGE else set()):
            new[key] = left
    return len({key[:3] for key in new}), sorted({name for names in new.values() for name, _ in names})


def _kernel(entries: list[dict[str, Any]], in_use: list[dict[str, Any]], directory: Path, previous: Path | None) -> list[str]:
    """What the file about the parts of the kernel says now, and which flaws it puts somewhere else."""
    new, old = (next((e for e in listed if e["kind"] == "kernel"), None) for listed in (entries, in_use))
    if new is None:
        return []
    now = kernelparts.read(files.raw_of(directory, new))
    then = kernelparts.read(files.raw_of(previous, old)) if old and previous else None
    lines = [
        "", "## Parts of the kernel", "",
        "In which part of the kernel each flaw is. It puts flaws in an order and never says that a machine does not have one.",
        "The rules of a tree were held against real builds: of the parts of a build, how many the rules name, and how many they say it cannot have.", "",
        "| Tree | Read from | Held against | Parts | Named | Denied |", "| --- | --- | --- | --- | --- | --- |",
    ]
    for tree in now.header["trees"]:
        for check in tree["checked"] or [None]:
            cells = [f"{check['distro']} {check['release']}, {cell(check['build'])}", check["parts"], check["named"], check["denied"]] if check else ["nothing", "", "", ""]
            lines.append(f"| {tree['name']} | {cell(tree['version'])} | " + " | ".join(str(c) for c in cells) + " |")
    lines.append("")
    if then is None:
        return [*lines, f"{len(now)} flaws. There is no earlier file."]
    gone, came = sorted(then.places.keys() - now.places.keys()), now.places.keys() - then.places.keys()
    moved = sorted(c for c in now.places.keys() & then.places.keys() if now.places[c] != then.places[c]) if [t["name"] for t in now.header["trees"]] == [t["name"] for t in then.header["trees"]] else None
    lines.append(f"{len(now)} flaws, {len(came)} of them new. {len(gone)} are gone" + ("." if moved is None else f", {len(moved)} are in another place.") + (" The trees are others, so the places were not compared." if moved is None else ""))
    for what, cves in (("gone", gone), ("in another place", moved or [])):
        if cves:
            lines.append(f"- {what}: " + ", ".join(f"CVE-{c}" for c in cves[:50]) + (f" and {len(cves) - 50} more" if len(cves) > 50 else ""))
    return lines


def make(manifest: dict[str, Any], directory: Path, previous: Path | None) -> tuple[bytes, list[str]]:
    """(the report, the reasons why the gate stops the release).

    directory holds the new files, previous the ones in use. The entries of
    both come from the manifest.
    """
    entries = manifest["bundles"]
    in_use = manifest["previous"]["bundles"] if manifest["previous"] else []
    new_rows = {e["path"]: e for e in entries if e["kind"] == "rows"}
    old_rows = {e["path"]: e for e in in_use if e["kind"] == "rows"}
    seed = sha256_hex("".join(f"{e['sha256']}  {e['path']}\n" for e in entries).encode())
    # The files of format 1.3 are many small ones: one row from each, beside those of the releases of distributions.
    of_makers = {path for listed, where in ((new_rows, directory), (old_rows, previous)) for path, e in listed.items() if where and files.format_of(where, e) == makers.FORMAT}
    quotas = {**_quotas([e for path, e in new_rows.items() if path not in of_makers]), **dict.fromkeys(of_makers, 1)}

    changes: list[Change] = []
    suspicious: list[Move] = []
    counted = Counted(manifest["made_on"], first=not in_use, version=manifest["previous"]["content_version"] if manifest["previous"] else None, feeds=manifest["feeds"],
                      unapproved=any(not entry.get("batch") for entry in in_use))
    flaws: tuple[set[str], set[str], set[str]] = (set(), set(), set())  # before, now, changed
    packages: tuple[set[tuple[str, str]], set[tuple[str, str]], set[tuple[str, str]]] = (set(), set(), set())
    drawn: list[tuple[dict[str, Any], tuple[str, str, str, Statement]]] = []
    old_size: Counter[str] = Counter()
    new_size: Counter[str] = Counter()
    packages_of: dict[str, int] = {}
    churn: Counter[str] = Counter()
    weaker: Counter[str] = Counter()
    others_now: dict[str, dict[str, int]] = defaultdict(dict)
    of_group: dict[str, tuple[list[Change], list[Suspect]]] = {}
    major: ReleaseRows | None = None
    old_major: ReleaseRows | None = None
    in_use_files = {(e["path"], e["sha256"]) for e in in_use}

    def order(path: str) -> tuple:
        distro, _, release = path.removeprefix("rows/").removesuffix(".jsonl.gz").rpartition("-")
        return distro, [int(p) if p.isdigit() else 0 for p in release.split(".")], release

    def count(seen: tuple[set[Any], set[Any], set[Any]], *parts: set[Any]) -> None:
        for all_of_them, more in zip(seen, parts):
            all_of_them |= more

    for path in sorted(new_rows.keys() | old_rows.keys(), key=order):
        entry, was = new_rows.get(path), old_rows.get(path)
        # A file that comes from another job is taken only when it is what this program writes, byte by byte.
        exact = entry is not None and (path, entry["sha256"]) not in in_use_files
        if path in of_makers:
            read = makers.read(directory, entry, exact=exact) if entry else None
            before = read if entry and was and not exact else makers.read(previous, was) if was and previous else None
            change = MakerChange(path, before, read)
            changes.append(change)
            distro = (entry or was or {})["distro"]
            count(flaws, before.cves() if before else set(), read.cves() if read else set(), change.flaws)
            count(packages, _lines_of(distro, before), _lines_of(distro, read), {(distro, p) for p in change.packages})
            found = _suspects(change, (entry or was or {})["url"])
            counted.suspects += found
            suspicious += _kinds_of_others(path, change, found, manifest["accepted_moves"])
            old_size[path] += change.old
            new_size[path] += change.new
            if entry is not None and not change.old:
                others_now[kind_of(entry)][path] = change.new
            churn[path] += sum(change.counts[k] for k in (REMOVED, LOWERED, RAISED, GOT_FIX, DECIDED))
            weaker[path] = change.counts[REMOVED] + change.counts[LOWERED]
            if read is not None and entry is not None:
                drawn += [(entry, row) for row in _draw(read, seed, quotas[path])]
            continue
        new = files.read_rows(directory, entry, exact=exact) if entry else None
        old = files.read_rows(previous, was) if was and previous else None
        minor = group_of(path) != path
        if not minor:
            major, old_major = new, old
        distro = (entry or was or {})["distro"]
        change = Change(path, {"debian": versions.DEB, "ubuntu": versions.DEB, "alpine": versions.APK}.get(distro, versions.RPM), old, new, major if minor else None, old_major if minor else None)
        changes.append(change)
        count(flaws, _flaws(old), _flaws(new), change.flaws)
        count(packages, _names(distro, old), _names(distro, new), {(distro, p) for p in change.packages})
        group = group_of(path)
        found = _suspects(change, (entry or was or {})["url"])
        counted.suspects += found
        together = of_group.setdefault(group, ([], []))
        together[0].append(change)
        together[1].extend(found)
        if not minor and new is not None:
            packages_of[group] = len(new.packages)
        old_size[group] += change.old
        new_size[group] += change.new
        churn[group] += sum(change.counts[k] for k in (REMOVED, LOWERED, RAISED, REOPENED, GOT_FIX, DECIDED))
        if new is not None and entry is not None:
            drawn += [(entry, row) for row in _draw(new, seed, quotas.get(path, 0))]
        del old, new

    if not in_use:
        counted.sizes = [(system(group), new_size[group], number, sizes.expected(group)) for group, number in packages_of.items()]
    for kind, sizes_now in sorted(others_now.items()):  # the new ones: nothing can be compared in them
        known = [sizes.expected(path) for path in sizes_now]
        counted.sizes.append((f"{KINDS[kind][0].upper()}{KINDS[kind][1:]}, {len(sizes_now)} files", sum(sizes_now.values()), None, sum(n for n in known if n) if all(known) else None))
    if not in_use:
        counted.absent = sorted(group for group in sizes.table() if group.startswith("rows/") and group not in new_size)
    accept = manifest["accepted_moves"]
    for group, (its_changes, its_suspects) in sorted(of_group.items()):
        suspicious += _kinds(group, its_changes, its_suspects, old_size[group], accept)

    def others(kind: str, read: Any) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        """The lines of the meta or signals files that are not the same file in both batches."""
        now, then = ({e["path"]: e for e in listed if e["kind"] == kind} for listed in (entries, in_use))
        out: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] = ({}, {})
        for path in sorted(now.keys() | then.keys()):
            if path in now and path in then and now[path]["sha256"] == then[path]["sha256"]:
                continue
            for side, listed, where in ((0, then, previous), (1, now, directory)):
                if path in listed and where:
                    out[side].update(read(where, listed[path], exact=side == 1))
        return out

    titles, exploited = Titles(*others("meta", files.read_meta)), Exploited(*others("signals", files.read_signals))
    titles_from, came_from = (next((e["feed"] for e in listed if e["kind"] == "meta"), "") for listed in (entries, in_use))
    # A better list gives every title a new text. What counts then is what is gone or milder. One more list gives a severity
    # or a link where none was, and that hides nothing.
    churn["meta"] += (len(titles.faded) if came_from and meta.before(titles_from, came_from) else titles.changed - titles.gained) + len(titles.removed)
    churn[files.SIGNALS_PATH] += len(exploited.removed) + len(exploited.no_ransomware)

    # The lists about attacks: what says less than before could hide that a flaw is used.
    less: dict[str, list[str]] = {}
    now_listed, then_listed = ({e["path"]: e for e in listed if e["kind"] == attacks.KIND} for listed in (entries, in_use))
    for path in sorted(now_listed.keys() & then_listed.keys()):
        if previous and now_listed[path]["sha256"] != then_listed[path]["sha256"]:
            less[path] = attacks.weaker(now_listed[path]["feed"], attacks.read(previous, then_listed[path]), attacks.read(directory, now_listed[path], exact=True))
            churn[path] += len(less[path])
    for path in sorted(now_listed.keys() - then_listed.keys()):
        attacks.read(directory, now_listed[path], exact=True)
    counted.less_about_attacks = sum(map(len, less.values()))
    counted.calmer, counted.calming = _calmer(entries, in_use, directory, previous)
    counted.builds, builds = _builds(entries, in_use, directory, previous)

    for listed, size in ((in_use, old_size), (entries, new_size)):
        for entry in listed:
            # These two add and remove no finding. Builder.kernel and Builder.applies hold back one that shrinks.
            if entry["kind"] not in ("rows", "kernel", "applies"):
                size[group_of(entry["path"])] += entry["records"]
    suspicious += _suspicious("meta", len(titles.faded), old_size["meta"], "less severe than before", TOO_MILD, accept)
    suspicious += _suspicious(files.SIGNALS_PATH, churn[files.SIGNALS_PATH], old_size[files.SIGNALS_PATH], "no longer listed as exploited, or no longer as used by ransomware", TOO_QUIET, accept)
    for path, what in sorted(less.items()):
        suspicious += _suspicious(path, len(what), old_size[path], "say less about attacks than before", TOO_QUIET, accept)
    moves = _gate(old_size, new_size, churn, accept, first=not in_use, others=of_makers, weaker=weaker) + suspicious
    stops = [f"{move.group}: {move.what}" for move in moves if not move.accepted]

    total: Counter[str] = Counter()
    for change in changes:
        total.update(change.counts)
    counted.kinds, counted.moves = total, moves
    for key, (before, now, changed) in (("flaws", flaws), ("packages", packages)):
        counted.before[key], counted.now[key], counted.came[key], counted.went[key] = len(before), len(now), len(now - before), len(before - now)
        counted.changed[key] = len(changed & before & now)  # type: ignore[operator]
    counted.before["rows"], counted.now["rows"] = sum(c.old for c in changes), sum(c.new for c in changes)
    counted.came["rows"], counted.went["rows"] = total[ADDED], total[REMOVED]
    counted.changed["rows"] = sum(total[kind] for kind in (LOWERED, RAISED, GOT_FIX, REOPENED, DECIDED))
    counted.lost_flaws = sorted(flaws[0] - flaws[1])
    counted.new_fixes = sum(c.new_fixes for c in changes)
    if in_use:
        newest = max(entry["feed_time"] for entry in in_use)
        counted.days = max((date.fromisoformat(manifest["made_on"]) - date.fromisoformat(newest[:10])).days, 0)
    counted.faded, counted.lost_titles = len(titles.faded), len(titles.removed)
    counted.not_exploited, counted.no_ransomware = exploited.removed, exploited.no_ransomware
    counted.drawn = [(entry["path"], entry["url"].replace("{id}", "CVE-" + cve), package, module, cve, says(statement)) for entry, (package, module, cve, statement) in drawn]
    _weights(counted, manifest, directory, previous)

    held = counted.held_back = [(group, why) for group, _, why in (text.partition(": ") for text in manifest.get("held_back", []))]
    lines = [*summary.lines(counted), summary.DETAILS, ""]
    lines += [
        "A release is a version of a distribution, for example Debian 12. A row is what one list says about one flaw in one",
        "package of one release. The names in this part are the ones that the files have.",
        "",
    ]
    if manifest["previous"]:
        lines.append(f"Compared with content version {manifest['previous']['content_version']}, index sha256 `{manifest['previous']['index_sha256']}`.")
    else:
        lines.append("There is no signed index yet. This is a first batch, and there is nothing to compare it with.")
    if in_use:
        lines.append(f"{total[ADDED]} rows added, {total[REMOVED]} removed, {total[LOWERED]} lowered, {total[RAISED]} raised, {total[GOT_FIX]} got a fix, {total[REOPENED]} reopened, {total[DECIDED]} decided.")
    elif manifest["previous"]:
        lines.append("The index in use has no bundles, so every row is new.")
    lines += ["", "## Gate", ""]
    lines.append("**STOPPED.** The release step refuses this batch." if stops else "**Passed.** The release step takes this batch when a person approves it.")
    lines.append("")
    for move in moves:
        lines.append(f"- `{move.group}`: {move.what}." + (" Accepted by option --accept-move." if move.accepted else ""))
    for group, why in held:
        lines.append(f"- `{group}`: \"{cell(why)}\". **Held back:** the older file stays in this batch, or none when there is no older one.")
    fresh = sorted(path for path in of_makers if new_size[path] and not old_size[path])
    if fresh and in_use:
        lines.append(f"- {len(fresh)} files about something else than packages are new. Nothing can be compared, and a new file takes no finding away: " + ", ".join(f"`{path}`" for path in fresh) + ".")
    if not moves and not held:
        lines += [
            f"- In no release, nor in the titles or the KEV data, more than {MAX_MOVE:.0%} of the entries came, went or changed. A severity or a link where none was does not count.",
            f"- No kind of change that could hide a flaw is over its limit in a release: {FEW_SUSPICIOUS} rows, more for three habits of Debian and Ubuntu, and {MAX_SUSPICIOUS:.0%} of the release for the kernels of Ubuntu and Red Hat. For a file about Windows, a device or programs it is {FEW_OF_OTHERS} flaws. Each such row is listed below.",
            f"- Lower severities and entries that left the KEV data are below {MAX_SUSPICIOUS:.0%} of their list or not more than {FEW_SUSPICIOUS}. They are listed below.",
        ] if in_use else [f"- First batch: no move can be measured. No system has less than {1 - MAX_MOVE:.0%} of the entries that are expected."]
    lines += ["", "## Feeds", "", "| Feed | State | Data from | Files read |", "| --- | --- | --- | --- |"]
    for feed in manifest["feeds"]:
        sources = "<br>".join(f"{cell(f['url'])}, {f['size']} bytes, sha256 `{f['sha256']}`" for f in feed["files"]) or "none"
        state = "new" if feed["status"] == "new" else f"**old bundles kept:** {cell(feed['message'])}" if feed["status"] == "kept" else f"**no data:** {cell(feed['message'])}"
        lines.append(f"| {feed['label']}, {cell(feed['feed'])} | {state} | {feed['feed_time'] or ''} | {sources} |")

    lines += ["", "## Rows per release", ""]
    lines += [
        "A row is one CVE in one package of one release. *Lowered*: the fixed version went down, or an affected package is now",
        "called not affected or undetermined. *Got a fix*: there was none before. *Reopened*: the fix was taken back, or a",
        "package that was called not affected no longer is. *Decided*: the feed had no answer before. A fix ends the findings of",
        "every host that has its version or a later one, so a wrong one hides a flaw as well as a removed row does.",
        "In the files about Windows, systems, programs and libraries a row is one CVE in one line. The old and the new file are",
        "asked there about the same versions. *Lowered* is every row by which some version is told less than before, *got a fix*",
        "one with a repair in a version that is newer than all that were known, and *raised* every other change.",
        "",
        "| File | Before | Now | Added | Removed | Lowered | Raised | Got a fix | Reopened | Decided |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for change in changes:
        c = change.counts
        lines.append(f"| `{change.path}` | {change.old} | {change.new} | {c[ADDED]} | {c[REMOVED]} | {c[LOWERED]} | {c[RAISED]} | {c[GOT_FIX]} | {c[REOPENED]} | {c[DECIDED]} |")

    lines += ["", "## Every removed row", ""]
    count = sum(len(c.removed) for c in changes)
    quiet = sum(c.quiet for c in changes)
    if quiet:
        lines += [f"{quiet} more rows were removed that said \"not affected\". They never made a finding and are not listed.", ""]
    if not count:
        lines.append("None.")
    for change in changes:
        by_package: dict[tuple[str, str, Statement], list[str]] = defaultdict(list)
        for package, module, cve, statement in change.removed:
            by_package[(package, module, statement)].append(cve)
        for (package, module, statement), cves in sorted(by_package.items()):
            lines.append(f"- `{change.path}` {package_name(package, module)}, {says(statement)}: " + _cves(cves))
    lines += ["", "## Every lowered row", ""]
    if not any(c.lowered or c.against_major or isinstance(c, MakerChange) and c.less for c in changes):
        lines.append("None.")
    for change in changes:
        if isinstance(change, MakerChange):
            alike: dict[tuple[str, str, str, str], list[tuple[str, str]]] = defaultdict(list)
            for one, was_, now_ in change.less:
                alike[(one.package, one.kind, was_, now_)].append((one.cve, one.version))
            for (package, kind, was_, now_), found_ in sorted(alike.items()):
                lines.append(f"- `{change.path}` {cell(package)}, {summary.KINDS[kind].other or summary.KINDS[kind].one}, for example {cell(found_[0][1])}: was \"{was_}\", now \"{now_}\": " + _cves([cve for cve, _ in found_]))
            continue
        for listed_rows, told in ((change.lowered, "was"), (change.against_major, "was, by the rows of the major release,")):
            by_step: dict[tuple[str, str, Statement, Statement], list[str]] = defaultdict(list)
            for package, module, cve, old_statement, new_statement in listed_rows:
                by_step[(package, module, old_statement, new_statement)].append(cve)
            for (package, module, old_statement, new_statement), cves in sorted(by_step.items()):
                lines.append(f"- `{change.path}` {package_name(package, module)}, {told} \"{says(old_statement)}\", now \"{says(new_statement)}\": " + _cves(cves))

    lines += ["", "## Undetermined before, not affected now", "", "The scanner said that nobody knows. Now these findings end.", ""]
    if not any(c.was_open for c in changes):
        lines.append("None.")
    for change in changes:
        by_name: dict[tuple[str, str], list[str]] = defaultdict(list)
        for package, module, cve in change.was_open:
            by_name[(package, module)].append(cve)
        lines += [f"- `{change.path}` {package_name(package, module)}: " + _cves(cves) for (package, module), cves in sorted(by_name.items())]

    lines += ["", "## Fixes in a version that the package already had", ""]
    lines += ["A new fix comes in a new build. These came in a version that already fixed something else in the package, in one below it, or in one that the release had published before. That happens when a publisher finds out later that an old build had the fix.", ""]
    if not any(c.known_fix for c in changes):
        lines.append("None.")
    for change in changes:
        by_version: dict[tuple[str, str, str, str], list[str]] = defaultdict(list)
        for package, module, cve, version, highest in change.known_fix:
            by_version[(package, module, version, highest)].append(cve)
        for (package, module, version, highest), cves in sorted(by_version.items()):
            lines.append(f"- `{change.path}` {package_name(package, module)}, fixed in {version}, had {highest}: " + _cves(cves))
    lines += ["", "## Packages with their first fix", "", "There is no older fixed version and no known version to compare these with.", ""]
    if not any(c.first_fix for c in changes):
        lines.append("None.")
    for change in changes:
        by_first: dict[tuple[str, str, str], list[str]] = defaultdict(list)
        for package, module, cve, version in change.first_fix:
            by_first[(package, module, version)].append(cve)
        lines += [f"- `{change.path}` {package_name(package, module)}, fixed in {version}: " + _cves(cves) for (package, module, version), cves in sorted(by_first.items())]

    lines += ["", "## Packages that lost their list of published versions", ""]
    if not any(c.lost_lists for c in changes):
        lines.append("None.")
    lines += [f"- `{change.path}`: " + ", ".join(package_name(package, "") for package in change.lost_lists) for change in changes if change.lost_lists]

    lines += ["", "## Older versions that a release is now said to have published", "", "The scanner calls a package not affected only when its version can come from the release. These versions are new in the list and lie below the newest one that was known.", ""]
    if not any(c.older_published for c in changes):
        lines.append("None.")
    for change in changes:
        by_package_: dict[str, list[str]] = defaultdict(list)
        for package, version in change.older_published:
            by_package_[package].append(version)
        lines += [f"- `{change.path}` {package_name(package, '')}: {', '.join(listed_)}" for package, listed_ in sorted(by_package_.items())]

    lines += ["", "## Titles and severities", ""]
    lines.append(f"{titles.changed} CVEs have another title, severity, score or reference, and {len(titles.removed)} lost their entry. Every one that is less severe now:" if in_use else "First batch, nothing to compare with.")
    lines.append("")
    if in_use and not titles.faded:
        lines.append("None.")
    by_step2: dict[tuple[str, str], list[str]] = defaultdict(list)
    for cve, before, after in titles.faded:
        by_step2[(before, after)].append(cve)
    for (before, after), cves in sorted(by_step2.items()):
        lines.append(f"- was {cell(before)}, now {cell(after)}: " + ", ".join(f"CVE-{c}" for c in cves))
    lines += ["", "## Known exploited CVEs", ""]
    for what, cves in (("No longer in the catalogue", exploited.removed), ("No longer marked as used by ransomware", exploited.no_ransomware)):
        lines.append(f"- {what}: " + (", ".join(f"CVE-{c}" for c in cves) or "none"))

    lines += ["", "## Lists about attacks", ""]
    if not now_listed:
        lines.append("None in this batch.")
    elif in_use:
        lines.append("What says less than before. Everything else was added or changed without a loss.")
        lines.append("")
        if not any(less.values()):
            lines.append("None.")
    for path, what in sorted(less.items()):
        for one in what[:MAX_NAMED]:
            lines.append(f"- `{path}` {cell(one)}")
        if len(what) > MAX_NAMED:
            lines.append(f"- `{path}` and {len(what) - MAX_NAMED} more")
    lines += _kernel(entries, in_use, directory, previous)
    lines += _applies(entries, in_use, directory, previous)
    if builds:
        lines += ["", "### Builds of the kernel", "", "What was read for one build is carried to the next one when the code around the flaw and the place that asks for its condition are the same. Every other flaw is \"Not checked\" there until somebody has read it again.", "", *builds]

    lines += ["", f"## {len(drawn)} rows drawn by lot", "", "Open each page and compare. The digests of the files below are the seed of the draw, so it can be repeated.", ""]
    lines += ["| File | Package | CVE | The row says | Source page |", "| --- | --- | --- | --- | --- |"]
    for entry, (package, module, cve, statement) in drawn:
        lines.append(f"| `{entry['path']}` | {package_name(package, module)} | CVE-{cve} | {says(statement)} | {entry['url'].replace('{id}', 'CVE-' + cve)} |")

    lines += ["", "## What the feeds said that has no row", ""]
    for feed in manifest["feeds"]:
        for note in feed["left_out"]:
            examples = "; ".join(cell(e) for e in note["examples"][:3])
            lines.append(f"- {feed['label']}: {note['count']} times \"{cell(note['reason'])}\", for example {examples}")
    lines += ["", "## Files", "", "The approval holds for exactly these files: digest, name, size, size unpacked, records. The step that signs reads this block.", ""]
    version = manifest["previous"]["content_version"] if manifest["previous"] else 0
    lines += [*signing.report_end(manifest["made_on"], in_use, version, sorted({move.group for move in moves}), entries), ""]
    raw = "\n".join(lines).encode("utf-8")
    summary.check(raw)
    return raw, stops


def _cves(cves: list[str]) -> str:
    return ", ".join(f"CVE-{c}" for c in cves)


def _weights(counted: Counted, manifest: dict[str, Any], directory: Path, previous: Path | None) -> None:
    """Which of the flaws with a suspicious change are exploited, and how severe they are. That decides which rows a person sees first."""
    wanted = {suspect.cve for suspect in counted.suspects if suspect.cve}
    years = {cve[:4] for cve in wanted}
    for entries, where in (((manifest["previous"] or {"bundles": []})["bundles"], previous), (manifest["bundles"], directory)):
        for entry in entries if wanted and where else []:
            if entry["kind"] == "signals":
                counted.exploited |= wanted & files.read_signals(where, entry).keys()
            elif entry["kind"] == "meta" and entry["year"] in years:
                listed = files.read_meta(where, entry)
                for cve in wanted & listed.keys():
                    # The older severity counts when it was higher: a flaw does not get milder by being removed.
                    now, known = listed[cve].get("severity", ""), counted.severity.get(cve, "")
                    counted.severity[cve] = max(now, known, key=lambda name: LEVELS.get(name, 0))
