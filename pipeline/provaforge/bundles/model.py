"""What the readers of the feeds produce, before it becomes a file."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterator

from ..feeds import split_kind

FIXED = "fixed"
SUBSCRIPTION = "fixed_subscription"
UNFIXED = "unfixed"
NOT_AFFECTED = "not_affected"
RANGE = "range"
UNDETERMINED = "undetermined"

# A statement of a feed about one CVE in one package of one release:
#   (FIXED, version)         versions below it are affected
#   (SUBSCRIPTION, version)  the same, and only subscribers get the fix
#   (UNFIXED, "")            affected, no fixed version exists
#   (NOT_AFFECTED, "")       the feed says that the package does not have the flaw
#   (RANGE, "a b")           affected from version a and below version b, or from a on when b is empty
#   (UNDETERMINED, "")       the feed names the package and gives no answer: it has not decided yet, or its answer
#                            cannot be read. A host with the package is told that nobody knows
Statement = tuple[str, str]

ALL, LATEST = "all", "latest"  # ReleaseRows.how

# The spelling the scanner accepts: a number of more than four digits has no leading zero.
CVE_RE = re.compile(r"CVE-([0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,11}))", re.ASCII)

# How many entries of a feed may be unusable before the feed as a whole counts
# as changed: a hundredth of them. A handful is a typing mistake somewhere and
# never stops a feed. Each one is in the change report.
MAX_UNUSABLE_SHARE = 0.01
MAX_UNUSABLE_ALWAYS = 5


class FeedError(Exception):
    """A feed cannot be used. Its old bundles stay. The message is shown to the operator."""


# What a reader meets in a file that has another structure than the one it knows. One damaged file, or one that somebody
# made on purpose, must not end the run for the others.
STRANGE = (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError)


def strange(exc: Exception) -> str:
    """The error in one short line. The text of a KeyError alone says nothing."""
    return f"{type(exc).__name__}: {' '.join(str(exc).split())}"[:160]


def short_id(text: object) -> str | None:
    """"2023-5363" for "CVE-2023-5363", None for any other identifier."""
    match = CVE_RE.fullmatch(text) if isinstance(text, str) else None
    return match.group(1) if match else None


def file_order(key: tuple[str, str]) -> tuple[str, str, bool]:
    """Where the line of a package stands: by name, then by module, then the source package before the binary one."""
    name, is_binary = split_kind(key[0])
    return name, key[1], is_binary


class ReleaseRows:
    """The statements of one feed about one release of a distribution."""

    def __init__(self, distro: str, release: str) -> None:
        self.distro = distro
        self.release = release
        # (package, module or "") -> CVE id without "CVE-" -> statement. The package is a source package,
        # or a binary one with feeds.BINARY in front of its name.
        self.packages: dict[tuple[str, str], dict[str, Statement]] = {}
        # What the release has published of a source package. The scanner needs it to see whether an installed
        # build can come from the release at all: a build from elsewhere can sort above a fix without having it.
        # how is ALL when the lists hold every version from the first one in them on, LATEST when they hold what
        # is in the archive now, and "" when the feed says nothing.
        self.how = ""
        self.published: dict[str, list[str]] = {}
        # package -> CVE id without "CVE-" -> the version in which subscribers got a fix that the statement
        # says everybody gets in another one.
        self.subscribers: dict[str, dict[str, str]] = {}

    @property
    def path(self) -> str:
        return f"rows/{self.distro}-{self.release}.jsonl.gz"

    def add(self, package: str, cve: str, statement: Statement, module: str = "") -> None:
        self.packages.setdefault((package, module), {})[cve] = statement

    def __len__(self) -> int:
        return sum(len(cves) for cves in self.packages.values())

    def __iter__(self) -> Iterator[tuple[str, str, str, Statement]]:
        """(package, module, cve, statement) in the order of the file."""
        for package, module in sorted(self.packages, key=file_order):
            cves = self.packages[(package, module)]
            for cve in sorted(cves):
                yield package, module, cve, cves[cve]

    def counts(self) -> Counter[str]:
        out: Counter[str] = Counter()
        for cves in self.packages.values():
            out.update(statement[0] for statement in cves.values())
        return out


@dataclass
class Notes:
    """What a feed said that has no row: how often, and a few examples of each reason."""

    counts: Counter[str] = field(default_factory=Counter)
    examples: dict[str, list[str]] = field(default_factory=dict)

    KEEP = 5
    LONGEST = 300  # characters of a reason. Some quote the feed

    def add(self, reason: str, example: str) -> None:
        reason = reason[: self.LONGEST]
        self.counts[reason] += 1
        known = self.examples.setdefault(reason, [])
        if len(known) < self.KEEP:
            known.append(example[:200])

    def merge(self, other: "Notes") -> None:
        self.counts.update(other.counts)
        for reason, examples in other.examples.items():
            known = self.examples.setdefault(reason, [])
            known.extend(examples[: self.KEEP - len(known)])

    def __len__(self) -> int:
        return sum(self.counts.values())

    def as_list(self) -> list[dict[str, object]]:
        return [{"reason": reason, "count": self.counts[reason], "examples": self.examples[reason]} for reason in sorted(self.counts)]


@dataclass
class FeedData:
    """Everything one feed gave in one run."""

    rows: list[ReleaseRows] = field(default_factory=list)
    # CVE id without "CVE-" -> {"title", "severity", "cvss_v3", "vector", "references"}, as far as the feed has them
    meta: dict[str, dict[str, object]] = field(default_factory=dict)
    notes: Notes = field(default_factory=Notes)
    entries: int = 0  # how many entries were read
    unusable: Notes = field(default_factory=Notes)  # those that did not have the known form
    whole: bool = True  # False when a second source of the feed could not be read

    def check(self, feed: str, least: int) -> None:
        """Raise FeedError when the feed is too small or too much of it was not understood."""
        if self.entries < least:
            raise FeedError(f"{feed}: only {self.entries} entries, at least {least} are expected. The file is cut off or has another structure")
        unusable = len(self.unusable)
        if unusable > max(MAX_UNUSABLE_ALWAYS, self.entries * MAX_UNUSABLE_SHARE):
            reasons = "; ".join(f"{n['reason']} ({n['count']} times, for example {n['examples'][0]})" for n in self.unusable.as_list()[:3])
            raise FeedError(f"{feed}: {unusable} of {self.entries} entries do not have the known form. The structure of the feed has changed: {reasons}")
        for rows in self.rows:
            if not len(rows):
                raise FeedError(f"{feed}: no row for {rows.distro} {rows.release}")
