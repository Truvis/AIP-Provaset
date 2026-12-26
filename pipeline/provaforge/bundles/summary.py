"""The first part of a change report: enough for a person to decide about a batch of version data.

It is written for somebody who knows security and has never seen our files. It
says how many flaws and packages came, went and changed, what is unusual and
why, what could hide a flaw, whether a list could not be read, how old each list
is, and which few rows to open. The rest of the report (report.py) is the full
list behind it.

Everything here is a pure function of what the report has counted, so the
report can be made again to the byte. Text of a feed goes through cell().
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from ..feeds import split_kind
from .model import FIXED, NOT_AFFECTED, RANGE, SUBSCRIPTION, UNDETERMINED, UNFIXED, Statement

DETAILS = "# All details"
OPEN_AT_MOST = 10  # rows to open by hand
OPEN_BY_LOT = 3  # of these at least, drawn by lot
NAMED_AT_MOST = 12  # CVE numbers in one line
SYSTEMS_AT_MOST = 6  # lines of the table that says where

SYSTEMS = {"debian": "Debian", "ubuntu": "Ubuntu", "rhel": "Red Hat Enterprise Linux", "alpine": "Alpine Linux"}
LISTS = {"debian": "Debian", "ubuntu": "Ubuntu", "redhat": "Red Hat", "alpine": "Alpine Linux", "kev": "CISA, flaws that are known to be exploited", "meta": "Titles and severities"}
# After how many days a list is older than it usually is. Red Hat makes its big
# file about once a week. Alpine changes the list of an old release only with a
# fix. A judgement from what was seen in December 2026, no measurement.
USUAL_AGE = {"debian": 3, "ubuntu": 3, "redhat": 10, "alpine": 45, "kev": 14, "meta": 10}

# What a change that could hide a flaw is called, and what it does. In the order
# in which a person should worry.
GONE, SAYS_CLEAN, LOWER, OLDER_FIX, NO_ANSWER, LIMITED = "gone", "clean", "lower", "older fix", "no answer", "limited"
MEANING = {
    GONE: ("Rows that are gone", "The finding ends. Right when the publisher took the flaw back, wrong when the list is damaged"),
    SAYS_CLEAN: ('Rows that now say "not affected"', "The finding ends. Right when the publisher looked again"),
    LOWER: ("Rows with a lower fixed version", "Machines with a version between the two lose the finding"),
    OLDER_FIX: ("New fixes in a version older than one the package already had", "Mostly a late correction of the publisher. A wrong one ends the finding on every machine"),
    NO_ANSWER: ('Rows that say "nobody knows" and said "affected" before', "The finding stays and says less"),
    LIMITED: ("Rows that are now about some versions only", "Machines with another version lose the finding"),
}
LEVELS = {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1}


def cell(text: object) -> str:
    """Text from a feed inside a table or a list: nothing in it is markup."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text)).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("<", "&lt;").replace("[", "\\[").replace("]", "\\]")


def says(statement: Statement) -> str:
    """A statement in words."""
    status, version = statement
    if status == RANGE:
        introduced, _, fixed = version.partition(" ")
        return f"affected from {introduced}" + (f", fixed in {fixed}" if fixed else ", no fix")
    return {FIXED: f"fixed in {version}", SUBSCRIPTION: f"fixed in {version} for subscribers", UNFIXED: "no fix", NOT_AFFECTED: "not affected", UNDETERMINED: "undetermined"}[status]


def package_name(package: str, module: str) -> str:
    name, is_binary = split_kind(package)
    return ("binary package " if is_binary else "") + name + (f" ({module})" if module else "")


def system(path: str) -> str:
    """"Debian 12" for rows/debian-12.jsonl.gz."""
    found = re.fullmatch(r"rows/([a-z0-9._-]+)-([A-Za-z0-9.]+)\.jsonl\.gz", path)
    if not found:
        return {"meta": "Titles and severities", "signals.json.gz": "The list of exploited flaws"}.get(path, path)
    return f"{SYSTEMS.get(found.group(1), found.group(1))} {found.group(2)}"


@dataclass
class Suspect:
    """A change after which a finding ends or gets weaker, without an ordinary new fix."""

    kind: str
    path: str
    url: str  # the source page
    package: str
    module: str
    cve: str
    before: str
    now: str


@dataclass
class Move:
    """Something that is over a limit."""

    group: str
    what: str
    why: str
    accepted: bool  # by --accept-move, when the batch was made


@dataclass
class Counted:
    """Everything the summary is made of."""

    made_on: str
    first: bool  # nothing to compare with
    version: int | None  # content version of the release in use
    feeds: list[dict[str, Any]]
    unapproved: bool = False  # nobody has approved the data that this batch is compared with
    before: dict[str, int] = field(default_factory=dict)  # flaws, packages, rows
    now: dict[str, int] = field(default_factory=dict)
    came: dict[str, int] = field(default_factory=dict)
    went: dict[str, int] = field(default_factory=dict)
    changed: dict[str, int] = field(default_factory=dict)
    kinds: Counter[str] = field(default_factory=Counter)  # changes of rows by what they mean
    lost_flaws: list[str] = field(default_factory=list)
    suspects: list[Suspect] = field(default_factory=list)
    older_published: int = 0  # versions that a release is now said to have published, below the newest known one
    faded: int = 0
    lost_titles: int = 0
    not_exploited: list[str] = field(default_factory=list)
    no_ransomware: list[str] = field(default_factory=list)
    moves: list[Move] = field(default_factory=list)
    drawn: list[tuple[str, str, str, str, str, str]] = field(default_factory=list)  # path, url, package, module, cve, what the row says
    exploited: set[str] = field(default_factory=set)
    severity: dict[str, str] = field(default_factory=dict)


def _many(number: int, one: str, more: str) -> str:
    return f"{number:,} {one if number == 1 else more}"


def _named(cves: list[str]) -> str:
    """CVE numbers, the first few of many."""
    rest = len(cves) - NAMED_AT_MOST
    return ", ".join(f"CVE-{c}" for c in cves[:NAMED_AT_MOST]) + (f" and {rest:,} more" if rest > 0 else "")


def _age(made_on: str, time: str | None) -> int | None:
    return (date.fromisoformat(made_on) - date.fromisoformat(time[:10])).days if time else None


def _days(age: int) -> str:
    return "of the same day" if age <= 0 else _many(age, "day", "days")


def _lists(counted: Counted) -> tuple[list[str], list[str], int]:
    """(table lines, what is unusual about the lists, how many were not read)."""
    lines, unusual, failed = [], [], 0
    together: dict[str, list[dict[str, Any]]] = {}
    for feed in counted.feeds:
        together.setdefault(feed["name"], []).append(feed)
    for name, states in together.items():
        label = LISTS.get(name, name)
        read = [s for s in states if s["status"] == "new"]
        ages = sorted(a for s in read if (a := _age(counted.made_on, s["feed_time"])) is not None)
        if read:
            which = label + ("" if len(states) == 1 else " " + ", ".join(s["label"].partition(" ")[2] for s in read))
            days = "not known" if not ages else _days(ages[-1]) if ages[0] == ages[-1] else f"{max(ages[0], 0)} to {_many(ages[-1], 'day', 'days')}"
            lines.append(f"| {which} | {days} | yes |")
            if ages and ages[-1] > USUAL_AGE.get(name, 14):
                unusual.append(f"**The list of {label} is {_many(ages[-1], 'day', 'days')} old.** It is usually newer than {USUAL_AGE.get(name, 14)} days. Flaws that became known since then are missing.")
        for state in states:
            if state["status"] == "new":
                continue
            which = label + (" " + state["label"].partition(" ")[2] if " " in state["label"] else "")
            age = _age(counted.made_on, state["feed_time"])
            reason = state["message"].partition(": ")[2] or state["message"]
            if state["message"].endswith("not asked for in this run"):
                lines.append(f"| {which} | {_days(age) if age is not None else 'no data'} | not asked for. The older data stays |")
                continue
            if name != "meta":
                failed += 1
            lines.append(f"| {which} | {_days(age) if age is not None else 'no data'} | **NO.** {'The older data stays in use' if state['status'] == 'kept' else 'There is no older data'} |")
            unusual.append(f"**{which} could not be read.** " + ("Its older data stays in use, and flaws that became known since then are missing." if state["status"] == "kept" else "There is no older data, so nothing is known about it.") + f" Reason: {cell(reason)}")
    return lines, unusual, failed


def _rank(counted: Counted, suspect: Suspect) -> tuple[Any, ...]:
    order = list(MEANING)
    return (suspect.cve not in counted.exploited, -LEVELS.get(counted.severity.get(suspect.cve, ""), 0), order.index(suspect.kind), suspect.path, suspect.package, suspect.cve)


def _family(package: str) -> str:
    """Ubuntu has a hundred kernel packages. They are one thing to look at."""
    name = split_kind(package)[0]
    return "linux" if name.startswith("linux") else name


def _where(suspects: list[Suspect]) -> list[str]:
    """A table: in which systems and packages the changes are that could hide a flaw."""
    by_path: dict[str, list[Suspect]] = {}
    for suspect in suspects:
        by_path.setdefault(suspect.path, []).append(suspect)
    ordered = sorted(by_path.items(), key=lambda item: (-len({s.cve for s in item[1]}), item[0]))
    out = ["", "| Where | Rows | Flaws | Packages |", "| --- | --- | --- | --- |"]
    for path, found in ordered[:SYSTEMS_AT_MOST]:
        packages = [name for name, _ in sorted(Counter(split_kind(s.package)[0] for s in found).items(), key=lambda item: (-item[1], item[0]))]
        rest = len(packages) - 3
        out.append(f"| {system(path)} | {len(found):,} | {len({s.cve for s in found}):,} | {', '.join(packages[:3])}{f' and {rest:,} more' if rest > 0 else ''} |")
    if left := ordered[SYSTEMS_AT_MOST:]:
        out.append(f"| {_many(len(left), 'more system', 'more systems')} | {sum(len(found) for _, found in left):,} | {len({s.cve for _, found in left for s in found}):,} | |")
    return out


def _to_open(counted: Counted) -> list[str]:
    """The few rows that a person should open: the worst changes, and some by lot."""
    out: list[str] = []
    seen: Counter[tuple[str, str]] = Counter()
    pages: set[str] = set()
    for suspect in sorted(counted.suspects, key=lambda s: _rank(counted, s)):
        if len(out) >= OPEN_AT_MOST - OPEN_BY_LOT:
            break
        if seen[(_family(suspect.package), suspect.kind)] >= 2 or suspect.url in pages:
            continue
        seen[(_family(suspect.package), suspect.kind)] += 1
        pages.add(suspect.url)
        marks = [m for m in ("known to be exploited" if suspect.cve in counted.exploited else "", counted.severity.get(suspect.cve, "")) if m]
        if suspect.kind == GONE:
            what = f'said "{suspect.before}", and the row is gone'
        elif suspect.kind == OLDER_FIX:
            what = f'"{suspect.now}", and the package already had {suspect.before}'
        else:
            what = f'said "{suspect.before}", now "{suspect.now}"'
        out.append(f"CVE-{suspect.cve} in {package_name(suspect.package, suspect.module)}, {system(suspect.path)}{' (' + ', '.join(marks) + ')' if marks else ''}: {what}. {suspect.url}")
    # One system after the other, so that a reader that is wrong for one of them shows.
    by_system: dict[str, list[tuple[str, str, str, str, str, str]]] = {}
    for row in counted.drawn:
        by_system.setdefault(row[0].rpartition("-")[0], []).append(row)
    turn = 0
    while len(out) < OPEN_AT_MOST and any(len(rows) > turn for rows in by_system.values()):
        for rows in by_system.values():
            if len(rows) > turn and len(out) < OPEN_AT_MOST:
                path, url, package, module, cve, text = rows[turn]
                out.append(f"By lot: CVE-{cve} in {package_name(package, module)}, {system(path)}: \"{text}\". {url}")
        turn += 1
    return [f"{number}. {text}" for number, text in enumerate(out, 1)]


def lines(counted: Counted) -> list[str]:
    """The summary, as Markdown."""
    c = counted
    feed_lines, unusual_lists, failed = _lists(c)
    number = Counter(s.kind for s in c.suspects)
    hiding = sum(number.values())
    lost = len(c.not_exploited) + len(c.no_ransomware)
    out = [f"# Version data of {c.made_on}: what changed", ""]
    out += [f'**This first part is enough to decide.** The full lists behind it start at "{DETAILS[2:]}".', ""]
    out.append("A program made this data from the public lists of the publishers named below. Nobody has read the rows one by one. "
               + ("This is the first batch, so there is nothing to compare it with." if c.first else f"It is compared with the data in use, content version {c.version}."))
    out += ["", "## In one look", ""]
    if c.moves:
        out.append(f"- **{_many(len(c.moves), 'thing is', 'things are')} over a limit.** The release stops until the person who approves accepts each one by name.")
    else:
        out.append("- Nothing is over a limit." if not c.first else "- No limit can be measured in a first batch.")
    out.append(f"- **{_many(failed, 'list', 'lists')} could not be read.**" if failed else "- Every list was read." if all(f["status"] == "new" for f in c.feeds) else "- Every list that was asked for was read.")
    if not c.first:
        out.append(f"- **{_many(hiding, 'change of a row', 'changes of rows')} could hide a flaw.**" if hiding else "- No row was taken away, and none says less than before.")
    to_open = _to_open(c)
    out += [f"- Open the {_many(len(to_open), 'row', 'rows')} at the end of this part before you approve.", ""]

    out += ["## What came, went and changed", ""]
    names = {"flaws": "Known flaws (CVE numbers)", "packages": "Packages with a known flaw", "rows": "Rows: one flaw in one package of one release"}
    if c.first:
        out += ["| | Now |", "| --- | --- |", *(f"| {text} | {c.now[key]:,} |" for key, text in names.items())]
    else:
        out += ["| | Before | Now | Came | Went | Changed |", "| --- | --- | --- | --- | --- | --- |"]
        out += [f"| {text} | {c.before[key]:,} | {c.now[key]:,} | {c.came[key]:,} | {c.went[key]:,} | {c.changed[key]:,} |" for key, text in names.items()]
        if fixes := c.kinds["got a fix"]:
            out += ["", f"{_many(fixes, 'row', 'rows')} got a fix. That is the ordinary change. It ends the finding on every machine that has this version or a later one."]

    out += ["", "## What is unusual, and why", ""]
    base = ["**Nobody has approved the data in use.** This page shows only what is different from it, and not what may be wrong in it. A release key does not sign a batch on top of it."] if c.unapproved else []
    unusual = base + [f"**{system(m.group)}** (`{m.group}`): {m.what}. {m.why}" + (" Whoever made the batch let it through with --accept-move." if m.accepted else "") for m in c.moves] + unusual_lists
    out += [f"- {text}" for text in unusual] or ["Nothing. Every list was read, and none is older than usual." if c.first else "Nothing. Everything changed less than its limit, and no list is older than usual."]

    out += ["", "## What could hide a flaw", ""]
    table = [(what, number[kind], means) for kind, (what, means) in MEANING.items() if number[kind]]
    if c.lost_flaws:
        table.insert(0, ("Flaws that no list names any more", len(c.lost_flaws), f"No machine gets a finding for them: {_named(c.lost_flaws)}"))
    if c.older_published:
        table.append(("Older versions that a system is now said to have published", c.older_published, 'The scanner can now believe "not affected" for a machine with such a version'))
    if c.faded:
        table.append(("Flaws that are less severe than before", c.faded, "The finding stays and moves down the list"))
    if c.lost_titles:
        table.append(("Flaws that lost their title and severity", c.lost_titles, "The finding stays, with the number as its title"))
    if lost:
        table.append(("Flaws that are no longer called exploited, or used by ransomware", lost, f"The mark goes away: {_named([*c.not_exploited, *c.no_ransomware])}"))
    if c.first:
        out.append("There is no older data, so nothing can be seen to vanish. A row that is wrong from the start shows only in the rows that you open.")
    elif table:
        out += ["| What | How many | What it does |", "| --- | --- | --- |", *(f"| {what} | {count:,} | {means} |" for what, count, means in table)]
        if c.suspects:
            out += _where(c.suspects)
        out += ["", 'Each one stands by name under "Every removed row" and the parts after it.']
    else:
        out.append("Nothing. No row is gone, none says less than before, and no flaw lost its severity or its mark as exploited.")

    out += ["", "## How old each list is", "", f"| List | Age on {c.made_on} | Read this time |", "| --- | --- | --- |", *feed_lines]
    out += ["", "## Open these rows", "", "Open each page and compare. When one of them is wrong, do not approve.", ""]
    out += to_open or ["There is no row to open."]
    return [*out, "", "---", ""]


def of_report(raw: bytes) -> str:
    """The summary of a finished change report."""
    head, found, _ = raw.decode("utf-8", errors="replace").partition(f"\n---\n\n{DETAILS}\n")
    return head.rstrip() + "\n" if found else ""


def plain(text: str, width: int = 100) -> str:
    """The summary for a terminal: columns instead of pipes, no signs of emphasis, no control characters."""
    import textwrap

    text = "".join(ch if ch == "\n" or ch.isprintable() else "?" for ch in text)
    out: list[str] = []
    table: list[list[str]] = []

    def flush() -> None:
        if not table:
            return
        rows = [row for row in table if not all(set(part) <= {"-"} and part for part in row)]
        last = len(rows[0]) - 1
        widths = [max(len(row[n]) for row in rows) for n in range(last)]
        for row in rows:
            left = "  " + "  ".join(row[n].ljust(widths[n]) if n == 0 else row[n].rjust(widths[n]) for n in range(last)) + "  "
            out.extend(textwrap.wrap(row[last], max(width, len(left) + 30), initial_indent=left, subsequent_indent=" " * len(left)) or [left.rstrip()])
        table.clear()

    for line in text.splitlines():
        line = line.replace("**", "").replace("`", "")
        line = re.sub(r"\\([\\|\[\]])", lambda m: "\0" if m.group(1) == "|" else m.group(1), line).replace("&lt;", "<")
        if line.startswith("|"):
            table.append([part.strip().replace("\0", "|") for part in line.strip("|").split("|")] if line.strip("|").strip() else [""])
            continue
        flush()
        line = line.replace("\0", "|")
        if line.startswith("#"):
            title = line.lstrip("# ")
            out += [title.upper() if line.startswith("## ") else title]
            continue
        indent = re.match(r"(?:- |[0-9]+\. )?", line).group(0)  # type: ignore[union-attr]
        out.extend(textwrap.wrap(line, width, subsequent_indent=" " * len(indent), break_long_words=False, break_on_hyphens=False) or [""])
    flush()
    return "\n".join(out) + "\n"
