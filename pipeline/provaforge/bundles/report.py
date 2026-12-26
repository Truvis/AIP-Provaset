"""The change report: what a person reads before a batch of rows is signed, and the gate.

Nobody can read two million rows. The first part (summary.py) is enough to
decide. Behind it the report names every row that was taken away or lowered,
every fix that looks wrong, every CVE that got less severe and every entry that
left the list of exploited ones, and draws a few rows by lot with the address of
the page they come from. The last block is for programs: signing.py reads there
which files the report is about and what is over a limit.

A feed that is wrong or was tampered with can hide findings in more ways than
by removing rows: a fixed version below every installed one ends a finding
just as well, and a lower severity moves it to the end of the list. So each of
these counts for the gate.

It is a pure function of the manifest, the new files and the files in use. The
release step makes it again and signs only when the bytes are the ones that
were approved. So neither the files nor the manifest can change after the
approval without being noticed.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .. import signing, versions
from ..feeds import split_kind
from ..util import sha256_hex
from . import files, summary
from .model import FIXED, NOT_AFFECTED, RANGE, SUBSCRIPTION, UNDETERMINED, UNFIXED, ReleaseRows, Statement
from .summary import GONE, LEVELS, LIMITED, LOWER, NO_ANSWER, OLDER_FIX, SAYS_CLEAN, Counted, Move, Suspect, cell, package_name, says

MAX_MOVE = 0.10
# Changes that are rare in ordinary work and make findings vanish or fade: a
# fix in a version older than one the package already had, a lower severity, an
# entry that leaves the list of exploited CVEs. The gate closes at this share
# of a group, and never for a handful.
MAX_SUSPICIOUS = 0.01
FEW_SUSPICIOUS = 20
DRAWN = 50

ADDED, REMOVED, LOWERED, RAISED, GOT_FIX, REOPENED, DECIDED, SAME_ANSWER = (
    "added", "removed", "lowered", "raised", "got a fix", "reopened", "decided", "now in the major release",
)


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
    """The difference between two rows files of one release."""

    def __init__(self, path: str, ecosystem: str, old: ReleaseRows | None, new: ReleaseRows | None, major: ReleaseRows | None = None) -> None:
        self.path = path
        self.old = len(old) if old else 0
        self.new = len(new) if new else 0
        self.counts: Counter[str] = Counter()
        self.quiet = 0  # removed rows that said "not affected"
        # Fixes in a version below the highest one that already fixed something
        # in the package. A new fix comes in a new build. Publishers do find out
        # later that an old build had it, a few at a time.
        self.older_fix: list[tuple[str, str, str, str, str]] = []
        # The first fixed version of a package has nothing to be compared with.
        self.first_fix: Counter[tuple[str, str, str]] = Counter()
        self.removed: list[tuple[str, str, str, Statement]] = []
        self.lowered: list[tuple[str, str, str, Statement, Statement]] = []
        # Versions that the release is now said to have published, below the newest one that it had. The scanner believes
        # "not affected" only about such versions, so a wrong one can hide a flaw.
        self.older_published: list[tuple[str, str]] = []
        self.flaws: set[str] = set()  # with a change that is more than a "not affected" that came or went
        self.packages: set[str] = set()
        before, after = old.packages if old else {}, new.packages if new else {}
        for key in sorted(before.keys() | after.keys()):
            was, now = before.get(key, {}), after.get(key, {})
            fallback = major.packages.get(key, {}) if major else {}
            highest: str | None = None
            for cve in sorted(was.keys() | now.keys()):
                x, y = was.get(cve), now.get(cve)
                if x == y:
                    continue
                if {x or y, y or x} != {(NOT_AFFECTED, "")} and not (y is None and fallback.get(cve) == x):
                    self.flaws.add(cve)
                    self.packages.add(split_kind(key[0])[0])
                if x is None:
                    self.counts[ADDED] += 1
                elif y is None and fallback.get(cve) == x:
                    self.counts[SAME_ANSWER] += 1
                elif y is None:
                    self.counts[REMOVED] += 1
                    if x[0] == NOT_AFFECTED:
                        self.quiet += 1
                    else:
                        self.removed.append((*key, cve, x))
                else:
                    kind = classify(ecosystem, x, y)
                    self.counts[kind] += 1
                    if kind in (GOT_FIX, DECIDED) and y[0] in (FIXED, SUBSCRIPTION):
                        if highest is None:
                            known = {version for status, version in was.values() if status in (FIXED, SUBSCRIPTION)}
                            highest = versions.highest(ecosystem, sorted(known)) if known else ""
                        if not highest:
                            self.first_fix[(*key, y[1])] += 1
                        elif versions.compare(ecosystem, y[1], highest) < 0:
                            self.older_fix.append((*key, cve, y[1], highest))
                    if kind == LOWERED:
                        self.lowered.append((*key, cve, x, y))
        if old and new:
            self._for_subscribers(ecosystem, old, new)
            self._published(ecosystem, old, new)

    def _for_subscribers(self, ecosystem: str, old: ReleaseRows, new: ReleaseRows) -> None:
        """The versions that brought a fix to subscribers stand beside the statement of a row, and end findings like it."""
        for package, now in sorted(new.subscribers.items()):
            was = old.subscribers.get(package, {})
            for cve, version in sorted(now.items()):
                before = was.get(cve)
                if before is None and old.packages.get((package, ""), {}).get(cve) == new.packages[(package, "")][cve]:
                    self.counts[GOT_FIX] += 1
                elif before is not None and versions.compare(ecosystem, version, before) < 0:
                    self.counts[LOWERED] += 1
                    self.lowered.append((package, "", cve, (SUBSCRIPTION, before), (SUBSCRIPTION, version)))
                else:
                    continue
                self.flaws.add(cve)
                self.packages.add(split_kind(package)[0])

    def _published(self, ecosystem: str, old: ReleaseRows, new: ReleaseRows) -> None:
        for package, listed in sorted(new.published.items()):
            if known := old.published.get(package):
                highest = versions.highest(ecosystem, known)
                self.older_published += [(package, v) for v in listed if v not in known and versions.compare(ecosystem, v, highest) < 0]


class Titles:
    """The difference between the meta files of two batches: what makes a finding look less urgent."""

    def __init__(self, old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]]) -> None:
        self.faded: list[tuple[str, str, str]] = []  # (CVE, before, now)
        self.removed = sorted(old.keys() - new.keys())
        self.changed = 0
        for cve in sorted(old.keys() & new.keys()):
            was, now = old[cve], new[cve]
            if was == now:
                continue
            self.changed += 1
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
TOO_OLD = "The limit is 1%. A new fix comes in a new version. A few late corrections are usual, and many at once are not. A wrong one ends the finding on every machine"
TOO_MILD = "The limit is 1%. When many flaws get milder at once, a mistake in the list is more likely than a change of mind"
TOO_QUIET = "The limit is 1%. An entry hardly ever leaves this list, and a flaw without its mark is dealt with later"


def _suspicious(group: str, count: int, total: int, what: str, why: str, accepted: list[str]) -> list[Move]:
    if count <= max(FEW_SUSPICIOUS, total * MAX_SUSPICIOUS):
        return []
    return [Move(group, f"{count} of {total} entries: {what}", f"{why}.", group in accepted)]


def group_of(path: str) -> str:
    """The unit the gate looks at: a release with all its minor releases, or all meta files."""
    if path.startswith("meta/"):
        return "meta"
    return re.sub(r"^(rows/rhel-[0-9]+)\.[0-9]+\.jsonl\.gz$", r"\1.jsonl.gz", path)


def _gate(old: Counter[str], new: Counter[str], churn: Counter[str], accepted: list[str], first: bool) -> list[Move]:
    """Every group that moved more than MAX_MOVE."""
    out = []
    for group in sorted(old.keys() | new.keys()):
        if not old[group]:
            if not first:
                out.append(Move(group, f"new, {new[group]} entries, nothing to compare with", f"{TOO_NEW}.", group in accepted))
            continue
        if not new[group]:
            out.append(Move(group, f"gone, it had {old[group]} entries", f"{TOO_FEW}.", group in accepted))
            continue
        moved, changed = abs(new[group] - old[group]) / old[group], churn[group] / old[group]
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


def _draw(rows: ReleaseRows, seed: str, number: int) -> list[tuple[str, str, str, Statement]]:
    """Rows by lot. The digests of the files are the seed: nobody can choose them, and anybody can repeat the draw."""
    total = len(rows)
    chosen: set[int] = set()
    counter = 0
    while len(chosen) < min(number, total):
        chosen.add(int(sha256_hex(f"{seed}:{rows.path}:{counter}".encode()), 16) % total)
        counter += 1
    return [row for index, row in enumerate(rows) if index in chosen]


def _flaws(rows: ReleaseRows | None) -> set[str]:
    """The CVEs that can become a finding: some row calls them affected or undetermined."""
    return {cve for cves in rows.packages.values() for cve, statement in cves.items() if statement[0] != NOT_AFFECTED} if rows else set()


def _names(distro: str, rows: ReleaseRows | None) -> set[tuple[str, str]]:
    return {(distro, split_kind(package)[0]) for (package, _), cves in rows.packages.items() if any(s[0] != NOT_AFFECTED for s in cves.values())} if rows else set()


def _suspects(change: Change, url: str) -> list[Suspect]:
    """The changes of one file after which a finding ends or gets weaker."""
    def page(cve: str) -> str:
        return url.replace("{id}", "CVE-" + cve)

    kinds = {NOT_AFFECTED: SAYS_CLEAN, UNDETERMINED: NO_ANSWER, RANGE: LIMITED}
    out = [Suspect(GONE, change.path, page(cve), package, module, cve, says(was), "") for package, module, cve, was in change.removed]
    out += [Suspect(kinds.get(now[0], LOWER), change.path, page(cve), package, module, cve, says(was), says(now)) for package, module, cve, was, now in change.lowered]
    return out + [Suspect(OLDER_FIX, change.path, page(cve), package, module, cve, highest, f"fixed in {version}") for package, module, cve, version, highest in change.older_fix]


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
    quotas = _quotas(list(new_rows.values()))

    changes: list[Change] = []
    suspicious: list[Move] = []
    counted = Counted(manifest["made_on"], first=not in_use, version=manifest["previous"]["content_version"] if manifest["previous"] else None, feeds=manifest["feeds"],
                      unapproved=any(not entry.get("batch") for entry in in_use))
    flaws: tuple[set[str], set[str], set[str]] = (set(), set(), set())  # before, now, changed
    packages: tuple[set[tuple[str, str]], set[tuple[str, str]], set[tuple[str, str]]] = (set(), set(), set())
    drawn: list[tuple[dict[str, Any], tuple[str, str, str, Statement]]] = []
    old_size: Counter[str] = Counter()
    new_size: Counter[str] = Counter()
    churn: Counter[str] = Counter()
    older: Counter[str] = Counter()
    major: ReleaseRows | None = None

    def order(path: str) -> tuple:
        distro, _, release = path.removeprefix("rows/").removesuffix(".jsonl.gz").rpartition("-")
        return distro, [int(p) if p.isdigit() else 0 for p in release.split(".")], release

    for path in sorted(new_rows.keys() | old_rows.keys(), key=order):
        entry, was = new_rows.get(path), old_rows.get(path)
        new = files.read_rows(directory, entry) if entry else None
        old = files.read_rows(previous, was) if was and previous else None
        if group_of(path) == path:
            major = new
        base = major if group_of(path) != path else None
        distro = (entry or was or {})["distro"]
        change = Change(path, {"rhel": versions.RPM, "alpine": versions.APK}.get(distro, versions.DEB), old, new, base)
        changes.append(change)
        for seen, *found in ((flaws, _flaws(old), _flaws(new), change.flaws), (packages, _names(distro, old), _names(distro, new), {(distro, p) for p in change.packages})):
            for all_of_them, more in zip(seen, found):
                all_of_them |= more
        counted.suspects += _suspects(change, (entry or was or {})["url"])
        group = group_of(path)
        old_size[group] += change.old
        new_size[group] += change.new
        churn[group] += sum(change.counts[k] for k in (REMOVED, LOWERED, RAISED, REOPENED, GOT_FIX, DECIDED))
        older[group] += len(change.older_fix)
        if new is not None and entry is not None:
            drawn += [(entry, row) for row in _draw(new, seed, quotas.get(path, 0))]
        del old, new

    accept = manifest["accepted_moves"]
    for group in sorted(older):
        suspicious += _suspicious(group, older[group], old_size[group], "got a fix in a version older than one the package already had", TOO_OLD, accept)

    def others(kind: str, read: Any) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        """The lines of the meta or signals files that are not the same file in both batches."""
        now, then = ({e["path"]: e for e in listed if e["kind"] == kind} for listed in (entries, in_use))
        out: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] = ({}, {})
        for path in sorted(now.keys() | then.keys()):
            if path in now and path in then and now[path]["sha256"] == then[path]["sha256"]:
                continue
            for side, listed, where in ((0, then, previous), (1, now, directory)):
                if path in listed and where:
                    out[side].update(read(where, listed[path]))
        return out

    titles, exploited = Titles(*others("meta", files.read_meta)), Exploited(*others("signals", files.read_signals))
    churn["meta"] += titles.changed + len(titles.removed)
    churn[files.SIGNALS_PATH] += len(exploited.removed) + len(exploited.no_ransomware)

    for listed, size in ((in_use, old_size), (entries, new_size)):
        for entry in listed:
            if entry["kind"] != "rows":
                size[group_of(entry["path"])] += entry["records"]
    suspicious += _suspicious("meta", len(titles.faded), old_size["meta"], "less severe than before", TOO_MILD, accept)
    suspicious += _suspicious(files.SIGNALS_PATH, churn[files.SIGNALS_PATH], old_size[files.SIGNALS_PATH], "no longer listed as exploited, or no longer as used by ransomware", TOO_QUIET, accept)
    moves = _gate(old_size, new_size, churn, accept, first=not in_use) + suspicious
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
    counted.older_published = sum(len(c.older_published) for c in changes)
    counted.faded, counted.lost_titles = len(titles.faded), len(titles.removed)
    counted.not_exploited, counted.no_ransomware = exploited.removed, exploited.no_ransomware
    counted.drawn = [(entry["path"], entry["url"].replace("{id}", "CVE-" + cve), package, module, cve, says(statement)) for entry, (package, module, cve, statement) in drawn]
    _weights(counted, manifest, directory, previous)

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
    if not moves:
        lines += [
            f"- In no release, nor in the titles or the KEV data, more than {MAX_MOVE:.0%} of the entries came, went or changed.",
            f"- Fixes in older versions, lower severities and entries that left the KEV data are below {MAX_SUSPICIOUS:.0%} of their group or not more than {FEW_SUSPICIOUS}. They are listed below.",
        ] if in_use else ["- First batch: no move can be measured."]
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
            lines.append(f"- `{change.path}` {package_name(package, module)}, {says(statement)}: " + ", ".join(f"CVE-{c}" for c in cves))
    lines += ["", "## Every lowered row", ""]
    if not any(c.lowered for c in changes):
        lines.append("None.")
    for change in changes:
        by_step: dict[tuple[str, str, Statement, Statement], list[str]] = defaultdict(list)
        for package, module, cve, old_statement, new_statement in change.lowered:
            by_step[(package, module, old_statement, new_statement)].append(cve)
        for (package, module, old_statement, new_statement), cves in sorted(by_step.items()):
            lines.append(f"- `{change.path}` {package_name(package, module)}, was \"{says(old_statement)}\", now \"{says(new_statement)}\": " + ", ".join(f"CVE-{c}" for c in cves))

    lines += ["", "## Fixes in an older version", ""]
    lines += ["A new fix comes in a new build. These came in a version below one that already fixed something else in the package. That happens when a publisher finds out later that an old build had the fix.", ""]
    if not any(c.older_fix for c in changes):
        lines.append("None.")
    for change in changes:
        by_version: dict[tuple[str, str, str, str], list[str]] = defaultdict(list)
        for package, module, cve, version, highest in change.older_fix:
            by_version[(package, module, version, highest)].append(cve)
        for (package, module, version, highest), cves in sorted(by_version.items()):
            lines.append(f"- `{change.path}` {package_name(package, module)}, fixed in {version}, had {highest}: " + ", ".join(f"CVE-{c}" for c in cves))
    lines += ["", "## Packages with their first fix", "", "There is no older fixed version to compare these with.", ""]
    if not any(c.first_fix for c in changes):
        lines.append("None.")
    for change in changes:
        for (package, module, version), count in sorted(change.first_fix.items()):
            lines.append(f"- `{change.path}` {package_name(package, module)}: {count} CVEs fixed in {version}")

    lines += ["", "## Older versions that a release is now said to have published", "", "The scanner calls a package not affected only when its version can come from the release. These versions are new in the list and lie below the newest one that was known.", ""]
    if not any(c.older_published for c in changes):
        lines.append("None.")
    for change in changes:
        by_name: dict[str, list[str]] = defaultdict(list)
        for package, version in change.older_published:
            by_name[package].append(version)
        lines += [f"- `{change.path}` {package_name(package, '')}: {', '.join(found)}" for package, found in sorted(by_name.items())]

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
    lines += [*signing.report_end(in_use, sorted({move.group for move in moves}), entries), ""]
    return "\n".join(lines).encode("utf-8"), stops


def _weights(counted: Counted, manifest: dict[str, Any], directory: Path, previous: Path | None) -> None:
    """Which of the flaws with a suspicious change are exploited, and how severe they are. That decides which rows a person sees first."""
    wanted = {suspect.cve for suspect in counted.suspects}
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
