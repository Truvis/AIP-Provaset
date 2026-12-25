"""The change report: what a person reads before a batch of rows is signed, and the gate.

Nobody can read two million rows. The report says what is different from the
bundles in use, names every row that was taken away or lowered, and draws a
few rows by lot with the address of the page they come from.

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

from .. import versions
from ..util import sha256_hex
from . import files
from .model import FIXED, NOT_AFFECTED, RANGE, SUBSCRIPTION, UNDETERMINED, UNFIXED, ReleaseRows, Statement

MAX_MOVE = 0.10
DRAWN = 50

ADDED, REMOVED, LOWERED, RAISED, GOT_FIX, REOPENED, DECIDED, SAME_ANSWER = (
    "added", "removed", "lowered", "raised", "got a fix", "reopened", "decided", "now in the major release",
)


def says(statement: Statement) -> str:
    """A statement in words."""
    status, version = statement
    if status == RANGE:
        introduced, _, fixed = version.partition(" ")
        return f"affected from {introduced}" + (f", fixed in {fixed}" if fixed else ", no fix")
    return {FIXED: f"fixed in {version}", SUBSCRIPTION: f"fixed in {version} for subscribers", UNFIXED: "no fix", NOT_AFFECTED: "not affected", UNDETERMINED: "undetermined"}[status]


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
        self.removed: list[tuple[str, str, str, Statement]] = []
        self.lowered: list[tuple[str, str, str, Statement, Statement]] = []
        before, after = old.packages if old else {}, new.packages if new else {}
        for key in sorted(before.keys() | after.keys()):
            was, now = before.get(key, {}), after.get(key, {})
            fallback = major.packages.get(key, {}) if major else {}
            for cve in sorted(was.keys() | now.keys()):
                x, y = was.get(cve), now.get(cve)
                if x == y:
                    continue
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
                    if kind == LOWERED:
                        self.lowered.append((*key, cve, x, y))


def group_of(path: str) -> str:
    """The unit the gate looks at: a release with all its minor releases, or all meta files."""
    if path.startswith("meta/"):
        return "meta"
    return re.sub(r"^(rows/rhel-[0-9]+)\.[0-9]+\.jsonl\.gz$", r"\1.jsonl.gz", path)


def _gate(old: Counter[str], new: Counter[str], churn: Counter[str], accepted: list[str], first: bool) -> list[tuple[str, str, bool]]:
    """(group, what moved, accepted?) for every group that moved more than MAX_MOVE."""
    out = []
    for group in sorted(old.keys() | new.keys()):
        if not old[group]:
            if not first:
                out.append((group, f"new, {new[group]} entries, nothing to compare with", group in accepted))
            continue
        if not new[group]:
            out.append((group, f"gone, it had {old[group]} entries", group in accepted))
            continue
        moved, changed = abs(new[group] - old[group]) / old[group], churn[group] / old[group]
        if moved > MAX_MOVE:
            out.append((group, f"from {old[group]} to {new[group]} entries, {moved:.1%}", group in accepted))
        elif changed > MAX_MOVE:
            out.append((group, f"{churn[group]} of {old[group]} entries were removed or changed, {changed:.1%}", group in accepted))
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


def _cell(text: object) -> str:
    """Text from a feed inside a table or a list: nothing in it is markup."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text)).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("<", "&lt;").replace("[", "\\[").replace("]", "\\]")


def _package(package: str, module: str) -> str:
    return f"{package} ({module})" if module else package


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
    drawn: list[tuple[dict[str, Any], tuple[str, str, str, Statement]]] = []
    old_size: Counter[str] = Counter()
    new_size: Counter[str] = Counter()
    churn: Counter[str] = Counter()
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
        group = group_of(path)
        old_size[group] += change.old
        new_size[group] += change.new
        churn[group] += sum(change.counts[k] for k in (REMOVED, LOWERED, RAISED, REOPENED))
        if new is not None and entry is not None:
            drawn += [(entry, row) for row in _draw(new, seed, quotas.get(path, 0))]
        del old, new

    for listed, size in ((in_use, old_size), (entries, new_size)):
        for entry in listed:
            if entry["kind"] != "rows":
                size[group_of(entry["path"])] += entry["records"]
    moves = _gate(old_size, new_size, churn, manifest["accepted_moves"], first=not in_use)
    stops = [f"{group}: {what}" for group, what, accepted in moves if not accepted]

    total = Counter()
    for change in changes:
        total.update(change.counts)
    lines = ["# Change report for row bundles", ""]
    lines += [
        "This report was made by code from public feeds. Nobody has read the rows one by one. Whoever approves the batch",
        "vouches for what this page shows: the changes are plausible, no removed or lowered row is a mistake, and the rows",
        "drawn by lot say what their source page says.",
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
    for group, what, accepted in moves:
        lines.append(f"- `{group}`: {what}." + (" Accepted by option --accept-move." if accepted else ""))
    if not moves:
        lines.append(f"- No release, and neither the titles nor the KEV data, moved by more than {MAX_MOVE:.0%}." if in_use else "- First batch: no move can be measured.")
    lines += ["", "## Feeds", "", "| Feed | State | Data from | Files read |", "| --- | --- | --- | --- |"]
    for feed in manifest["feeds"]:
        sources = "<br>".join(f"{_cell(f['url'])}, {f['size']} bytes, sha256 `{f['sha256']}`" for f in feed["files"]) or "none"
        state = "new" if feed["status"] == "new" else f"**old bundles kept:** {_cell(feed['message'])}" if feed["status"] == "kept" else f"**no data:** {_cell(feed['message'])}"
        lines.append(f"| {feed['label']}, {_cell(feed['feed'])} | {state} | {feed['feed_time'] or ''} | {sources} |")

    lines += ["", "## Rows per release", ""]
    lines += [
        "A row is one CVE in one package of one release. *Lowered*: the fixed version went down, or an affected package is now",
        "called not affected or undetermined. *Got a fix*: there was none before. *Reopened*: the fix was taken back, or a",
        "package that was called not affected no longer is. *Decided*: the feed had no answer before.",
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
            lines.append(f"- `{change.path}` {_package(package, module)}, {says(statement)}: " + ", ".join(f"CVE-{c}" for c in cves))
    lines += ["", "## Every lowered row", ""]
    if not any(c.lowered for c in changes):
        lines.append("None.")
    for change in changes:
        by_step: dict[tuple[str, str, Statement, Statement], list[str]] = defaultdict(list)
        for package, module, cve, old_statement, new_statement in change.lowered:
            by_step[(package, module, old_statement, new_statement)].append(cve)
        for (package, module, old_statement, new_statement), cves in sorted(by_step.items()):
            lines.append(f"- `{change.path}` {_package(package, module)}, was \"{says(old_statement)}\", now \"{says(new_statement)}\": " + ", ".join(f"CVE-{c}" for c in cves))

    lines += ["", f"## {len(drawn)} rows drawn by lot", "", "Open each page and compare. The digests of the files below are the seed of the draw, so it can be repeated.", ""]
    lines += ["| File | Package | CVE | The row says | Source page |", "| --- | --- | --- | --- | --- |"]
    for entry, (package, module, cve, statement) in drawn:
        lines.append(f"| `{entry['path']}` | {_package(package, module)} | CVE-{cve} | {says(statement)} | {entry['url'].replace('{id}', 'CVE-' + cve)} |")

    lines += ["", "## What the feeds said that has no row", ""]
    for feed in manifest["feeds"]:
        for note in feed["left_out"]:
            examples = "; ".join(_cell(e) for e in note["examples"][:3])
            lines.append(f"- {feed['label']}: {note['count']} times \"{_cell(note['reason'])}\", for example {examples}")
    lines += ["", "## Files", "", "The approval holds for exactly these files.", "", "```"]
    lines += [f"{e['sha256']}  {e['path']}  {e['size']} bytes, {e['raw_size']} unpacked, {e['records']} records" for e in entries]
    lines += ["```", ""]
    return "\n".join(lines).encode("utf-8"), stops
