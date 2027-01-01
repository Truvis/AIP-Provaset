"""The change report: what a person reads before a batch of rows is signed, and the gate.

Nobody can read two million rows. The report says what is different from the
bundles in use, names every row that was taken away or lowered, every fix that
looks wrong, every CVE that got less severe and every entry that left the list
of exploited ones, and draws a few rows by lot with the address of the page
they come from.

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

from .. import versions
from ..feeds import split_kind
from ..applies import write as applies
from ..kernelparts import write as kernelparts
from ..util import sha256_hex
from . import files, makers
from .model import FIXED, NOT_AFFECTED, RANGE, SUBSCRIPTION, UNDETERMINED, UNFIXED, ReleaseRows, Statement

MAX_MOVE = 0.10
# Changes that are rare in ordinary work and make findings vanish or fade: a
# fix in a version older than one the package already had, a lower severity, an
# entry that leaves the list of exploited CVEs. The gate closes at this share
# of a group, and never for a handful.
MAX_SUSPICIOUS = 0.01
FEW_SUSPICIOUS = 20
DRAWN = 50
FEW_MOVED = 200  # so many rows of a file about something else than packages may come or change, however small the file is
NEW = "new"  # --accept-move new: every file that the release in use does not have

ADDED, REMOVED, LOWERED, RAISED, GOT_FIX, REOPENED, DECIDED, SAME_ANSWER = (
    "added", "removed", "lowered", "raised", "got a fix", "reopened", "decided", "now in the major release",
)


def says(statement: Statement | str) -> str:
    """A statement in words. One of a file of format 1.3 is in words already."""
    if isinstance(statement, str):
        return statement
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
        # Fixes in a version below the highest one that already fixed something
        # in the package. A new fix comes in a new build. Publishers do find out
        # later that an old build had it, a few at a time.
        self.older_fix: list[tuple[str, str, str, str, str]] = []
        # The first fixed version of a package has nothing to be compared with.
        self.first_fix: Counter[tuple[str, str, str]] = Counter()
        self.removed: list[tuple[str, str, str, Statement]] = []
        self.lowered: list[tuple[str, str, str, Statement, Statement]] = []
        before, after = old.packages if old else {}, new.packages if new else {}
        for key in sorted(before.keys() | after.keys()):
            was, now = before.get(key, {}), after.get(key, {})
            fallback = major.packages.get(key, {}) if major else {}
            highest: str | None = None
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


class MakerChange(Change):
    """The difference between two files of format 1.3: Windows, a system, programs or libraries.

    "lowered" is every change after which some version loses its finding, found with the rule of the scanner. "raised"
    stands for every other change.
    """

    def __init__(self, path: str, old: makers.Statements | None, new: makers.Statements | None) -> None:
        self.path, self.quiet = path, 0
        self.old, self.new = len(old) if old else 0, len(new) if new else 0
        self.counts = Counter()
        self.older_fix, self.first_fix = [], Counter()
        self.removed, self.lowered = [], []  # type: ignore[assignment]
        before, after = old.said() if old else {}, new.said() if new else {}
        for key in sorted(before.keys() | after.keys()):
            package, cve = key
            was, now = before.get(key), after.get(key)
            if was == now:
                continue
            if was is None:
                self.counts[ADDED] += 1
            elif now is None:
                self.counts[REMOVED] += 1
                self.removed.append((package, "", cve, makers.says(was)))  # type: ignore[arg-type]
            elif makers.weaker(old, new, package, cve, was, now):  # type: ignore[arg-type]
                self.counts[LOWERED] += 1
                self.lowered.append((package, "", cve, makers.says(was), makers.says(now)))  # type: ignore[arg-type]
            else:
                self.counts[DECIDED if set(was) == {UNDETERMINED} else RAISED] += 1


_LEVELS = {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1}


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
            before, after = _LEVELS.get(was.get("severity", ""), 0), _LEVELS.get(now.get("severity", ""), 0)
            if after < before or now.get("cvss_v3", 0) < was.get("cvss_v3", 0):
                self.faded.append((cve, _rating(was), _rating(now)))


def _rating(line: dict[str, Any]) -> str:
    return f"{line.get('severity', 'no severity')} {line.get('cvss_v3', '')}".strip()


class Exploited:
    """The difference between two copies of the list of exploited CVEs."""

    def __init__(self, old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]]) -> None:
        self.removed = sorted(old.keys() - new.keys())
        self.no_ransomware = sorted(cve for cve in old.keys() & new.keys() if old[cve]["ransomware"] and not new[cve]["ransomware"])


def _suspicious(group: str, count: int, total: int, what: str, accepted: list[str]) -> list[tuple[str, str, bool]]:
    if count <= max(FEW_SUSPICIOUS, total * MAX_SUSPICIOUS):
        return []
    return [(group, f"{count} of {total} entries: {what}", group in accepted)]


def group_of(path: str) -> str:
    """The unit the gate looks at: a release with all its minor releases, or all meta files."""
    if path.startswith("meta/"):
        return "meta"
    return re.sub(r"^(rows/rhel-[0-9]+)\.[0-9]+\.jsonl\.gz$", r"\1.jsonl.gz", path)


def _gate(old: Counter[str], new: Counter[str], churn: Counter[str], accepted: list[str], first: bool, others: set[str], weaker: Counter[str]) -> list[tuple[str, str, bool]]:
    """(group, what moved, accepted?) for every group that moved more than MAX_MOVE.

    others are the files about Windows, systems, programs and libraries. Many have a few dozen rows, and one new flaw is a
    tenth of them, so what is new or worse than before does not count there until it is many. weaker is what could take a
    finding away, and counts from a tenth on. A new file takes none away: a version is affected when one file says so,
    whatever another one says.
    """
    out = []
    for group in sorted(old.keys() | new.keys()):
        if not old[group]:
            if not first and group not in others:
                out.append((group, f"new, {new[group]} entries, nothing to compare with", group in accepted or NEW in accepted))
            continue
        if not new[group]:
            out.append((group, f"gone, it had {old[group]} entries", group in accepted))
            continue
        moved, changed = abs(new[group] - old[group]) / old[group], churn[group] / old[group]
        if group == "meta" and new[group] > old[group]:
            moved = 0.0  # more titles hide nothing. They come with every new kind of rows
        if group in others and new[group] >= old[group] * (1 - MAX_MOVE) and weaker[group] <= old[group] * MAX_MOVE and max(new[group] - old[group], churn[group]) <= FEW_MOVED:
            continue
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


def _cell(text: object) -> str:
    """Text from a feed inside a table or a list: nothing in it is markup."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text)).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("<", "&lt;").replace("[", "\\[").replace("]", "\\]")


def _package(package: str, module: str) -> str:
    name, is_binary = split_kind(package)
    return ("binary package " if is_binary else "") + name + (f" ({module})" if module else "")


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
            cells = [f"{check['distro']} {check['release']}, {_cell(check['build'])}", check["parts"], check["named"], check["denied"]] if check else ["nothing", "", "", ""]
            lines.append(f"| {tree['name']} | {_cell(tree['version'])} | " + " | ".join(str(c) for c in cells) + " |")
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
    suspicious: list[tuple[str, str, bool]] = []
    drawn: list[tuple[dict[str, Any], tuple[str, str, str, Statement]]] = []
    old_size: Counter[str] = Counter()
    new_size: Counter[str] = Counter()
    churn: Counter[str] = Counter()
    older: Counter[str] = Counter()
    weaker: Counter[str] = Counter()
    major: ReleaseRows | None = None

    def order(path: str) -> tuple:
        distro, _, release = path.removeprefix("rows/").removesuffix(".jsonl.gz").rpartition("-")
        return distro, [int(p) if p.isdigit() else 0 for p in release.split(".")], release

    for path in sorted(new_rows.keys() | old_rows.keys(), key=order):
        entry, was = new_rows.get(path), old_rows.get(path)
        if path in of_makers:
            if entry and was and entry["sha256"] == was["sha256"]:
                read = makers.read(directory, entry)
                change = MakerChange(path, read, read)
            else:
                read = makers.read(directory, entry) if entry else None
                change = MakerChange(path, makers.read(previous, was) if was and previous else None, read)
            changes.append(change)
            old_size[path] += change.old
            new_size[path] += change.new
            churn[path] += sum(change.counts[k] for k in (REMOVED, LOWERED, RAISED, DECIDED))
            weaker[path] = change.counts[REMOVED] + change.counts[LOWERED]
            if read is not None and entry is not None:
                drawn += [(entry, row) for row in _draw(read, seed, quotas[path])]
            continue
        new = files.read_rows(directory, entry) if entry else None
        old = files.read_rows(previous, was) if was and previous else None
        if group_of(path) == path:
            major = new
        base = major if group_of(path) != path else None
        distro = (entry or was or {})["distro"]
        change = Change(path, {"debian": versions.DEB, "ubuntu": versions.DEB, "alpine": versions.APK}.get(distro, versions.RPM), old, new, base)
        changes.append(change)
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
        suspicious += _suspicious(group, older[group], old_size[group], "got a fix in a version older than one the package already had", accept)

    for group in sorted(weaker):
        suspicious += _suspicious(group, weaker[group], old_size[group], "a version that had a finding by the old file has none by the new one", accept)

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
            # These two add and remove no finding. Builder.kernel and Builder.applies hold back one that shrinks.
            if entry["kind"] not in ("rows", "kernel", "applies"):
                size[group_of(entry["path"])] += entry["records"]
    suspicious += _suspicious("meta", len(titles.faded), old_size["meta"], "less severe than before", accept)
    suspicious += _suspicious(files.SIGNALS_PATH, churn[files.SIGNALS_PATH], old_size[files.SIGNALS_PATH], "no longer listed as exploited, or no longer as used by ransomware", accept)
    moves = _gate(old_size, new_size, churn, accept, first=not in_use, others=of_makers, weaker=weaker) + suspicious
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
    for held in manifest.get("held_back", []):
        lines.append(f"- {_cell(held)}. **Held back:** the older file stays in this batch, or none when there is no older one.")
    fresh = sorted(path for path in of_makers if new_size[path] and not old_size[path])
    if fresh and in_use:
        lines.append(f"- {len(fresh)} files about something else than packages are new. Nothing can be compared, and a new file takes no finding away: " + ", ".join(f"`{path}`" for path in fresh) + ".")
    if not moves and not manifest.get("held_back"):
        lines += [
            f"- In no release, nor in the titles or the KEV data, more than {MAX_MOVE:.0%} of the entries came, went or changed.",
            f"- Fixes in older versions, lower severities and entries that left the KEV data are below {MAX_SUSPICIOUS:.0%} of their group or not more than {FEW_SUSPICIOUS}. They are listed below.",
        ] if in_use else ["- First batch: no move can be measured."]
    lines += ["", "## Feeds", "", "| Feed | State | Data from | Files read |", "| --- | --- | --- | --- |"]
    for feed in manifest["feeds"]:
        sources = "<br>".join(f"{_cell(f['url'])}, {f['size']} bytes, sha256 `{f['sha256']}`" for f in feed["files"]) or "none"
        state = "new" if feed["status"] == "new" else f"**old bundles kept:** {_cell(feed['message'])}" if feed["status"] == "kept" else f"**no data:** {_cell(feed['message'])}"
        lines.append(f"| {feed['label']}, {_cell(feed['feed'])} | {state} | {feed['feed_time'] or ''} | {sources} |")

    lines += ["", "## Rows per release", ""]
    lines += [
        "A row is one CVE in one package of one release. *Lowered*: the fixed version went down, or an affected package is now",
        "called not affected or undetermined. *Got a fix*: there was none before. *Reopened*: the fix was taken back, or a",
        "package that was called not affected no longer is. *Decided*: the feed had no answer before. A fix ends the findings of",
        "every host that has its version or a later one, so a wrong one hides a flaw as well as a removed row does.",
        "In the files about Windows, systems, programs and libraries a row is one CVE in one line. *Lowered* is there every",
        "change after which some version has no finding any more, and *raised* every other change.",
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

    lines += ["", "## Fixes in an older version", ""]
    lines += ["A new fix comes in a new build. These came in a version below one that already fixed something else in the package. That happens when a publisher finds out later that an old build had the fix.", ""]
    if not any(c.older_fix for c in changes):
        lines.append("None.")
    for change in changes:
        by_version: dict[tuple[str, str, str, str], list[str]] = defaultdict(list)
        for package, module, cve, version, highest in change.older_fix:
            by_version[(package, module, version, highest)].append(cve)
        for (package, module, version, highest), cves in sorted(by_version.items()):
            lines.append(f"- `{change.path}` {_package(package, module)}, fixed in {version}, had {highest}: " + ", ".join(f"CVE-{c}" for c in cves))
    lines += ["", "## Packages with their first fix", "", "There is no older fixed version to compare these with.", ""]
    if not any(c.first_fix for c in changes):
        lines.append("None.")
    for change in changes:
        for (package, module, version), count in sorted(change.first_fix.items()):
            lines.append(f"- `{change.path}` {_package(package, module)}: {count} CVEs fixed in {version}")

    lines += ["", "## Titles and severities", ""]
    lines.append(f"{titles.changed} CVEs have another title, severity, score or reference, and {len(titles.removed)} lost their entry. Every one that is less severe now:" if in_use else "First batch, nothing to compare with.")
    lines.append("")
    if in_use and not titles.faded:
        lines.append("None.")
    by_step2: dict[tuple[str, str], list[str]] = defaultdict(list)
    for cve, before, after in titles.faded:
        by_step2[(before, after)].append(cve)
    for (before, after), cves in sorted(by_step2.items()):
        lines.append(f"- was {_cell(before)}, now {_cell(after)}: " + ", ".join(f"CVE-{c}" for c in cves))
    lines += ["", "## Known exploited CVEs", ""]
    for what, cves in (("No longer in the catalogue", exploited.removed), ("No longer marked as used by ransomware", exploited.no_ransomware)):
        lines.append(f"- {what}: " + (", ".join(f"CVE-{c}" for c in cves) or "none"))

    lines += _kernel(entries, in_use, directory, previous)
    lines += _applies(entries, in_use, directory, previous)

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
