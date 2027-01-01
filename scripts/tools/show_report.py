"""Print a scan report in plain words.

    python3 -I show_report.py < report.json

Reads the JSON report that "provaset scan --format json" or "provaset run"
wrote and prints it for a person who does not know the format. It decides
nothing: every verdict is the scanner's. What the scanner could not find out
is printed as such and never as "fine".

Text in a report can come from a scanned machine. Everything printed goes
through clean(), so that it stays on one line and cannot control a terminal.
"""
from __future__ import annotations

import json
import sys
import textwrap

MAX_BYTES = 256 * 1024 * 1024
MAX_SHOWN = 50
WIDTH = 96

# The verdicts by what a person has to do, in the order of urgency. The names
# are those of docs/CONSOLE.md section 9.
GROUPS = [
    ("needs work", {"exposed": "Exposed", "potential": "Potential (banner only)"},
     "The scanner found the affected version, and nothing it saw stands in the way of the flaw. Potential means that only a web server's own version text says so."),
    ("not decided", {"affected_exposure_unknown": "Affected, exposure unknown", "version_unknown": "Version unknown"},
     "Something that decides it could not be read or is not covered. Treat these as open."),
    ("affected, not reachable now", {"affected_not_exposed": "Affected, not exposed"},
     "The affected version is installed, but a setting keeps the flaw out of reach. Update when you can."),
]
PRIORITIES = ["critical", "high", "medium", "low", "none"]


def clean(value: object, limit: int = 300) -> str:
    text = "".join(" " if c.isspace() else c if c.isprintable() else "?" for c in str(value))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def age(seconds: object) -> str:
    if not isinstance(seconds, int) or seconds < 0:
        return "of unknown age"
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {name}{'' if n == 1 else 's'} old"
    return "less than a minute old"


def paragraph(text: str, indent: str = "  ") -> str:
    return textwrap.fill(text, WIDTH, initial_indent=indent, subsequent_indent=indent, break_long_words=False, break_on_hyphens=False)


def rank(finding: dict) -> tuple:
    priority = finding.get("priority")
    order = PRIORITIES.index(priority) if priority in PRIORITIES else len(PRIORITIES)
    return (not finding.get("kev"), order, str(finding.get("id")))


def show_finding(out: list[str], finding: dict, name: str) -> None:
    head = f"  * {clean(finding.get('id'), 64)}  {name}, priority {clean(finding.get('priority') or 'unknown', 32)}"
    if finding.get("kev"):
        head += ", known to be exploited"
    out.append(head)
    out.append(paragraph(clean(finding.get("title") or "no title"), "      "))
    if finding.get("package"):
        line = f"{clean(finding['package'], 64)}: installed {clean(finding.get('installed_version') or 'version not known', 80)}"
        line += f", fixed in {clean(finding['fixed_version'], 80)}" if finding.get("fixed_version") else ", no fixed version is known to the scanner"
        out.append(paragraph(line, "      "))
    missing = finding.get("missing_facts") or []
    if missing:
        out.append(paragraph("could not be read: " + clean(", ".join(map(str, missing))), "      "))
    for item in (finding.get("notes") or [])[:3]:
        out.append(paragraph("note: " + clean(item), "      "))


def by_update(findings: list[dict]) -> list[tuple[str, str, str, list[dict]]]:
    """Findings from version data by the update that ends them: (source package, installed version, kind of fix, findings).

    People install updates and not CVEs. A machine that misses a few months of
    them has thousands of such findings and some fifty updates.
    """
    groups: dict[tuple[str, str, str], list[dict]] = {}
    for finding in findings:
        for package in finding.get("affected") or [{}]:
            fix = "none" if not package.get("fixed_version") else "subscription" if package.get("subscription") else "update"
            key = (str(package.get("source") or finding.get("package") or "unknown"), str(package.get("installed_version") or ""), fix)
            groups.setdefault(key, []).append(finding)
    order = ["update", "subscription", "none"]
    return sorted(((*key, members) for key, members in groups.items()), key=lambda g: (order.index(g[2]), min(rank(f)[:2] for f in g[3]), -len(g[3]), g[0]))


def show_version_data(out: list[str], findings: list[dict], windows: bool = False) -> None:
    listed = [f for f in findings if f.get("verdict") != "version_unknown"]
    groups = by_update(listed)
    updates = [g for g in groups if g[2] == "update"]
    out.append("")
    things = len({g[0] for g in groups})
    out.append(f"  {len(listed)} from version data, in {things} {'program' if windows else 'package'}{'' if things == 1 else 's'}")
    out.append(paragraph("The installed version is on a list of versions with a flaw. Nobody looked at settings, and no person has reviewed "
                         "these lists. " + ("Updates of Windows and of each program" if windows else "The updates of your system") + " end those that have a fix."))
    texts = {"update": "update", "subscription": "a fix for subscribers only", "none": "no fix yet"}
    for source, installed, fix, members in groups[:MAX_SHOWN]:
        worst = min(members, key=rank)
        line = f"{clean(source, 64)} {clean(installed, 80)}: {len(members)} known flaw{'' if len(members) == 1 else 's'}, highest priority {clean(worst.get('priority') or 'unknown', 32)}, {texts[fix]}"
        if exploited := sorted(str(f.get("id")) for f in members if f.get("kev")):
            line += f", KNOWN TO BE EXPLOITED: {clean(', '.join(exploited), 200)}"
        out.append(textwrap.fill(line, WIDTH, initial_indent="  * ", subsequent_indent="      ", break_long_words=False, break_on_hyphens=False))
    if len(groups) > MAX_SHOWN:
        out.append(f"  ... and {len(groups) - MAX_SHOWN} more lines like these in the full report")
    if updates:
        out.append(paragraph(f"Installing the updates{'' if windows else ' of the system'} would end the {len({id(f) for g in updates for f in g[3]})} flaws in the lines with 'update'."))
    if undecided := len(findings) - len(listed):
        out.append(paragraph(f"Not decided by the lists yet, for packages that are installed: {undecided}. Treat them as open."))


def show_target(out: list[str], target: dict) -> None:
    out.append("")
    out.append(f"Result for {clean(target.get('target'))}")
    if target.get("error"):
        out.append(paragraph("NOT SCANNED: " + clean(target["error"], 1000)))
        out.append(paragraph("Nothing is known about this machine from this scan. That is not a good result."))
        return
    facts = target.get("facts_summary") or {}
    system = facts.get("os") or {}
    if system:
        name = system.get("pretty_name") or f"{system.get('id', '')} {system.get('version_id', '')}"
        windows = str(system.get("id") or "").startswith("windows")
        inside = [] if windows else [f"{clean(facts.get('packages', 0))} packages"]
        if facts.get("parts"):
            inside.append(f"{clean(facts['parts'])} programs and libraries outside of packages")
        out.append(paragraph(f"System: {clean(name)}" + "".join(f", {text}" for text in inside)))
    if target.get("transport") == "rootfs":
        out.append(paragraph("Files only: running programs, open ports and active services were not looked at."))

    everything = target.get("findings") or []
    from_lists = [f for f in everything if f.get("kind") == "rows"]
    findings = [f for f in everything if f.get("kind") != "rows"]
    known = {verdict for _, names, _ in GROUPS for verdict in names}
    groups = [(title, names, text, [f for f in findings if f.get("verdict") in names]) for title, names, text in GROUPS]
    other = [f for f in findings if f.get("verdict") not in known]
    if other:
        groups.append(("other", {}, "This program does not know these verdicts. See the full report.", other))
    for title, names, text, members in groups:
        if not members:
            continue
        out.append("")
        out.append(f"  {len(members)} {title}")
        out.append(paragraph(text))
        for finding in sorted(members, key=rank)[:MAX_SHOWN]:
            show_finding(out, finding, names.get(finding.get("verdict"), clean(finding.get("verdict"), 32)))
        if len(members) > MAX_SHOWN:
            out.append(f"  ... and {len(members) - MAX_SHOWN} more in the full report")

    if from_lists:
        show_version_data(out, from_lists, str(system.get("id") or "").startswith("windows"))

    counts = target.get("counts") or {}
    failed = target.get("detections_failed") or []
    no_probe = target.get("detections_without_probe") or 0
    out.append("")
    if not everything:
        out.append("  No finding.")
    checked = f"Detections checked: {target.get('detections_evaluated', 0)}."
    if target.get("transport") != "http":
        checked += f" Fixed version installed: {counts.get('not_affected', 0)}. Software not installed: {counts.get('not_applicable', 0)}."
    if rows := target.get("row_data"):
        checked += f" Version data: {rows.get('packages', 0)} packages compared." if rows.get("files") else " Version data: none for this system."
    if no_probe:
        checked += f" Not possible from outside, so this scan says nothing about them: {no_probe}."
    out.append(paragraph(clean(checked)))
    if failed:
        out.append(paragraph(clean(f"Detections that could not be evaluated: {len(failed)} (" + ", ".join(str(f.get("id")) for f in failed[:10]) + ")")))
    for text in (target.get("incomplete") or [])[:10]:
        out.append(paragraph("Not covered: " + clean(text)))
    out.append(paragraph("Nothing else was checked. No finding does not mean that a machine is safe."))


def render(report: dict) -> str:
    out: list[str] = []
    content = report.get("content") or {}
    if not content.get("verified"):
        out.append("WARNING: the detection content was not signed.")
    if content.get("stale"):
        out.append("WARNING: the detection content is past its end date. Run scripts/update-content.sh.")
    skipped = content.get("detections_skipped") or []
    if skipped:
        out.append(paragraph(f"WARNING: detections that were damaged or not usable and were left out: {len(skipped)} ("
                             + clean(", ".join(str(s.get("id")) for s in skipped[:10])) + ")", ""))
    targets = report.get("targets") or []
    for target in targets:
        show_target(out, target)
    if not targets:
        out.append("The report has no machine in it.")
    unreviewed = {f.get("id") for t in targets for f in t.get("findings") or [] if not f.get("reviewed") and f.get("kind") != "rows"}
    out.append("")
    if unreviewed:
        out.append(paragraph(f"No person has reviewed the detections behind these findings yet (number of detections: {len(unreviewed)}). Check a finding before you act on it.", ""))
    signed = f"signature checked, key {clean(content.get('key_id') or 'unknown', 64)}" if content.get("verified") else "NOT SIGNED"
    out.append(clean(f"Content version {content.get('content_version', 0)}, {age(content.get('age_seconds'))}, {signed}. Scan of {report.get('generated_at', 'unknown time')}."))
    return "\n".join(out) + "\n"


def main() -> int:
    data = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        print("This report is too large to show.", file=sys.stderr)
        return 1
    try:
        report = json.loads(data)
        if not isinstance(report, dict) or not isinstance(report.get("targets"), list):
            raise ValueError("no list of targets")
        text = render(report)
    except (ValueError, TypeError, AttributeError, RecursionError) as err:
        print(f"This is not a report of the scanner: {clean(err)}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
