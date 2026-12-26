"""Print in plain words what is new in version data.

    python3 -I show_batch.py report.md < summary.json

summary.json is what "provaforge bundle" prints, and report.md the change report
that it writes. The numbers for each system are read from the table in the
report. Exit code 3 means that the gate of the report is closed: too much
changed at once. One line "HELD-BACK <group>" for each reason then says what a
person has to accept. A line "NOT-READ" says that a list could not be read. Both
are for the script that calls this.

Text in both files can come from a feed. Everything printed goes through
clean(), so that it stays on one line and cannot control a terminal.
"""
from __future__ import annotations

import json
import re
import sys
import textwrap

WIDTH = 96
NAMES = {
    "debian": "Debian", "ubuntu": "Ubuntu", "rhel": "Red Hat Enterprise Linux", "alpine": "Alpine Linux", "almalinux": "AlmaLinux", "rocky": "Rocky Linux",
    "azurelinux": "Azure Linux", "mariner": "Azure Linux", "sles": "SUSE Linux Enterprise Server", "sles_sap": "SUSE Linux Enterprise Server for SAP",
    "sled": "SUSE Linux Enterprise Desktop", "sl-micro": "SUSE Linux Micro", "sle-micro": "SUSE Linux Enterprise Micro", "opensuse-leap": "openSUSE Leap",
    "opensuse-tumbleweed": "openSUSE Tumbleweed", "amzn": "Amazon Linux",
}
FEEDS = {
    "debian": "Debian", "ubuntu": "Ubuntu", "redhat": "Red Hat", "alpine": "Alpine", "almalinux": "AlmaLinux", "rocky": "Rocky Linux", "azurelinux": "Azure Linux",
    "suse": "SUSE", "amazon": "Amazon Linux", "elts": "Debian after its end of support", "kev": "CISA, flaws that are known to be exploited", "titles": "titles of the flaws",
}
COLUMNS = ("before", "now", "added", "removed", "lowered", "raised", "got_fix", "reopened", "decided")
# The release is what stands behind the last hyphen: opensuse-leap-16.0, opensuse-tumbleweed-all, debian-sid.
ROW = re.compile(r"^\| `rows/([a-z][a-z0-9_-]*)-([a-z0-9.]+)\.jsonl\.gz` \| " + r" \| ".join([r"([0-9]+)"] * len(COLUMNS)) + r" \|$")


def clean(value: object, limit: int = 400) -> str:
    text = "".join(" " if c.isspace() else c if c.isprintable() else "?" for c in str(value))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def paragraph(text: str, indent: str = "  ") -> str:
    return textwrap.fill(text, WIDTH, initial_indent=indent, subsequent_indent=indent + "  ", break_long_words=False, break_on_hyphens=False)


def table(report: str) -> dict[str, dict[str, int]]:
    """The numbers by system. A minor release counts with its major release."""
    out: dict[str, dict[str, int]] = {}
    for line in report.splitlines():
        if found := ROW.match(line):
            distro, release, *numbers = found.groups()
            if distro == "rhel":
                release = release.split(".")[0]
            name = f"{NAMES.get(distro, distro)} {release}".removesuffix(" all")
            total = out.setdefault(name, dict.fromkeys(COLUMNS, 0))
            for column, number in zip(COLUMNS, numbers):
                total[column] += int(number)
    return out


def render(summary: dict, report: str) -> str:
    out: list[str] = []
    systems = table(report)
    if not systems:
        raise ValueError("the report has no table of rows")
    first = all(numbers["before"] == 0 for numbers in systems.values())
    if first:
        out.append(paragraph("This is the first version data on this machine, so there is nothing to compare it with."))
    out.append("")
    for name, n in systems.items():
        line = f"{name}: {n['now']:,} statements about a flaw in a package"
        if not first and n["before"] == 0:
            line += ", all new"
        elif not first:
            changes = [f"{n['added']:,} new" if n["added"] else "", f"{n['got_fix']:,} got a fix" if n["got_fix"] else "",
                       f"{n['reopened'] + n['raised']:,} are worse than before" if n["reopened"] + n["raised"] else "",
                       f"{n['removed'] + n['lowered']:,} were taken back or are milder" if n["removed"] + n["lowered"] else "",
                       f"{n['decided']:,} were open and are decided" if n["decided"] else ""]
            line += ": " + (", ".join(c for c in changes if c) or "nothing changed")
        out.append(paragraph(clean(line)))
    old = [(label, state) for label, state in (summary.get("feeds") or {}).items() if state != "new" and not str(state).endswith("not asked for in this run")]
    if old:
        out.append("")
        out.append("  NOT READ THIS TIME:")
        for label, state in old:
            kind, _, reason = str(state).partition(": ")
            name = FEEDS.get(str(label).split()[0], str(label)) + ("" if " " not in str(label) else " " + str(label).split()[1])
            what = "the older data stays in use" if kind == "kept" else "there is no older data, so nothing is known here"
            out.append(paragraph(clean(f"{name}: {what}. Reason: {reason or 'unknown'}"), "  - "))
        out.append("NOT-READ")
    if stops := summary.get("stops") or []:
        out.append("")
        out.append("  TOO MUCH CHANGED AT ONCE:")
        for stop in stops:
            out.append(paragraph(clean(stop), "  - "))
        # The groups that --accept-move takes. Only names of files get through.
        for stop in stops:
            group = str(stop).split(":", 1)[0]
            if re.fullmatch(r"[a-z0-9._/-]{1,80}", group):
                out.append(f"HELD-BACK {group}")
    return "\n".join(out) + "\n"


def main() -> int:
    try:
        summary = json.loads(sys.stdin.buffer.read(16 * 1024 * 1024))
        with open(sys.argv[1], encoding="utf-8") as handle:
            text = render(summary, handle.read(256 * 1024 * 1024))
    except (OSError, IndexError, ValueError, TypeError, AttributeError) as err:
        print(f"This is not a change report: {clean(err)}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    return 3 if summary.get("stops") else 0


if __name__ == "__main__":
    sys.exit(main())
