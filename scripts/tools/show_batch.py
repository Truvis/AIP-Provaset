"""Print in plain words what is new in version data.

    python3 -I show_batch.py report.md < summary.json

summary.json is what "provaforge bundle" prints, and report.md the change report
that it writes. The numbers for each system are read from the table in the
report. One line "HELD-BACK <group>" for each list that changed too much at once
says what a person has to accept. A line "NOT-READ" says that a list could not
be read. Both are for the script that calls this. Exit code 3 means that the
gate of the report is closed as a whole.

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
    "cve-list": "the CVE List", "msrc-cvrf": "Microsoft",
}
KINDS = {
    "linux": "Packages of Linux distributions", "programs": "Programs and libraries that no distribution packages", "windows": "Windows and the products of Microsoft",
    "network": "Network devices and virtualisation",
}
COLUMNS = ("before", "now", "added", "removed", "lowered", "raised", "got_fix", "reopened", "decided")
# The release is what stands behind the last hyphen: opensuse-leap-16.0, opensuse-tumbleweed-all, debian-sid.
ROW = re.compile(r"^\| `(rows/([a-z][a-z0-9._-]*)-([a-zA-Z0-9.]+)\.jsonl\.gz)` \| " + r" \| ".join([r"([0-9]+)"] * len(COLUMNS)) + r" \|$")


# One line of the first page for each new build of a kernel: what became of the answers to "Does it apply here?".
KERNEL = re.compile(r"^- (?:\*\*)?(The kernel of [A-Za-z0-9 .]{1,60}, [0-9][^*|]{1,200}?)\.?(?:\*\*)?$")


def clean(value: object, limit: int = 400) -> str:
    text = "".join(" " if c.isspace() else c if c.isprintable() else "?" for c in str(value))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def paragraph(text: str, indent: str = "  ") -> str:
    return textwrap.fill(text, WIDTH, initial_indent=indent, subsequent_indent=" " * (len(indent) if "-" in indent else len(indent) + 2), break_long_words=False, break_on_hyphens=False)


def table(report: str, kinds: dict[str, str]) -> dict[str, dict[str, int]]:
    """The numbers by system. A minor release counts with its major release, and the files of a kind other than Linux
    count together: there are a hundred of them."""
    out: dict[str, dict[str, int]] = {}
    for line in report.splitlines():
        if found := ROW.match(line):
            path, distro, release, *numbers = found.groups()
            if distro == "rhel":
                release = release.split(".")[0]
            kind = kinds.get(path, "linux")
            name = f"{NAMES.get(distro, distro)} {release}".removesuffix(" all") if kind == "linux" else KINDS.get(kind, kind)
            total = out.setdefault(name, dict.fromkeys(COLUMNS, 0))
            for column, number in zip(COLUMNS, numbers):
                total[column] += int(number)
    return out


def held_groups(stops: list) -> list[str]:
    """The groups that --accept-move takes. Only names of files get through."""
    groups = dict.fromkeys(str(stop).split(":", 1)[0] for stop in stops)
    return [group for group in groups if re.fullmatch(r"[a-zA-Z0-9._/-]{1,80}", group)]


def holds(kinds: dict) -> list[str]:
    """What the data holds now, kind by kind. A kind without a file is the most important line."""
    out = ["", "  WHAT IS IN THE DATA NOW:"]
    for kind, name in KINDS.items():
        one = kinds.get(kind) or {}
        files = one.get("files") or []
        if files:
            days = sorted({str(one.get("oldest"))[:10], str(one.get("newest"))[:10]})
            out.append(paragraph(clean(f"{name}: {len(files)} {"file" if len(files) == 1 else "files"}, from {' to '.join(days)}"), "  - "))
        else:
            out.append(paragraph(clean(f"{name}: NOTHING. Such flaws are not looked for, and every report says so"), "  - "))
    return out


def render(summary: dict, report: str) -> str:
    out: list[str] = []
    kinds = summary.get("kinds") or {}
    systems = table(report, {path: kind for kind, one in kinds.items() for path in one.get("files") or []})
    if not systems:
        raise ValueError("the report has no table of rows")
    first = all(numbers["before"] == 0 for numbers in systems.values())
    if first:
        out.append(paragraph("This is the first version data on this machine, so there is nothing to compare it with."))
    out.append("")
    for name, n in systems.items():
        line = f"{name}: {n['now']:,} statements about a flaw" + ("" if name in KINDS.values() else " in a package")
        if not first and n["before"] == 0:
            line += ", all new"
        elif not first:
            changes = [f"{n['added']:,} new" if n["added"] else "", f"{n['got_fix']:,} got a fix" if n["got_fix"] else "",
                       f"{n['reopened'] + n['raised']:,} are worse than before" if n["reopened"] + n["raised"] else "",
                       f"{n['removed'] + n['lowered']:,} were taken back or are milder" if n["removed"] + n["lowered"] else "",
                       f"{n['decided']:,} were open and are decided" if n["decided"] else ""]
            line += ": " + (", ".join(c for c in changes if c) or "nothing changed")
        out.append(paragraph(clean(line)))
    out += [paragraph(clean(found[1])) for line in report.partition("\n---\n")[0].splitlines() if (found := KERNEL.match(line))]
    if kinds:
        out += holds(kinds)
    accept: list[str] = []
    old = [(label, state) for label, state in (summary.get("feeds") or {}).items() if state != "new" and not str(state).endswith("not asked for in this run")]
    if old:
        out.append("")
        out.append("  NOT READ THIS TIME:")
        for label, state in old:
            kind, _, reason = str(state).partition(": ")
            known = str(label).split()[0]
            name = FEEDS.get(known)
            if name is None and ": " in reason:  # a maker that "provaforge gather" asked. Its name stands in front of the reason
                name, _, reason = reason.partition(": ")
            name = (name or str(label)) + ("" if " " not in str(label) else " " + str(label).split()[1])
            # "When that is right, name it with --accept-move rows/x": for a person who works with the tool itself.
            accept += re.findall(r"--accept-move ([a-zA-Z0-9._/-]{1,80})", reason)
            reason = re.sub(r"\s*When that is right, name it with --accept-move [a-zA-Z0-9._/-]{1,80}", " That can be right", reason)
            what = "the older data stays in use" if kind == "kept" else "there is no older data, so nothing is known here"
            out.append(paragraph(clean(f"{name}: {what}. Reason: {reason or 'unknown'}"), "  - "))
        out.append("NOT-READ")
    if held := summary.get("held_back") or []:
        out.append("")
        out.append("  HELD BACK, BECAUSE TOO MUCH CHANGED AT ONCE. The older data of these lists stays in use:")
        for one in held:
            out.append(paragraph(clean(one), "  - "))
        accept += held_groups(held)
    if stops := summary.get("stops") or []:
        out.append("")
        out.append("  TOO MUCH CHANGED AT ONCE:")
        for stop in stops:
            out.append(paragraph(clean(stop), "  - "))
        accept += held_groups(stops)
    out += [f"HELD-BACK {group}" for group in dict.fromkeys(accept)]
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
