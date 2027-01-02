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
from .model import FIXED, NOT_AFFECTED, RANGE, SUBSCRIPTION, UNDETERMINED, UNFIXED, FeedError, Statement

DETAILS = "# All details"
OPEN_AT_MOST = 10  # rows to open by hand
OPEN_BY_LOT = 3  # of these at least, drawn by lot
NAMED_AT_MOST = 12  # CVE numbers in one line
SYSTEMS_AT_MOST = 6  # lines of the table that says where

SYSTEMS = {
    "debian": "Debian", "ubuntu": "Ubuntu", "rhel": "Red Hat Enterprise Linux", "alpine": "Alpine Linux", "almalinux": "AlmaLinux", "rocky": "Rocky Linux", "azurelinux": "Azure Linux",
    "mariner": "Azure Linux", "amzn": "Amazon Linux", "sles": "SUSE Linux Enterprise Server", "sles_sap": "SUSE Linux Enterprise Server for SAP", "sled": "SUSE Linux Enterprise Desktop",
    "sl-micro": "SUSE Linux Micro", "sle-micro": "SUSE Linux Enterprise Micro", "opensuse-leap": "openSUSE Leap", "opensuse-tumbleweed": "openSUSE Tumbleweed",
}  # fmt: skip
# What a file is about that is no distribution. A test holds this against the files that are made.
OTHERS = {
    "asa": "Cisco ASA", "bigip": "F5 BIG-IP", "cisco-secure-email": "Cisco Secure Email", "cisco-ucm": "Cisco Unified Communications Manager", "dsm": "Synology DSM", "eos": "Arista EOS",
    "esxi": "VMware ESXi", "fmc": "Cisco Firewall Management Center", "fortiadc": "FortiADC", "fortianalyzer": "FortiAnalyzer", "fortiauthenticator": "FortiAuthenticator", "fortimail": "FortiMail",
    "fortimanager": "FortiManager", "fortios": "FortiOS", "fortipam": "FortiPAM", "fortiproxy": "FortiProxy", "fortirecorder": "FortiRecorder", "fortisandbox": "FortiSandbox",
    "fortiswitchmanager": "FortiSwitchManager", "fortivoice": "FortiVoice", "fortiweb": "FortiWeb", "ftd": "Cisco Firewall Threat Defense", "gaia": "Check Point Gaia", "ios": "Cisco IOS",
    "iosxe": "Cisco IOS XE", "iosxr": "Cisco IOS XR", "ise": "Cisco ISE", "ivanti-connect-secure": "Ivanti Connect Secure", "ivanti-epmm": "Ivanti EPMM", "ivanti-policy-secure": "Ivanti Policy Secure",
    "junos": "Junos", "junos-evo": "Junos Evolved", "netscaler": "NetScaler", "nxos": "Cisco NX-OS", "panos": "PAN-OS", "qts": "QNAP QTS", "quts-hero": "QNAP QuTS hero", "routeros": "MikroTik RouterOS",
    "sdwan-controller": "Cisco SD-WAN Controller", "sdwan-manager": "Cisco SD-WAN Manager", "sfos": "Sophos Firewall", "sma100": "SonicWall SMA 100", "sma1000": "SonicWall SMA 1000", "sonicos": "SonicOS",
    "vcenter": "VMware vCenter", "macos": "macOS",
    "programs": "Programs on Linux, from the CVE List", "windows-programs": "Programs on Windows, from the CVE List", "maven": "Java libraries", "npm": "JavaScript libraries",
    "pypi": "Python libraries", "composer": "PHP libraries",
    "maker-atlassian": "Atlassian's products", "maker-curl": "curl", "maker-httpd": "Apache HTTP Server", "maker-mozilla": "Mozilla's products", "maker-postgresql": "PostgreSQL",
    "maker-tomcat": "Apache Tomcat", "maker-zimbra": "Zimbra",
    "defender-engine": "Microsoft Defender, its engine", "defender-platform": "Microsoft Defender, its platform", "dotnet-framework": ".NET Framework", "dotnet-runtime": ".NET",
    "microsoft-365-apps": "Microsoft 365 Apps", "visual-studio": "Visual Studio",
}  # fmt: skip
LISTS = {
    "debian": "Debian", "ubuntu": "Ubuntu", "redhat": "Red Hat", "alpine": "Alpine Linux", "almalinux": "AlmaLinux", "rocky": "Rocky Linux", "azurelinux": "Azure Linux", "suse": "SUSE",
    "amazon": "Amazon Linux", "elts": "Debian after its end of support, by Freexian", "kev": "CISA, flaws that are known to be exploited", "attack": "MITRE, techniques of attackers",
    "ctid": "MITRE, techniques for exploited flaws", "vulnrichment": "CISA, what is known about attacks on each flaw", "cve-list": "The CVE List", "msrc-cvrf": "Microsoft", "meta": "Titles and severities",
}  # fmt: skip
# After how many days a list is older than it usually is. Red Hat makes its big
# file about once a week. Alpine changes the list of an old release only with a
# fix, and the two lists of MITRE come out twice a year or less. A judgement from what was seen in December 2026, no
# measurement.
USUAL_AGE = {"debian": 3, "ubuntu": 3, "redhat": 10, "alpine": 45, "amazon": 30, "almalinux": 30, "rocky": 30, "kev": 14, "attack": 220, "ctid": 400, "msrc-cvrf": 40, "meta": 10}
# The list of one maker changes with his next release.
USUAL_AGE_OF_MAKER = 60


@dataclass(frozen=True)
class Kind:
    """A kind of change after which a finding can end or get weaker."""

    what: str  # in the table
    means: str
    one: str  # one of them, behind "20 times: "
    reason: str  # what to think when there are too many
    # What is usual: the most rows on all days that were counted but one, all systems together, without the kernel.
    day: int = 0
    week: int = 0  # the same for weeks, and never less than for days
    kernel_day: int = 0  # the same in packages of the kernel
    kernel_week: int = 0
    rows: bool = True  # counted in rows with a flaw
    other: str = ""  # "one" in the words of a file about Windows, a device or a program
    other_week: int = 0  # there: the most rows in any of five weeks, all files together


# In the order in which a person should worry. The numbers come from the lists of Debian and Ubuntu, seven days and four
# weeks up to 26 December 2026, and for everything that is no package from five weeks of the CVE List and one of all makers.
# docs/research/version_data_changes.md has all of them and says how they were counted.
GONE, SAYS_CLEAN, WAS_OPEN, LOWER, WEAKER, KNOWN_FIX, FIRST_FIX, NO_ANSWER, LIMITED, LOST_LIST, OLDER_LISTED = (
    "gone", "clean", "was open", "lower", "weaker", "known fix", "first fix", "no answer", "limited", "lost list", "older listed",
)
KINDS = {
    GONE: Kind("Rows that are gone", "The finding ends. Right when the publisher took the flaw back, wrong when the list is damaged",
               "a row is gone", "A list that was cut off or damaged looks like this", 22, 706, 3392, 3392, other="the row is gone", other_week=6),
    SAYS_CLEAN: Kind('Rows that now say "not affected"', "The finding ends. Right when the publisher looked again",
                     'a row says "not affected" and said "affected" before', "A publisher looks again at some flaws every day. Many at once are more likely a mistake in the list or in its reader", 30, 98, 0, 2),
    WAS_OPEN: Kind('Rows that said "nobody knows" and now say "not affected"', "The finding ends. Right when the publisher has decided",
                   'a row says "not affected" and said "nobody knows" before', "A reader that takes a missing answer for a good one looks like this",
                   other="a version about which nobody knew is not affected now", other_week=6),
    LOWER: Kind("Rows with a lower fixed version", "Machines with a version between the two lose the finding",
                "a fixed version is lower than before", "A publisher hardly ever lowers one"),
    WEAKER: Kind("Rows that name fewer versions", "Machines with a version that was affected before lose the finding",
                 "a version that was affected before is not affected now", "A maker corrects a notice now and then. Many at once are more likely a mistake in the list or in its reader", other_week=2),
    KNOWN_FIX: Kind("New fixes in a version that the package already had", "The finding ends on every machine that is up to date. Right when the publisher finds out late that an old version has the fix",
                    "a flaw is called fixed in a version that the package already had", "A new fix comes in a new version. A reader that takes the version in the archive for the fixed one looks like this", 4, 156, 8886, 8886,
                    other="called repaired in a version that was known before, and the list named no repair until now", other_week=1),
    FIRST_FIX: Kind("First fixes of a package, with nothing to compare", "The finding ends. Whether the version is a new one cannot be seen here",
                    "a package got its first fix, and none of its versions was known", "The lists of Red Hat do not say which versions were published, so this happens there. A new minor release brings many at once",
                    other="the first repair in a branch of which no version was known"),
    NO_ANSWER: Kind('Rows that say "nobody knows" and said "affected" before', "The finding stays and says less",
                    'a row says "nobody knows" and said "affected" before', "A list with another form can look like this", 6, 16,
                    other="a version that was called affected is unknown now", other_week=2),
    LIMITED: Kind("Rows that are now about some versions only", "Machines with another version lose the finding",
                  "a row is about some versions only, and was about all before", "A publisher seldom does this"),
    LOST_LIST: Kind("Packages without their list of published versions", 'The scanner now believes "not affected" for a build of the package from anywhere',
                    "a package has lost its list of published versions", 'The scanner then believes "not affected" for a build from anywhere', rows=False),
    OLDER_LISTED: Kind("Older versions that a system is now said to have published", 'The scanner can now believe "not affected" for a machine with such a version',
                       "a version below the newest known one is newly listed as published", "A point release of a system does this, and a new table of versions in this program", rows=False),
}
NEW_FIXES = Kind("", "", "", "", 115, 7096)  # rows with an ordinary fix, kernels included
LONG = 2  # days between two batches, after which the numbers of a week are the ones to compare with
LEVELS = {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1}


def cell(text: object) -> str:
    """Text from a feed inside a table or a list: nothing in it is markup."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text)).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("<", "&lt;").replace("[", "\\[").replace("]", "\\]")


def says(statement: Statement | str) -> str:
    """A statement in words. One about something else than a package is in words already (makers.py)."""
    if isinstance(statement, str):
        return statement
    status, version = statement
    if status == RANGE:
        introduced, _, fixed = version.partition(" ")
        return f"affected from {introduced}" + (f", fixed in {fixed}" if fixed else ", no fix")
    return {FIXED: f"fixed in {version}", SUBSCRIPTION: f"fixed in {version} for subscribers", UNFIXED: "no fix", NOT_AFFECTED: "not affected", UNDETERMINED: "undetermined"}[status]


# "linux-pam" and these others are programs with the word in their name.
_NO_KERNEL = frozenset({"linux-pam", "linux-firmware", "linux-atm", "linux-base", "linux-user-chroot"})


def is_kernel(package: str) -> bool:
    """Ubuntu has a hundred kernel packages, and a flaw of the kernel stands in most of them. They are one thing to look at."""
    name = split_kind(package)[0]
    return name not in _NO_KERNEL and re.fullmatch(r"(?:linux|kernel)(?:-.+)?", name) is not None


# What a change is about. What is usual is another number for each of them.
KERNEL, OTHER = "kernel", "other"
_PARTS = {"": "", KERNEL: ", in packages of the kernel", OTHER: ", about Windows, devices and programs"}


def part_of(suspect: Suspect) -> str:
    """"" for a package of a distribution, KERNEL for one of its kernel, OTHER for Windows, a device, a program or a library."""
    return OTHER if suspect.other else KERNEL if is_kernel(suspect.package) else ""


def package_name(package: str, module: str) -> str:
    name, is_binary = split_kind(package)
    return ("binary package " if is_binary else "") + name + (f" ({module})" if module else "")


def system(path: str) -> str:
    """"Debian 12" for rows/debian-12.jsonl.gz."""
    found = re.fullmatch(r"rows/([a-z0-9._-]+)-([A-Za-z0-9.]+)\.jsonl\.gz", path)
    if not found:
        return {"meta": "Titles and severities", "signals.json.gz": "The list of exploited flaws"}.get(path, path)
    name, release = found.groups()
    if windows := re.fullmatch(r"windows-(server|client)-?(.*)", name):  # windows-server-2022, windows-client-11-24h2
        return " ".join(["Windows", *(["Server"] if windows.group(1) == "server" else []), *filter(None, (windows.group(2), release.upper()))])
    if release != "all":  # a file about a device, a program or a library has no release
        return f"{SYSTEMS.get(name, name)} {release}"
    words = {"exchange": "Exchange", "mssql": "SQL Server", "office": "Office", "sharepoint": "SharePoint", "ltsc": "LTSC", "se": "Subscription Edition", "onenote": "OneNote", "powerpoint": "PowerPoint"}
    return OTHERS.get(name) or SYSTEMS.get(name) or " ".join(words.get(word, word.capitalize()) for word in name.split("-"))


@dataclass
class Suspect:
    """A change after which a finding ends or gets weaker, without an ordinary new fix."""

    kind: str  # of KINDS
    path: str
    url: str  # the source page, "" for a change that is not about one flaw
    package: str
    module: str
    cve: str
    before: str
    now: str
    other: bool = False  # not about a package of a distribution
    example: str = ""  # there: a version that is told less


@dataclass
class Move:
    """Something that is over a limit."""

    group: str
    what: str
    why: str
    accepted: bool  # by --accept-move, when the batch was made
    kind: tuple[str, str] = ("", "")  # of KINDS, and what it is about (part_of)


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
    new_fixes: int = 0  # rows that got a fix in a version above everything that the package had
    days: int = 0  # between the newest data in use and this batch
    # Of lists with nothing to compare them with: name, rows, packages, rows that are expected.
    sizes: list[tuple[str, int, int | None, int | None]] = field(default_factory=list)
    absent: list[str] = field(default_factory=list)  # of a first batch: files that it does not have and that were there when the sizes were counted
    faded: int = 0
    lost_titles: int = 0
    not_exploited: list[str] = field(default_factory=list)
    no_ransomware: list[str] = field(default_factory=list)
    less_about_attacks: int = 0  # lines of the lists about attacks that say less than before
    # Flaws that a proven condition can call Protected or Not in use now, in another way than before, and the conditions behind them.
    calmer: int = 0
    calming: list[str] = field(default_factory=list)
    builds: list[tuple[str, str, bool]] = field(default_factory=list)  # of the kernel: (system, what became of the answers, whether none was carried yet)
    held_back: list[tuple[str, str]] = field(default_factory=list)  # (group, why) of what keeps its older files, because too much moved
    moves: list[Move] = field(default_factory=list)
    drawn: list[tuple[str, str, str, str, str, str]] = field(default_factory=list)  # path, url, package, module, cve, what the row says
    exploited: set[str] = field(default_factory=set)
    severity: dict[str, str] = field(default_factory=dict)


def _most(counted: Counted, kind: Kind, part: str = "") -> int:
    """The most rows of a kind that were seen between two batches as far apart as these."""
    if counted.days > LONG:
        return {"": kind.week, KERNEL: kind.kernel_week, OTHER: kind.other_week}[part]
    return {"": kind.day, KERNEL: kind.kernel_day, OTHER: kind.other_week}[part]  # days were counted for the packages only


def _usual(most: int) -> str:
    return f"up to {most:,}" if most else "none"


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


def _lists(counted: Counted) -> tuple[list[str], list[str], int, int]:
    """(table lines, what is unusual about the lists, how many could not be read, how many were read and not taken)."""
    lines, unusual, failed, refused = [], [], 0, 0
    together: dict[str, list[dict[str, Any]]] = {}
    for feed in counted.feeds:
        together.setdefault(feed["name"], []).append(feed)
    for name, states in together.items():
        label = label_of(name)
        read = [s for s in states if s["status"] == "new"]
        ages = sorted(a for s in read if (a := _age(counted.made_on, s["feed_time"])) is not None)
        if read:
            which = label + ("" if len(states) == 1 else " " + ", ".join(s["label"].partition(" ")[2] for s in read))
            days = "not known" if not ages else _days(ages[-1]) if ages[0] == ages[-1] else f"{max(ages[0], 0)} to {_many(ages[-1], 'day', 'days')}"
            lines.append(f"| {which} | {days} | yes |")
            most = USUAL_AGE.get(name, USUAL_AGE_OF_MAKER if name.startswith("maker-") else 14)
            # Of a list in parts the old one is named: the file of a release without support hides none of the others.
            old = [s["label"].partition(" ")[2] for s in read if (a := _age(counted.made_on, s["feed_time"])) is not None and a > most]
            if old:
                which = label + (f" {', '.join(old)}" if len(states) > 1 else "")
                unusual.append(f"**The list of {which} is {_many(ages[-1], 'day', 'days')} old.** It is usually newer than {most} days. Flaws that became known since then are missing.")
        for state in states:
            if state["status"] == "new":
                continue
            which = label + (" " + state["label"].partition(" ")[2] if " " in state["label"] else "")
            age = _age(counted.made_on, state["feed_time"])
            reason = state["message"].partition(": ")[2] or state["message"]
            if state["message"].endswith("not asked for in this run"):
                lines.append(f"| {which} | {_days(age) if age is not None else 'no data'} | not asked for. The older data stays |")
                continue
            stays = "The older data stays in use" if state["status"] == "kept" else "There is no older data"
            if name == "meta":
                what = f"**{which} were not made new.** They come from the lists above."
            elif state["read"]:
                refused += 1
                what = f"**{which} was read and not taken,** because something is wrong with the list."
            else:
                failed += 1
                what = f"**{which} could not be read.**"
            lines.append(f"| {which} | {_days(age) if age is not None else 'no data'} | **{'Not made new' if name == 'meta' else 'Read and not taken' if state['read'] else 'NO'}.** {stays} |")
            less = f"{stays}, and flaws that became known since then are missing." if state["status"] == "kept" else f"{stays}, so nothing is known about it."
            unusual.append(f'{what} {less} The program that read the lists gives this reason: "{cell(reason[:300])}"')
    return lines, unusual, failed, refused


def label_of(name: str) -> str:
    """The name of a list for a person."""
    from ..gather import steps

    return LISTS.get(name) or steps.called(name)


def _rank(counted: Counted, suspect: Suspect) -> tuple[Any, ...]:
    order = list(KINDS)
    return (suspect.cve not in counted.exploited, -LEVELS.get(counted.severity.get(suspect.cve, ""), 0), order.index(suspect.kind), suspect.path, suspect.package, suspect.cve)


def _family(package: str) -> str:
    return "linux" if is_kernel(package) else split_kind(package)[0]


def _where(suspects: list[Suspect]) -> list[str]:
    """A table: in which systems and packages the changes are that could hide a flaw."""
    by_path: dict[str, list[Suspect]] = {}
    for suspect in (s for s in suspects if KINDS[s.kind].rows):
        by_path.setdefault(suspect.path, []).append(suspect)
    ordered = sorted(by_path.items(), key=lambda item: (-len({s.cve for s in item[1]}), item[0]))
    out = ["", "| Where | Rows | Flaws | Packages |", "| --- | --- | --- | --- |"]
    for path, found in ordered[:SYSTEMS_AT_MOST]:
        packages = [name for name, _ in sorted(Counter(split_kind(s.package)[0] for s in found).items(), key=lambda item: (-item[1], item[0]))]
        rest = len(packages) - 3
        out.append(f"| {system(path)} | {len(found):,} | {len({s.cve for s in found}):,} | {', '.join(cell(name) for name in packages[:3])}{f' and {rest:,} more' if rest > 0 else ''} |")
    if left := ordered[SYSTEMS_AT_MOST:]:
        out.append(f"| {_many(len(left), 'more system', 'more systems')} | {sum(len(found) for _, found in left):,} | {len({s.cve for _, found in left for s in found}):,} | |")
    return out


def _in(package: str, module: str, path: str) -> str:
    """The package and its system. A file about a device has the same name for both."""
    name, where = package_name(package, module), system(path)
    return name if name == where else f"{name}, {where}"


def _sentence(counted: Counted, suspect: Suspect) -> str:
    marks = [m for m in ("known to be exploited" if suspect.cve in counted.exploited else "", counted.severity.get(suspect.cve, "")) if m]
    if suspect.kind == GONE:
        what = f'said "{suspect.before}", and the row is gone'
    elif suspect.other:
        what = f'{suspect.example} is told less than before. The list said "{suspect.before}", and says "{suspect.now}"'
    elif suspect.kind == KNOWN_FIX:
        what = f'"{suspect.now}", and the package already had {suspect.before}'
    elif suspect.kind == FIRST_FIX:
        what = f'"{suspect.now}", the first fix of the package'
    else:
        what = f'said "{suspect.before}", now "{suspect.now}"'
    return f"CVE-{suspect.cve} in {_in(suspect.package, suspect.module, suspect.path)}{' (' + ', '.join(marks) + ')' if marks else ''}: {what}. {suspect.url}"


def _to_open(counted: Counted) -> list[str]:
    """The few rows that a person should open: one of each kind of change first, then the worst ones, and some by lot.

    One of each kind stands before the severity. Sixty wrong rows of medium severity would otherwise never be seen on a
    day with two hundred ordinary ones of a high severity.
    """
    ranked = sorted((s for s in counted.suspects if KINDS[s.kind].rows), key=lambda s: (_rank(counted, s)))
    chosen: list[Suspect] = []
    seen: Counter[tuple[str, str]] = Counter()
    pages: set[str] = set()

    def take(suspect: Suspect) -> None:
        chosen.append(suspect)
        seen[(_family(suspect.package), suspect.kind)] += 1
        pages.add(suspect.url)

    for kind in KINDS:
        of_kind = [s for s in ranked if s.kind == kind]
        first = next((s for s in of_kind if s.url not in pages and part_of(s) != KERNEL), None) or next((s for s in of_kind if s.url not in pages), None)
        if first is not None and len(chosen) < OPEN_AT_MOST - 1:
            take(first)
    for suspect in ranked:
        if len(chosen) >= OPEN_AT_MOST - OPEN_BY_LOT:
            break
        if seen[(_family(suspect.package), suspect.kind)] < 2 and suspect.url not in pages:
            take(suspect)
    out = [_sentence(counted, suspect) for suspect in sorted(chosen, key=lambda s: _rank(counted, s))]
    # One system after the other, so that a reader that is wrong for one of them shows.
    by_system: dict[str, list[tuple[str, str, str, str, str, str]]] = {}
    for row in counted.drawn:
        by_system.setdefault(row[0].rpartition("-")[0], []).append(row)
    turn = 0
    while len(out) < OPEN_AT_MOST and any(len(rows) > turn for rows in by_system.values()):
        for rows in by_system.values():
            if len(rows) > turn and len(out) < OPEN_AT_MOST:
                path, url, package, module, cve, text = rows[turn]
                out.append(f"By lot: CVE-{cve} in {_in(package, module, path)}: \"{text}\". {url}")
        turn += 1
    return [f"{number}. {text}" for number, text in enumerate(out, 1)]


def lines(counted: Counted) -> list[str]:
    """The summary, as Markdown."""
    c = counted
    feed_lines, unusual_lists, failed, refused = _lists(c)
    number: Counter[tuple[str, str]] = Counter((s.kind, part_of(s)) for s in c.suspects)
    hiding, in_kernels, in_others = (sum(count for (kind, part), count in number.items() if KINDS[kind].rows and part == which) for which in ("", KERNEL, OTHER))
    span = "a week" if c.days > LONG else "a day"
    most = sum(_most(c, kind) for kind in KINDS.values() if kind.rows)
    lost = len(c.not_exploited) + len(c.no_ransomware)
    out = [f"# Version data of {c.made_on}: what changed", ""]
    out += [f'**This first part is enough to decide.** The full lists behind it start at "{DETAILS[2:]}".', ""]
    out.append("A program made this data from the public lists of the publishers named below. Nobody has read the rows one by one. "
               + ("This is the first batch, so there is nothing to compare it with." if c.first else f"It is compared with the data in use, content version {c.version}."))
    out += ["", "## In one look", ""]
    if c.moves:
        out.append(f"- **{_many(len(c.moves), 'thing is', 'things are')} over a limit.** The release stops until the person who approves accepts each one by name.")
    else:
        out.append("- Nothing is over a limit." if not c.first else "- No list is much smaller than it should be. A first batch has no other limit.")
    if c.held_back:
        out.append(f"- **{_many(len(c.held_back), 'system keeps', 'systems keep')} the older data,** because too much changed in the new data.")
    if failed:
        out.append(f"- **{_many(failed, 'list', 'lists')} could not be read.**")
    if refused:
        out.append(f"- **{_many(refused, 'list was', 'lists were')} read and not taken, because something is wrong with {'it' if refused == 1 else 'them'}.**")
    if not failed and not refused:
        out.append("- Every list was read." if all(f["status"] == "new" for f in c.feeds) else "- Every list that was asked for was read.")
    if not c.first:
        if hiding or in_kernels or in_others:
            out.append(f"- **{_many(hiding, 'change of a row', 'changes of rows')}{' about packages' if in_others else ''} could hide a flaw.** Up to {most:,} in {span} are usual."
                       + (f" In packages of the kernel there are {in_kernels:,} more, mostly the same few flaws in many packages." if in_kernels else ""))
            if in_others:
                out.append(f"- **{_many(in_others, 'change of a row', 'changes of rows')} about Windows, devices and programs could hide a flaw.** Up to {sum(_most(c, kind, OTHER) for kind in KINDS.values()):,} in a week are usual.")
        else:
            out.append("- No row was taken away, none says less than before, and every new fix is in a new version.")
    if c.calmer:
        out.append(f'- **{_many(c.calmer, "flaw", "flaws")} can be called "Protected" or "Not in use" now** where a machine does not have what the flaw takes{"" if c.first else ", and could not before"}. Look at the conditions under "What flaws take".')
    out += [f"- **{where}, {text}.**" if open_ else f"- {where}, {text}." for where, text, open_ in c.builds]
    to_open = _to_open(c)
    out += [f"- Open the {_many(len(to_open), 'row', 'rows')} at the end of this part before you approve.", ""]

    out += ["## What came, went and changed", ""]
    names = {"flaws": "Known flaws (CVE numbers)", "packages": "Packages, programs and systems with a known flaw", "rows": "Rows: one flaw in one package of one release, in one program or in one system"}
    if c.first:
        out += ["| | Now |", "| --- | --- |", *(f"| {text} | {c.now[key]:,} |" for key, text in names.items())]
        out += ["", "**Look at the size of each list.** Half a list looks like a whole one, except here:", "", "| System | Rows | Expected | Packages |", "| --- | --- | --- | --- |"]
        out += [f"| {name} | {count:,} | {f'about {expected:,}' if expected else 'not known'} | {'' if packages is None else f'{packages:,}'} |" for name, count, packages, expected in c.sizes]
    else:
        out += ["| | Before | Now | Came | Went | Changed |", "| --- | --- | --- | --- | --- | --- |"]
        out += [f"| {text} | {c.before[key]:,} | {c.now[key]:,} | {c.came[key]:,} | {c.went[key]:,} | {c.changed[key]:,} |" for key, text in names.items()]
        if c.sizes:
            out += ["", "**These are new, and there is nothing to compare them with.** Look at their size. A new file takes no finding away, and half of one looks like a whole one, except here:", "",
                    "| Files | Rows | Expected |", "| --- | --- | --- |", *(f"| {name} | {count:,} | {f'about {expected:,}' if expected else 'not known'} |" for name, count, _, expected in c.sizes)]
        if c.new_fixes:
            out += ["", f"{_many(c.new_fixes, 'row', 'rows')} got a fix in a version that is newer than every one that the package had. That is the ordinary change, and up to {_most(c, NEW_FIXES):,} in {span} are usual. It ends the finding on every machine that has this version or a later one."]
        if c.days > 10:
            out += ["", f"The data in use is {c.days} days old. Below, a number stands beside what is usual in a week, so more than that is to be expected."]

    out += ["", "## What is unusual, and why", ""]
    base = ["**Nobody has approved the data in use.** This page shows only what is different from it, and not what may be wrong in it. A release key does not sign a batch on top of it."] if c.unapproved else []
    more = []
    for name, kind in KINDS.items() if not c.first else ():
        for part, where in _PARTS.items():
            most_ = _most(c, kind, part)
            if (count := number[(name, part)]) > most_ and (name, part) not in {m.kind for m in c.moves}:
                more.append(f"**{kind.what}{where}: {count:,}.** " + (f"Up to {most_:,} in {'a week' if part == OTHER else span} are usual. {kind.reason}." if most_ else f"None are usual in {'a week' if part == OTHER else span}. {kind.reason}."))
    unusual = base + [f"**{system(m.group)}** (`{m.group}`): {m.what}. {m.why}" + (" Whoever made the batch let it through with --accept-move." if m.accepted else "") for m in c.moves]
    unusual += [f"**{system(group)}** (`{group}`) keeps the older data, or has none when there is no older data. The program that made the batch gives this reason: \"{cell(why)}\"" for group, why in c.held_back]
    if c.absent:
        unusual.append(f"**{_many(len(c.absent), 'file is', 'files are')} not in this batch** that this program makes when it reads every list: {', '.join(system(path) for path in c.absent[:NAMED_AT_MOST])}" + (f" and {len(c.absent) - NAMED_AT_MOST} more" if len(c.absent) > NAMED_AT_MOST else "") + ". Nothing is known about these systems.")
    unusual += unusual_lists + more
    out += [f"- {text}" for text in unusual] or ["Nothing. Every list was read, none is older than usual, and none is much smaller than it should be." if c.first else f"Nothing. Every kind of change is within what is usual in {span}, and no list is older than usual."]

    out += ["", "## What could hide a flaw", ""]
    table = []
    for name, kind in KINDS.items():
        for part, where in _PARTS.items():
            if count := number[(name, part)]:
                table.append((f"{kind.what}{where}", count, _usual(_most(c, kind, part)) + (" in a week" if part == OTHER else ""), kind.means))
    if c.lost_flaws:
        table.insert(0, ("Flaws that no list names any more", len(c.lost_flaws), "", f"No machine gets a finding for them: {_named(c.lost_flaws)}"))
    if c.faded:
        table.append(("Flaws that are less severe than before", c.faded, "", "The finding stays and moves down the list"))
    if c.lost_titles:
        table.append(("Flaws that lost their title and severity", c.lost_titles, "", "The finding stays, with the number as its title"))
    if lost:
        table.append(("Flaws that are no longer called exploited, or used by ransomware", lost, "", f"The mark goes away: {_named([*c.not_exploited, *c.no_ransomware])}"))
    if c.less_about_attacks:
        table.append(("Lines about attacks that say less than before", c.less_about_attacks, "", 'The finding stays and looks less urgent. Each one stands by name under "Lists about attacks"'))
    if c.calmer:
        table.append(("Flaws that a setting or a missing part can put behind the others now", c.calmer, "", f"The finding stays open and goes to the end of the list on a machine without one of these conditions: {', '.join(c.calming[:NAMED_AT_MOST])}{f' and {len(c.calming) - NAMED_AT_MOST:,} more' if len(c.calming) > NAMED_AT_MOST else ''}"))
    if c.first:
        out.append("There is no older data, so nothing can be seen to vanish. A row that is wrong from the start shows only in the rows that you open.")
    elif table:
        out += [f"| What | How many | Usual in {span} | What it does |", "| --- | --- | --- | --- |", *(f"| {what} | {count:,} | {usual} | {means} |" for what, count, usual, means in table)]
        out += ["", f'"Usual" is what was not exceeded in all but one of the {"four weeks" if c.days > LONG else "seven days"} that were counted for Debian and Ubuntu, all systems together. For Red Hat and Alpine nobody has counted. For Windows, devices and programs it is the most in any of five weeks up to 1 January 2027, and the lists of Microsoft were counted in one of them.']
        if hiding or in_kernels or in_others:
            out += _where(c.suspects)
        out += ["", 'Each one stands by name under "Every removed row" and the parts after it.']
    else:
        out.append("Nothing. No row is gone, none says less than before, every new fix is in a version that the package did not have, and no flaw lost its severity or its mark as exploited.")

    out += ["", "## How old each list is", "", f"| List | Age on {c.made_on} | Read this time |", "| --- | --- | --- |", *feed_lines]
    out += ["", "## Open these rows", "", "Open each page and compare. When one of them is wrong, do not approve.", ""]
    out += to_open or ["There is no row to open."]
    return [*out, "", "---", ""]


HEADINGS = ("In one look", "What came, went and changed", "What is unusual, and why", "What could hide a flaw", "How old each list is", "Open these rows")


def check(raw: bytes) -> None:
    """Raise FeedError unless a report has one first page, with its headings in order, and the line that ends it once.

    Text of a list or of a manifest that got through as lines of its own could be a page of its own, and the true one
    would stand below it, where nobody looks.
    """
    text = raw.decode("utf-8", errors="replace")
    head, _, rest = text.partition(f"\n---\n\n{DETAILS}\n")
    titles = tuple(line[3:] for line in head.splitlines() if line.startswith("## "))
    marks = [line for line in text.splitlines() if line.startswith("# ") or line in ("---", "***", "___")]
    if titles != HEADINGS or marks != [head.partition("\n")[0], "---", DETAILS] or any(line[3:] in HEADINGS for line in rest.splitlines() if line.startswith("## ")):
        raise FeedError("the change report does not have the one first page that this program writes. A text in the data got into it as lines of its own")


def of_report(raw: bytes) -> str:
    """The summary of a finished change report."""
    check(raw)
    return raw.decode("utf-8", errors="replace").partition(f"\n---\n\n{DETAILS}\n")[0].rstrip() + "\n"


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
        # The first and the last column are texts, and between them stand numbers. Both texts are wrapped when it gets tight.
        need = min(34, max(len(row[last]) for row in rows))
        if last and sum(widths) + 2 * last + 2 > width - need:
            widths[0] = max(24, width - need - 2 - sum(widths[1:]) - 2 * last)
        for row in rows:
            first = textwrap.wrap(row[0], widths[0], break_long_words=False) or [""] if last else [""]
            numbers = "".join("  " + row[n].rjust(widths[n]) for n in range(1, last))
            indent = 2 + (widths[0] + len(numbers) + 2 if last else 0)
            texts = textwrap.wrap(row[last], max(width - indent, 30)) or [""]
            for n in range(max(len(first), len(texts))):
                left = "  " + (first[n] if n < len(first) else "").ljust(widths[0]) + (numbers if n == 0 else " " * len(numbers)) + "  " if last else "  "
                out.append((left + (texts[n] if n < len(texts) else "")).rstrip())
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
