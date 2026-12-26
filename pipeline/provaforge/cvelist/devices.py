"""Rows about network and virtualisation systems, from the records of their makers and from their own notices.

One file per system, release "all". A CVE has up to four kinds of statement, and
judge() below says in which order they count:

- ranges, and single versions that the maker lists: affected
- "repaired": from this version on, inside its line, the maker says that it is good
- "unknown": from this version on, inside its line, nobody says anything. Fortinet
  writes the last version of the day into its records also when it repairs nothing:
  "6.2 all versions" became "6.2.0 up to 6.2.12", and 6.2.13 is affected too
- "else_unknown": a version that no entry covers is unknown and not "not
  affected". It holds whenever the record does not say what an unnamed version
  means. The schema of the records: "If not specified, defaultStatus defaults to
  'unknown'".

The CVE List comes first. What the notices of a maker add is put in by merge(),
see advisories/network.py.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from functools import cmp_to_key
from typing import Any, Callable

from ..bundles.model import Notes
from . import sentences, vmware
from .record import Record, text
from .schemes import PRINTABLE, SCHEMES, compare, parse


def _plain(version: str) -> str:
    return version


def _netscaler(version: str) -> str:
    """"13.1-37.236 FIPS and NDcPP" and "13.1-FIPS" are the same second line of builds. "14.1.66.54" is 14.1-66.54."""
    version = re.sub(r"^([0-9]{1,2}\.[0-9])\.([0-9]{1,3}\.[0-9]{1,4})(?![0-9.])", r"\1-\2", version)
    match = re.fullmatch(r"([0-9]{1,2}\.[0-9])(-[0-9]{1,3}\.[0-9]{1,4})?(?:[ -](?:FIPS|NDcPP))?(?:,? (?:and )?NDcPP)?", version, re.IGNORECASE)
    second = match is not None and re.search(r"FIPS|NDcPP", version, re.IGNORECASE)
    return f"{match.group(1)}{match.group(2) or ''} FIPS" if match and second else version


@dataclass(frozen=True)
class System:
    id: str  # os.id, and the name of its scheme when scheme is empty
    cnas: tuple[str, ...]
    names: tuple[str, ...]  # product names in the records, lower case
    scheme: str
    clean: Callable[[str], str] = _plain
    word: str = ""  # a product name with this word is about the system too, or about a sister of it
    spoken: tuple[str, ...] = ()  # how sentences call it, lower case. Only for makers that write sentences
    end_is_open: bool = False  # the last affected version of a record is only the newest one of its day


_ADC = ("adc", "gateway", "netscaler adc", "netscaler gateway", "citrix adc", "citrix gateway", "citrix adc and citrix gateway", "citrix gateway, citrix adc",
        "citrix application delivery controller (citrix adc) and citrix gateway")
_ASA = ("cisco adaptive security appliance (asa) software", "cisco adaptive security appliance software", "cisco secure firewall adaptive security appliance (asa) software",
        "cisco secure firewall adaptive security appliance software", "adaptive security appliance (asa) software")
_FTD = ("cisco firepower threat defense software", "cisco firepower threat defense (ftd) software", "cisco secure firewall threat defense (ftd) software",
        "cisco secure firewall threat defense software")


def _fortinet(name: str, *more: str) -> System:
    """Products of Fortinet have versions of one form and records of one form."""
    lower = name.lower()
    return System(lower, ("fortinet",), (lower, f"fortinet {lower}", *more), "fortios", word=rf"\b{lower}\b(?!-| cloud| paas)", spoken=(lower,), end_is_open=True)


SYSTEMS = (
    System("fortios", ("fortinet",), ("fortios", "fortinet fortios", "fortigate", "fortinet fortigate"), "fortios", word=r"\bfortios\b(?!-)|\bfortigate\b", spoken=("fortios", "fortigate"), end_is_open=True),
    *map(_fortinet, ("FortiProxy", "FortiWeb", "FortiManager", "FortiAnalyzer", "FortiMail", "FortiSandbox", "FortiVoice", "FortiRecorder", "FortiSwitchManager", "FortiPAM", "FortiADC", "FortiAuthenticator")),
    System("panos", ("palo_alto",), ("pan-os", "palo alto networks pan-os"), "panos", word=r"\bpan-os\b", spoken=("pan-os", "pan-0s")),
    System("netscaler", ("citrix", "netscaler"), _ADC, "netscaler", _netscaler, word=r"\badc\b|\bnetscaler\b|citrix gateway|application delivery controller"),
    System("esxi", ("vmware", "broadcom"), ("esxi", "vmware esxi", "esx", "vmware esx"), "vsphere", word=r"\besxi?\b"),
    System("vcenter", ("vmware", "broadcom"), ("vcenter server", "vmware vcenter server", "vcenter", "vmware vcenter"), "vsphere", word=r"\bvcenter\b"),
    System("ios", ("cisco",), ("ios", "cisco ios", "cisco ios software"), "ios", word=r"\bios\b(?! x[er]\b)"),
    System("iosxe", ("cisco",), ("cisco ios xe software", "cisco ios xe", "ios xe software", "ios xe"), "iosxe", word=r"\bios[ -]xe\b"),
    System("iosxr", ("cisco",), ("cisco ios xr software", "cisco ios xr", "ios xr software", "ios xr"), "iosxr", word=r"\bios[ -]xr\b"),
    System("nxos", ("cisco",), ("cisco nx-os software", "cisco nx-os", "nx-os software", "nx-os"), "nxos", word=r"\bnx-os\b"),
    System("asa", ("cisco",), _ASA, "asa", word=r"\basa\b|adaptive security appliance"),
    System("ftd", ("cisco",), _FTD, "ftd", word=r"\bftd\b|threat defense"),
)
BY_ID = {system.id: system for system in SYSTEMS}
_BY_NAME = {(cna, name): system for system in SYSTEMS for cna in system.cnas for name in system.names}
_WORDS = {system.id: re.compile(system.word) for system in SYSTEMS}
# Every name of a product of these makers that can stand in a sentence beside the one we look for.
PRODUCTS = {
    "fortinet": re.compile(r"Forti(?!net\b|Guard\b|Gate-?Cloud)[A-Z][A-Za-z]+", re.ASCII),
    "palo_alto": re.compile(r"PAN-[O0]S|Panorama|GlobalProtect(?: app| agent)?|Prisma Access", re.IGNORECASE),
}

NOT_READ = "a version that the scheme cannot read"
SEVERAL = "a range over several branches: the versions between them are not known"
CHANGES = "a change of status inside a range that this reader does not know"
DEFAULT = "the record says that every version it does not name is affected"
CHARACTERS = "a character that is not printable stands in a version"
UNNAMED = "the record does not say what an unnamed version means"


@dataclass
class Said:
    ranges: set[tuple[str, str]] = field(default_factory=set)  # (first affected, first fixed or "")
    listed: set[str] = field(default_factory=set)
    doubts: set[str] = field(default_factory=set)
    open: bool = False  # an unnamed version is unknown
    repaired: set[tuple[str, str]] = field(default_factory=set)  # (from, below) inside of one line, "" for its end
    unsure: set[str] = field(default_factory=set)  # from this version on to the end of its line nobody says anything
    by: set[str] = field(default_factory=set)  # the feeds that said so

    @property
    def clear(self) -> bool:
        """Every version has an answer."""
        return bool(self.ranges or self.listed) and not self.open and not self.doubts and not self.unsure


def _chain(ranges: set[tuple[str, str]]) -> set[tuple[str, str]]:
    """VMware repairs several updates of a release and lets every range begin at the release: "8.0 below U2d" and
    "8.0 below U3d". A host with U2d is repaired, although it is below U3d. So the second range begins at update 3."""
    out: set[tuple[str, str]] = set()
    first: dict[str, str] = {}
    for start, end in sorted(ranges, key=lambda r: (r[0], parse("vsphere", r[1]) or ())):
        out.add((first.get(start, start), end))
        first[start] = end.partition("-")[0].rpartition(".")[0] + f".{int(end.partition('-')[0].rpartition('.')[2]) + 1}-00000"
    # Two ends in one update: the range that would begin behind its end says nothing new.
    return {(a, b) for a, b in out if compare("vsphere", a, b) == -1}


def _next_release(hotfix: str) -> str:
    """10.1.10 for 10.1.9-h3: a hotfix repairs its own maintenance release, and the next one needs a repair of its own."""
    head, _, number = hotfix.partition("-h")[0].rpartition(".")
    return f"{head}.{int(number) + 1}"


def _hotfixes(ranges: set[tuple[str, str]]) -> set[tuple[str, str]]:
    """Some records of Palo Alto have an entry for each repaired version: "10.1.0 below 10.1.9-h3" and "10.1.0 below
    10.1.10". Read one by one, the second would call 10.1.9-h3 affected."""
    out: set[tuple[str, str]] = set()
    behind: dict[str, str] = {}
    for start, end in sorted(ranges, key=lambda r: (r[0], r[1] == "", parse("panos", r[1]) or ())):
        first = behind.get(start, start)
        if not end or compare("panos", first, end) == -1:
            out.add((first, end))
        if "-h" in end:
            behind[start] = _next_release(end)
        else:
            behind.pop(start, None)
    return out


class _Unreadable(Exception):
    pass


class Reader:
    def __init__(self, builds: vmware.Builds | None = None) -> None:
        """builds joins the names of VMware's releases with the numbers of a machine. Without it most of these records say nothing."""
        self.said: dict[str, dict[str, Said]] = {s.id: {} for s in SYSTEMS}
        self.versions: Counter[str] = Counter()
        self.unreadable: Counter[str] = Counter()
        self.near = Notes()
        self.notes = Notes()  # what was not believed, and why
        self._builds = builds or vmware.Builds()

    def take(self, record: Record) -> None:
        for entry in record.affected:
            name = " ".join(text(entry.get("product")).lower().split())
            system = _BY_NAME.get((record.cna, name))
            if system is not None:
                self._entry(system, self.said[system.id].setdefault(record.id, Said()), entry)
                continue
            for other in SYSTEMS:
                if record.cna in other.cnas and _WORDS[other.id].search(name):
                    # "Fortinet FortiOS, FortiProxy" has the versions of both in one sentence.
                    said = self.said[other.id].setdefault(record.id, Said())
                    if not self._shared(other, said, entry):
                        said.doubts.add(NOT_READ)
                    self.near.add(f"a product name that holds a word of {other.id} and is not in the table", f"CVE-{record.id}: {name[:100]}")

    def _shared(self, system: System, said: Said, entry: dict[str, Any]) -> bool:
        """An entry about several products: only sentences that name the system can be read. False when one of them cannot."""
        versions = entry.get("versions") or [{}]
        said.open = True
        done = True
        for version in versions:
            if not isinstance(version, dict) or version.get("status") == "unaffected":
                continue
            self.versions[system.id] += 1
            if version.get("lessThan") or version.get("lessThanOrEqual") or not self._sentence(system, said, text(version.get("version")), shared=True):
                self.unreadable[system.id] += 1
                done = False
        return done

    def _sentence(self, system: System, said: Said, words: str, *, shared: bool = False) -> bool:
        """Read a version field that holds a sentence. False when it is none that we know."""
        if system.scheme == "vsphere":
            found = vmware.rules(words, "ESXi" if system.id == "esxi" else "vCenter Server")
            ends = [(line, self._end(system, name)) for line, name in found or []]
            if not ends or any(end is None or not end[0].startswith(line + ".") for line, end in ends):
                return False
            for line, end in ends:
                assert end is not None
                said.ranges.add((f"{line}.0-00000", end[1]))
                said.repaired.add((end[0], ""))
            said.open = True
            said.by.add(vmware.FEED)
            return True
        if not system.spoken:
            return False
        parts = sentences.segments(words, system.spoken, PRODUCTS[system.cnas[0]])
        if shared and len(parts) == 1 and parts[0] == words and not re.search(system.word, words, re.IGNORECASE):
            return False  # several products, and the text does not say which one it means
        return self.spoken(system, said, parts)

    def spoken(self, system: System, said: Said, parts: list[str]) -> bool:
        """Put the sentences about one system into said. False when they name no version of it."""
        any_ = False
        for part in parts:
            item = sentences.affected(part)
            any_ |= not item.empty
            said.open |= item.unsure or item.empty
            said.listed |= {v for v in item.listed if parse(system.scheme, v)}
            for branch in item.branches:
                said.ranges.add((f"{branch}.0", ""))
            for end in item.before:
                first = f"{end.split('-')[0].rpartition('.')[0]}.0"
                if compare(system.scheme, first, end) == -1:
                    said.ranges.add((first, end))
                    said.repaired.add((end, ""))
            for first, last in item.ranges:
                self._between(system, said, first, last)
        return any_

    def _between(self, system: System, said: Said, first: str, last: str) -> None:
        """Every version from first to last. When they are in two branches, only what both ends say about their own."""
        end = self.behind(system, last)
        if compare(system.scheme, first, end) == -1:
            said.ranges.add((first, end))
            return
        a, b = parse(system.scheme, first), parse(system.scheme, last)
        if a is not None and b is not None and a[0] < b[0]:
            said.ranges.add((first, ""))
            said.ranges.add((f"{last.split('-')[0].rpartition('.')[0]}.0", end))
        said.open = True

    def _end(self, system: System, name: str) -> tuple[str, str] | None:
        """(first version that surely is good, last bound below which none is) for a name of VMware or a version with a build."""
        if parse(system.scheme, name) is not None:
            return name, name
        if system.id == "esxi":
            return self._builds.esxi_version(name)
        version = self._builds.vcenter_version(name)
        return (version, version) if version else None

    def _entry(self, system: System, said: Said, entry: dict[str, Any]) -> None:
        default = entry.get("defaultStatus")
        if default == "affected":
            said.doubts.add(DEFAULT)
        elif default != "unaffected":
            said.open = True
        for version in entry.get("versions") or [{}]:
            if not isinstance(version, dict):
                version = {}
            if version.get("status") == "unaffected":
                continue  # what is not named as affected is covered by the default
            self.versions[system.id] += 1
            try:
                self._version(system, said, version)
            except _Unreadable as why:
                self.unreadable[system.id] += 1
                said.doubts.add(str(why))

    def _version(self, system: System, said: Said, version: dict[str, Any]) -> None:
        start, below, last = (text(version.get(key)) for key in ("version", "lessThan", "lessThanOrEqual"))
        for value in (start, below, last):
            if value and not PRINTABLE.fullmatch(value):
                raise _Unreadable(CHARACTERS)
        start, below, last = (system.clean(value) for value in (start, below, last))
        if not SCHEMES[system.scheme].ordered:
            if below or last or parse(system.scheme, start) is None:
                raise _Unreadable(NOT_READ)
            said.listed.add(start)
            return
        if not below and not last:
            branch = re.fullmatch(r"([0-9]{1,2}\.[0-9]{1,2})(?:\.\*|\.x)", start)
            if branch and system.scheme in ("fortios", "panos"):
                said.ranges.add((branch.group(1) + ".0", ""))
            elif parse(system.scheme, start) is not None:
                said.listed.add(start)
                if system.end_is_open:
                    said.unsure.add(self.behind(system, start))
            elif not self._sentence(system, said, start):
                raise _Unreadable(NOT_READ)
            return
        changes = version.get("changes")
        if below == "*" or re.fullmatch(r"[0-9]+\.[0-9]+\.?\*", below):
            first = self._start(system, start, "")
            if below != "*" and not first.startswith(below.rstrip(".*") + "."):
                raise _Unreadable(SEVERAL)
            if changes and system.scheme == "panos":  # "9.0*", and the repaired version stands in the list
                said.ranges.update(self.spans(system, first, "", changes))
            else:
                said.ranges.add((first, ""))
            return
        if system.scheme == "vsphere" and below:
            names = self._end(system, below)
            if names is None:
                raise _Unreadable(NOT_READ)
            said.ranges.add((self._start(system, start, names[1]), names[1]))
            said.repaired.add((names[0], ""))
            if below != names[0]:
                said.by.add(vmware.FEED)
            return
        several = [part.strip() for part in below.split(",")]
        if len(several) > 1:  # "12.1.7, 12.1.4-h6": every repaired version of the branch, in no order
            if system.scheme != "panos" or any(parse(system.scheme, part) is None for part in several):
                raise _Unreadable(NOT_READ)
            changes = [*(changes or []), *({"at": part, "status": "unaffected"} for part in several)]
            below = max(several, key=lambda part: parse(system.scheme, part) or ())
        end = below or self.behind(system, last)
        if system.scheme == "netscaler" and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,4}", end) and re.match(r"[0-9]{1,2}\.[0-9]", start):
            branch_, _, fips = start.partition(" ")  # "13.1", below "48.47"
            end = f"{branch_}-{end}" + (" FIPS" if fips else "")
        if parse(system.scheme, end) is None:
            raise _Unreadable(NOT_READ)
        first = self._start(system, start, end)
        for a, b in self.spans(system, first, end, changes):
            said.ranges.add((a, b))
        if last and not below and system.end_is_open:
            said.unsure.add(end)

    def behind(self, system: System, last: str) -> str:
        """The version right behind the last affected one. "Up to and including 7.4.3" is "below 7.4.4"."""
        if system.scheme == "fortios" and parse("fortios", last):
            head, _, patch = last.rpartition(".")
            return f"{head}.{int(patch) + 1}"
        if system.scheme == "panos" and parse("panos", last):
            head, _, hotfix = last.partition("-h")
            return f"{head}-h{int(hotfix or 0) + 1}"
        if system.scheme == "netscaler" and re.fullmatch(r"(?:[0-9]{1,2}\.[0-9]-)?[0-9]{1,3}\.[0-9]{1,4}", last):
            head, _, build = last.rpartition(".")  # "73.32" is the last affected build
            return f"{head}.{int(build) + 1}"
        raise _Unreadable(NOT_READ)

    def _start(self, system: System, start: str, end: str) -> str:
        """The first affected version. 0 and a bare branch stand for the beginning of the branch of the end."""
        key = parse(system.scheme, end) if end else None
        lowest = {"fortios": "{}.{}.0", "panos": "{}.{}.0", "netscaler": "{}.{}-0.0", "vsphere": "{}.{}.0-00000"}[system.scheme]
        branch = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})(?:\.\*|(?:\.x){1,2})?( FIPS)?", start)
        if system.scheme == "vsphere" and key is not None and re.fullmatch(rf"{key[0][0]}\.x", start):
            first = lowest.format(*key[0])  # "7.x", below 7.0 U1c
        elif branch:
            first = lowest.format(branch.group(1), branch.group(2)) + (branch.group(3) or "")
        elif start in ("0", "", "unspecified") and key is not None and system.scheme == "netscaler":
            first = re.sub(r"-[0-9.]+", "-0.0", end)  # every branch starts at 0 in these records
        else:
            first = start
        if system.scheme == "netscaler" and end.endswith(" FIPS") and not first.endswith(" FIPS"):
            first += " FIPS"
        here = parse(system.scheme, first)
        if here is None:
            raise _Unreadable(NOT_READ)
        if key is not None and here[0] != key[0]:
            raise _Unreadable(SEVERAL)
        return first

    def spans(self, system: System, first: str, end: str, changes: Any) -> list[tuple[str, str]]:
        """The affected spans of a range. The list of changes is sorted here: the schema warns that it may not be."""
        if not changes:
            return [(first, end)] if not end or compare(system.scheme, first, end) == -1 else []
        if not isinstance(changes, list) or not all(isinstance(c, dict) and c.get("status") in ("affected", "unaffected") for c in changes):
            raise _Unreadable(CHANGES)
        points: list[tuple[str, str]] = []
        for change in changes:
            for at in (system.clean(part.strip()) for part in text(change.get("at")).split(",")):  # "9.0.6, 9.0.5-h3"
                if not PRINTABLE.fullmatch(at or "\x00") or parse(system.scheme, at) is None or compare(system.scheme, at, end or first) is None:
                    raise _Unreadable(CHANGES)
                points.append((at, change["status"]))
        if end:
            points.append((end, "unaffected"))
        points.sort(key=cmp_to_key(lambda a, b: compare(system.scheme, a[0], b[0]) or 0))
        # Palo Alto writes the lowest repaired version as the end in some records, "below 12.1.4-h10", and the
        # others behind it: 12.1.7-h5 and 12.1.10. What lies between them is affected.
        end = points[-1][0]
        spans: list[tuple[str, str]] = []
        start: str | None = first
        for at, status in points:
            if status == "affected":
                start = start or at
                continue
            if start is None or compare(system.scheme, start, at) != -1:
                if system.scheme != "panos" or "-h" in at:
                    continue
                start = None
                continue
            spans.append((start, at))
            start = None
            if system.scheme == "panos" and "-h" in at and at != end:
                # The hotfix repairs its own maintenance release. The next one is affected again, until a point of its own.
                start = _next_release(at)
        return spans

    def merge(self, system: System, cve: str, more: Said, feed: str) -> str:
        """Put in what a notice of the maker says. Returns what it did: "new", "filled", "same" or "kept".

        A record of the CVE List that gives every version an answer stays as it is. Otherwise both count: a version that one
        of them calls affected is affected, and the notice can say what the record leaves open.
        """
        old = self.said[system.id].get(cve)
        if old is not None and old.clear:
            return "kept"
        if not (more.ranges or more.listed):
            return "same"
        more.by.add(feed)
        if old is None or not (old.ranges or old.listed):
            self.said[system.id][cve] = more
            return "new"
        before = (set(old.ranges), set(old.listed), set(old.repaired), old.open, set(old.doubts))
        old.ranges |= more.ranges
        old.listed |= more.listed
        old.repaired |= more.repaired
        old.unsure |= more.unsure
        if more.clear:
            old.open, old.doubts = False, set()
        if before == (old.ranges, old.listed, old.repaired, old.open, old.doubts):
            return "same"
        old.by |= more.by
        return "filled"

    def _settle(self, system: System, cve: str, said: Said) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
        """(ranges, repaired) of one CVE in their last form. A repair that another statement contradicts is dropped and noted."""
        ranges = {"vsphere": _chain, "panos": _hotfixes}.get(system.scheme, set)(said.ranges)
        repaired = set()
        for start, below in said.repaired:
            if not below:
                # A later branch of repairs begins: 8.0 U1e is good until 8.0 U2, which needs one of its own.
                later = [a for a, _ in ranges if compare(system.scheme, start, a) == -1]
                below = min(later, key=lambda v: parse(system.scheme, v) or ()) if later else ""
            wrong = [v for v in said.listed if _inside(system.scheme, v, start, below)]
            wrong += [a for a, b in ranges if _overlap(system.scheme, (a, b), (start, below))]
            if wrong:
                self.notes.add(f"{system.id}: the maker calls a version good and affected at once", f"CVE-{cve}: good from {start}, and {wrong[0]} is affected")
                continue
            repaired.add((start, below))
        return ranges, repaired

    def line(self, system: System) -> dict[str, Any]:
        """The one line of the file of a system."""
        ranges: dict[tuple[str, str], list[str]] = {}
        repaired: dict[tuple[str, str], list[str]] = {}
        listed: dict[str, list[str]] = {}
        unsure: dict[str, list[str]] = {}
        unknown, undetermined = [], []
        for cve, said in sorted(self.said[system.id].items()):
            if not said.ranges and not said.listed:
                undetermined.append(cve)
                continue
            spans, good = self._settle(system, cve, said)
            for limits in spans:
                ranges.setdefault(limits, []).append(cve)
            for version in said.listed:
                listed.setdefault(version, []).append(cve)
            if said.doubts or said.open:
                unknown.append(cve)
            else:
                for start in self._loose(system, spans, said, good):
                    unsure.setdefault(start, []).append(cve)
            if said.doubts or said.open or said.unsure:
                for limits in good:
                    repaired.setdefault(limits, []).append(cve)
        out: dict[str, Any] = {"package": system.id}
        if undetermined:
            out["undetermined"] = undetermined
        if ranges:
            out["ranges"] = [{"introduced": a, **({"fixed": b} if b else {}), "ids": ids} for (a, b), ids in sorted(ranges.items())]
        if listed:
            out["listed"] = dict(sorted(listed.items()))
        if repaired:
            out["repaired"] = [{"from": a, **({"below": b} if b else {}), "ids": ids} for (a, b), ids in sorted(repaired.items())]
        if unsure:
            out["unknown"] = [{"from": a, "ids": ids} for a, ids in sorted(unsure.items())]
        if unknown:
            out["else_unknown"] = unknown
        return out

    @staticmethod
    def _loose(system: System, spans: set[tuple[str, str]], said: Said, good: set[tuple[str, str]]) -> list[str]:
        """The open ends that nothing settles: the highest one of each line, unless a repair begins there or the whole line is affected."""
        highest: dict[object, str] = {}
        for start in said.unsure:
            key = parse(system.scheme, start)
            if key is not None and (key[0] not in highest or compare(system.scheme, highest[key[0]], start) == -1):
                highest[key[0]] = start
        settled = [a for a, b in good if not b] + [a for a, b in spans if not b]
        return sorted(start for start in highest.values() if not any(compare(system.scheme, a, start) in (-1, 0) for a in settled))

    def doubts(self, system: System) -> dict[str, int]:
        count: Counter[str] = Counter()
        for said in self.said[system.id].values():
            count.update(said.doubts)
            if said.open:
                count[UNNAMED] += 1
        return dict(sorted(count.items()))


# --- what a version means ---------------------------------------------------------------------------


def _inside(scheme: str, version: str, start: str, below: str) -> bool:
    """Whether a version lies in [start, below) of one line. An open end reaches to the end of the line."""
    return compare(scheme, start, version) in (-1, 0) and (not below or compare(scheme, version, below) == -1)


def _overlap(scheme: str, a: tuple[str, str], b: tuple[str, str]) -> bool:
    if compare(scheme, a[0], b[0]) is None:
        return False
    return (not b[1] or compare(scheme, a[0], b[1]) == -1) and (not a[1] or compare(scheme, b[0], a[1]) == -1)


def good_after(scheme: str, versions: set[str]) -> set[tuple[str, str]]:
    """The good versions of each line, when these are the first ones: (from, below) with "" for the end of the line.

    In PAN-OS a hotfix is good for its own maintenance release only. With several in one line of another system the
    highest counts, because nothing says how far a lower one reaches.
    """
    out: set[tuple[str, str]] = set()
    lines: dict[object, list[str]] = {}
    for version in versions:
        key = parse(scheme, version)
        if key is not None:
            lines.setdefault(key[0], []).append(version)
    for found in lines.values():
        found.sort(key=lambda version: parse(scheme, version) or ())
        for version in found if scheme == "panos" else found[-1:]:
            out.add((version, _next_release(version) if scheme == "panos" and "-h" in version else ""))
    return out


AFFECTED, GOOD, UNKNOWN = "affected", "not affected", "unknown"


def judge(line: dict[str, Any], scheme: str, version: str) -> dict[str, str]:
    """CVE -> answer for one version, by the line of a file. The order is the rule: a statement "affected" wins over "good",
    and "good" over "a version that nobody names is unknown". A version that the scheme cannot read is unknown everywhere."""
    out: dict[str, str] = {}
    named = {cve for part in ("ranges", "repaired", "unknown") for item in line.get(part, []) for cve in item["ids"]}
    named |= {cve for ids in line.get("listed", {}).values() for cve in ids} | set(line.get("else_unknown", []))
    readable = parse(scheme, version) is not None
    for cve in named:
        out[cve] = GOOD if readable else UNKNOWN
    if readable:
        out.update(dict.fromkeys(line.get("else_unknown", []), UNKNOWN))
        for item in line.get("unknown", []):
            if _inside(scheme, version, item["from"], ""):
                out.update(dict.fromkeys(item["ids"], UNKNOWN))
        for item in line.get("repaired", []):
            if _inside(scheme, version, item["from"], item.get("below", "")):
                out.update(dict.fromkeys(item["ids"], GOOD))
        for item in line.get("ranges", []):
            if _inside(scheme, version, item["introduced"], item.get("fixed", "")):
                out.update(dict.fromkeys(item["ids"], AFFECTED))
        for listed, ids in line.get("listed", {}).items():
            if compare(scheme, listed, version) == 0:
                out.update(dict.fromkeys(ids, AFFECTED))
    out.update(dict.fromkeys(line.get("undetermined", []), UNKNOWN))
    return out
