"""Rows about nine network and virtualisation systems, from the records of their makers.

One file per system, release "all". A CVE has up to three kinds of statement:
ranges, single versions that the maker lists, and "else_unknown": a version that
no entry covers is unknown and not "not affected". The last one holds whenever
the record does not say what an unnamed version means. The schema of the
records: "If not specified, defaultStatus defaults to 'unknown'".
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from functools import cmp_to_key
from typing import Any, Callable

from ..bundles.model import Notes
from .record import Record, text
from .schemes import PRINTABLE, SCHEMES, compare, parse


def _plain(version: str) -> str:
    return version


def _esxi(version: str) -> str:
    """"ESXi80U3d-24585383" names release 8.0, update 3 and the build. A patch name such as ESXi670-202011301-SG has no build."""
    match = re.fullmatch(r"ESXi([0-9])([0-9])U([0-9])[a-z]{0,2}-([0-9]{6,10})", version)
    return "{}.{}.{}-{}".format(*match.groups()) if match else version


def _netscaler(version: str) -> str:
    """"13.1-37.236 FIPS and NDcPP" and "13.1-FIPS" are the same second line of builds."""
    match = re.fullmatch(r"([0-9]{1,2}\.[0-9])(-[0-9]{1,3}\.[0-9]{1,4})?[ -](?:FIPS|NDcPP)(?: and NDcPP)?", version, re.IGNORECASE)
    return f"{match.group(1)}{match.group(2) or ''} FIPS" if match else version


@dataclass(frozen=True)
class System:
    id: str  # os.id, and the name of its scheme when scheme is empty
    cnas: tuple[str, ...]
    names: tuple[str, ...]  # product names in the records, lower case
    scheme: str
    clean: Callable[[str], str] = _plain


_ADC = ("adc", "gateway", "netscaler adc", "netscaler gateway", "citrix adc", "citrix gateway", "citrix adc and citrix gateway")
SYSTEMS = (
    System("fortios", ("fortinet",), ("fortios", "fortinet fortios"), "fortios"),
    System("panos", ("palo_alto",), ("pan-os", "palo alto networks pan-os"), "panos"),
    System("netscaler", ("citrix", "netscaler"), _ADC, "netscaler", _netscaler),
    System("esxi", ("vmware", "broadcom"), ("esxi", "vmware esxi"), "vsphere", _esxi),
    System("vcenter", ("vmware", "broadcom"), ("vcenter server", "vmware vcenter server"), "vsphere"),
    System("ios", ("cisco",), ("ios", "cisco ios", "cisco ios software"), "ios"),
    System("iosxe", ("cisco",), ("cisco ios xe software", "cisco ios xe"), "iosxe"),
    System("asa", ("cisco",), ("cisco adaptive security appliance (asa) software", "cisco adaptive security appliance software"), "asa"),
    System("ftd", ("cisco",), ("cisco firepower threat defense software", "cisco secure firewall threat defense (ftd) software"), "ftd"),
)
_BY_NAME = {(cna, name): system for system in SYSTEMS for cna in system.cnas for name in system.names}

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
    def __init__(self) -> None:
        self.said: dict[str, dict[str, Said]] = {s.id: {} for s in SYSTEMS}
        self.versions: Counter[str] = Counter()
        self.unreadable: Counter[str] = Counter()
        self.near = Notes()

    def take(self, record: Record) -> None:
        for entry in record.affected:
            name = " ".join(text(entry.get("product")).lower().split())
            system = _BY_NAME.get((record.cna, name))
            if system is None:
                other = next((s for (cna, known), s in _BY_NAME.items() if cna == record.cna and len(known) > 5 and known in name), None)
                if other is not None:
                    # "Fortinet FortiOS, FortiProxy" has the versions of both in one sentence.
                    self.said[other.id].setdefault(record.id, Said()).doubts.add(NOT_READ)
                    self.near.add(f"a product name that holds {other.id} and is not in the table", f"CVE-{record.id}: {name[:100]}")
                continue
            self._entry(system, self.said[system.id].setdefault(record.id, Said()), entry)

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
            else:
                raise _Unreadable(NOT_READ)
            return
        if below == "*" or re.fullmatch(r"[0-9.]+\.\*", below):
            first = self._start(system, start, "")
            if below != "*" and not first.startswith(below[:-1]):
                raise _Unreadable(SEVERAL)
            said.ranges.add((first, ""))
            return
        end = below or self._after(system, last)
        if system.scheme == "netscaler" and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,4}", end) and re.match(r"[0-9]{1,2}\.[0-9]", start):
            branch_, _, fips = start.partition(" ")  # "13.1", below "48.47"
            end = f"{branch_}-{end}" + (" FIPS" if fips else "")
        if parse(system.scheme, end) is None:
            raise _Unreadable(NOT_READ)
        first = self._start(system, start, end)
        for a, b in self._spans(system, first, end, version.get("changes")):
            said.ranges.add((a, b))

    def _after(self, system: System, last: str) -> str:
        """The version right behind the last affected one. "Up to and including 7.4.3" is "below 7.4.4"."""
        if system.scheme == "fortios" and parse("fortios", last):
            head, _, patch = last.rpartition(".")
            return f"{head}.{int(patch) + 1}"
        raise _Unreadable(NOT_READ)

    def _start(self, system: System, start: str, end: str) -> str:
        """The first affected version. 0 and a bare branch stand for the beginning of the branch of the end."""
        key = parse(system.scheme, end) if end else None
        lowest = {"fortios": "{}.{}.0", "panos": "{}.{}.0", "netscaler": "{}.{}-0.0", "vsphere": "{}.{}.0-00000"}[system.scheme]
        branch = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})(?:\.\*|\.x)?( FIPS)?", start)
        if branch:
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

    def _spans(self, system: System, first: str, end: str, changes: Any) -> list[tuple[str, str]]:
        """The affected spans of a range. The list of changes is sorted here: the schema warns that it may not be."""
        if not changes:
            return [(first, end)] if compare(system.scheme, first, end) == -1 else []
        if not isinstance(changes, list) or not all(isinstance(c, dict) and c.get("status") in ("affected", "unaffected") for c in changes):
            raise _Unreadable(CHANGES)
        points: list[tuple[str, str]] = []
        for change in changes:
            for at in (system.clean(part.strip()) for part in text(change.get("at")).split(",")):  # "9.0.6, 9.0.5-h3"
                if not PRINTABLE.fullmatch(at or "\x00") or parse(system.scheme, at) is None or compare(system.scheme, at, end) is None:
                    raise _Unreadable(CHANGES)
                points.append((at, change["status"]))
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

    def line(self, system: System) -> dict[str, Any]:
        """The one line of the file of a system."""
        ranges: dict[tuple[str, str], list[str]] = {}
        listed: dict[str, list[str]] = {}
        unknown, undetermined = [], []
        for cve, said in sorted(self.said[system.id].items()):
            if not said.ranges and not said.listed:
                undetermined.append(cve)
                continue
            for limits in {"vsphere": _chain, "panos": _hotfixes}.get(system.scheme, set)(said.ranges):
                ranges.setdefault(limits, []).append(cve)
            for version in said.listed:
                listed.setdefault(version, []).append(cve)
            if said.doubts or said.open:
                unknown.append(cve)
        out: dict[str, Any] = {"package": system.id}
        if undetermined:
            out["undetermined"] = undetermined
        if ranges:
            out["ranges"] = [{"introduced": a, **({"fixed": b} if b else {}), "ids": ids} for (a, b), ids in sorted(ranges.items())]
        if listed:
            out["listed"] = dict(sorted(listed.items()))
        if unknown:
            out["else_unknown"] = unknown
        return out

    def doubts(self, system: System) -> dict[str, int]:
        count: Counter[str] = Counter()
        for said in self.said[system.id].values():
            count.update(said.doubts)
            if said.open:
                count[UNNAMED] += 1
        return dict(sorted(count.items()))
