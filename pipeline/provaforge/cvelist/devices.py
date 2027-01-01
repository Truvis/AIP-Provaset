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

A record that calls every unnamed version good does not mean the branches that its
maker cares for no more. Broadcom about CVE-2025-22226, whose record names only ESXi
7.0 and 8.0: "Does this impact VMware vSphere 6.5 or 6.7? Yes. [...] Products that
are past their End of General Support dates are not evaluated as part of security
advisories, and are not listed". Palo Alto Networks about CVE-2025-0108: "PAN-OS
11.0, PAN-OS 10.0 [...] are no longer evaluated for vulnerabilities [...] These
versions are presumed to be affected." So silence about a branch is only good for a
branch that is newer than every affected one. For the others it is unknown.

The CVE List comes first. What the notices of a maker add is put in by merge(),
see advisories/network.py.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from functools import cmp_to_key
from typing import Any, Callable, Collection

from ..bundles.model import STRANGE, Notes
from . import boxes, sentences, vmware
from .record import Record, text
from .schemes import PRINTABLE, SCHEMES, branch, compare, first_of_line, parse


def _plain(version: str) -> str:
    return version


def _panos(version: str) -> str:
    """Some versions of the maker begin with a blank: " 10.2.10-h9" (CVE-2024-0012)."""
    return version.strip()


def _junos(version: str) -> str:
    """The record of CVE-2023-36845, which is attacked, has "23,2" for the branch 23.2."""
    return re.sub(r"^([0-9]{2}),([0-9])", r"\1.\2", version)


def _netscaler(version: str) -> str:
    """"13.1-37.236 FIPS and NDcPP" and "13.1-FIPS" are the same second line of builds. "14.1.66.54" is 14.1-66.54."""
    version = re.sub(r"^([0-9]{1,2}\.[0-9])\.([0-9]{1,3}\.[0-9]{1,4})(?![0-9.])", r"\1-\2", version)
    match = re.fullmatch(r"([0-9]{1,2}\.[0-9])(-[0-9]{1,3}\.[0-9]{1,4})?(?:[ -](?:FIPS|NDcPP))?(?:,? (?:and )?NDcPP)?", version, re.IGNORECASE)
    second = match is not None and re.search(r"FIPS|NDcPP", version, re.IGNORECASE)
    return f"{match.group(1)}{match.group(2) or ''} FIPS" if match and second else version


# An engineering hotfix of F5: the release that it is built on, and behind it three numbers of its build. A record writes
# "Hotfix-BIGIP-17.1.1.0.2.6-ENG.iso" or "17.5.1.11.0.177.12-EHF".
_ENGINEERING = re.compile(r"(Hotfix-BIGIP-)?([0-9]{2}\.[0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?)((?:\.[0-9]+){3})-(?:ENG|EHF)(?:\.iso)?")
WHERE_BIGIP = "tmsh show sys version, or System, Software Management: the edition is Engineering Hotfix, and the build has the last three numbers of this name"


def _bigip_text(version: str) -> str:
    """ "16.1.x" begins at 16.1.0. "Hotfix-BIGIP-17.5.1.9.0.160.12-ENG" is built on 17.5.1.9, the last affected release."""
    if hotfix := _ENGINEERING.fullmatch(version):
        return ".".join([*(hotfix.group(2).split(".") + ["0"])[:4], "1"])
    return re.sub(r"^([0-9]{2}\.[0-9]{1,2})\.x(\*?)$", lambda m: f"{m.group(1)}.*" if m.group(2) else f"{m.group(1)}.0", version)


def _eos_text(version: str) -> str:
    version = re.sub(r"^(?:EOS-|<=|=)", "", version)
    return version + ".0" if re.fullmatch(r"[0-9]\.[0-9]{1,2}", version) else version


@dataclass(frozen=True)
class System:
    id: str  # os.id, and the name of its scheme when scheme is empty
    cnas: tuple[str, ...]
    names: tuple[str, ...]  # product names in the records, lower case
    scheme: str
    clean: Callable[[str], str] = _plain
    parts: str = ""  # behind the first name, a product name may list these parts of the system
    word: str = ""  # a product name with this word is about the system too, or about a sister of it
    spoken: tuple[str, ...] = ()  # how sentences call it, lower case. Only for makers that write sentences
    end_is_open: bool = False  # the last affected version of a record is only the newest one of its day
    chain: bool = False  # one record speaks about several branches at once (boxes.py)
    foreign: bool = False  # the maker writes no records. Those of others are believed for "affected" only
    names_repair: bool = False  # the end of a range is the first good version by the words of the maker, whatever the default says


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


# The modules of BIG-IP. A flaw of one of them stands in every BIG-IP of the version and counts where the module is in use.
_MODULES = r"ltm|aam|afm|analytics|apm|asm|avr|dns|edge gateway|fps|gtm|link controller|pem|psm|websafe|webaccelerator|wom|wam|advanced waf|all modules|and"


# The branches of FortiOS. "Upgrade to 6.2.0 and above" speaks about every later one.
FORTIOS = ("5.0", "5.2", "5.4", "5.6", "6.0", "6.2", "6.4", "7.0", "7.2", "7.4", "7.6", "8.0")

SYSTEMS = (
    System("fortios", ("fortinet",), ("fortios", "fortinet fortios", "fortigate", "fortinet fortigate"), "fortios", word=r"\bfortios\b(?!-)|\bfortigate\b", spoken=("fortios", "fortigate"), end_is_open=True),
    *map(_fortinet, ("FortiProxy", "FortiWeb", "FortiManager", "FortiAnalyzer", "FortiMail", "FortiSandbox", "FortiVoice", "FortiRecorder", "FortiSwitchManager", "FortiPAM", "FortiADC", "FortiAuthenticator")),
    System("panos", ("palo_alto",), ("pan-os", "palo alto networks pan-os"), "panos", _panos, word=r"\bpan-os\b", spoken=("pan-os", "pan-0s"), names_repair=True),
    System("netscaler", ("citrix", "netscaler"), _ADC, "netscaler", _netscaler, word=r"\badc\b|\bnetscaler\b|citrix gateway|application delivery controller"),
    System("esxi", ("vmware", "broadcom"), ("esxi", "vmware esxi", "esx", "vmware esx"), "vsphere", word=r"\besxi?\b"),
    System("vcenter", ("vmware", "broadcom"), ("vcenter server", "vmware vcenter server", "vcenter", "vmware vcenter"), "vsphere", word=r"\bvcenter\b"),
    System("junos", ("juniper",), ("junos os",), "junos", _junos, word=r"\bjunos os\b(?! evolved)", names_repair=True),
    System("junos-evo", ("juniper",), ("junos os evolved",), "junos-evo", word=r"\bjunos os evolved\b", names_repair=True),
    System("bigip", ("f5",), ("big-ip", "f5 big-ip"), "bigip", _bigip_text, parts=_MODULES, word=r"\bbig-ip\b(?! (?:next|edge|apm clients|guided|controller|container|spk|cnf))", names_repair=True),
    System("eos", ("arista",), ("eos", "arista eos"), "eos", _eos_text, word=r"\beos\b"),
    System("gaia", ("checkpoint",), ("quantum security gateway", "quantum security gateways", "quantum security management", "multi-domain security management"), "gaia", word=r"\bquantum\b|\bgaia\b|security gateway"),
    System("sonicos", ("sonicwall",), ("sonicos", "sonicwall sonicos", "sonicosv", "sonicwall sonicosv"), "sonicos", word=r"\bsonicosv?\b"),
    System("sma100", ("sonicwall",), ("sma100", "sonicwall sma100", "sma 100 series", "sonicwall sra/sma100"), "sma100", word=r"\bsma ?100\b"),
    System("sma1000", ("sonicwall",), ("sma1000", "sonicwall sma1000"), "sma1000", word=r"\bsma ?1000\b"),
    System("ivanti-connect-secure", ("ivanti",), ("connect secure",), "ivanti", word=r"\bconnect secure\b"),
    System("ivanti-policy-secure", ("ivanti",), ("policy secure",), "ivanti", word=r"\bpolicy secure\b"),
    System("ivanti-epmm", ("ivanti",), ("endpoint manager mobile", "epmm"), "ivanti", word=r"\bendpoint manager mobile\b|\bepmm\b"),
    System("ios", ("cisco",), ("ios", "cisco ios", "cisco ios software"), "ios", word=r"\bios\b(?! x[er]\b)"),
    System("iosxe", ("cisco",), ("cisco ios xe software", "cisco ios xe", "ios xe software", "ios xe"), "iosxe", word=r"\bios[ -]xe\b"),
    System("iosxr", ("cisco",), ("cisco ios xr software", "cisco ios xr", "ios xr software", "ios xr"), "iosxr", word=r"\bios[ -]xr\b"),
    System("nxos", ("cisco",), ("cisco nx-os software", "cisco nx-os", "nx-os software", "nx-os"), "nxos", word=r"\bnx-os\b"),
    System("asa", ("cisco",), _ASA, "asa", word=r"\basa\b|adaptive security appliance"),
    System("ftd", ("cisco",), _FTD, "ftd", word=r"\bftd\b|threat defense"),
    System("fmc", ("cisco",), ("cisco secure firewall management center (fmc)", "cisco secure firewall management center", "cisco firepower management center", "cisco secure firewall management center (fmc) software"), "fmc", word=r"\bmanagement center\b"),
    System("ise", ("cisco",), ("cisco identity services engine software", "cisco identity services engine"), "ise", word=r"\bidentity services engine\b"),
    System("sdwan-manager", ("cisco",), ("cisco catalyst sd-wan manager", "cisco sd-wan vmanage"), "cisco", word=r"\bvmanage\b|sd-wan manager"),
    System("sdwan-controller", ("cisco",), ("cisco catalyst sd-wan controller", "cisco catalyst sd-wan controller (formerly sd-wan vsmart)", "cisco sd-wan vsmart"), "cisco", word=r"\bvsmart\b|sd-wan controller"),
    System("cisco-secure-email", ("cisco",), ("cisco secure email", "cisco email security appliance (esa)", "cisco secure email gateway"), "cisco", word=r"\bemail security appliance\b|\bsecure email(?! and)\b"),
    System("sfos", ("sophos",), ("sophos firewall",), "sfos", word=r"\bsophos firewall\b", chain=True),
    System("dsm", ("synology",), ("diskstation manager (dsm)", "synology diskstation manager (dsm)", "synology diskstation manager"), "dsm", word=r"\bdiskstation manager\b", chain=True),
    System("qts", ("qnap",), ("qts", "qnap qts"), "qts", word=r"\bqts\b", chain=True),
    System("quts-hero", ("qnap",), ("quts hero",), "qts", word=r"\bquts hero\b", chain=True),
    System("routeros", ("cert-pl", "vulncheck", "enisa", "icscert"), ("routeros", "mikrotik routeros"), "routeros", word=r"\brouteros\b", chain=True, foreign=True),
    System("cisco-ucm", ("cisco",), ("cisco unified communications manager",), "cisco", word=r"\bunified communications manager(?! im)\b"),
)
BY_ID = {system.id: system for system in SYSTEMS}
_BY_NAME = {(cna, name): system for system in SYSTEMS for cna in system.cnas for name in system.names}
_PARTS = {system.id: re.compile(rf"(?:{'|'.join(map(re.escape, system.names))})[ (]*(?:(?:{system.parts})[ ,;&()]*)+") for system in SYSTEMS if system.parts}
_WORDS = {system.id: re.compile(system.word) for system in SYSTEMS}
# Every name of a product of these makers that can stand in a sentence beside the one we look for.
PRODUCTS = {
    "fortinet": re.compile(r"Forti(?!net\b|Guard\b|Gate-?Cloud)[A-Z][A-Za-z]+", re.ASCII),
    "palo_alto": re.compile(r"PAN-[O0]S|Panorama|GlobalProtect(?: app| agent)?|Prisma Access", re.IGNORECASE),
}

NOT_READ = "a version that the scheme cannot read"
SEVERAL = "a range over several branches: the versions between them are not known"
FIXED_ONLY = "the record names good versions only: what stands in another branch is not known"
AGAINST = "the last affected version is called good in the same entry"
CHANGES = "a change of status inside a range that this reader does not know"
DEFAULT = "the record says that every version it does not name is affected"
CHARACTERS = "a character that is not printable stands in a version"
FEWER = "the fields call a version good that the sentence or the solution of the same record does not call good"
UNNAMED = "the record does not say what an unnamed version means"


@dataclass
class Said:
    ranges: set[tuple[str, str]] = field(default_factory=set)  # (first affected, first fixed or "")
    listed: set[str] = field(default_factory=set)
    doubts: set[str] = field(default_factory=set)
    open: bool = False  # an unnamed version is unknown
    repaired: set[tuple[str, str]] = field(default_factory=set)  # (from, below) inside of one line, "" for its end
    unsure: set[str] = field(default_factory=set)  # from this version on to the end of its line nobody says anything
    words: set[tuple[str, str]] = field(default_factory=set)  # what the sentence of the record calls affected, beside its fields
    by: set[str] = field(default_factory=set)  # the feeds that said so
    whole: set[str] = field(default_factory=set)  # the first versions of branches that are named without a version
    unless: set[tuple[str, str, str, str]] = field(default_factory=set)  # (patch, where to see it, from, below): a repair that leaves the version as it was

    @property
    def clear(self) -> bool:
        """Every version has an answer."""
        return bool(self.ranges or self.listed) and not self.open and not self.doubts and not self.unsure


def _chain(ranges: set[tuple[str, str]]) -> set[tuple[str, str]]:
    """VMware repairs several updates of a release and lets every range begin at the release: "8.0 below U2d" and
    "8.0 below U3d". A host with U2d is repaired, although it is below U3d. So the second range begins at update 3."""
    out: set[tuple[str, str]] = set()
    first: dict[str, str] = {}
    for start, end in sorted(ranges, key=lambda r: (r[0], r[1] == "", parse("vsphere", r[1]) or ())):
        out.add((first.get(start, start), end))
        if not end:
            continue
        first[start] = end.partition("-")[0].rpartition(".")[0] + f".{int(end.partition('-')[0].rpartition('.')[2]) + 1}-00000"
    # Two ends in one update: the range that would begin behind its end says nothing new.
    return {(a, b) for a, b in out if not b or compare("vsphere", a, b) == -1}


def _next_release(repair: str) -> str:
    """10.1.10 for 10.1.9-h3, and 15.1R5 for 15.1R4-S9: a repair of one release says nothing about the next one."""
    head = re.split(r"-[hS]", repair)[0]
    return re.sub(r"[0-9]+$", lambda m: str(int(m.group(0)) + 1), head)


def _hotfixes(scheme: str, ranges: set[tuple[str, str]]) -> set[tuple[str, str]]:
    """Some records have an entry for each repaired version: "10.1.0 below 10.1.9-h3" and "10.1.0 below 10.1.10". Read
    one by one, the second would call 10.1.9-h3 affected."""
    out: set[tuple[str, str]] = set()
    behind: dict[str, str] = {}
    for start, end in sorted(ranges, key=lambda r: (r[0], r[1] == "", parse(scheme, r[1]) or ())):
        first = behind.get(start, start)
        if not end or compare(scheme, first, end) == -1:
            out.add((first, end))
        if SCHEMES[scheme].patch in end:
            behind[start] = _next_release(end)
        else:
            behind.pop(start, None)
    return out


class _Unreadable(Exception):
    pass


def _versions(entry: dict[str, Any]) -> list[Any]:
    """The versions of an entry. Without any the product is named, and one version that says nothing stands for that."""
    found = entry.get("versions")
    return found if isinstance(found, list) and found else [{}]


class Reader:
    def __init__(self, builds: vmware.Builds | None = None) -> None:
        """builds joins the names of VMware's releases with the numbers of a machine. Without it most of these records say nothing."""
        self.said: dict[str, dict[str, Said]] = {s.id: {} for s in SYSTEMS}
        self.versions: Counter[str] = Counter()
        self.unreadable: Counter[str] = Counter()
        self.near = Notes()
        self.notes = Notes()  # what was not believed, and why
        self._builds = builds or vmware.Builds()

    @staticmethod
    def wants(record: Record) -> bool:
        """Whether a product of the record can be one of the systems. A record that this refuses says nothing here, so nobody has to keep it."""
        for entry in record.affected:
            name = " ".join(text(entry.get("product")).lower().split())
            if (record.cna, name) in _BY_NAME or any(record.cna in s.cnas and (_WORDS[s.id].search(name) or s.id in _PARTS and _PARTS[s.id].fullmatch(name)) for s in SYSTEMS):
                return True
        return False

    def take(self, record: Record) -> None:
        if not self.wants(record):
            return
        together: dict[str, list[dict[str, Any]]] = {}
        for entry in record.affected:
            name = " ".join(text(entry.get("product")).lower().split())
            system = _BY_NAME.get((record.cna, name)) or next((BY_ID[i] for i, form in _PARTS.items() if record.cna in BY_ID[i].cnas and form.fullmatch(name)), None)
            if system is not None and system.chain:
                together.setdefault(system.id, []).append(entry)
                continue
            if system is not None:
                said = self.said[system.id].setdefault(record.id, Said())
                self._entry(system, said, entry)
                if system.end_is_open and (said.ranges or said.listed):
                    self._words(system, said, record.words)
                if system.scheme == "fortios" and (said.ranges or said.listed) and not _MORE.search(record.remedy):
                    # "Upgrade to FortiOS version 7.0.17 or above" stands in the solution, and the fields say only what is affected.
                    said.repaired |= {(found.group(2), "") for found in _UPGRADE.finditer(record.remedy) if found.group(1).lower() in system.spoken and parse(system.scheme, found.group(2)) is not None}
                if system.id == "panos":
                    self._without_repair(said, record.remedy)
                if system.scheme in ("junos", "junos-evo"):
                    for words in (" ".join(found.group(1) for found in _PRIOR.finditer(record.words)), record.remedy):
                        self._held_against(system, record.id, said, words)
                continue
            for other in SYSTEMS:
                if record.cna in other.cnas and _WORDS[other.id].search(name):
                    # "Fortinet FortiOS, FortiProxy" has the versions of both in one sentence.
                    said = self.said[other.id].setdefault(record.id, Said())
                    if not self._shared(other, said, entry):
                        said.doubts.add(NOT_READ)
                    self.near.add(f"a product name that holds a word of {other.id} and is not in the table", f"CVE-{record.id}: {name[:100]}")
        for identifier, flaws in self.said.items():
            if (said := flaws.get(record.id)) is not None and said.whole:
                self._whole(BY_ID[identifier], said)
        for identifier, entries in together.items():
            boxes.read(BY_ID[identifier], self.said[identifier].setdefault(record.id, Said()), entries, self.versions, self.unreadable)

    def _shared(self, system: System, said: Said, entry: dict[str, Any]) -> bool:
        """An entry about several products: only sentences that name the system can be read. False when one of them cannot."""
        versions = _versions(entry)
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

    def _words(self, system: System, said: Said, words: str) -> None:
        """What the sentence of a record says beside its fields. Fortinet names old branches only there: "6.0.0 through 6.0.12
        and 5.6.0 through 5.6.11" (CVE-2024-32123, whose fields begin at 6.2). Only "affected" is taken from it, and nothing
        from a text that also says what is not."""
        if re.search(r"\b(?:not|un)[ -]?(?:affected|impacted|vulnerable)\b", words, re.IGNORECASE):
            return
        for part in sentences.segments(words, system.spoken, PRODUCTS[system.cnas[0]]) if PRODUCTS[system.cnas[0]].search(words) else []:
            item = sentences.affected(part)
            found = {(f"{one}.0", "") for one in item.branches} | {(f"{end.split('-')[0].rpartition('.')[0]}.0", end) for end in item.before}
            found |= {(first, self.behind(system, last)) for first, last in item.ranges} | {(one, self.behind(system, one)) for one in item.listed}
            said.words |= {(a, b) for a, b in found if not b or compare(system.scheme, a, b) == -1}

    @staticmethod
    def _whole(system: System, said: Said) -> None:
        """A branch without a version is affected as a whole, up to the first version of it that the record calls good. Where the
        record also has a range in it, that one says more."""
        for start in said.whole:
            same = [a for a, _ in (*said.ranges, *said.repaired) if branch(system.scheme, a) == branch(system.scheme, start)]
            if not any(branch(system.scheme, a) == branch(system.scheme, start) for a, _ in said.ranges):
                said.ranges.add((start, min(same, key=lambda v: parse(system.scheme, v) or (), default="")))
        said.whole = set()

    @staticmethod
    def _without_repair(said: Said, remedy: str) -> None:
        """Branches of PAN-OS that got no repairs any more stand in the solution only: "PAN-OS 11.0 (EoL) Upgrade to a supported fixed version",
        and "All other older unsupported PAN-OS versions" beside it. The fields leave them out, and their default says "unaffected"."""
        if not said.ranges:
            return
        named = {branch("panos", a) for a, _ in said.ranges | said.repaired} | {branch("panos", v) for v in said.listed}
        ended = set(_ENDED.findall(remedy))
        if _OLDER_ENDED.search(remedy):
            top = max(branch("panos", a) or () for a, _ in said.ranges)
            ended |= {b for b in _PANOS if (branch("panos", f"{b}.0") or ()) < top}
        said.ranges |= {(f"{b}.0", "") for b in ended if branch("panos", f"{b}.0") not in named}

    def _held_against(self, system: System, cve: str, said: Said, words: str) -> None:
        """Juniper says three times what is repaired: in the fields, in the sentence and in the solution. In 28 of some 6,000 branches
        the fields call a version good that another one leaves out. For CVE-2023-36844 the field has 21.2R3-S6, and the sentence and
        the solution have 21.2R3-S7. The higher service release counts then, and between two maintenance releases nobody knows."""
        evolved = system.scheme == "junos-evo"
        named: dict[object, set[str]] = {}
        for found in _JUNOS_NAMES.finditer(words):
            version = found.group(0)
            if version.endswith("EVO") == evolved and (key := parse(system.scheme, version)) is not None:
                named.setdefault(key[0], set()).add(version)
        for good in sorted({end for _, end in said.ranges if end} | {start for start, _ in said.repaired}):
            key = parse(system.scheme, good)
            others = named.get(key[0], set()) if key else set()
            head = good.partition("-S")[0].removesuffix("-EVO")
            alike = {v for v in others if v.partition("-S")[0].removesuffix("-EVO") == head}
            above = {v for v in others if compare(system.scheme, good, v) == -1}
            if not above or "R" not in good or any(compare(system.scheme, v, good) in (-1, 0) for v in alike) or all(compare(system.scheme, v, good) in (-1, 0) for v in others):
                continue
            first = min(above, key=lambda v: parse(system.scheme, v) or ())
            self.notes.add(f"{system.id}: {FEWER}", f"CVE-{cve}: {good} in the fields, {', '.join(sorted(others))} in the words")
            if first in alike:
                said.ranges = {(a, first if b == good else b) for a, b in said.ranges}
            if any(start == good for start, _ in said.repaired):
                said.repaired = {(a, b) for a, b in said.repaired if a != good} | {(first, "")}
                if first not in alike:
                    said.unsure.add(good)

    def spoken(self, system: System, said: Said, parts: list[str]) -> bool:
        """Put the sentences about one system into said. False when they name no version of it."""
        any_ = False
        for part in parts:
            item = sentences.affected(part)
            any_ |= not item.empty
            said.open |= item.unsure or item.empty
            said.listed |= {v for v in item.listed if parse(system.scheme, v)}
            for whole in item.branches:
                said.ranges.add((f"{whole}.0", ""))
            for end in item.before:
                first = f"{end.split('-')[0].rpartition('.')[0]}.0"
                if compare(system.scheme, first, end) == -1:
                    said.ranges.add((first, end))
                    said.repaired.add((end, ""))
            for first, last in item.ranges:
                self._between(system, said, first, last)
        return any_

    def _phrases(self, system: System, said: Said, words: str) -> bool:
        """The sentences of F5 ("15.0.0-15.0.1.3, 14.1.x before 14.1.4") and of Juniper ("13.3 prior to 13.3R4-S11, 13.3R9")."""
        found: list[tuple[str, str]] = []
        if system.scheme == "bigip":
            for part in re.split(r"\s*,\s*(?:and\s+)?|\s+and\s+", re.sub(r"^(?:F5 )?BIG-IP\s+", "", words)):
                if match := re.fullmatch(r"([0-9.]+)\s*-\s*([0-9.]+)", part):
                    found.append((match.group(1), self.behind(system, match.group(2))))
                elif match := re.fullmatch(r"([0-9]{2})(?:\.([0-9]{1,2}))?\.x before ([0-9.]+)", part):
                    found.append((first_of_line(system.scheme, match.group(3)), match.group(3)))
                elif match := re.fullmatch(r"(?:all versions of )?([0-9]{2}\.[0-9]{1,2})\.x", part):
                    found.append((f"{match.group(1)}.0", ""))
                elif parse(system.scheme, part) is not None:
                    said.listed.add(part)
                else:
                    return False
        elif match := re.fullmatch(r"([0-9.X]+)(?: versions)? prior to (.+)", words):
            ends = [end.strip() for end in match.group(2).split(",")]
            if any(parse(system.scheme, end) is None or compare(system.scheme, match.group(1), end) != -1 for end in ends):
                return False
            top = max(ends, key=lambda end: parse(system.scheme, end) or ())
            found = self.spans(system, match.group(1), top, [{"at": end, "status": "unaffected"} for end in ends])
        if any(parse(system.scheme, a) is None or (b and parse(system.scheme, b) is None) for a, b in found):
            return False
        for a, b in found:
            if b and compare(system.scheme, a, b) != -1:
                x, y = parse(system.scheme, a), parse(system.scheme, b)
                if x is None or y is None or not x[0] < y[0]:
                    return False
                said.ranges |= {(a, ""), (first_of_line(system.scheme, b), b)}  # "13.0.0-13.1.1.4": two branches
                continue
            said.ranges.add((a, b))
        return bool(found or said.listed)

    def _older(self, system: System, said: Said, words: str) -> bool:
        """ "7.0.1-5161 and older versions", "R81.20 with Jumbo Hotfix Take 130 or below", and lists of releases without support.

        "Older" is read inside of the line. Older lines have versions of their own in these records, or no repair at all.
        """
        if system.id == "gaia" and re.fullmatch(r"R[0-9.]+(?:(?:, | and |, and )R[0-9.]+)+\.?", words):
            for release in re.findall(r"R[0-9]{2}(?:\.[0-9]{2})?", words):
                said.ranges.add((release, ""))
            return True
        if system.id == "gaia" and (match := re.fullmatch(r"All releases from (R[0-9.]+) and below", words)) and match.group(1) in _GAIA:
            said.ranges |= {(release, "") for release in _GAIA[: _GAIA.index(match.group(1)) + 1]}
            return True
        match = re.fullmatch(_OLDER[system.scheme].replace("{V}", r"[0-9R][0-9A-Za-z.\-]*?"), words)
        if match is None:
            return False
        version, more = match.group(1), match.group(2)
        if system.id == "gaia":
            if parse("gaia", version) is None:
                return False
            if more:
                said.ranges.add((version, self.behind(system, f"{version} {more}")))
            else:
                said.ranges.add((version, ""))  # a release without a take: all of it, "R80.40 (EOS)"
            return True
        if parse(system.scheme, version) is None:
            return False
        if more:
            said.ranges.add((first_of_line(system.scheme, version), self.behind(system, version)))
            said.open = True
        else:
            said.listed.add(version)
        return True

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
        if system.id == "panos" and entry.get("platforms") == ["Prisma Access"]:
            return  # the cloud service, which the maker updates himself. Its repairs have numbers of their own (CVE-2024-3393)
        default = entry.get("defaultStatus")
        if default == "affected":
            if self._good_only(system, said, entry.get("versions")):
                return
            said.doubts.add(DEFAULT)
        elif default != "unaffected":
            said.open = True
        for version in _versions(entry):
            if not isinstance(version, dict):
                version = {}
            if version.get("status") == "unaffected":
                said.repaired |= _good_lines(system.scheme, version)
                if (behind := _turns(version)) is None:
                    continue
                version = behind
            self.versions[system.id] += 1
            try:
                self._version(system, said, version)
            except _Unreadable as why:
                self.unreadable[system.id] += 1
                said.doubts.add(str(why))
            except STRANGE:  # "changes": 5. What was read of the record before stays, and every other version is unknown
                self.unreadable[system.id] += 1
                said.doubts.add(NOT_READ)

    def _good_only(self, system: System, said: Said, versions: Any) -> bool:
        """Ivanti names the repaired versions and calls everything else affected: "22.7R2.6 is unaffected".

        So everything before it in its branch is affected. A higher version of the branch holds the repair too. About
        other branches the record cannot be read letter by letter: it would call every later branch affected.
        """
        if system.scheme != "ivanti" or not isinstance(versions, list) or not versions:
            return False
        good = [text(v.get("version")) for v in versions if isinstance(v, dict) and v.get("status") == "unaffected" and not v.get("lessThan") and not v.get("lessThanOrEqual")]
        self.versions[system.id] += len(versions)
        if len(good) != len(versions) or any(parse(system.scheme, v) is None for v in good):
            self.unreadable[system.id] += len(versions)
            said.doubts.add(NOT_READ)
            return True
        for version in sorted(good, key=lambda v: parse(system.scheme, v) or ()):
            first = first_of_line(system.scheme, version)
            if compare(system.scheme, first, version) == -1 and not any(compare(system.scheme, first, a) == 0 for a, _ in said.ranges):
                said.ranges.add((first, version))  # with 12.10.0.0 as the first good one, the branch 12.10 never had the flaw
        said.repaired |= good_after(system.scheme, set(good))
        said.doubts.add(FIXED_ONLY)
        return True

    def _version(self, system: System, said: Said, version: dict[str, Any]) -> None:
        if any(not isinstance(version.get(key) or "", str) for key in ("version", "lessThan", "lessThanOrEqual")):
            raise _Unreadable(NOT_READ)  # an end that is no text would look like no end
        start, below, last = (text(version.get(key)) for key in ("version", "lessThan", "lessThanOrEqual"))
        for value in (start, below, last):
            if value and not PRINTABLE.fullmatch(value):
                raise _Unreadable(CHARACTERS)
        if system.id == "bigip":
            self._engineering(said, version)
        start, below, last = (system.clean(value) for value in (start, below, last))
        if not SCHEMES[system.scheme].ordered:
            if below or last or parse(system.scheme, start) is None:
                raise _Unreadable(NOT_READ)
            said.listed.add(start)
            return
        if not below and not last and version.get("changes"):
            # A start and the points where the status changes, without an end. Palo Alto's own site writes ranges like this.
            changes = version["changes"]
            said.ranges.update(self.spans(system, self._start(system, start, ""), "", changes))
            said.repaired |= good_after(system.scheme, {at.strip() for change in changes if change["status"] == "unaffected" for at in text(change.get("at")).split(",")})
            return
        if not below and not last:
            if bare := re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})(?:-EVO)?", start) if system.scheme in _WHOLE else None:
                # "22.3", and the sentence says "all versions of 22.3". It is the name of the branch and no version of it.
                said.whole.add(_BRANCHES[system.scheme].format(*bare.groups()) + ("-EVO" if start.endswith("-EVO") else ""))
                return
            if system.scheme in _PHRASES and parse(system.scheme, start) is None:
                if not self._phrases(system, said, start):
                    raise _Unreadable(NOT_READ)
                return
            branch = re.fullmatch(r"([0-9]{1,2}\.[0-9]{1,2})(?:\.\*|\.x)", start)
            if system.scheme == "panos" and re.fullmatch(r"[0-9]+\.[0-9]+\.0", start):
                # "10.2.0" without an end is the whole branch: no repair is out yet (CVE-2026-0281, and the CSAF document says ">=10.2.0").
                said.ranges.add((start, ""))
                return
            if system.scheme in _OLDER:
                if not self._older(system, said, start):
                    raise _Unreadable(NOT_READ)
            elif branch and system.scheme in ("fortios", "panos"):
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
            if below != "*" and not re.match(re.escape(below.rstrip(".*")) + r"(?![0-9])", first):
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
            if not SCHEMES[system.scheme].patch or any(parse(system.scheme, part) is None for part in several):
                raise _Unreadable(NOT_READ)
            if len({(parse(system.scheme, part) or ((),))[0] for part in several}) > 1:
                raise _Unreadable(SEVERAL)
            changes = [*(changes or []), *({"at": part, "status": "unaffected"} for part in several)]
            below = max(several, key=lambda part: parse(system.scheme, part) or ())
        end = below or self.behind(system, last)
        if last and not below and SCHEMES[system.scheme].patch:
            for at in (at.strip() for change in changes or [] if isinstance(change, dict) and change.get("status") == "unaffected" for at in text(change.get("at")).split(",")):
                # "up to and including 9.0.2" and good from 9.0.2 on (CVE-2019-1575). A hotfix of an older release is no contradiction.
                if compare(system.scheme, at, last) == 0 or (SCHEMES[system.scheme].patch not in at and compare(system.scheme, at, last) == -1):
                    said.ranges.add((self._start(system, start, end), end))
                    raise _Unreadable(AGAINST)
        if system.scheme == "netscaler" and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,4}", end) and re.match(r"[0-9]{1,2}\.[0-9]", start):
            branch_, _, fips = start.partition(" ")  # "13.1", below "48.47"
            end = f"{branch_}-{end}" + (" FIPS" if fips else "")
        if parse(system.scheme, end) is None:
            raise _Unreadable(NOT_READ)
        first = self._start(system, start, end)
        for a, b in self.spans(system, first, end, changes):
            said.ranges.add((a, b))
        if start in ("0", "", "unspecified") and system.scheme in ("junos", "junos-evo"):  # "all versions before 21.2R3-S9"
            said.ranges.update((older, "") for older in _JUNOS if (parse(system.scheme, older) or ((),))[0] < (parse(system.scheme, end) or ((),))[0])
        if last and not below and system.end_is_open:
            said.unsure.add(end)
        if system.names_repair:
            if _ENGINEERING.fullmatch(text(version.get("lessThan"))):
                said.unsure.add(end)  # the version is the same with and without the hotfix, and a later release is not named
            else:
                good = {at.strip() for change in changes or [] if change["status"] == "unaffected" for at in text(change.get("at")).split(",")}
                said.repaired |= good_after(system.scheme, good | (set(several) if below else set()))

    @staticmethod
    def _engineering(said: Said, version: dict[str, Any]) -> None:
        """The hotfixes that a record of F5 names as the repair. The release with one says the same version as without it."""
        changes = version.get("changes")
        named = [version.get("lessThan"), *(c.get("at") for c in changes or [] if isinstance(changes, list) and isinstance(c, dict) and c.get("status") == "unaffected")]
        for name in named:
            if match := _ENGINEERING.fullmatch(text(name)):
                release = ".".join((match.group(2).split(".") + ["0"])[:4])
                said.unless.add((f"Hotfix-BIGIP-{match.group(2)}{match.group(3)}-ENG", WHERE_BIGIP, release, release + ".1"))

    def behind(self, system: System, last: str) -> str:
        """The version right behind the last affected one. "Up to and including 7.4.3" is "below 7.4.4"."""
        after = SCHEMES[system.scheme].after
        if system.scheme == "netscaler" and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,4}", last):
            head, _, build = last.rpartition(".")  # "73.32", and the branch stands in another field
            return f"{head}.{int(build) + 1}"
        if after is None or parse(system.scheme, last) is None:
            raise _Unreadable(NOT_READ)
        return after(last)

    def _start(self, system: System, start: str, end: str) -> str:
        """The first affected version. 0 and a bare branch stand for the beginning of the branch of the end."""
        key = parse(system.scheme, end) if end else None
        branch = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})(?:\.\*|(?:\.x){1,2})?( FIPS)?", start)
        if system.scheme == "vsphere" and key is not None and re.fullmatch(rf"{key[0][0]}\.x", start):
            first = first_of_line(system.scheme, end)  # "7.x", below 7.0 U1c
        elif branch and system.scheme in _BRANCHES:
            first = _BRANCHES[system.scheme].format(branch.group(1), branch.group(2)) + (branch.group(3) or "")
        elif start in ("0", "", "unspecified") and key is not None and system.scheme in ("netscaler", "junos", "junos-evo", "eos"):
            first = first_of_line(system.scheme, end)  # every branch starts at 0 in these records
        elif system.scheme in ("junos", "junos-evo") and key is not None and re.fullmatch(r"[0-9]{2}\.[0-9]", start) and "X" in end:
            first = first_of_line(system.scheme, end)  # "15.1X49" with the branch written as "15.1"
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
        patch = SCHEMES[system.scheme].patch
        spans: list[tuple[str, str]] = []
        start: str | None = first
        for at, status in points:
            if status == "affected":
                start = start or at
                continue
            if start is None or compare(system.scheme, start, at) != -1:
                if not patch or patch in at:
                    continue
                start = None
                continue
            spans.append((start, at))
            start = None
            if patch and patch in at and at != end:
                # The hotfix repairs its own maintenance release. The next one is affected again, until a point of its own.
                start = _next_release(at)
        return spans

    def merge(self, system: System, cve: str, more: Said, feed: str, *, instead: bool = False) -> str:
        """Put in what a notice of the maker says. Returns what it did: "new", "filled", "same" or "kept".

        With instead, the notice is a newer copy of the record and takes its place.

        A record of the CVE List that gives every version an answer stays as it is. Otherwise both count: a version that one
        of them calls affected is affected, and the notice can say what the record leaves open.
        """
        old = self.said[system.id].get(cve)
        if instead and old is not None and (more.ranges or more.listed):
            # The copy on the site leaves out what an unnamed version means in old records (CVE-2024-3388), and the one in the list says it.
            more.open = more.open and (old.open or not (old.ranges or old.listed))
            if (old.ranges, old.listed, old.open, old.doubts) == (more.ranges, more.listed, more.open, more.doubts):
                return "same"
            more.by.add(feed)
            self.said[system.id][cve] = more
            return "filled"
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
        ranges = _chain(said.ranges) if system.scheme == "vsphere" else _hotfixes(system.scheme, said.ranges) if SCHEMES[system.scheme].patch else set(said.ranges)
        ranges |= _beside(system.scheme, said.words, ranges, said)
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
        unless_: dict[tuple[str, str, str, str], list[str]] = {}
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
            for limits in good:
                repaired.setdefault(limits, []).append(cve)
            for patch in said.unless:
                unless_.setdefault(patch, []).append(cve)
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
        if unless_:
            out["unless"] = [{"patch": patch, **({"where": where} if where else {}), "from": a, "below": b, "ids": ids} for (patch, where, a, b), ids in sorted(unless_.items())]
        return out

    @staticmethod
    def _loose(system: System, spans: set[tuple[str, str]], said: Said, good: set[tuple[str, str]]) -> list[str]:
        """The open ends that nothing settles: the highest one of each line, unless a repair begins there or the whole line is affected."""
        highest: dict[object, str] = {}
        fields = {branch(system.scheme, v) for v in (*(a for a, _ in said.ranges), *said.listed)}
        only_told = {end for _, end in said.words if end and branch(system.scheme, end) not in fields}  # "through 6.0.12", and the fields do not speak about 6.0
        for start in said.unsure | (only_told if system.end_is_open else set()):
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


# "21.2 versions prior to 21.2R3-S7", "from 22.4 before 22.4R2-S2, 22.4R3"
_JUNOS_NAME = r"[0-9]{2}\.[0-9]R[0-9]+(?:-S[0-9]+)?(?:-EVO)?"
_JUNOS_NAMES = re.compile(rf"(?<![0-9.]){_JUNOS_NAME}(?![0-9])")
_PRIOR = re.compile(rf"(?:prior to|before)\s+({_JUNOS_NAME}(?:\s*,\s*{_JUNOS_NAME})*)", re.IGNORECASE)

# Not "upcoming FortiOS version 7.4.4", which is not out, and not "AND Set the admin-host", where the version alone repairs nothing.
_UPGRADE = re.compile(r"[Uu]pgrade to (Forti[A-Za-z]+) versions?\s+([0-9]+\.[0-9]+\.[0-9]+)\s+or above\b")
_MORE = re.compile(r"(?<![A-Z])AND(?=\s|[A-Z][a-z])|\bnot suffice\b|must (?:also )?be (?:enabled|disabled|set|changed)")

# How a record writes the beginning of a branch, and the first version of it.
_BRANCHES = {"junos": "{}.{}", "junos-evo": "{}.{}", "eos": "{}.{}.0", "fortios": "{}.{}.0", "panos": "{}.{}.0", "netscaler": "{}.{}-0.0", "vsphere": "{}.{}.0-00000", "bigip": "{}.{}.0"}
_PANOS = ("7.1", "8.0", "8.1", "9.0", "9.1", "10.0", "10.1", "10.2", "11.0", "11.1", "11.2", "12.1")
_ENDED = re.compile(r"PAN-OS ([0-9]{1,2}\.[0-9]) \(EoL\)\s+Upgrade to a supported fixed version")
_OLDER_ENDED = re.compile(r"\bAll (?:other )?older\s+(?:unsupported\s+)?(?:PAN-OS\s+)?(?:versions?\s+)?Upgrade to a supported fixed version")
# Juniper has had four branches a year since 2017.
_JUNOS = ("12.3", "13.2", "13.3", "14.1", "14.2", "15.1", "16.1", "16.2", *(f"{year}.{quarter}" for year in range(17, 27) for quarter in range(1, 5)))
_GAIA = ("R77.30", "R80", "R80.10", "R80.20", "R80.30", "R80.40", "R81", "R81.10", "R81.20", "R82", "R82.10")
_PHRASES = ("bigip", "junos", "junos-evo")
# Where a bare "22.3" is the name of a branch. In the others it can be a version of its own.
_WHOLE = ("junos", "junos-evo", "vsphere", "netscaler", "bigip", "eos")
# Makers that write "7.0.1-5161 and older versions" and nothing else: (words in front, words behind the last affected version).
_OLDER = {
    "sonicos": r"(?:SonicWall )?(?:SonicOSv?|Gen[ 0-9]+)?\s*({V})(?:\s*,?\s*(and (?:earlier|older|below)(?: versions?)?))?\.?",
    "sma100": r"(?:SMA ?100|SRA|SMA)?\s*(?:Series)?\s*({V})(?:\s*(and (?:earlier|older|below)(?: versions?)?))?\.?",
    "sma1000": r"(?:SMA ?1000)?\s*({V})(?:\s*\(platform-hotfix\))?(?:\s*(and (?:earlier|older|below)(?: versions?)?))?\.?",
    "gaia": r"(?:Check Point )?({V})(?: \(EOS\))?(?: with Jumbo Hot[Ff]ix (?:Accumulator )?(Take [0-9]+)(?: (?:or|and) (?:below|lower|earlier))?)?\.?",
}


def _turns(version: dict[str, Any]) -> dict[str, Any] | None:
    """The affected part behind a good one. "10.2.0 below 10.2.8" is good, and its list of changes says "from 10.2.8 affected, from
    10.2.8-h19 good" (CVE-2024-3393). Without the list the flaw would be missed in 10.2.8."""
    changes = version.get("changes")
    if not isinstance(changes, list):
        return None
    turns = [c for c in changes if isinstance(c, dict) and c.get("status") == "affected"]
    if not turns:
        return None
    if len(turns) > 1:
        return {"version": "several parts of one range"}  # no version of any system: the flaw stays unknown
    return {"version": turns[0].get("at"), "status": "affected", "changes": [c for c in changes if c is not turns[0]]}


def _good_lines(scheme: str, version: dict[str, Any]) -> set[tuple[str, str]]:
    """What a record calls good by name, as (from, below) with "" for the end of the line.

    A whole branch is "10.1 All", "10.1.*", "12.1.x", "8.1.1 up to 8.1*" or "17.0.0 up to *", and "11.2.0" alone in PAN-OS,
    where the page of the maker says "None" beside "All". Juniper writes "0 up to 21.1R1" for all older branches.
    """
    start, below = text(version.get("version")), text(version.get("lessThan"))
    if version.get("lessThanOrEqual") or not SCHEMES[scheme].ordered or not isinstance(version.get("lessThan") or "", str):
        return set()
    if below == "All" and scheme == "panos":
        below = ""
    if (match := re.fullmatch(r"([0-9]{1,2}\.[0-9]{1,2})( All|\.\*|\.x)?", start)) and scheme in _BRANCHES and (match.group(2) or scheme in ("panos", "junos", "junos-evo")):
        start = _BRANCHES[scheme].format(*match.group(1).split("."))
    elif not below and not (scheme == "panos" and re.fullmatch(r"[0-9]+\.[0-9]+\.0", start)):
        return set()
    if below == "*" or (below.endswith("*") and re.match(re.escape(below.rstrip(".*x")) + r"(?![0-9])", start)):
        below = ""
    if start in ("0", "", "unspecified") and scheme in ("junos", "junos-evo"):
        end = parse(scheme, below)
        if end is None:
            return set()
        start = first_of_line(scheme, below)
        older = {(one, "") for one in _JUNOS if (parse(scheme, one) or ((),))[0] < end[0]}
        return older | ({(start, below)} if compare(scheme, start, below) == -1 else set())
    if parse(scheme, start) is None or (below and compare(scheme, start, below) != -1):
        return set()
    return {(start, below)}


def _beside(scheme: str, words: set[tuple[str, str]], ranges: set[tuple[str, str]], said: Said) -> set[tuple[str, str]]:
    """The part of a sentence that the fields leave out. It ends where the maker names a repair, and "6.4 all versions" also
    where the fields begin to speak about 6.4: a sentence is not always written again when a repair comes out."""
    out = set()
    for start, end in words:
        good = [a for a, _ in said.repaired if compare(scheme, start, a) in (-1, 0)]
        known = [] if end else [a for a in (*(a for a, _ in ranges), *said.listed) if compare(scheme, start, a) in (-1, 0)]
        stop = min(filter(None, (end, *good, *known)), key=lambda v: parse(scheme, v) or (), default="")
        if not stop or compare(scheme, start, stop) == -1:
            out.add((start, stop))
    return out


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
        patch = SCHEMES[scheme].patch
        # The highest one is good until the end of the line. In Junos that holds for a service release too: "before
        # 23.4R2-S8" is the whole answer for 23.4. Palo Alto always names the next maintenance release as well.
        for version in found if patch else found[-1:]:
            last = version == found[-1] and scheme != "panos"
            out.add((version, _next_release(version) if patch and patch in version and not last else ""))
    return out


AFFECTED, GOOD, UNKNOWN = "affected", "not affected", "unknown"


def unless(line: dict[str, Any], scheme: str, version: str) -> dict[str, list[str]]:
    """CVE -> the repairs that leave the version as it was and that can be in place on this version."""
    out: dict[str, list[str]] = {}
    for item in line.get("unless", []):
        start, below = item.get("from", ""), item.get("below", "")
        if (not start or compare(scheme, start, version) in (-1, 0)) and (not below or compare(scheme, version, below) == -1):
            for cve in item["ids"]:
                out.setdefault(cve, []).append(item["patch"])
    return out


def judge(line: dict[str, Any], scheme: str, version: str, patches: Collection[str] | None = None) -> dict[str, str]:
    """CVE -> answer for one version, by the line of a file. The order is the rule:

    1. A range or a listed version that holds it: affected.
    2. "repaired" that holds it: good.
    3. "unknown", "else_unknown" and "undetermined": unknown.
    4. A flaw that says nothing about the branch of the version: good when the branch is newer than every affected one, else unknown.
    5. A version between the last affected one of its branch and the first repaired one, in front of the first repaired one
       when nothing else is said about the branch, or behind the end of what is called good when nothing before it is
       affected: unknown. Any other: good.

    A version that the scheme cannot read is unknown everywhere.

    patches are the repairs that somebody has seen in place, None when nobody looked. One that "unless" names for a
    flaw ends it: good. The scanner has the same rule in internal/makers/judge.go, and vectors.py holds the two together.
    """
    out = _judge(line, scheme, version)
    seen = {patch.lower() for patch in patches or ()}
    out.update({cve: GOOD for cve, names in unless(line, scheme, version).items() if seen & {name.lower() for name in names}})
    return out


def _judge(line: dict[str, Any], scheme: str, version: str) -> dict[str, str]:
    parts = {name: line.get(name, []) for name in ("ranges", "repaired", "unknown")}
    listed, silent, undetermined = line.get("listed", {}), line.get("else_unknown", []), line.get("undetermined", [])
    named = {cve for items in parts.values() for item in items for cve in item["ids"]} | {cve for ids in listed.values() for cve in ids} | {*silent}
    here = branch(scheme, version)
    if here is None:
        return dict.fromkeys(named | {*undetermined}, UNKNOWN)
    affected: set[str] = set()
    good: set[str] = set()
    newest: dict[str, tuple[object, ...]] = {}  # the newest affected branch of a flaw
    # What is said about this branch: anything, affected before the version, affected after it, good after it, good up to a version before it.
    spoken, behind, ahead, later, ended = set(), set(), set(), set(), set()
    points = [(item["introduced"], item.get("fixed", ""), item["ids"]) for item in parts["ranges"]] + [(one, None, ids) for one, ids in listed.items()]
    for start, end, ids in points:
        there = branch(scheme, start)
        if SCHEMES[scheme].ordered:  # the trains of IOS XE are numbers or names, and nothing follows from their order
            for cve in ids:
                newest[cve] = max(newest.get(cve, there), there)  # type: ignore[type-var]
        order = compare(scheme, start, version)
        if _inside(scheme, version, start, end) if end is not None else order == 0:
            affected.update(ids)
        if there == here:
            spoken.update(ids)
            (ahead if order == 1 else behind).update(ids)
    for item in parts["repaired"]:
        if _inside(scheme, version, item["from"], item.get("below", "")):
            good.update(item["ids"])
        if branch(scheme, item["from"]) == here:
            spoken.update(item["ids"])
            if compare(scheme, item["from"], version) == 1:
                later.update(item["ids"])
            elif item.get("below") and compare(scheme, item["below"], version) in (-1, 0):
                ended.update(item["ids"])
    unknown = {*silent}
    for item in parts["unknown"]:
        if branch(scheme, item["from"]) == here:
            spoken.update(item["ids"])
        if _inside(scheme, version, item["from"], ""):
            unknown.update(item["ids"])
    out: dict[str, str] = {}
    for cve in named:
        if cve in affected:
            out[cve] = AFFECTED
        elif cve in good:
            out[cve] = GOOD
        elif cve in unknown or (cve in ended and cve not in behind) or (cve in later and (cve in behind or cve not in ahead)):
            out[cve] = UNKNOWN
        elif cve in spoken:
            out[cve] = GOOD
        else:
            out[cve] = GOOD if cve in newest and here > newest[cve] else UNKNOWN  # type: ignore[operator]
    out.update(dict.fromkeys(undetermined, UNKNOWN))
    return out
