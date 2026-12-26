"""python -m provaforge.attacked: how many of the flaws that CISA calls attacked does Provaset find? (docs/ATTACKED_FIRST.md 6)

    python -m provaforge.attacked --content DIR [--kev FILE] [--rows DIR]... [--before old.json]
                                  [--format text|json|md] [--list STATE] [--prove PATH-OF-PROVASET] [--play PATH-OF-LAB-DEVICES] [--fill DOCUMENT]...

"Finds" means that a machine with the flaw gets a line that names it. So a flaw
counts only when a file of the content says from which version on the program is
repaired, or that it is not, for the program that CISA means, in a release that
a host can have, on a platform where the engine can read the version.

Every flaw has exactly one state, the first of STATES that fits. The numbers
come from this program and are typed by nobody. No model is asked, and the only
connection is the download of CISA's list when no file is given.

Exit status: 0 nothing was lost and nothing has to be looked at. 1 a flaw that
was found is not any more, or a pair of names or a new flaw waits for a person.
2 an input is missing, broken or too old, or the states do not add up.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

import yaml

from . import config, schemas
from .bundles import files
from .bundles.download import Downloads
from .bundles.model import CVE_RE, FeedError, short_id
from .cvelist import programs as windows_programs
from .cvelist.devices import SYSTEMS
from .lists import attacked as kev_list
from .programs import machine
from .programs.write import DISTRO as LINUX_PROGRAMS
from .util import PipelineError, info, parse_json, parse_rfc3339, read_json, sha256_hex, utc_now

ROOT = Path(__file__).resolve().parents[2]
PLAN, NAMES = ROOT / "docs" / "research" / "attacked", ROOT / "content" / "attacked.yaml"
FORMAT = 1

FOUND, NO_WAY, LINE, UNKNOWN, LOOK, OTHER, NEVER_AFFECTED, NEVER, OPEN = STATES = (
    "found", "no way in", "line", "unknown", "look at this pair", "other program", "never affected", "never", "open",
)  # fmt: skip
MEANING = {
    FOUND: "A machine with the flaw gets a line that names it",
    NO_WAY: "The data is there, and the engine cannot read the version on this platform",
    LINE: "The machine gets a line that says that nobody repairs it any more, and the line does not name the flaw",
    UNKNOWN: "The data only says that nobody knows",
    LOOK: "The name of the program is not the one that CISA uses, and no person or agent has looked at the pair",
    OTHER: "The data is about another program with the same number",
    NEVER_AFFECTED: "The data only says that the program does not have the flaw, or speaks about a development line that no host has",
    NEVER: "Out of reach, with the reason in content/attacked.yaml",
    OPEN: "Nothing",
}


@dataclass(frozen=True)
class Way:
    """Something whose versions the engine reads, with the Go test that shows it.

    ecosystem is the one in the header of a rows file. distros are the names that such a file has in "distro": the
    distribution, the system, the program of a file about one program ("exchange-15.2"), or the kind of a library
    ("maven"). For a file about many programs it is the name of the program, the "package" of its line. A model
    without support has the ecosystem "model" and its id, or "*" for a way that reads every model.

    reads is a pattern for the versions that the way can say, where it cannot say all of them. A flaw counts only when
    the range of a row begins with one, or the listed version is one.

    A program is looked for on Linux by one reader and on Windows by another one, whose tests stand in internal/document.
    """

    ecosystem: str
    distros: tuple[str, ...]
    test: str  # file and function
    reads: str = ""

    @property
    def system(self) -> str:
        """The system of the machine that a program is looked for on."""
        return "windows" if self.test.startswith("internal/document/") else "linux"


WAYS = (
    Way("deb", ("debian",), "internal/rows/host_test.go TestVersionsDecide"),
    Way("deb", ("debian",), "internal/rows/elts_test.go TestDebianAfterItsEnd"),
    Way("deb", ("ubuntu",), "internal/rows/origin_test.go TestBuildsFromElsewhere"),
    Way("rpm", ("rhel",), "internal/rows/host_test.go TestMinorReleaseRows"),
    Way("rpm", ("almalinux", "rocky", "azurelinux", "mariner"), "internal/origin/rpmfamilies_test.go TestOriginOfOtherRPMFamilies"),
    Way("rpm", ("sles", "sles_sap", "sled", "sl-micro", "sle-micro", "opensuse-leap"), "internal/rows/morelinux_test.go TestABinaryPackageAnswersBeforeItsSource"),
    Way("rpm", ("opensuse-tumbleweed",), "internal/rows/morelinux_test.go TestADistributionWithoutReleases"),
    Way("rpm", ("amzn",), "internal/rows/amazon_test.go TestAmazonLinux"),
    Way("apk", ("alpine",), "internal/rows/host_test.go TestVersionsDecide"),
    # From a file that the machine wrote about itself. No Windows Server was tried yet.
    Way("windows", ("windows-server", "windows-client"), "internal/scan/recorded_test.go TestRecordedWindowsMachines"),
    # Programs that no distribution packages. The names are those of internal/collect/programtable.go.
    Way("program", machine.names(), "internal/collect/programs_test.go TestProgramsSideBySide"),
    # Libraries of applications, by their names. One that no running process has open is reported as a possibility.
    Way("lib", ("composer", "maven", "npm", "pypi"), "internal/collect/libraries_test.go TestLibraries"),
    # Devices. docs/DEVICES.md says for each one whether a real device, a simulator or only written answers were tried.
    Way("device", ("vcenter", "esxi"), "internal/device/web_test.go TestVSphere"),
    Way("device", (
        "fortios", "fortimanager", "fortianalyzer", "fortimail", "fortiweb", "fortiadc", "fortiauthenticator", "fortivoice", "fortisandbox",
        "netscaler", "panos", "bigip", "asa", "ftd", "ios", "iosxe", "iosxr", "nxos", "cisco-secure-email", "junos", "junos-evo", "eos",
        "sma100", "sma1000", "ivanti-connect-secure", "ivanti-policy-secure", "sfos", "dsm", "qts", "quts-hero", "routeros",
    ), "internal/device/snmp_test.go TestSystemsOverSNMP"),
    Way("device", ("ivanti-epmm", "fmc"), "internal/device/https_test.go TestDevicesWithAPassword"),
    Way("device", ("ise", "gaia", "sdwan-manager", "sdwan-controller"), "internal/device/shell_test.go TestCommandLines"),
    # The model that a device announces over UPnP. No real router or camera was tried yet.
    Way("model", ("*",), "internal/device/upnp_test.go TestAnnouncedModel"),
    # SonicOS 7 told a revision and no build in the only recording of a real device: "SonicOS 7.0.1-R1456".
    Way("device", ("sonicos",), "internal/device/snmp_test.go TestSystemsOverSNMP", reads=r"[56]\."),
    # Programs of a recorded Windows, by name. Only those stand here whose place is described by the maker or in a public
    # installer manifest (docs/research/platforms/windows-programs.md). The recorder looks for more, and nobody knows yet
    # whether it finds them: they come here when test W6 has seen them. No machine with any of them was tried yet.
    Way("program", ("exchange-15.0", "exchange-15.1", "exchange-15.2"), "internal/document/programs_test.go TestProgramsOfARecordedMachine"),
    Way("program", ("mssql-2014", "mssql-2016", "mssql-2017", "mssql-2019", "mssql-2022", "mssql-2025"), "internal/document/programs_test.go TestVersionsGetTheFormOfTheRows"),
    Way("program", ("sharepoint-2016", "sharepoint-2019", "sharepoint-se"), "internal/document/programs_test.go TestSharePointAndItsWizard"),
    Way("program", ("microsoft-365-apps", "office-2019", "office-ltsc-2021", "office-ltsc-2024"), "internal/document/programs_test.go TestOffice"),
    Way("program", ("dotnet-framework", "dotnet-runtime"), "internal/document/programs_test.go TestDotnetAndVisualStudio"),
    Way("program", ("defender-engine", "defender-platform", "app-installer", "apex-one", "telerik-ui"), "internal/document/programs_test.go TestProgramsOfARecordedMachine"),
    Way("program", (
        "7-zip", "acrobat", "acrobat-2017", "acrobat-2020", "citrix-storefront", "citrix-workspace-app", "firefox", "firefox-esr", "google-chrome", "microsoft-edge", "notepad-plus-plus", "plex-media-server", "teamviewer", "trueconf-client",
        "veeam-backup-replication", "whatsup-gold", "winrar", "wps-office", "ws-ftp-server",
    ), "internal/document/programs_test.go TestProgramsOfARecordedMachine"),
    # Programs without support: a machine with one gets a line that names no flaw, so none of them counts as found. The names
    # of old Office, Flash and Silverlight in the list of installed programs are not checked. The retired ones have their id here.
    Way("program", (
        "acrobat-9", "acrobat-10", "acrobat-11", "flash-player", "internet-explorer-10", "office-xp", "office-2003", "office-2007", "office-2010", "office-2013", "office-2016",
        "office-equation-editor", "silverlight",
    ), "internal/document/programs_test.go TestProgramsOfARecordedMachine"),
)  # fmt: skip
# Flaws of Windows that no update repairs: the rows name them without a build, and a setting of the machine decides. The Go
# test that shows it.
BY_SETTING = {"2013-3900": "internal/windows/settings_test.go TestTheSettingDecidesAfterTheUpdate"}
READABLE = {(way.ecosystem, distro) for way in WAYS for distro in way.distros}
# A file about programs on one system only. Two files can have one name: Chrome on Windows has flaws that Chrome on Linux
# does not have, and the engine asks each file only about its own system (Data.About in internal/rows/makers.go).
ONLY_ON = {LINUX_PROGRAMS: "linux", windows_programs.DISTRO: "windows"}
_LOOKED_FOR = {system: {name for way in WAYS if way.ecosystem == "program" and way.system == system for name in way.distros} for system in ("linux", "windows")}
_READS = {(way.ecosystem, distro): way.reads for way in WAYS for distro in way.distros if way.reads}
# Lines that their distribution develops on. Their rows stand in the content, and no host has them.
DEVELOPING = {("debian", "sid"), ("alpine", "edge")}

# --- names -----------------------------------------------------------------------------------

# Words that many products share. Two names that have only one of these in common are two products.
_GENERIC = frozenset(
    "and application applications client common component components core desktop device devices edition engine enterprise for framework free gateway group inc kernel library libraries "
    "linux manager management multiple network networks open platform plugin product products professional project remote security server service services software source suite system "
    "systems the tool tools utility web version hat red foundation technologies technology data".split()
)
# Makers of many programs. Their name alone does not make two programs one: apache2 is not Tomcat.
_HOUSES = frozenset("adobe apache cisco google ibm microsoft oracle vmware".split())
# "linux" says nothing in "Red Hat Enterprise Linux" and everything in "Linux Kernel".
_LINUX = re.compile(r"linux(?:-|$)|kernel(?:-|$)")


def words(text: str) -> set[str]:
    """The words of a name that tell products apart: "apache2" is apache, "libwebp" is webp too, and "MozillaFirefox" is two words."""
    found = {w for w in re.findall(r"[a-z]+", text.lower()) if len(w) > 2}
    found |= {w.lower() for w in re.findall(r"[A-Z][a-z]{4,}", text)}  # shorter parts say nothing: PackageKit is not WebKit
    found |= {w.removeprefix("lib") for w in found if w.startswith("lib") and len(w) > 5}
    return found - _GENERIC


def alike(package: str, vendor: str, product: str) -> bool:
    """Whether a package shares a word with the product that CISA names."""
    if vendor.lower() == "linux" and "kernel" in product.lower():
        return bool(_LINUX.match(package.removeprefix("binary:")))
    shared = words(package) & words(f"{vendor} {product}")
    return bool(shared - _HOUSES) or bool(shared and not words(product) - _HOUSES)


# The maker behind a file that is made from the maker's own records and notices.
_MAKERS = {"palo_alto": "palo alto networks", "checkpoint": "check point"}
_BY_SYSTEM = {**{system.id: {_MAKERS.get(cna, cna) for cna in system.cnas} for system in SYSTEMS}, "macos": {"apple"}}
_BY_SYSTEM["routeros"].add("mikrotik")  # MikroTik numbers no flaws itself: others do it
_BY_SYSTEM["ivanti-connect-secure"].add("pulse secure")  # its name until 2020


# --- what the files say ----------------------------------------------------------------------

POSITIVE, OPEN_ANSWER, GOOD = "affected", "unknown", "not affected"
ENDED = "without support"  # of a table and not of a file: the machine gets a line that names no flaw


@dataclass(frozen=True)
class Statement:
    """What one line of one file says about one flaw."""

    answer: str  # POSITIVE, OPEN_ANSWER, GOOD or ENDED
    package: str
    where: str  # "debian 12"
    readable: bool  # the engine can read the version there
    developing: bool = False
    own: bool | None = None  # made by the maker of the program (_belongs says whether CISA means it). None: compare the names
    status: str = ""  # fixed, unfixed ... for the proof
    version: str = ""
    file: str = ""
    module: str = ""
    ecosystem: str = ""
    start: str = ""  # of a range


def on(where: str, package: str, system: str) -> bool:
    """Whether the engine looks for a program on this system and asks this file about it there."""
    return ONLY_ON.get(where.partition(" ")[0], system) == system and package.partition(" ")[0] in _LOOKED_FOR[system]


def _says(ecosystem: str, distro: str, name: str, version: str) -> bool:
    """Whether the engine can read this version there."""
    if ecosystem == "program" and distro in ONLY_ON and name not in _LOOKED_FOR[ONLY_ON[distro]]:
        return False
    key = (ecosystem, name)
    return key in READABLE and (key not in _READS or re.match(_READS[key], version) is not None)


def _ids(value: Any) -> Iterator[tuple[str, str]]:
    """(version, id) of a list of ids, or of a table version -> ids."""
    for version, ids in value.items() if isinstance(value, dict) else (("", value),):
        for one in ids:
            yield version, one


# Members of a line about a package, and what they mean for a machine that has it.
_ANSWERS = {
    "fixed": POSITIVE, "fixed_subscription": POSITIVE, "unfixed": POSITIVE, "listed": POSITIVE, "not_affected": GOOD,
    "undetermined": OPEN_ANSWER, "else_unknown": OPEN_ANSWER, "since": OPEN_ANSWER, "day": POSITIVE,  # a machine without an update since that day has the flaw
}  # fmt: skip


def rows_file(raw: bytes, path: str, taken_back: Callable[[str, str, str], bool] = lambda package, module, cve: False) -> Iterator[tuple[str, Statement]]:
    """(id, statement) of every line of a rows file, whatever its ecosystem."""
    first, *rest = raw.splitlines()
    head = parse_json(first)
    ecosystem, distro, release = str(head.get("ecosystem")), str(head.get("distro")), str(head.get("release"))
    where, developing = f"{distro} {release}", (distro, release) in DEVELOPING
    own = None if ecosystem in ("deb", "rpm", "apk") else True
    many = ecosystem == "program" and "name" not in head  # one line for each program, and not for each branch of one
    for text in rest:
        line = parse_json(text)
        name = str(line["package"])
        kind = name if many else distro
        if own is None:
            package = ("binary:" if line.get("package_kind") == "binary" else "") + name
        elif many or ecosystem == "lib":
            package = f"{name} {line.get('name') or ''}".strip()
        else:
            package = name if ecosystem == "windows" else distro
        row = name if many or ecosystem in ("deb", "rpm", "apk", "windows", "lib") else distro  # as a revoked row names it
        module = str(line.get("module") or "")
        for key, answer in _ANSWERS.items():
            for version, cve in _ids(line.get(key) or []):
                if not taken_back(row, module, cve):
                    if ecosystem == "windows" and key == "undetermined" and cve in BY_SETTING:
                        yield cve, Statement(POSITIVE, package, where, _says(ecosystem, distro, kind, version), developing, own, "setting", version, path, module, ecosystem)
                        continue
                    yield cve, Statement(answer, package, where, _says(ecosystem, distro, kind, version), developing, own, key, version, path, module, ecosystem)
        for item in line.get("ranges") or []:
            for cve in item["ids"]:
                if not taken_back(row, module, cve):
                    start = str(item.get("introduced") or "")
                    yield cve, Statement(POSITIVE, package, where, _says(ecosystem, distro, kind, start), developing, own, "ranges", str(item.get("fixed") or ""), path, module, ecosystem, start)


def without_support(index: dict[str, Any]) -> Iterator[tuple[str, Statement]]:
    """What the tables of an index say: the attacked flaws that name a release, a model or a program without support."""
    systems = {distro: ecosystem for ecosystem, distro in READABLE if ecosystem not in ("program", "lib", "model")}
    for entry in index.get("platforms") or []:
        for cve in entry.get("attacked") or []:
            yield str(cve), Statement(ENDED, entry["distro"], f"{entry['distro']} {entry['release']}", entry["distro"] in systems, own=True, status="platforms", file="platforms")
    for entry in index.get("retired") or []:
        names = (entry["id"], "*") if entry["kind"] == "model" else entry["matches"]
        for cve in entry.get("attacked") or []:
            yield str(cve), Statement(ENDED, entry["id"], entry["name"], any((entry["kind"], name) in READABLE for name in names), own=True, status="retired", file="retired")


def detection_file(document: dict[str, Any], path: str) -> list[Statement]:
    """What a single detection says: its own flaw, for every release of which it names versions."""
    out = [Statement(POSITIVE, "", str(document["id"]), True, own=True, status="detection", file=path)]
    for row in (document.get("applicability") or {}).get("rows") or []:
        if row.get("ecosystem") in ("deb", "rpm", "apk") and row.get("status") != "not_affected":
            package = ("binary:" if row.get("package_kind") == "binary" else "") + str(row["package"])
            out.append(Statement(POSITIVE, package, f"{row['distro']} {row['release']}", True, False, True, "detection", str(row.get("fixed") or ""), path, str(row.get("module") or ""), str(row["ecosystem"])))
    return out


def _list_file(raw: bytes, path: str) -> Iterator[tuple[str, Statement]]:
    """The lists of makers and publishers that name versions or patches. No scanner reads them."""
    first, *rest = raw.splitlines()
    name = str(parse_json(first).get("list"))
    if name == "oracle-patches":
        for text in rest:
            line = parse_json(text)
            for product in sorted({p for a in line["advisories"] for p in a["products"]}):
                yield str(line["id"]), Statement(POSITIVE, f"Oracle {product}", name, False, file=path)
        return
    if not name.startswith("maker-") and name not in ("server-software", "libraries", "industrial"):
        return
    for text in rest:
        line = parse_json(text)
        program = " ".join(filter(None, (str(line["id"]), str(line.get("name") or ""), str(line.get("vendor") or ""))))
        for flaw in line["flaws"]:
            for cve in flaw.get("cve") or []:
                yield str(cve), Statement(POSITIVE, program, name, False, file=path)


@dataclass
class Content:
    """What a scanner loads from a content directory, as far as the count needs it."""

    said: dict[str, list[Statement]] = field(default_factory=lambda: defaultdict(list))
    generated: str = ""
    signed: bool = False
    files: int = 0

    def add(self, statements: Iterable[tuple[str, Statement]], wanted: set[str]) -> None:
        for cve, statement in statements:
            if cve in wanted:
                self.said[cve].append(statement)


def read_content(directory: Path, wanted: set[str]) -> Content:
    """The files that the index lists, checked as the scanner checks them. What the index takes back does not count."""
    path = Path(directory) / "index.json"
    index = read_json(path)
    if errors := schemas.schema_errors(schemas.INDEX_REF, index):
        raise PipelineError(f"{path} is no content index: {errors[0]}")
    out = Content(generated=index["generated_at"], signed=(Path(directory) / "index.json.sig").is_file())
    withdrawn = {short for entry in index.get("withdrawn") or [] if (short := short_id(entry["id"]))}
    revoked = set(index.get("revoked") or [])
    rows_back = {(r["distro"], r["release"], r["package"], r.get("module") or "", short_id(r["id"])) for r in index.get("revoked_rows") or []}
    for entry in index["entries"]:
        if entry["id"] in revoked:
            continue
        text = (Path(directory) / entry["path"]).read_bytes()
        if sha256_hex(text) != entry["sha256"]:
            raise PipelineError(f"{entry['path']} is not the file that its entry describes")
        document = parse_json(text)
        out.files += 1
        said = detection_file(document, entry["path"])
        for name in (document.get("id"), *(document.get("aliases") or [])):
            if short := short_id(name):
                out.add(((short, one) for one in said), wanted)
    for entry in index.get("bundles") or []:
        if entry["kind"] != "rows":
            continue
        raw = files.raw_of(Path(directory), entry)
        place = (entry["distro"], entry["release"])
        out.add(rows_file(raw, entry["path"], lambda package, module, cve, place=place: (*place, package, module, cve) in rows_back), wanted)  # type: ignore[misc]
        out.files += 1
    out.add(without_support(index), wanted)
    for cve in withdrawn:
        out.said.pop(cve, None)
    return out


MAX_FILE_BYTES = 256 * 1024 * 1024


def read_prepared(directories: Iterable[Path], wanted: set[str]) -> Content:
    """Rows files and lists that no index lists."""
    out = Content()
    for directory in directories:
        found = sorted(Path(directory).rglob("*.jsonl.gz"))
        if not found:
            raise PipelineError(f"{directory} holds no file that ends with .jsonl.gz")
        for path in found:
            try:
                with gzip.open(path, "rb") as handle:
                    raw = handle.read(MAX_FILE_BYTES + 1)
                if len(raw) > MAX_FILE_BYTES:
                    raise ValueError(f"more than {MAX_FILE_BYTES} bytes")
                kind = parse_json(raw.partition(b"\n")[0]).get("kind")
                if kind == "rows":
                    out.add(rows_file(raw, path.name), wanted)
                elif kind == "list":
                    out.add(_list_file(raw, path.name), wanted)
                else:
                    continue
            except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError) as exc:
                raise PipelineError(f"{path} cannot be read: {type(exc).__name__}: {exc}") from None
            out.files += 1
    return out


# --- the hand list ---------------------------------------------------------------------------


@dataclass
class Names:
    """content/attacked.yaml: what somebody has looked at."""

    same: set[tuple[str, str]] = field(default_factory=set)  # (package, CISA's product), both lower case
    other: dict[tuple[str, str], str] = field(default_factory=dict)  # (id or "", package or "*") -> why
    never: list[tuple[str, str, str]] = field(default_factory=list)  # (id or "", product or "", why)

    def other_for(self, cve: str, package: str, like: bool) -> str:
        """Why a package is another program. "*" speaks for those that share no word with CISA's product, "**" for all."""
        return self.other.get((cve, package)) or self.other.get(("", package)) or self.other.get((cve, "**")) or ("" if like else self.other.get((cve, "*"), ""))

    def never_for(self, cve: str, product: str) -> str:
        return next((why for one, name, why in self.never if one == cve or (name and name == product.lower())), "")


def read_names(path: Path) -> Names:
    try:
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        out = Names()
        if not isinstance(document, dict) or set(document) - {"same_program", "other_program", "never"}:
            raise ValueError("only same_program, other_program and never are known")
        for entry in document.get("same_program") or []:
            _keys(entry, {"packages", "product", "why"})
            out.same.update((str(package), str(entry["product"]).lower()) for package in entry["packages"])
        for entry in document.get("other_program") or []:
            _keys(entry, {"id", "package", "why"}, need={"package", "why"})
            if entry["package"] in ("*", "**") and "id" not in entry:
                raise ValueError(f"{entry}: every package of every flaw is no answer")
            out.other[(_id(entry["id"]) if "id" in entry else "", str(entry["package"]))] = str(entry["why"])
        for entry in document.get("never") or []:
            _keys(entry, {"id", "product", "why"}, need={"why"})
            if ("id" in entry) == ("product" in entry):
                raise ValueError(f"{entry}: an id or a product, and not both")
            out.never.append((_id(entry["id"]) if "id" in entry else "", str(entry.get("product") or "").lower(), str(entry["why"])))
        return out
    except (OSError, yaml.YAMLError, ValueError, KeyError, TypeError) as exc:
        raise PipelineError(f"{path}: {exc}") from None


def _keys(entry: Any, known: set[str], need: set[str] | None = None) -> None:
    if not isinstance(entry, dict) or set(entry) - known or not (need or known) <= set(entry) or not all(entry.values()):
        raise ValueError(f"{entry}: the keys are {', '.join(sorted(known))}")


def _id(value: Any) -> str:
    short = str(value)
    if not CVE_RE.fullmatch(f"CVE-{short}"):
        raise ValueError(f"{short!r} is no id without CVE-")
    return short


# --- the count -------------------------------------------------------------------------------


@dataclass
class Flaw:
    id: str
    vendor: str
    product: str
    added: str
    ransomware: bool
    state: str = OPEN
    why: str = ""  # the file that decides, or the words of the hand list
    prepared: str = ""  # the state with the files of --rows
    step: str = ""
    pairs: list[str] = field(default_factory=list)  # packages to look at
    proof: list[Statement] = field(default_factory=list, repr=False)

    @property
    def name(self) -> str:
        return f"{self.vendor} {self.product}"


def judge(flaw: Flaw, said: list[Statement], names: Names) -> tuple[str, str, list[str], list[Statement]]:
    """(state, why, pairs to look at, the statements that decide) for one flaw."""
    right: list[Statement] = []
    pairs, others = set(), {}
    for one in said:
        package = one.package.removeprefix("binary:")
        like = one.own is None and (alike(package, flaw.vendor, flaw.product) or (package, flaw.name.lower()) in names.same)
        if one.own is None and (why := names.other_for(flaw.id, package, like)):
            others[package] = why
        elif one.own or like:
            right.append(one)
        elif one.answer != GOOD and not one.developing:
            pairs.add(package)
    real = [one for one in right if not one.developing]
    affected = [one for one in real if one.answer == POSITIVE]
    if ways := [one for one in affected if one.readable]:
        return FOUND, ways[0].file, [], ways
    if affected:
        return NO_WAY, affected[0].file, [], affected
    if ended := [one for one in real if one.answer == ENDED]:
        return (LINE if any(one.readable for one in ended) else NO_WAY), ended[0].file, [], ended
    if known := [one for one in real if one.answer == OPEN_ANSWER]:
        return UNKNOWN, known[0].file, [], known
    if pairs:
        return LOOK, "", sorted(pairs), []
    if others:
        reasons: dict[str, list[str]] = {}
        for package, why in sorted(others.items()):
            reasons.setdefault(why, []).append(package)
        return OTHER, "; ".join(f"{', '.join(packages[:3])}{' and others' if packages[3:] else ''}: {why}" for why, packages in reasons.items()), [], []
    if reason := names.never_for(flaw.id, flaw.name):
        return NEVER, reason, [], []
    if said:
        return NEVER_AFFECTED, said[0].file, [], []
    return OPEN, "", [], []


@dataclass
class Count:
    released: str  # of CISA's list
    generated: str  # of the content
    signed: bool
    flaws: dict[str, Flaw]
    with_rows: bool = False
    lost: list[str] = field(default_factory=list)
    taken_back: list[str] = field(default_factory=list)
    unplanned: list[str] = field(default_factory=list)

    @property
    def year(self) -> str:
        return self.released[:4]

    @property
    def pairs(self) -> list[tuple[str, str, str]]:
        return [(flaw.id, package, flaw.name) for flaw in self.flaws.values() for package in flaw.pairs]

    def totals(self, prepared: bool = False) -> dict[str, tuple[int, int, int]]:
        """State -> (flaws, with ransomware, added in the year of the list)."""
        out = {}
        for state in STATES:
            here = [f for f in self.flaws.values() if (f.prepared if prepared else f.state) == state]
            out[state] = (len(here), sum(f.ransomware for f in here), sum(f.added.startswith(self.year) for f in here))
        return out

    @property
    def status(self) -> int:
        if sum(n for n, _, _ in self.totals().values()) != len(self.flaws) or any(f.state not in STATES for f in self.flaws.values()):
            return 2
        return 1 if self.lost or self.pairs or self.unplanned else 0


def read_plan(directory: Path) -> dict[str, str]:
    """Flaw -> step, from every file of the plan that gives steps."""
    out: dict[str, str] = {}
    for path in sorted(Path(directory).glob("*.json")):
        for entry in read_json(path):
            if "step" not in entry:
                break  # the list that the plan was made from
            short = short_id(entry["cve"])
            if short is None or (short in out and out[short] != entry["step"]):
                raise PipelineError(f"{path}: {entry['cve']} is no id, or it has two steps")
            out[short] = str(entry["step"])
    if not out:
        raise PipelineError(f"{directory} holds no file with steps")
    return out


def count(kev: Path, content: Path, *, rows: Iterable[Path] = (), plan: Path | None = PLAN, names: Path = NAMES, before: Path | None = None, least: int = 1000) -> Count:
    made = kev_list.read_kev(kev, least=least)
    if len(made.lines) < least:
        raise PipelineError(f"{kev}: only {len(made.lines)} flaws, at least {least} are expected")
    released = str(read_json(kev)["dateReleased"])
    seen, steps = read_names(names), read_plan(plan) if plan else {}
    flaws = {cve: Flaw(cve, line["vendor"], line["product"], line["added"], bool(line.get("ransomware"))) for cve, line in sorted(made.lines.items())}
    index = read_content(content, set(flaws))
    rows = list(rows)
    more = read_prepared(rows, set(flaws)) if rows else Content()
    for cve, flaw in flaws.items():
        flaw.step = steps.get(cve, "")
        said = [s for s in index.said.get(cve, []) if _belongs(s, flaw, seen)]
        flaw.state, flaw.why, flaw.pairs, flaw.proof = judge(flaw, said, seen)
        if rows:
            state, _, pairs, _ = judge(flaw, [*said, *(s for s in more.said.get(cve, []) if _belongs(s, flaw, seen))], seen)
            # A pair of names in a file that is not released can wait. It is no better than what the index says.
            flaw.prepared = flaw.state if state == LOOK and flaw.state != LOOK else state
    out = Count(released, index.generated, index.signed, flaws, bool(rows))
    out.unplanned = [cve for cve, flaw in flaws.items() if plan and not flaw.step and flaw.state not in (FOUND, NEVER)]
    if before is not None:
        old = _before(before)
        if len(flaws) * 2 < len(old):
            raise PipelineError(f"CISA's list has {len(flaws)} flaws and had {len(old)} in the last run. A list that lost half of its entries is not believed")
        out.lost = sorted(cve for cve, state in old.items() if state == FOUND and cve in flaws and flaws[cve].state != FOUND)
        out.taken_back = sorted(old.keys() - flaws.keys())
    return out


def change(before: Count | None, after: Count) -> dict[str, Any]:
    """What a release changes in the number, for its result. Nothing is typed by hand."""
    now, then = after.totals()[FOUND], before.totals()[FOUND] if before else None
    lost = [cve for cve, flaw in before.flaws.items() if flaw.state == FOUND and after.flaws[cve].state != FOUND] if before else []
    return {
        "kev": after.released, "flaws": len(after.flaws), "found": now[0], "found_with_ransomware": now[1], **({"found_before": then[0]} if then else {}),
        "lost": lost, "look_at": [list(pair) for pair in after.pairs],
    }  # fmt: skip


MARK = re.compile(r"(<!-- attacked -->)(?!`).*?(<!-- /attacked -->)", re.S)  # not where a document writes about the mark itself


def sentence(result: Count) -> str:
    """The number for a document, always with its two dates."""
    found, ransomware, _ = result.totals()[FOUND]
    return (
        f"{found} of {len(result.flaws):,} attacked flaws ({ransomware} of {sum(f.ransomware for f in result.flaws.values())} that ransomware groups use), "
        f"with the content of {result.generated[:10]} and CISA's list of {result.released[:10]}"
    )


def fill(path: Path, result: Count) -> int:
    """Write the number between the marks of a document. Returns how many places it has."""
    text = Path(path).read_text(encoding="utf-8")
    new, places = MARK.subn(lambda m: f"{m.group(1)}{sentence(result)}{m.group(2)}", text)
    if not places:
        raise PipelineError(f"{path} has no <!-- attacked --> with its <!-- /attacked -->")
    if new != text:
        Path(path).write_text(new, encoding="utf-8")
    return places


def _belongs(statement: Statement, flaw: Flaw, names: Names) -> bool:
    """A file of a maker counts for the flaws that CISA calls flaws of this maker. OpenSSL inside of a firewall is another line.

    A list of programs or libraries counts for the flaws whose product it names. Any other name in it is no pair to look
    at: a browser that repairs a flaw of a library inside of it is a third program.
    """
    if statement.own is not True or statement.ecosystem in ("", "deb", "rpm", "apk"):
        return True  # a detection, a table, or a package whose name judge() compares
    distro = statement.where.partition(" ")[0]
    if statement.ecosystem == "device":
        return flaw.vendor.lower() in _BY_SYSTEM.get(distro, ())
    if statement.ecosystem == "windows" or statement.package == distro:
        return flaw.vendor.lower() == "microsoft"
    package = statement.package.partition(" ")[0]
    return alike(statement.package, flaw.vendor, flaw.product) or (package, flaw.name.lower()) in names.same


def _before(path: Path) -> dict[str, str]:
    try:
        document = read_json(path)
        if document["format"] != FORMAT:
            raise ValueError("another format")
        return {str(entry["id"]): str(entry["state"]) for entry in document["flaws"]}
    except (KeyError, TypeError, ValueError) as exc:
        raise PipelineError(f"{path} is no result of this command: {type(exc).__name__}: {exc}") from None


# --- output ----------------------------------------------------------------------------------


def as_json(result: Count, proven: dict[str, bool] | None = None) -> dict[str, Any]:
    def table(prepared: bool) -> dict[str, dict[str, int]]:
        return {state: dict(zip(("flaws", "ransomware", f"added in {result.year}"), numbers)) for state, numbers in result.totals(prepared).items()}

    out: dict[str, Any] = {
        "format": FORMAT, "kev": {"released": result.released, "flaws": len(result.flaws), "ransomware": sum(f.ransomware for f in result.flaws.values())},
        "content": {"generated_at": result.generated, "signed": result.signed}, "states": table(False),
    }  # fmt: skip
    if result.with_rows:
        out["with_prepared_files"] = table(True)
    if proven is not None:
        out["proven"] = {"reported": sum(proven.values()), "not_reported": sorted(cve for cve, seen in proven.items() if not seen)}
    out |= {"lost": result.lost, "taken_back_by_cisa": result.taken_back, "without_a_step": result.unplanned, "pairs": [dict(zip(("id", "package", "product"), pair)) for pair in result.pairs]}
    out["flaws"] = [
        {k: v for k, v in (("id", f.id), ("product", f.name), ("added", f.added), ("ransomware", f.ransomware), ("state", f.state), ("why", f.why), ("prepared", f.prepared), ("step", f.step)) if v != ""}
        for f in result.flaws.values()
    ]
    return out


def as_text(result: Count, proven: dict[str, bool] | None = None, *, markdown: bool = False) -> str:
    now, then = result.totals(), result.totals(True)
    total = len(result.flaws)
    lines = [
        f"CISA list of {result.released[:10]}: {total} flaws, {sum(f.ransomware for f in result.flaws.values())} with ransomware",
        f"content of {result.generated[:10]}, {'signed' if result.signed else 'not signed'}", "",
    ]  # fmt: skip
    heads = ["", "flaws", "ransomware", f"added in {result.year}", *(["with prepared files, not released", "ransomware"] if result.with_rows else [])]
    table = [[state, *map(str, now[state]), *(map(str, then[state][:2]) if result.with_rows else [])] for state in STATES if now[state][0] or then[state][0]]
    if markdown:
        lines += [f"| {' | '.join(heads)} |", f"| {' | '.join('---' for _ in heads)} |", *(f"| {' | '.join(row)} |" for row in table)]
    else:
        widths = [max(len(row[n]) for row in [heads, *table]) for n in range(len(heads))]
        lines += ["  ".join([row[0].ljust(widths[0]), *(cell.rjust(width) for cell, width in zip(row[1:], widths[1:]))]).rstrip() for row in [heads, *table]]
    if proven is not None:
        missing = sorted(cve for cve, seen in proven.items() if not seen)
        lines += ["", f"reported by the scanner itself: {len(proven) - len(missing)} of {len(proven)} found flaws", *(f"  not reported: CVE-{cve}, {result.flaws[cve].name}" for cve in missing)]
    lines += ["", f"new on CISA's list without a line in the plan: {len(result.unplanned)}", *(f"  CVE-{cve}, {result.flaws[cve].name}, added on {result.flaws[cve].added}" for cve in result.unplanned)]
    lines += [f"lost since the last run: {len(result.lost)}", *(f"  CVE-{cve}, {result.flaws[cve].name}: now {result.flaws[cve].state}" for cve in result.lost)]
    if result.taken_back:
        lines += [f"taken back by CISA: {len(result.taken_back)}", *(f"  CVE-{cve}" for cve in result.taken_back)]
    if result.pairs:
        lines += [f"look at this pair: {len(result.pairs)}", *(f"  CVE-{cve}: the package {package}, and CISA means {product}" for cve, package, product in result.pairs)]
    return "\n".join(lines) + "\n"


# --- the command -----------------------------------------------------------------------------


def _age(text: str) -> timedelta:
    match = re.fullmatch(r"([1-9][0-9]{0,3})([hd])", text)
    if not match:
        raise argparse.ArgumentTypeError("a number of hours or days, for example 36h or 3d")
    return timedelta(**{"hours" if match.group(2) == "h" else "days": int(match.group(1))})


def _fresh(what: str, time: str, most: timedelta, now: datetime) -> None:
    if now - parse_rfc3339(time) > most:
        raise PipelineError(f"{what} is from {time}, older than --max-age allows")


def main(argv: list[str] | None = None, *, downloads: Downloads | None = None, now: datetime | None = None, least: int = 1000) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.attacked", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--content", type=Path, required=True, metavar="DIR", help="a content directory with its index: what a scanner loads")
    parser.add_argument("--kev", type=Path, metavar="FILE", help="known_exploited_vulnerabilities.json. Without it the file is fetched from CISA")
    parser.add_argument("--rows", type=Path, action="append", default=[], metavar="DIR", help="more rows files and lists that no index lists. They get columns of their own. Repeatable")
    parser.add_argument("--plan", type=Path, default=PLAN, metavar="DIR", help="the files with a step for each open flaw")
    parser.add_argument("--names", type=Path, default=NAMES, metavar="FILE", help="the list of names that somebody has looked at")
    parser.add_argument("--before", type=Path, metavar="FILE", help="the result of the last run as JSON, to name what was lost")
    parser.add_argument("--max-age", type=_age, default=_age("3d"), help="how old the content and a CISA file may be (default: 3d)")
    parser.add_argument("--format", choices=("text", "json", "md"), default="text")
    parser.add_argument("--list", choices=STATES, metavar="STATE", help=f"print the ids in one state: {', '.join(STATES)}")
    parser.add_argument("--prove", type=Path, metavar="PATH-OF-PROVASET", help="let this scanner judge a machine with each found flaw, and count only what it reports")
    parser.add_argument("--play", type=Path, metavar="PATH-OF-LAB-DEVICES", help="with --prove: the program of lab/devices, which plays the devices")
    parser.add_argument("--fill", type=Path, action="append", default=[], metavar="FILE", help="write the number between <!-- attacked --> and <!-- /attacked --> of a document. Repeatable")
    parser.add_argument("--downloads", type=Path, default=Path("work/feeds"), help="where the download of CISA's list is kept")
    args = parser.parse_args(argv)
    now = now or utc_now()
    own = downloads is None
    try:
        kev = args.kev
        if kev is None:
            downloads = downloads or Downloads(args.downloads)
            kev = downloads.path(downloads.get(config.KEV_URL, config.MAX_SMALL_FEED_BYTES))
        else:
            _fresh("CISA's list", str(read_json(kev).get("dateReleased")), args.max_age, now)
        result = count(kev, args.content, rows=args.rows, plan=args.plan, names=args.names, before=args.before, least=least)
        _fresh("the content", result.generated, args.max_age, now)
        proven = None
        if args.prove:
            from . import proof  # here, because only this needs a scanner

            found = {cve: flaw.proof for cve, flaw in result.flaws.items() if flaw.state == FOUND}
            proven = proof.prove(args.prove, args.content, found, args.play)
        for path in args.fill:
            fill(path, result)
        if args.list:
            print("\n".join(f"CVE-{f.id}\t{f.name}\t{f.step}" for f in result.flaws.values() if f.state == args.list))
        elif args.format == "json":
            print(json.dumps(as_json(result, proven), indent=1))
        else:
            print(as_text(result, proven, markdown=args.format == "md"), end="")
        status = result.status
        return status if status else int(proven is not None and not all(proven.values()))
    except (PipelineError, FeedError, OSError, ValueError, KeyError, TypeError) as exc:
        info(f"attacked: {type(exc).__name__ if not isinstance(exc, (PipelineError, FeedError)) else 'error'}: {exc}")
        return 2
    finally:
        if own and downloads is not None:
            downloads.close()


if __name__ == "__main__":
    sys.exit(main())
