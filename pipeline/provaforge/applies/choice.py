"""Which flaws are read next: what is open on usual servers with all updates, and was read by nobody.

The version data says which flaws a package has in the newest version that its distribution offers. The lists of packages of some
usual servers say which packages count. A flaw that several distributions have is one flaw here, also when its package has another
name there (python3.11 and python3.12): it is read once, with the code of all of them side by side.
"""

from __future__ import annotations

import gzip
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import versions
from ..bundles.model import FeedError
from ..util import parse_json

# Packages whose name has their version in it. The part before it is the program.
_NUMBERED = re.compile(r"(python3|gcc|ruby|php|postgresql|golang|openjdk|lua|llvm-toolchain|db|linux-hwe|openssl|guile|tcl|tk|perl|nodejs|icu|boost)[-.]?\d[\d.]*(?:-cross.*)?$")
KERNELS = re.compile(r"linux(?:-(?:hwe|aws|azure|gcp|oracle|kvm|raspi|lowlatency|meta|signed|oem|ibm|nvidia).*)?$")
# What is in them runs on a processor of its own or before the kernel. There is no source, so no reader can say anything.
NO_SOURCE = re.compile(r"(?:intel|amd64)-microcode$|linux-firmware|firmware-|.*-firmware$|wireless-regdb$")


def family(package: str) -> str:
    """The program behind the name of a source package."""
    if package.startswith("linux-hwe"):
        return "linux"
    found = _NUMBERED.match(package)
    return found[1] if found else package


@dataclass
class Flaw:
    """One flaw of one program, in every system that has it open."""

    program: str
    cve: str  # without its first four letters
    at: dict[str, str] = field(default_factory=dict)  # a system to the name of its package
    why: dict[str, str] = field(default_factory=dict)  # a system to what its list says: unfixed, undetermined, subscription, not published

    @property
    def key(self) -> tuple[str, str]:
        return self.program, self.cve


def open_in(row: dict[str, Any]) -> dict[str, str]:
    """The flaws that a server with every free update of this package still has."""
    out = {cve: "unfixed" for cve in row.get("unfixed", ())}
    out |= {cve: "undetermined" for cve in row.get("undetermined", ())}
    for cves in row.get("fixed_subscription", {}).values():
        out |= {cve: "subscription" for cve in cves}
    try:
        newest = versions.highest(versions.DEB, row["published"]) if row.get("published") else None
    except versions.VersionError:
        newest = None
    if newest:
        for version, cves in row.get("fixed", {}).items():
            if versions.compare(versions.DEB, version, newest) > 0:
                out |= {cve: "not published" for cve in cves}
    return out


def rows(path: Path) -> dict[str, dict[str, Any]]:
    """The version data of a release, by source package."""
    try:
        with gzip.open(path) as handle:
            lines = [parse_json(line) for line in handle]
    except (OSError, EOFError, ValueError) as exc:
        raise FeedError(f"{path} cannot be read: {exc}") from None
    return {line["package"]: line for line in lines[1:]}


def servers(folder: Path, system: str) -> set[str]:
    """The source packages on the usual servers of a system: lines "program source" in FOLDER/SYSTEM*.txt."""
    found = {words[1] for path in sorted(folder.glob(f"{system}*.txt")) for line in path.read_text(encoding="utf-8").splitlines() if len(words := line.split()) == 2}
    if not found:
        raise FeedError(f"{folder} has no list of packages for {system}")
    return found


def unread(data: dict[str, dict[str, dict[str, Any]]], there: dict[str, set[str]], read: set[tuple[str, str]], packages: Iterable[str] | None = None) -> tuple[dict[str, list[Flaw]], dict[str, list[Flaw]]]:
    """(program to its flaws that nobody has read anywhere, program to those that somebody has read for one system at least).
    data: system to package to its version data. there: system to the packages that count."""
    only = {family(p) for p in packages} if packages is not None else None
    some: dict[tuple[str, str], Flaw] = {}
    for system, by_package in data.items():
        for package in sorted(there[system] & by_package.keys()):
            if KERNELS.fullmatch(package) or only is not None and family(package) not in only:
                continue
            for cve, why in open_in(by_package[package]).items():
                flaw = some.setdefault((family(package), cve), Flaw(family(package), cve))
                flaw.at.setdefault(system, package)
                flaw.why.setdefault(system, why)
    fresh: dict[str, list[Flaw]] = defaultdict(list)
    known: dict[str, list[Flaw]] = defaultdict(list)
    for key in sorted(some, key=lambda k: (k[0], [int(n) for n in k[1].split("-")])):
        (known if key in read else fresh)[key[0]].append(some[key])
    return dict(fresh), dict(known)


def read_by_somebody(files: Iterable[list[dict[str, Any]]]) -> set[tuple[str, str]]:
    """The flaws about which somebody has found out something, in any release."""
    out = set()
    for lines in files:
        n = lines[0]["conditions"]
        nothing = {c["condition"] for c in lines[1 : 1 + n] if c["shape"] == "not-read-yet"}
        for line in lines[1 + n :]:
            if {name for one in line["all"] for name in ([one] if isinstance(one, str) else one)} - nothing:
                out |= {(family(line["package"]), cve) for cve in line["ids"]}
    return out


def choose(fresh: dict[str, list[Flaw]], first: Iterable[str], most: int) -> list[str]:
    """Programs to read: the ones that were named, then those with the fewest flaws, because an owner sees one line for each
    package, and it is answered when all of its flaws are."""
    named = [p for p in dict.fromkeys(family(p) for p in first) if p in fresh]
    rest = sorted((p for p in fresh if p not in named and not NO_SOURCE.match(p)), key=lambda p: (len(fresh[p]), p))
    out: list[str] = []
    have = 0
    for program in [*named, *rest]:
        if have >= most:
            break
        out.append(program)
        have += len(fresh[program])
    return out
