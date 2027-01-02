"""The builds of CentOS Stream, from the change log of each package. Both halves read them.

Red Hat repairs a flaw for the present minor release while the next one is
being built. Builds of the next one have a higher number than the repaired one
and lack the fix until it is made there too:

    RHEL 9.1 is repaired with httpd-2.4.53-7.el9_1.5
    CentOS Stream 9 has the fix from 2.4.57-1 on
    2.4.53-8.el9 to 2.4.53-11.el9 sort above the repaired build and have the flaw. 2.4.53-11.el9 came with RHEL 9.2

Red Hat publishes no list of its builds. The change log of Stream is public,
and it names the flaw where the fix was made. A build from before that entry
lacks the fix. When no entry names the flaw, nothing is said about any build.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..versions import RPM, VersionError, compare

HOST = "gitlab.com"
MAJORS = ("9", "10")  # the branches of 8 are closed since 2024, and most of its flaws came later or sit in modules. Their change logs can still be read
OLD_MAJORS = ("8",)
_HEAD = re.compile(r"^\*\s+(\w{3}\s+\w{3}\s+\d{1,2}\s+\d{4})\b(.*)$")
_VERSION = re.compile(r"(?:^|[\s\[(<>-])((?:\d+:)?\d[\w.~^+]*-\d[\w.~^+]*)[\])]?\s*$")


@dataclass(frozen=True)
class Build:
    version: str  # 2.4.53-11, without epoch and without .el9
    cves: frozenset[str]


def address(package: str, major: str) -> str:
    # The kernel keeps its change log in a file of its own since version 9.
    name = "kernel.changelog" if package == "kernel" and major != "8" else f"{package}.spec"
    return f"https://{HOST}/redhat/centos-stream/rpms/{package}/-/raw/c{major}s/{name}"


def has_one(row: dict) -> bool:
    """Whether CentOS Stream can say something about a row: the main line of a whole release of Red Hat, and no module, no
    minor release and no live patch, whose package is made for one build of the kernel."""
    return (row["ecosystem"] == "rpm" and row["distro"] == "rhel" and row["status"] == "fixed" and row["package_kind"] == "source" and not row.get("module")
            and not row.get("introduced") and row["release"] in (*MAJORS, *OLD_MAJORS) and not row["package"].startswith("kpatch-patch"))


def file_name(package: str, major: str) -> str:
    return f"stream-{package}-{major}.txt"


def parse(text: str) -> list[Build]:
    """The entries of a change log, the newest first as it stands there. An entry without a version belongs to the one above it."""
    _, mark, log = text.partition("\n%changelog")
    out: list[tuple[str, set[str]]] = []
    for line in (log if mark else text).splitlines():
        head = _HEAD.match(line)
        if head:
            found = _VERSION.search(head.group(2))
            if found:
                version = re.sub(r"\.el[0-9].*$|\.module.*$", "", found.group(1).split(":")[-1])
                out.append((version, set()))
        elif out:
            out[-1][1].update(re.findall(r"CVE-[0-9]{4}-[0-9]{4,19}", line))
    return [Build(version, frozenset(cves)) for version, cves in out]


@dataclass(frozen=True)
class Gap:
    """What the change log says about the builds above a repaired one."""

    lacking: tuple[str, ...] = ()  # whole versions with epoch and tag that sort above the bound and lack the fix, the lowest first
    first: str | None = None  # the first build of Stream with the fix
    named: bool = False  # whether any entry names the flaw


def gap(builds: list[Build], cve: str, fixed: str, major: str) -> Gap:
    """The builds of Stream between the fixed build of a row and the fix in Stream. fixed is the bound of the row, such as 0:2.4.53-7.el9_1.5."""
    names = [number for number, build in enumerate(builds) if cve in build.cves]
    if not names:
        return Gap()
    epoch = f"{fixed.split(':', 1)[0]}:" if ":" in fixed else ""

    def whole(version: str) -> str:
        return f"{epoch}{version}.el{major}"

    oldest = names[-1]
    lacking: list[str] = []
    for build in builds[oldest + 1:]:
        try:
            above = compare(RPM, whole(build.version), fixed) > 0
            later = compare(RPM, whole(build.version), whole(builds[oldest].version)) >= 0
        except VersionError:
            continue
        if above and not later and whole(build.version) not in lacking:
            lacking.append(whole(build.version))
    return Gap(tuple(reversed(lacking)), whole(builds[oldest].version), True)


def behind(version: str) -> str:
    """Right behind one build and before the repaired ones that are made from it: 2.4.53-11.el9_0 lies between
    2.4.53-11.el9 and 2.4.53-11.el9_2.4."""
    return f"{version}_0"
