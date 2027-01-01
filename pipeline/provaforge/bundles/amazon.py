"""Amazon Linux 2023: the advisories of its repository in, statements about its packages out.

Amazon publishes a flaw here on the day of its update ("immediately after we have
made a fix available"). What is still open stands only on a page for each CVE
(explore.alas.aws.amazon.com, "Pending Fix"), and 40,000 pages are not read for
that. So the file is never complete, and every report says that flaws without
an update are not listed.

The advisories name binary packages and not what they were built from, so every
line is about a binary package. A host is compared package by package, as dnf
does it, and mod_ssl with its own epoch cannot be mistaken for httpd.

Kernels have the version in their name (kernel, kernel6.12, kernel6.18), so a
fix in one line says nothing about another. Tools that come from the source of a
kernel are left out: bpftool does not have the flaws of the kernel.

Amazon Linux 2 is not read. Its extra repositories hold other lines of the same
packages under the same names (kernel 4.14, 5.10 and 5.15), and a fix in one of
them would clear the others. There the package manager of the machine answers.
"""

from __future__ import annotations

import gzip
import re
import zlib
from pathlib import Path
from typing import Any

from .. import config, versions
from ..feeds import BINARY, updateinfo, valid_package
from .model import FeedData, FeedError, ReleaseRows, short_id
from .rebuilds import Capped, _add_fixed

AMAZON, SOURCE_NAME = "amzn", "amazon-alas"
LICENCE = "own terms, https://aws.amazon.com/terms/. Source: Amazon Linux Security Center"
LEAST = {"2023": 650}  # about a quarter of what the list held in December 2026

_IMAGE = re.compile(r"kernel(?:[0-9]+\.[0-9]+)?", re.ASCII)
_DEBUG = re.compile(r"-debuginfo(?:-|$)|-debugsource$")


def _version(package: dict[str, Any]) -> str:
    version = f"{package['version']}-{package['release']}"
    return version if package["epoch"] == "0" else f"{package['epoch']}:{version}"


def _of_a_kernel(packages: list[dict[str, Any]]) -> set[str]:
    """The names in an advisory that were built with a kernel and do not hold it."""
    images = {_version(p) for p in packages if _IMAGE.fullmatch(p.get("name", ""))}
    return {p["name"] for p in packages if images and _version(p) in images and not _IMAGE.fullmatch(p["name"])}


def read_amazon(path: Path, release: str, *, least: int | None = None) -> FeedData:
    """The list of advisories of one release (updateinfo.xml.gz). It holds the packages of both architectures."""
    rows = ReleaseRows(AMAZON, release)
    data = FeedData(rows=[rows])
    own = re.compile(rf"\.amzn{re.escape(release)}(?![0-9])")
    try:
        with gzip.open(path) as handle:
            advisories = list(updateinfo.read(Capped(handle, config.MAX_UPDATEINFO_UNPACKED_BYTES)))  # type: ignore[arg-type]
    except (OSError, EOFError, zlib.error, updateinfo.UpdateinfoError) as exc:
        raise FeedError(f"amazon {release}: {Path(path).name} is no readable list of advisories: {exc}") from None
    for advisory in advisories:
        data.entries += 1
        identifier = advisory["id"]
        cves = sorted({short for c in advisory["cves"] if (short := short_id(c))})
        if not cves:
            data.notes.add("advisory without a CVE", identifier)
            continue
        tools = _of_a_kernel(advisory["packages"])
        done = set()
        for package in advisory["packages"]:
            name = package.get("name", "")
            if _DEBUG.search(name) or name in tools:
                continue
            if name.startswith("kernel-livepatch-"):
                data.notes.add("live patch of a kernel, which has a name of its own for every build", f"{identifier} {name}")
                continue
            version = _version(package)
            if not valid_package(name) or not versions.usable(versions.RPM, version):
                data.unusable.add("package without a usable name or version", f"{identifier} {name} {version}")
            elif not own.search(version):
                data.unusable.add("build of another release", f"{identifier} {name} {version}")
            elif (name, version) not in done:  # the same for each architecture
                done.add((name, version))
                for cve in cves:
                    _add_fixed(rows, BINARY + name, "", cve, version)
    data.check(f"amazon {release}", LEAST.get(release, 1) if least is None else least)
    return data
