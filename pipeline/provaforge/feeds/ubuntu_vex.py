"""VEX documents of Ubuntu, one per CVE (OpenVEX).

They name the source versions that are in the archives on the day of the document,
the archive for everybody and those for subscribers, and say of each one whether it
has the flaw. Canonical's OSV records say from which version on a fix is there, and
nothing about a newer version of the software that everybody got after a fix for
subscribers. That is what these documents are read for.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from .. import versions

# What an archive of a release is called: noble, esm-apps/noble, esm-infra/noble.
CODENAMES = {"20.04": "focal", "22.04": "jammy", "24.04": "noble", "26.04": "resolute", "26.10": "stonking"}
CLEAN = ("fixed", "not_affected")

_SOURCE = re.compile(r"pkg:deb/ubuntu/([^@/?]+)@([^?]+)\?arch=source&distro=(esm-(?:apps|infra)/)?([a-z]+)", re.ASCII)


def without_the_flaw(document: dict[str, Any], release: str, package: str, *, everybody: bool = False) -> set[str]:
    """The source versions of a package in a release that the document calls fixed or not affected. everybody: only those in the archive that everybody has."""
    codename = CODENAMES.get(release)
    clean: set[str] = set()
    other: set[str] = set()
    for statement in document.get("statements") or []:
        for product in statement.get("products") or []:
            match = _SOURCE.fullmatch(str(product.get("@id", "")))
            if match and codename and unquote(match[1]) == package and match[4] == codename and not (everybody and match[3]):
                version = unquote(match[2])
                if versions.usable(versions.DEB, version):
                    (clean if statement.get("status") in CLEAN else other).add(version)
    return clean - other
