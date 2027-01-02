"""Versions of a project against versions of a package. Both halves have to tell them apart.

A page says "fixed in 1.28.3" and "fixed in 1.22.1-9+deb12u4". The first is a
version of the project and holds for every builder. The second is a build of one
distribution: put into the version of another package it compares with nothing.
"""

from __future__ import annotations

import re

# 1.28.3, 9.8p1, 8.2, v2.4.49, 9.0.0.M11, 4.15-rc2. No epoch, no revision, no mark of a distribution.
_PROJECT = re.compile(r"[vV]?[0-9]+(?:\.[0-9]+)*(?:\.?(?:p|M|RC|rc|b|beta|alpha|a)[0-9]+|[a-z])?(?:-(?:rc|beta|alpha|M|RC)[0-9]*)?", re.ASCII)
_FIRST = {
    "deb": re.compile(r"(?:0ubuntu1|0\+deb[0-9]+u1|1)(?:~.*)?$"),
    "rpm": re.compile(r"1(?:\.[A-Za-z].*)?$"),
    "apk": re.compile(r"r0$"),
}


def is_project_version(text: str | None) -> bool:
    """Whether a version can be one that the project gave, and not the version of a build of some distribution."""
    return bool(text) and bool(_PROJECT.fullmatch(text.strip()))  # type: ignore[union-attr]


def of_package(version: str) -> str:
    """The part of a package version that the project gave it: 1.28.3 for 1:1.28.3-1~bookworm."""
    out = version.split(":", 1)[-1]
    out = out.rsplit("-", 1)[0] if "-" in out else out
    really = re.search(r"[+~]really([0-9][0-9.]*[0-9])", out)  # a step back that Debian writes as one forward
    if really:
        return really.group(1)
    return re.split(r"[+~](?:dfsg|ds|git|us)", out.replace("_p", "p"), maxsplit=1)[0]


def the_fixed_one(claims: list[dict[str, Any]]) -> str | None:
    """The version with which the project ended a flaw, when two readings name exactly one. A project with several branches has several, and
    a build of one says nothing about another."""
    found = {c["versions"]["from"].lstrip("vV") for c in claims
             if c["kind"] == "fixed_version" and c["state"] in ("agreed", "settled") and c["versions"] and not c["about"]["platform"] and is_project_version(c["versions"]["from"])}
    return found.pop() if len(found) == 1 else None


def came_with_the_project(ecosystem: str, fixed: str) -> bool:
    """Whether a fixed build is the first package of a version of the project. The project itself then has the fix, and
    there is no build of this version without it: 1.28.3-1 yes, 1.22.1-9+deb12u4 no."""
    _, dash, revision = fixed.rpartition("-")
    return bool(dash) and bool(_FIRST[ecosystem].fullmatch(revision))


def of_source(names: list[str], source: str) -> list[str]:
    """Those of several packages that are built from this source, as far as their names tell: libtomcat9-java for tomcat9.

    A form lists the packages of all sources of a release together. A build of the
    one with the version of the other is no machine that exists.
    """
    mine = [name for name in names if re.search(rf"(?:^|[^a-z0-9]|lib){re.escape(source)}(?![0-9])", name)]
    return mine or names
