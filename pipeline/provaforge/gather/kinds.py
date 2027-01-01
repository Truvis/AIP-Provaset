"""The four kinds of version data, in the words that an owner reads, and which file belongs to which.

The scanner sorts the files by the same rule (internal/rows/kinds.go).
"""

from __future__ import annotations

from typing import Any

LINUX, PROGRAMS, WINDOWS, NETWORK = "linux", "programs", "windows", "network"
KINDS = {
    LINUX: "packages of Linux distributions",
    PROGRAMS: "programs and libraries that no distribution packages",
    WINDOWS: "Windows and the products of Microsoft",
    NETWORK: "network devices and virtualisation",
}
_PARTS = ("programs", "windows-programs", "maven", "npm", "pypi", "composer")


def kind_of(entry: dict[str, Any]) -> str:
    """The kind of a rows file, from its entry in an index or from its header."""
    distro, feed = entry["distro"], entry["feed"]
    if distro.startswith("windows-") and distro not in _PARTS or feed == "msrc-cvrf":
        return WINDOWS
    if distro in _PARTS or feed.startswith("maker-"):
        return PROGRAMS
    return NETWORK if feed == "cve-list" else LINUX
