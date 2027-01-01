"""The names of VMware's releases as the numbers that a machine tells.

The records say "8.0 U3b" and "ESXi670-202010401-SG". The machine says version
8.0.3 with build 24262322. The table that joins them comes from the release lists
of virten.net, two JSON files. The maker's own table (KB 326316) needs a browser.
A release that the lists lack yet stands in data/vmware_builds.yaml, typed from
the release notes of the maker.

Three things to know:

- vCenter 7.0 and 6.7 have two builds per release: the one of the file and the one
  that the running server tells. The lists have both, and the second is used.
- vCenter 6.7 ran on Linux and on Windows, with two builds. The lower one is the
  bound: both are above every build of the release before.
- Up to 6.7 the machine tells no update. 6.7 U3 still says 6.7.0, and its builds
  grow from release to release.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..bundles.model import FeedError
from ..util import parse_json, read_yaml
from .schemes import compare

FEED = "vmware-releases"
VCENTER_URL = "https://www.virten.net/repo/vcenterReleases.json"
ESXI_URL = "https://www.virten.net/repo/esxiReleases.json"
TYPED = Path(__file__).resolve().parent.parent / "data" / "vmware_builds.yaml"
LEAST = {"vcenter": 300, "esxi": 350}

_NAME = re.compile(r"(?:VMware\s+)?(?:vCenter\s+Server\s*)?([5-9])\.([0-9])\s*(?:(?:U|Update\s*)([0-9]))?([a-z])?", re.IGNORECASE)
_LISTED = re.compile(r"vCenter Server (?:Appliance )?([5-9]\.[0-9])(?: (?:U|Update )([0-9]))?([a-z])?(?: \(.*\))?")
_BULLETIN = re.compile(r"ESXi([0-9])([0-9])0-(20[0-9]{4})([0-9]{3})(?:-[A-Z]{2})?")


def _with_update(line: str, update: str) -> str:
    """The version that a machine tells for a release: 8.0.3 for 8.0 U3, and 6.7.0 for 6.7 U3."""
    return f"{line}.{update if int(line[0]) >= 7 else 0}"


@dataclass
class Builds:
    vcenter: dict[tuple[str, str, str], int] = field(default_factory=dict)  # (line, update, letter) -> build
    patches: dict[tuple[str, str], list[tuple[str, int]]] = field(default_factory=dict)  # (line, month) -> [(patch, build)]

    def vcenter_version(self, name: str) -> str | None:
        """ "8.0 U3b" as "8.0.3-24262322", None when the name is no release that the table has."""
        match = _NAME.fullmatch(name.strip())
        if match is None:
            return None
        line, update = f"{match.group(1)}.{match.group(2)}", match.group(3) or "0"
        build = self.vcenter.get((line, update, (match.group(4) or "").lower()))
        return f"{_with_update(line, update)}-{build}" if build else None

    def esxi_version(self, name: str) -> tuple[str, str] | None:
        """(first version that surely is repaired, last bound below which none is) for the name of a patch.

        A bulletin, ESXi670-202011101-SG, is part of a patch of the same month. A month with two patches gives two
        answers, and what lies between them is unknown.
        """
        name = name.strip()
        for pattern in (r"ESXi([0-9])([0-9])U([0-9])[a-z]{0,2}-([0-9]{6,10})", r"ESXi_([0-9])\.([0-9])\.([0-9])-[0-9.]*?([0-9]{7,10})", r"ESXi-([0-9])\.([0-9])\.([0-9])(?:\.[0-9]{1,4})?-([0-9]{6,10})"):
            if match := re.fullmatch(pattern, name):
                version = f"{_with_update(f'{match.group(1)}.{match.group(2)}', match.group(3))}-{match.group(4)}"
                return version, version
        match = _BULLETIN.fullmatch(name)
        if match is None:
            return None
        line = f"{match.group(1)}.{match.group(2)}"
        patches: dict[str, int] = {}
        for patch, build in self.patches.get((line, match.group(3)), []):
            patches[patch] = min(build, patches.get(patch, build))  # with and without the repairs that are not about security
        if not patches:
            return None
        return f"{line}.0-{max(patches.values())}", f"{line}.0-{min(patches.values())}"


def _entries(raw: bytes, key: str, least: int) -> list[dict[str, Any]]:
    try:
        entries = parse_json(raw)["data"][key]
        if len(entries) < least:
            raise ValueError(f"only {len(entries)} releases, at least {least} are expected")
        return entries
    except (ValueError, KeyError, TypeError) as exc:
        raise FeedError(f"the list {key} has another form: {exc}") from None


def releases(url: str, raw: bytes) -> list[dict[str, Any]]:
    """The releases in one of the two files, by its address. FeedError when it has another form."""
    name = "vcenter" if url == VCENTER_URL else "esxi"
    return _entries(raw, f"{name}Releases", LEAST[name])


def typed(path: Path = TYPED) -> Iterable[tuple[str, str, str, int]]:
    for entry in read_yaml(path)["vcenter"]:
        match = _NAME.fullmatch(entry["name"])
        if match is None or not entry["page"].startswith("https://"):
            raise FeedError(f"{path.name}: {entry['name']!r} is no name of a release, or has no page")
        yield f"{match.group(1)}.{match.group(2)}", match.group(3) or "0", (match.group(4) or "").lower(), int(entry["build"])


def read(vcenter: bytes, esxi: bytes) -> Builds:
    out = Builds()
    for entry in releases(VCENTER_URL, vcenter):
        match = _LISTED.fullmatch(" ".join(str(entry.get("fullName")).split()))
        if match is None or not isinstance(entry.get("build"), int) or match.group(0).endswith("6.0 U2m"):
            continue  # VirtualCenter 2.5, lines without a number, and an appliance that was only for moving from Windows
        key = (match.group(1), match.group(2) or "0", match.group(3) or "")
        out.vcenter[key] = min(entry["build"], out.vcenter.get(key, entry["build"]))
    for line, update, letter, build in typed():
        if out.vcenter.setdefault((line, update, letter), build) != build:
            raise FeedError(f"vCenter {line} U{update}{letter} has build {out.vcenter[(line, update, letter)]} in the list and {build} in {TYPED.name}")
    for line, update in {(k[0], k[1]) for k in out.vcenter}:
        builds = [build for (a, b, _), build in sorted(out.vcenter.items()) if (a, b) == (line, update)]
        if any(compare("vsphere", f"{line}.0-{a}", f"{line}.0-{b}") != -1 for a, b in zip(builds, builds[1:])):
            raise FeedError(f"the builds of vCenter {line} U{update} do not grow with the letters of the releases")
    patches: dict[tuple[str, str], list[tuple[str, int]]] = defaultdict(list)
    for entry in releases(ESXI_URL, esxi):
        match = re.fullmatch(r"ESXi([56])([0-9])0-(20[0-9]{4})[0-9]{3}", str(entry.get("patchRelease")))
        if match and isinstance(entry.get("build"), int):
            patches[(f"{match.group(1)}.{match.group(2)}", match.group(3))].append((entry["patchRelease"], entry["build"]))
    out.patches = dict(patches)
    return out


# "7.0 before ESXi_7.0.1-0.0.16850804, 6.7 before ..." and "6.5 prior to 6.5 U3n"
_RULE = re.compile(
    r"\s*(?:VMware\s+)?(?:ESXi\s+|vCenter\s+Server\s+)?(?P<line>[5-9]\.(?:[0-9]|x))(?:\.x)?\s*(?:before|prior\s+to|without\s+patch|without)\s*"
    r"(?P<end>ESXi[0-9_.A-Za-z-]+?|(?:[5-9]\.[0-9]\s*)?(?:U|Update\s*)[0-9][a-z]?|[5-9]\.[0-9]\s*(?:U|Update\s*)[0-9][a-z]?)\s*(?=$|[,&)]|and\b)",
    re.IGNORECASE,
)


def rules(text: str, product: str) -> list[tuple[str, str]] | None:
    """[(line, name of the first good release)] in a sentence about product, None when it has a word that is not known.

    Only the words behind the name of the product count, up to the closing bracket when they stand in one.
    """
    match = re.search(rf"{product}\s*\(([^()]*)\)", text, re.IGNORECASE)
    if match:
        text = match.group(1)
    elif "(" in text or re.search(r"cloud foundation|workstation|fusion", text, re.IGNORECASE):
        return None
    out, at = [], 0
    text = text.strip().removesuffix(")")
    while at < len(text):
        found = _RULE.match(text, at)
        if found is None:
            return None
        line, end = found["line"], " ".join(found["end"].split())
        if re.match(r"U", end, re.IGNORECASE):
            end = f"{line} {end}"
        out.append((end[:3] if line.endswith("x") else line, end))
        separator = re.compile(r"\s*(?:,|&|and\b)?\s*(?:and\b)?\s*", re.IGNORECASE).match(text, found.end())
        at = separator.end() if separator else found.end()
    return out or None
