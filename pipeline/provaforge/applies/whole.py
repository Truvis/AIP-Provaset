"""The whole file of a release: what stands in data/applies/<distro>-<release>.jsonl, and the answers of every packet about it.

Each packet has a file of its own, data/applies/packets/NAME.jsonl, so two lanes never change the same one. They are joined here,
whenever a file is checked or packed. Nobody writes "checked_by" for them: it is there when the lot over the packet was clean
(lot.py), and gone when the packet changes or somebody stops.

What was proven on one system is proven for that one. A condition that comes from another release has no proof, until
proofs.jsonl has one for this release:

    {"system": "ubuntu-24.04", "condition": "ssh-tunnels", "proven": {"how": "lab", "where": "...", "on": "...", "states": ["..."]}}
"""

from __future__ import annotations

import functools
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .. import versions
from ..bundles.model import FeedError
from ..util import parse_json
from . import answers, by_code, lot, rules
from .answers import Conditions

DATA = Path(__file__).parent.parent / "data" / "applies"
PACKETS, PROOFS = "packets", "proofs.jsonl"
COST = "cost.jsonl"  # beside the packets: what their readings cost
URLS = {"debian": "https://security-tracker.debian.org/tracker/", "ubuntu": "https://ubuntu.com/security/"}
# For a release that has no answer yet. 64 bits of one maker: nothing else was read.
ARCHITECTURES = ["amd64"]


def _lines(path: Path) -> list[dict[str, Any]]:
    return [parse_json(line) for line in path.read_bytes().splitlines()] if path.is_file() else []


def packets_of(data: Path) -> dict[str, tuple[dict[str, Any], Conditions, list[dict[str, Any]]]]:
    from .join import read

    return {path.stem: read(path) for path in packet_files(data)}


def packet_files(data: Path) -> list[Path]:
    return sorted(path for path in (data / PACKETS).glob("*.jsonl") if path.name != COST)


def releases(data: Path = DATA) -> list[str]:
    """The releases about which something was read: debian-13 and so on."""
    found = {path.stem for path in data.glob("*-*.jsonl")}
    found |= {system for _, _, some in packets_of(data).values() for one in some for system in one["systems"]}
    return sorted(found)


def has_packets(release: str, data: Path = DATA) -> bool:
    return any(release in one["systems"] for _, _, some in packets_of(data).values() for one in some)


def known_conditions(data: Path = DATA) -> Conditions:
    """Every condition that stands somewhere, by its name. The one of a release before that of a packet."""
    out: Conditions = {}
    for _, conditions, _ in packets_of(data).values():
        out |= {name: c for name, c in conditions.items() if name not in out}
    for path in sorted(data.glob("*-*.jsonl")):
        lines = _lines(path)
        out |= {c["condition"]: c for c in lines[1 : 1 + lines[0]["conditions"]]}
    for c in _lines(data / "linux" / "conditions.jsonl"):  # of a kernel that asks in another way, before the first flaw takes it
        out.setdefault(c["condition"], c)
    out.setdefault(answers.VERSION_ALONE, answers.ALWAYS)
    out.setdefault(by_code.NOT_BUILT, by_code.IN_A_PROGRAM)
    if answers.UNKNOWN not in out:
        raise FeedError(f"{data} has no condition {answers.UNKNOWN}, which stands for what nobody has found out")
    return out


def uses(data: Path = DATA) -> Counter[str]:
    """How many flaws take each condition."""
    out: Counter[str] = Counter()
    for path in sorted(data.glob("*-*.jsonl")):
        lines = _lines(path)
        for line in lines[1 + lines[0]["conditions"] :]:
            out.update({name: len(line["ids"]) for group in answers.unpacked(line["all"]) for name in group})
    return out


def packages_of_conditions(data: Path = DATA) -> dict[str, set[str]]:
    """A condition to the packages whose flaws take it."""
    out: dict[str, set[str]] = defaultdict(set)
    for path in sorted(data.glob("*-*.jsonl")):
        lines = _lines(path)
        for line in lines[1 + lines[0]["conditions"] :]:
            for group in answers.unpacked(line["all"]):
                for name in group:
                    out[name].add(line["package"])
    for _, _, some in packets_of(data).values():
        for one in some:
            for group in answers.unpacked(one["all"]):
                for name in group:
                    out[name].add(one["program"])
    return dict(out)


def lines_of(release: str, data: Path = DATA) -> list[dict[str, Any]]:
    """The whole file of a release. FeedError when two answers stand for one flaw and version."""
    distro, _, number = release.partition("-")
    base = _lines(data / f"{release}.jsonl")
    some = packets_of(data)
    mine = [(name, head, one) for name, (head, _, lines) in some.items() for one in lines if release in one["systems"]]
    if not mine:
        return base
    own: Conditions = {c["condition"]: c for c in base[1 : 1 + base[0]["conditions"]]} if base else {}
    everywhere = known_conditions(data)
    proofs = {(p["system"], p["condition"]): p["proven"] for p in _lines(data / PROOFS)}
    of_code = {name for name, c in everywhere.items() if c["read_by"] == ["code"]}
    flaws = [dict(line) for line in base[1 + base[0]["conditions"] :]] if base else []
    checked = lot.checked(data)
    head = dict(base[0]) if base else {"kind": "applies", "schema_version": rules.FORMAT, "distro": distro, "release": number, "architectures": ARCHITECTURES, "feed": "provaset-readers", "feed_time": "", "url": URLS[distro], "licence": "LicenseRef-Provaset", "conditions": 0}
    for name, about, one in mine:
        where = about["versions"][f"{one['program']}/{release}"]
        package, version = where["package"], where["version"]
        takes = answers.unpacked(one["all"]) or [[answers.VERSION_ALONE]]
        for other in [line for line in flaws if line["package"] == package and one["id"] in line["ids"] and version in line["versions"]]:
            if {n for group in answers.unpacked(other["all"]) for n in group} - {n for n, c in everywhere.items() if c["shape"] == "not-read-yet"}:
                raise FeedError(f"{name}: CVE-{one['id']} has an answer for {package} {version} of {release} already")
            other["ids"] = [cve for cve in other["ids"] if cve != one["id"]]
        by = ["code"] if one["by"] == "code" else ["reader"]
        flaws.append({"package": package, "versions": [version], "ids": [one["id"]], "all": answers.packed(takes), **({"needs": one["needs"]} if one.get("needs") else {}), "read_by": by, "checked_by": ["checker"] if (name, one["id"], release) in checked else []})
        head["feed_time"] = max(head["feed_time"], f"{about['made']}T00:00:00Z")
    flaws = [line for line in flaws if line["ids"]]
    order = functools.cmp_to_key(lambda a, b: versions.compare(versions.DEB, a, b))
    flaws.sort(key=lambda line: (line["package"], order(line["versions"][-1])))
    used = sorted({n for line in flaws for group in answers.unpacked(line["all"]) for n in group})
    conditions = []
    for name in used:
        c = own.get(name) or {**everywhere[name], **({} if name in of_code else {"proven": None, "checked_by": [], "approved_by": None})}
        if not c["proven"] and (proof := proofs.get((release, name))):
            c = {**c, "proven": proof}
        conditions.append(c)
    head["conditions"] = len(conditions)
    return rules.in_form([head, *conditions, *flaws])


def check(data: Path = DATA) -> dict[str, int]:
    """Every release held against the rules. Returns how many flaws each has."""
    lot.verify(data)
    out = {}
    for release in releases(data):
        lines = lines_of(release, data)
        if wrong := rules.errors(lines):
            raise FeedError(f"{release} with its packets: {'; '.join(wrong[:3])}")
        out[release] = sum(len(line["ids"]) for line in lines[1 + lines[0]["conditions"] :])
    return out
