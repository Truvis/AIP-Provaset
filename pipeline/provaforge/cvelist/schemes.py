"""How the versions of Windows and of network systems are written and compared.

A comparison has four answers: below (-1), equal (0), above (1) and None for
"not comparable". None is never read as "not affected". Every scheme parses
first: text that does not fit gives None from parse, and a person or an
"undetermined" row deals with it. Nothing is guessed from a text that only
looks similar.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

# (line, order). Two versions of different lines are not comparable.
Key = tuple[tuple[object, ...], tuple[object, ...]]

PRINTABLE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?", re.ASCII)


def _numbers(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _winbuild(text: str) -> Key | None:
    """10.0.26100.34029: the first three numbers are the line, the fourth decides."""
    match = re.fullmatch(r"([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})\.(0|[1-9][0-9]{0,6})", text, re.ASCII)
    return ((*_numbers(match.group(1)),), (int(match.group(2)),)) if match else None


def _fortios(text: str) -> Key | None:
    """7.6.7: the first two numbers are the branch."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})", text, re.ASCII)
    return ((int(match.group(1)), int(match.group(2))), (int(match.group(3)),)) if match else None


def _panos(text: str) -> Key | None:
    """11.1.10-h25: a hotfix belongs to one maintenance release, and 10.2.5 does not hold what 10.2.4-h16 repaired.

    The order inside a branch is the one of the releases. What it means for a
    fix is the business of the reader, which writes one range per maintenance
    release.
    """
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})(?:-h([0-9]{1,3}))?", text, re.ASCII)
    if not match:
        return None
    major, minor, release, hotfix = (int(part or 0) for part in match.groups())
    return (major, minor), (release, hotfix)


def _netscaler(text: str) -> Key | None:
    """14.1-73.64. The FIPS and NDcPP builds are a line of their own: "13.1-37.293 FIPS"."""
    match = re.fullmatch(r"([0-9]{1,2}\.[0-9])-([0-9]{1,3})\.([0-9]{1,4})( FIPS)?", text, re.ASCII)
    if not match:
        return None
    return (*_numbers(match.group(1)), bool(match.group(4))), (int(match.group(2)), int(match.group(3)))


def _vsphere(text: str) -> Key | None:
    """8.0.3-24674464: the first two numbers are the release. An update has builds of its own: a repaired 8.0.2 can have a lower build than an open 8.0.3."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,2})-([0-9]{5,10})", text, re.ASCII)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2))), (int(match.group(3)), int(match.group(4)))


# Cisco names the affected versions one by one and no first fixed one. The
# order is only for a list that a person reads, so the only comparison is
# equality.
_CISCO = re.compile(r"[0-9]{1,2}\.[0-9]{1,3}(?:[.(][0-9]{1,3}[a-z]{0,2}\)?[A-Za-z0-9.()]{0,24})?", re.ASCII)


def _listed(text: str) -> Key | None:
    if not _CISCO.fullmatch(text) or text.count("(") != text.count(")"):
        return None
    return (text,), ()


@dataclass(frozen=True)
class Scheme:
    name: str
    parse: Callable[[str], Key | None]
    ordered: bool = True  # False: only equality with a listed version has a meaning


SCHEMES = {
    s.name: s
    for s in (
        Scheme("winbuild", _winbuild),
        Scheme("fortios", _fortios),
        Scheme("panos", _panos),
        Scheme("netscaler", _netscaler),
        Scheme("vsphere", _vsphere),
        Scheme("ios", _listed, ordered=False),
        Scheme("iosxe", _listed, ordered=False),
        Scheme("asa", _listed, ordered=False),
        Scheme("ftd", _listed, ordered=False),
    )
}


def parse(scheme: str, text: str) -> Key | None:
    """The version as (line, order), None when the text is no version of the scheme."""
    if len(text) > 64 or not PRINTABLE.fullmatch(text):
        return None
    return SCHEMES[scheme].parse(text)


def compare(scheme: str, a: str, b: str) -> int | None:
    """-1, 0 or 1 for a below, equal to or above b. None: not comparable."""
    x, y = parse(scheme, a), parse(scheme, b)
    if x is None or y is None or x[0] != y[0]:
        return None
    return (x[1] > y[1]) - (x[1] < y[1])  # type: ignore[operator]
