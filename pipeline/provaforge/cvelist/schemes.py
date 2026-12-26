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
from functools import lru_cache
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


# Cisco names the affected versions one by one. For IOS, IOS XR and NX-OS the only comparison with a meaning is equality:
# their numbers name trains and platforms, and a higher one can be older. A key without an order is only ever equal.
_CISCO = re.compile(r"[0-9]{1,2}\.[0-9]{1,3}(?:[.(][0-9]{1,3}[a-z]{0,2}\)?[A-Za-z0-9.()]{0,24})?", re.ASCII)


def _listed(text: str) -> Key | None:
    if not _CISCO.fullmatch(text) or text.count("(") != text.count(")"):
        return None
    return (text,), ()


def _asa(text: str) -> Key | None:
    """9.16.4.104, which the device writes as 9.16(4)104. The first two numbers are the train.

    Builds with a high number are hot fixes made from an older build: 9.20.4.235 is affected by CVE-2026-131525, and
    9.20.4.54 is repaired. The ordinary builds end at 104 so far. So a build from 120 on is only equal to itself.
    """
    key = _ftd(text)
    return key if key is None or key[1][1] < 120 else ((*key[0], *key[1]), ())  # type: ignore[operator]


def _ftd(text: str) -> Key | None:
    """7.4.2.1. The first two numbers are the train. A hot fix, 7.4.12-HZ-3, has a name of its own and is not read."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})(?:\.([0-9]{1,3})(?:\.([0-9]{1,3}))?|\(([0-9]{1,3})\)([0-9]{1,3})?)", text, re.ASCII)
    if not match:
        return None
    release, build = match.group(3) or match.group(5), match.group(4) or match.group(6)
    return (int(match.group(1)), int(match.group(2))), (int(release), int(build or 0))


def _iosxe(text: str) -> Key | None:
    """17.9.4a comes after 17.9.4 and before 17.9.5. 3.16.10S belongs to the train 3.16S.

    The letters w, x, y and z and double letters are builds for one platform (16.12.1z1, 17.11.99SW). Nothing says whether
    they come before or after another one, so they are only equal to themselves.
    """
    match = re.fullmatch(r"(1[6-9]|2[0-9])\.([0-9]{1,2})\.([0-9]{1,2})([a-v]?)", text, re.ASCII)
    if match:
        return (int(match.group(1)), int(match.group(2))), (int(match.group(3)), match.group(4))
    match = re.fullmatch(r"(3)\.([0-9]{1,2})\.([0-9]{1,2})([a-v]?)(E|S|SE|SG|SQ|XO)", text, re.ASCII)
    if match:
        return (3, int(match.group(2)), match.group(5)), (int(match.group(3)), match.group(4))
    return _listed(text)


@dataclass(frozen=True)
class Scheme:
    name: str
    parse: Callable[[str], Key | None]
    ordered: bool = True  # False: the records name single versions and no ranges


SCHEMES = {
    s.name: s
    for s in (
        Scheme("winbuild", _winbuild),
        Scheme("fortios", _fortios),
        Scheme("panos", _panos),
        Scheme("netscaler", _netscaler),
        Scheme("vsphere", _vsphere),
        Scheme("ios", _listed, ordered=False),
        Scheme("iosxe", _iosxe, ordered=False),
        Scheme("asa", _asa, ordered=False),
        Scheme("ftd", _ftd, ordered=False),
        Scheme("iosxr", _listed, ordered=False),
        Scheme("nxos", _listed, ordered=False),
    )
}


@lru_cache(maxsize=1 << 16)  # the same few thousand versions stand in hundreds of records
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
