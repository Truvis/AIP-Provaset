"""How the versions of Windows, of network systems and of programs are written and compared.

A comparison has four answers: below (-1), equal (0), above (1) and None for
"not comparable". None is never read as "not affected". Every scheme parses
first: text that does not fit gives None from parse, and a person or an
"undetermined" row deals with it. Nothing is guessed from a text that only
looks similar.

internal/scheme/scheme.go is the same table for the scanner. A new scheme goes into
both, and into the vectors that hold the two against each other
(tests/test_judge_vectors.py).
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
    """8.0.3-24674464: the first two numbers are the release. An update has builds of its own: a repaired 8.0.2 can have a lower build than an open 8.0.3.

    Up to 6.7 a machine and the rows both say 6.7.0, whatever the update is. A 6.7.3 is a name that somebody put
    together from "6.7 Update 3". It would sort above every repair of 6.7.0, so it is no version.
    """
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,2})-([0-9]{5,10})", text, re.ASCII)
    if not match or (int(match.group(1)) < 7 and int(match.group(3))):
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


def _junos(text: str) -> Key | None:
    """23.4R2-S8.13: release 2 of the branch 23.4, service release 8. 15.1X49-D100 belongs to the special branch 15.1X49."""
    match = re.fullmatch(r"([0-9]{2})\.([0-9])(?:R([0-9]{1,2})(?:-S([0-9]{1,2}))?(?:\.([0-9]{1,3}))?)?", text, re.ASCII)
    if match:
        major, minor, release, service, build = (int(part or 0) for part in match.groups())
        return (major, minor), (release, service, build)
    match = re.fullmatch(r"([0-9]{2})\.([0-9])X([0-9]{1,3})(?:-D([0-9]{1,3})(?:\.([0-9]{1,3}))?)?", text, re.ASCII)
    if match:
        major, minor, special, number, build = (int(part or 0) for part in match.groups())
        return (major, minor, "X", special), (number, build)
    return None


def _junos_evo(text: str) -> Key | None:
    """23.4R2-S8.11-EVO. The records leave the ending out in the names of branches."""
    return _junos(text.removesuffix("-EVO"))


def _bigip(text: str) -> Key | None:
    """17.5.1.11: the first two numbers are the branch. An engineering hotfix, 17.5.1.11.0.177.12-EHF, is not read."""
    match = re.fullmatch(r"([0-9]{2})\.([0-9]{1,2})\.([0-9]{1,2})(?:\.([0-9]{1,3}))?(?:\.([0-9]{1,3}))?", text, re.ASCII)
    if not match:
        return None
    major, minor, *rest = (int(part or 0) for part in match.groups())
    return (major, minor), tuple(rest)


def _eos(text: str) -> Key | None:
    """4.32.2F and 4.30.9M. The letter says how long the train is cared for. All trains are one line: records name ranges over several."""
    match = re.fullmatch(r"([0-9])\.([0-9]{1,2})\.([0-9]{1,2})(?:\.([0-9]{1,3}))?[FM]?", text, re.ASCII)
    return ((), tuple(int(part or 0) for part in match.groups())) if match else None


def _gaia(text: str) -> Key | None:
    """ "R81.20 Take 99": the take of the jumbo hotfix is the repair, and the release stays the same."""
    match = re.fullmatch(r"R([0-9]{2})(?:\.([0-9]{2}))?(?: Take ([0-9]{1,4}))?", text, re.ASCII)
    return ((int(match.group(1)), int(match.group(2) or 0)), (int(match.group(3) or 0),)) if match else None


def _sonicos(text: str) -> Key | None:
    """7.0.1-5035, and for the older generations 6.5.4.14-109n, 5.9.2.14-12o and, on virtual machines, 6.5.4.4-44v-21-1452."""
    match = re.fullmatch(r"([78])\.([0-9])\.([0-9]{1,2})-([0-9]{1,5})", text, re.ASCII)
    if match:
        major, minor, release, build = map(int, match.groups())
        return (major, minor), (release, build)
    match = re.fullmatch(r"([56])\.([0-9])\.([0-9]{1,2})\.([0-9]{1,2})-([0-9]{1,3})(?:([no])|v-([0-9]{1,2})-([0-9]{1,4}))", text, re.ASCII)
    if match:
        major, minor, release, patch, build = (int(part) for part in match.groups()[:5])
        return (major, minor, match.group(6) or "v"), (release, patch, build, int(match.group(7) or 0), int(match.group(8) or 0))
    return None


def _sma100(text: str) -> Key | None:
    """10.2.1.13-72sv. 10.2.0 and 10.2.1 get repairs of their own."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9])\.([0-9])\.([0-9]{1,2})(?:-([0-9]{1,3})sv)?", text, re.ASCII)
    return ((int(match.group(1)), int(match.group(2)), int(match.group(3))), (int(match.group(4)), int(match.group(5) or 0))) if match else None


def _sma1000(text: str) -> Key | None:
    """12.4.3-03245: the repair is a platform hotfix, and only the last number shows it."""
    match = re.fullmatch(r"([0-9]{2})\.([0-9])\.([0-9])-([0-9]{4,5})", text, re.ASCII)
    return ((int(match.group(1)), int(match.group(2)), int(match.group(3))), (int(match.group(4)),)) if match else None


def _ivanti(text: str) -> Key | None:
    """22.7R2.14 for the gateways, 25.1.3.0 since 2026, and 12.5.0.1 for the management of phones."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})(?:R|\.)([0-9]{1,2})(?:\.([0-9]{1,3}))?", text, re.ASCII)
    return ((int(match.group(1)), int(match.group(2))), (int(match.group(3)), int(match.group(4) or 0))) if match else None


def _ise(text: str) -> Key | None:
    """Identity Services Engine: "3.3 Patch 6", "3.1.0 p8" and "3.1P9" are one form. A patch holds every patch before it."""
    match = re.fullmatch(r"([1-9])\.([0-9])(?:\.0)?(?: ?(?:Patch|P|p) ?([0-9]{1,2}))?", text, re.ASCII)
    return ((int(match.group(1)), int(match.group(2))), (int(match.group(3) or 0),)) if match else None


def _exact(text: str) -> Key | None:
    """Versions of further Cisco products (20.9.9.1, 14SU1, 15.5.5-014). Only equality with a listed one has a meaning."""
    match = re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]{1,5}){0,4}[a-z]?(?:[(][0-9]{1,2}[a-z]?[)])?(?:SU[0-9]{1,2}[a-z]?|EFT[0-9]{1,2})?(?:[-_][0-9A-Za-z]{1,8}){0,3}", text, re.ASCII)
    return ((text,), ()) if match else None


# All versions of the next four are one line, because one range of a record goes over several branches ("7.0.0 up to 7.23.4").
# The first two numbers name the branch.
_ROUTEROS_EARLY = {"beta": 0, "rc": 1}


def _routeros(text: str) -> Key | None:
    """7.24.2, 6.49 and 7.24rc2. What comes before a release stands below it."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,3})(?:\.([0-9]{1,3}))?(?:(beta|rc)([0-9]{1,3}))?", text, re.ASCII)
    if not match:
        return None
    major, minor, patch = (int(part or 0) for part in match.groups()[:3])
    return (), (major, minor, patch, _ROUTEROS_EARLY.get(match.group(4), 9), int(match.group(5) or 0))


def _sfos(text: str) -> Key | None:
    """Sophos Firewall: "18.5 MR3" is 18.5.3, and the device adds the build: 18.5.3-408."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})(?:-([0-9]{1,5}))?", text, re.ASCII)
    return ((), tuple(int(part or 0) for part in match.groups())) if match else None


def _dsm(text: str) -> Key | None:
    """Synology: 7.2.1-69057-5 is the small update 5 of build 69057.

    The third number is read and does not count: over SNMP the device says "7.2-69057" for the same build, and
    the builds of a branch grow from one release to the next.
    """
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9])(?:\.[0-9]{1,2})?-([0-9]{1,6})(?:-([0-9]{1,2}))?", text, re.ASCII)
    return ((), tuple(int(part or 0) for part in match.groups())) if match else None


def _qts(text: str) -> Key | None:
    """QTS and QuTS hero of QNAP: 5.1.2.2533. The day behind it, "build 20230926", says nothing more."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,5})", text, re.ASCII)
    return ((), tuple(map(int, match.groups()))) if match else None


# Programs. All versions of one are a single line, and "train" says how many places of it name a branch.
_PLACES = 6
_RELEASED = (9, 0)  # behind the numbers: a release stands above every version before it and below its patches
_EARLY = ("eap", "alpha", "beta", "m", "rc")


def _places(numbers: str) -> tuple[int, ...]:
    """9.0.1 with zeros behind it: 15 and 15.0 are the same version."""
    found = _numbers(numbers)
    return found + (0,) * (_PLACES - len(found))


def _dotted(text: str) -> Key | None:
    """8.5.16. Numbers between dots."""
    return ((), (*_places(text), *_RELEASED)) if re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,5}", text, re.ASCII) else None


def _early(text: str) -> Key | None:
    """As dotted. 9.0.0.M1, 9.0.0-RC2, 2.4.0-alpha and 9.3.0-eap01 come before the release."""
    match = re.fullmatch(r"([0-9]{1,9}(?:\.[0-9]{1,9}){0,5})(?:[.-](eap|alpha|beta|M|RC|rc)([0-9]{0,4}))?", text, re.ASCII)
    if not match:
        return None
    return (), (*_places(match.group(1)), *((_EARLY.index(match.group(2).lower()), int(match.group(3) or 0)) if match.group(2) else _RELEASED))


def _zimbra(text: str) -> Key | None:
    """As dotted. 9.0.0-P41 is patch 41 of 9.0.0 and comes after it."""
    match = re.fullmatch(r"([0-9]{1,9}(?:\.[0-9]{1,9}){0,5})(?:-P([0-9]{1,3}))?", text, re.ASCII)
    return ((), (*_places(match.group(1)), _RELEASED[0], int(match.group(2) or 0))) if match else None


def _jenkins(text: str) -> Key | None:
    """2.440 is a weekly release and 2.440.1 a long term one. A repair of one line says nothing about the other: 2.46.2 is
    repaired, and the later 2.50 is not. So they are two lines, and a row names both or leaves the other one unknown."""
    if not re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,4}(?:\.[0-9]{1,3})?", text, re.ASCII):
        return None
    numbers = _numbers(text)
    return (len(numbers),), numbers


def _nagiosxi(text: str) -> Key | None:
    """Three ways of counting, one after the other: 2009R1 to 2014R2.7, then 5R1.0 and 5.2.0 to 5.11.3 since September
    2015, then 2024R1 to 2026R2.1.1 (https://assets.nagios.com/downloads/nagiosxi/CHANGES-5.TXT)."""
    match = re.fullmatch(r"(20[0-9]{2})R([0-9]{1,2})((?:\.[0-9]{1,3}){0,3})", text, re.ASCII)
    if match:
        return (), (0 if int(match.group(1)) < 2015 else 2, *_places(f"{match.group(1)}.{match.group(2)}{match.group(3)}"))
    if match := re.fullmatch(r"5R([12])(?:\.([0-9]{1,2}))?", text, re.ASCII):  # before 5.2.0
        return (), (1, *_places(f"5.0.{match.group(1)}.{match.group(2) or 0}"))
    return ((), (1, *_places(text))) if re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]{1,3}){1,3}", text, re.ASCII) else None


def _drupal(text: str) -> Key | None:
    """7.98 is release 98 of the branch 7. From 8 on there are three numbers, and 10.6 is a branch beside 10.5: 10.6.22, 11.0.0-rc1."""
    match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,3})(?:\.([0-9]{1,3}))?(?:-(alpha|beta|rc)([0-9]{1,2}))?", text, re.ASCII)
    if not match or (int(match.group(1)) < 8 and match.group(3) is not None):
        return None
    major, minor, release = int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)
    order = (major, 0, minor) if major < 8 else (major, minor, release)
    return (), (*order, *((_EARLY.index(match.group(4)), int(match.group(5))) if match.group(4) else _RELEASED))


def _product(text: str) -> Key | None:
    """15.2.1748.53, a version of a product of Microsoft. What a branch is stands in its file (microsoft/products.py)."""
    match = re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,6}){2,3}", text, re.ASCII)
    return ((), _numbers(text)) if match else None


def _count(pattern: str) -> Callable[[str], str]:
    """The version right behind the given one: its last number and one more. pattern finds that number."""

    def after(version: str) -> str:
        return re.sub(pattern, lambda m: str(int(m.group(0)) + 1).zfill(len(m.group(0))), version, count=1)

    return after


def _line(form: str, pattern: str = r"([0-9]+)\.([0-9]+).*") -> Callable[[str], str]:
    """The first version of the line of the given one."""
    return lambda version: re.sub(rf"^{pattern}$", form, version, flags=re.DOTALL)


_LAST = r"[0-9]+(?=[^0-9]*$)"


@dataclass(frozen=True)
class Scheme:
    name: str
    parse: Callable[[str], Key | None]
    ordered: bool = True  # False: the records name single versions and no ranges
    first: Callable[[str], str] | None = None  # the first version of the line of a version
    after: Callable[[str], str] | None = None  # the version right behind one that is the last affected
    patch: str = ""  # the sign of a repair for one release only: 10.2.5 does not hold what 10.2.4-h16 repaired
    train: int = 0  # so many numbers of the order name a branch too, where the versions of all branches are one line


SCHEMES = {
    s.name: s
    for s in (
        Scheme("winbuild", _winbuild),
        Scheme("fortios", _fortios, first=_line(r"\1.\2.0"), after=_count(_LAST)),
        Scheme("panos", _panos, first=_line(r"\1.\2.0"), after=lambda v: _count(_LAST)(v if "-h" in v else v + "-h0"), patch="-h"),
        Scheme("netscaler", _netscaler, first=_line(r"\1-0.0\2", r"([0-9.]+)-[0-9.]+( FIPS)?"), after=_count(_LAST)),
        Scheme("vsphere", _vsphere, first=_line(r"\1.\2.0-00000")),
        Scheme("junos", _junos, first=_line(r"\1", r"([0-9.]+(?:X[0-9]+)?).*"), patch="-S"),
        Scheme("junos-evo", _junos_evo, first=_line(r"\1", r"([0-9.]+(?:X[0-9]+)?).*"), patch="-S"),
        Scheme("bigip", _bigip, first=_line(r"\1.\2.0"), after=lambda v: _count(_LAST)(".".join((v.split(".") + ["0", "0"])[:5]))),
        Scheme("eos", _eos, train=2, first=lambda v: "0.0.0", after=lambda v: ".".join([*(re.sub("[FM]$", "", v).split(".") + ["0"])[:3], str(int((v.rstrip("FM").split(".") + ["0"])[3]) + 1)])),
        Scheme("gaia", _gaia, first=_line(r"\1", r"(R[0-9.]+).*"), after=lambda v: _count(_LAST)(v if "Take" in v else v + " Take 0")),
        Scheme("sonicos", _sonicos, first=lambda v: re.sub(r"[0-9]+", "0", v[3:]).join([v[:3], ""]), after=_count(_LAST)),
        Scheme("sma100", _sma100, first=_line(r"\1.0-0sv", r"([0-9]+\.[0-9]+\.[0-9]+)\..*"), after=_count(_LAST)),
        Scheme("sma1000", _sma1000, first=_line(r"\1-00000", r"([0-9.]+)-.*"), after=_count(_LAST)),
        Scheme("ivanti", _ivanti, first=lambda v: re.sub(r"^([0-9]+\.[0-9]+)(R|\.).*$", r"\1\g<2>0", v), after=lambda v: _count(_LAST)(v if len(re.findall("[0-9]+", v)) == 4 else v + ".0")),
        Scheme("ios", _listed, ordered=False),
        Scheme("iosxe", _iosxe, ordered=False),
        Scheme("asa", _asa, ordered=False),
        Scheme("ftd", _ftd, ordered=False),
        Scheme("iosxr", _listed, ordered=False),
        Scheme("nxos", _listed, ordered=False),
        Scheme("fmc", _ftd, ordered=False),
        Scheme("ise", _ise, ordered=False),
        Scheme("cisco", _exact, ordered=False),
        Scheme("routeros", _routeros, train=2, first=_line(r"\1.\2"), after=lambda v: _count(_LAST)(v if len(re.findall("[0-9]+", v)) > 2 else v + ".0")),
        Scheme("sfos", _sfos, train=2, first=_line(r"\1.\2.0"), after=_count(_LAST)),
        Scheme("dsm", _dsm, train=2, first=_line(r"\1.\2-0", r"([0-9]+)\.([0-9]+).*"), after=lambda v: _count(_LAST)(v if v.count("-") == 2 else v + "-0")),
        Scheme("qts", _qts, train=2, first=_line(r"\1.\2.0.0"), after=_count(_LAST)),
        # The number behind the name is the train: Confluence cares for 8.5 and 8.9 side by side, Firefox ESR for 115 and
        # 128, and Firefox for one version.
        Scheme("dotted", _dotted),
        Scheme("dotted1", _dotted, train=1),
        Scheme("early2", _early, train=2),
        Scheme("zimbra", _zimbra, train=2),
        Scheme("jenkins", _jenkins),
        Scheme("nagiosxi", _nagiosxi),
        Scheme("drupal", _drupal, train=2),
        Scheme("numbers", _product),
    )
}


def branch(scheme: str, version: str) -> tuple[object, ...] | None:
    """The branch that a maker cares for as one: 13.1 for NetScaler, 4.32 for EOS. A higher one is newer. None for text that is no version."""
    key = parse(scheme, version)
    return None if key is None else (*key[0], *key[1][: SCHEMES[scheme].train])


def first_of_line(scheme: str, version: str) -> str:
    """The first version of the line that a version belongs to."""
    maker = SCHEMES[scheme].first
    return maker(version) if maker else version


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
