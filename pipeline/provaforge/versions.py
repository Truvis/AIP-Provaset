"""Order and validity of package versions: deb, rpm and apk.

The scanner has its own comparators (internal/vercmp) and they are the ones
that decide about a host. These are used where the pipeline itself has to
know an order: to choose between two fixed builds that a feed lists for one
release, to see in the change report that a fixed version went down, and to
leave out a version that the scanner would refuse. They follow the same
documents:

    deb   Debian Policy Manual, section 5.6.12
    rpm   rpm-version(7)
    apk   apk-package(5), field "version"

tests/test_versions.py compares them with the scanner's on the same pairs.
"""

from __future__ import annotations

import re
from functools import cmp_to_key, lru_cache

DEB, RPM, APK = "deb", "rpm", "apk"

_DEB_RE = re.compile(r"(?:([0-9]+):)?([A-Za-z0-9.+:~-]+)", re.ASCII)
_DEB_REVISION_RE = re.compile(r"[A-Za-z0-9.+~]+", re.ASCII)
_RPM_RE = re.compile(r"(?:([0-9]+):)?([A-Za-z0-9._+~^]+)(?:-([A-Za-z0-9._+~^]+))?", re.ASCII)
_RPM_SEGMENT_RE = re.compile(r"[0-9]+|[A-Za-z]+|~|\^", re.ASCII)
_APK_RE = re.compile(
    r"([0-9]+(?:\.[0-9]+)*)([a-z])?((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)(?:~([0-9a-f]+))?(?:-r([0-9]+))?", re.ASCII
)
_APK_SUFFIX_RE = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)([0-9]*)", re.ASCII)
_APK_RANK = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
# Kinds of apk components, the newest last.
_END, _REVISION, _HASH, _SUFFIX_NUMBER, _SUFFIX, _LETTER, _NUMBER = range(7)


class VersionError(ValueError):
    """The text is not a version of that package manager."""


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)


# --- deb -------------------------------------------------------------------------


def _parse_deb(text: str) -> tuple[int, str, str]:
    match = _DEB_RE.fullmatch(text)
    if match is None or (match.group(1) is None and ":" in text):
        raise VersionError(f"{text!r} is not a Debian version")
    upstream, revision = match.group(2), ""
    if "-" in upstream:
        upstream, _, revision = upstream.rpartition("-")
        if not upstream or not _DEB_REVISION_RE.fullmatch(revision):
            raise VersionError(f"{text!r} is not a Debian version")
    return int(match.group(1) or 0), upstream, revision


def _deb_weight(char: str) -> int:
    if char == "~":
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


@lru_cache(maxsize=200_000)
def _deb_part(text: str) -> tuple:
    """Alternating runs: weights of the non-digits, closed by the weight 0 of the end, then the number."""
    out: list = []
    position = 0
    while position < len(text):
        start = position
        while position < len(text) and not "0" <= text[position] <= "9":
            position += 1
        out.append(tuple(_deb_weight(c) for c in text[start:position]) + (0,))
        start = position
        while position < len(text) and "0" <= text[position] <= "9":
            position += 1
        out.append(int(text[start:position] or 0))
    return tuple(out)


def _compare_deb_part(a: str, b: str) -> int:
    left, right = _deb_part(a), _deb_part(b)
    for index in range(max(len(left), len(right))):
        # An exhausted text still has an empty run of characters and the number 0.
        empty = (0,) if index % 2 == 0 else 0
        x = left[index] if index < len(left) else empty
        y = right[index] if index < len(right) else empty
        if x != y:
            return 1 if x > y else -1
    return 0


def _compare_deb(a: str, b: str) -> int:
    x, y = _parse_deb(a), _parse_deb(b)
    return _sign(x[0] - y[0]) or _compare_deb_part(x[1], y[1]) or _compare_deb_part(x[2], y[2])


# --- rpm -------------------------------------------------------------------------


def _parse_rpm(text: str) -> tuple[int, str, str | None]:
    match = _RPM_RE.fullmatch(text)
    if match is None:
        raise VersionError(f"{text!r} is not an rpm version")
    return int(match.group(1) or 0), match.group(2), match.group(3)


def _compare_rpm_part(a: str, b: str) -> int:
    left, right = _RPM_SEGMENT_RE.findall(a), _RPM_SEGMENT_RE.findall(b)
    for index in range(max(len(left), len(right))):
        x = left[index] if index < len(left) else None
        y = right[index] if index < len(right) else None
        if x == y:
            continue
        if x == "~" or y == "~":
            return -1 if x == "~" else 1
        if x == "^" or y == "^":
            if x is None:
                return -1
            if y is None:
                return 1
            return -1 if x == "^" else 1
        if x is None:
            return -1
        if y is None:
            return 1
        if x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        if x.isdigit():
            if int(x) != int(y):
                return 1 if int(x) > int(y) else -1
        else:
            return 1 if x > y else -1
    return 0


def _compare_rpm(a: str, b: str) -> int:
    x, y = _parse_rpm(a), _parse_rpm(b)
    order = _sign(x[0] - y[0]) or _compare_rpm_part(x[1], y[1])
    if order or x[2] is None or y[2] is None:
        return order or (x[2] is not None) - (y[2] is not None)
    return _compare_rpm_part(x[2], y[2])


# --- apk -------------------------------------------------------------------------


def _parse_apk(text: str) -> list[tuple[int, str | int]]:
    match = _APK_RE.fullmatch(text)
    if match is None:
        raise VersionError(f"{text!r} is not an Alpine version")
    numbers, letter, suffixes, digest, revision = match.groups()
    out: list[tuple[int, str | int]] = [(_NUMBER, part) for part in numbers.split(".")]
    if letter:
        out.append((_LETTER, letter))
    for name, number in _APK_SUFFIX_RE.findall(suffixes):
        out.append((_SUFFIX, _APK_RANK[name]))
        if number:
            out.append((_SUFFIX_NUMBER, int(number)))
    if digest:
        out.append((_HASH, digest))
    if revision is not None:
        out.append((_REVISION, int(revision)))
    return out


def _compare_apk(a: str, b: str) -> int:
    left, right = _parse_apk(a), _parse_apk(b)
    for index in range(max(len(left), len(right))):
        kind_x, x = left[index] if index < len(left) else (_END, 0)
        kind_y, y = right[index] if index < len(right) else (_END, 0)
        if kind_x != kind_y:
            # A pre-release suffix is older than whatever the other version has here.
            if kind_x == _SUFFIX and x < 0:
                return -1
            if kind_y == _SUFFIX and y < 0:
                return 1
            return 1 if kind_x > kind_y else -1
        if kind_x == _NUMBER and not (index > 0 and (x[0] == "0" or y[0] == "0")):
            x, y = int(x), int(y)
        if x != y:
            return 1 if x > y else -1
    return 0


# --- all three ---------------------------------------------------------------------

_PARSE = {DEB: _parse_deb, RPM: _parse_rpm, APK: _parse_apk}
_COMPARE = {DEB: _compare_deb, RPM: _compare_rpm, APK: _compare_apk}


def compare(ecosystem: str, a: str, b: str) -> int:
    """-1, 0 or 1. Raises VersionError for a text that is not a version."""
    return _COMPARE[ecosystem](a, b)


def highest(ecosystem: str, versions: list[str]) -> str:
    return max(versions, key=cmp_to_key(_COMPARE[ecosystem]))


def lowest(ecosystem: str, versions: list[str]) -> str:
    return min(versions, key=cmp_to_key(_COMPARE[ecosystem]))


def below(ecosystem: str, version: str) -> str:
    """A version that sorts just below, as the scanner derives it for its boundary test (SPEC section 7.1, rule 5).

    "~" does that in deb and rpm versions, also behind a release. Alpine has
    no such sign. There the pre-release suffix _alpha does it, and it stands
    before the hash and the revision.
    """
    if ecosystem != APK:
        return version + "~0"
    match = re.search(r"[~-]", version)
    cut = match.start() if match else len(version)
    return version[:cut] + "_alpha" + version[cut:]


@lru_cache(maxsize=200_000)
def usable(ecosystem: str, version: str) -> bool:
    """True when the version parses and the boundary test of the scanner holds for it."""
    if not 0 < len(version) <= 128:
        return False
    try:
        _PARSE[ecosystem](version)
        return compare(ecosystem, below(ecosystem, version), version) < 0
    except VersionError:
        return False
