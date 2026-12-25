"""Order of two rpm versions, for the row generator.

The scanner has its own comparator and it is the one that decides about a
host. This one only chooses between two fixed builds that a feed lists for
one release. The rules are those of rpmvercmp: segments of digits or letters
are compared in turn, digits beat letters, "~" sorts before everything and
"^" after the end of the version it follows.
"""

from __future__ import annotations

import re

_SEGMENT_RE = re.compile(r"[0-9]+|[A-Za-z]+|~|\^")


def _compare_part(a: str, b: str) -> int:
    left, right = _SEGMENT_RE.findall(a), _SEGMENT_RE.findall(b)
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
        elif x != y:
            return 1 if x > y else -1
    return 0


def _split(evr: str) -> tuple[int, str, str]:
    epoch, colon, rest = evr.partition(":")
    if not colon:
        epoch, rest = "0", evr
    version, _, release = rest.partition("-")
    return int(epoch) if epoch.isdigit() else 0, version, release


def compare(a: str, b: str) -> int:
    """-1, 0 or 1 for two versions of the form [epoch:]version[-release]."""
    epoch_a, version_a, release_a = _split(a)
    epoch_b, version_b, release_b = _split(b)
    if epoch_a != epoch_b:
        return 1 if epoch_a > epoch_b else -1
    return _compare_part(version_a, version_b) or _compare_part(release_a, release_b)


def highest(versions: list[str]) -> str:
    best = versions[0]
    for version in versions[1:]:
        if compare(version, best) > 0:
            best = version
    return best
