"""The notices of SonicWall: one answer of its interface holds all of them.

Since 2022 a notice has, for each platform, a pattern (a regular expression) that
the versions with the flaw match:

    ^(?:(?:7\\.0\\.0-\\d+|7\\.0\\.1-(?:[0-9]|...|503[0-4])|7\\.0\\.1-5035))$

That is the most exact statement of all makers that were looked at. Its bounds are
found by asking the pattern: a version that stands in it letter by letter, that
matches, and whose successor does not match, is the last affected one of its line.

A notice about several flaws has one pattern for all of them. There the CVE List
says which flaw is in which version, and the notice is left alone.
"""

from __future__ import annotations

import re
from typing import Any, Iterator

from ..bundles.model import Notes
from ..cvelist import devices
from ..cvelist.schemes import SCHEMES, compare, first_of_line, parse

FEED = "sonicwall-psirt"
URL = "https://psirtapi.global.sonicwall.com/api/v1/vulnsummary/"
# Platform: the system, and the first and a late version of every line that it has had. A line that a pattern does not
# touch is good by the words of the maker. A line of a platform without a pattern in the notice is unknown.
_PLATFORMS: dict[str, tuple[str, tuple[tuple[str, str], ...]]] = {
    "SonicOS Gen5 Platform": ("sonicos", tuple((f"5.{n}.0.0-0o", f"5.{n}.9.9-99o") for n in range(10))),
    "SonicOS Gen6 Platform": ("sonicos", tuple((f"6.{n}.0.0-0{end}", f"6.{n}.9.9-99{end}") for n in range(6) for end in ("n", "v-0-0"))),
    "SonicOS Gen7 Platform": ("sonicos", tuple((f"7.{n}.0-0", f"7.{n}.9-9999") for n in range(4))),
    "SonicOS Gen8 Platform": ("sonicos", tuple((f"8.{n}.0-0", f"8.{n}.9-9999") for n in range(4))),
    "Secure Mobile Access (SMA) 100 Series": ("sma100", tuple((f"{line}.0-0sv", f"{line}.99-99sv") for line in ("8.5.0", "8.6.0", "9.0.0", "10.0.0", "10.1.0", "10.2.0", "10.2.1", "10.2.2"))),
    "Secure Mobile Access (SMA) 1000 Series": ("sma1000", tuple((f"{line}-00000", f"{line}-09999") for line in ("11.4.0", "12.0.0", "12.1.0", "12.3.0", "12.4.0", "12.4.1", "12.4.2", "12.4.3", "12.5.0"))),
}
# What a pattern may hold: digits, the letters of versions, classes, groups that are not captured, alternatives, and
# counts with an end. No "*" and no "+" behind a group, so a pattern cannot be made to run for long.
_SAFE = re.compile(r"\^(?:\\[d.\-]\+?|\\d\{[0-9],?[0-9]?\}|[0-9A-Za-z\-_|]|\[[0-9\-]+\]|\(\?:|\))+\$")
_LITERAL = re.compile(r"(?<![0-9\\\]d+)])[0-9]+(?:\\\.[0-9]+)+(?:-[0-9]+[a-z]*(?:-[0-9]+)*)(?=[|)$])")
MAX_PATTERN = 5000
MAX_STEPS = 2000


def _bounds(system: devices.System, pattern: str, lines: tuple[tuple[str, str], ...]) -> devices.Said | None:
    """What a pattern says about the lines of a platform, None when it has another form."""
    if len(pattern) > MAX_PATTERN or not _SAFE.fullmatch(pattern):
        return None
    try:
        whole = re.compile(pattern, re.ASCII).fullmatch
    except re.error:
        return None

    def matches(version: str) -> bool:
        return bool(whole(version) or whole(re.sub(r"-0+(?=[0-9])", "-", version)))  # 12.4.3-02804 stands beside 12.4.3-2803

    after = SCHEMES[system.scheme].after
    assert after is not None
    said = devices.Said(open=True)
    done = set()
    for literal in sorted(set(_LITERAL.findall(pattern))):
        version = literal.replace("\\", "")
        key = parse(system.scheme, version)
        if key is None or not matches(version) or matches(after(version)):
            continue
        done.add(key[0])
        first = first_of_line(system.scheme, version)
        near = re.sub(r"[0-9]+(?=[^0-9]*$)", lambda m: str(int(m.group(0)) - 1).zfill(len(m.group(0))), version)
        if matches(first):
            said.ranges.add((first, after(version)))
        elif matches(near) and compare(system.scheme, near, version) == -1:
            said.ranges.add((near, after(version)))  # the pattern begins inside of the line: only what is surely in it
        else:
            said.listed.add(version)
        # Good from there on only when nothing behind it matches: a pattern can have a second part in the same line.
        later = after(version)
        for _step in range(MAX_STEPS):
            if matches(later):
                break
            later = after(later)
        else:
            if not any(matches(late) for start, late in lines if (parse(system.scheme, start) or ((),))[0] == key[0]):
                said.repaired.add((after(version), ""))
    for first, late in lines:
        line = (parse(system.scheme, first) or ((),))[0]
        if line in done or (first.endswith(("n", "o", "v-0-0")) and first.rstrip("-0")[-1] not in pattern):
            continue  # a pattern for hardware says nothing about virtual machines
        if matches(first) and matches(late):
            said.ranges.add((first, ""))
        elif not matches(first) and not matches(late):
            said.repaired.add((first, ""))
    return said if said.ranges or said.listed else None


def read(document: Any, unusable: Notes) -> Iterator[tuple[devices.System, str, devices.Said]]:
    """The statement of each notice about one flaw."""
    if not isinstance(document, list) or len(document) < 1 or not all(isinstance(entry, dict) and "advisory_id" in entry for entry in document):
        raise ValueError("no list of notices")
    for entry in document:
        cves = re.findall(r"CVE-([0-9]{4}-[0-9]{4,})", str(entry.get("cve")))
        if len(set(cves)) != 1:
            continue
        found: dict[str, devices.Said] = {}
        for item in entry.get("patterns") or []:
            system, lines = next((known for name, known in _PLATFORMS.items() if str(item.get("name")).startswith(name)), ("", ()))
            if not system:
                continue
            said = _bounds(devices.BY_ID[system], str(item.get("pattern")), lines)
            if said is None:
                unusable.add(f"a pattern of another form for {system}", f"{entry['advisory_id']}: {str(item.get('pattern'))[:80]}")
                continue
            one = found.setdefault(system, said)
            if one is not said:  # the generations of SonicOS stand in patterns of their own
                one.ranges |= said.ranges
                one.listed |= said.listed
                one.repaired |= said.repaired
        for identifier, said in found.items():
            yield devices.BY_ID[identifier], cves[0], said
