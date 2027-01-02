"""The hidden known answers: five flaws in each packet about which somebody has proven what they take.

They show whether a reader can be believed, and only as long as no reader knows which they are. This repository is public. So the
file with them lies outside of it, with the one who leads the lane, and PROVASET_KNOWN_ANSWERS says where:

    {"package": "openssh", "cve": "2026-106586", "system": "debian-13", "version": "1:10.0p1-7+deb13u4", "all": ["ssh-tunnels"], "open": false, "proof": "..."}

"all" is what was proven, "open" whether the flaw can be used with the settings that the package comes with, and "proof" how
somebody has shown that. At least two of the five are open: the worst mistake is to call one of these shut. Which flaws went into
which packet is written beside the file, and never into a folder, into this repository or onto the screen.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..util import PipelineError, parse_json
from .answers import Conditions, Groups, Reading, lets_in_as_much, same, unpacked

VARIABLE = "PROVASET_KNOWN_ANSWERS"
MANY, OPEN = 5, 2


@dataclass(frozen=True)
class Known:
    package: str
    cve: str
    system: str
    version: str
    takes: Groups
    open: bool

    @property
    def key(self) -> str:
        return f"{self.package}/{self.cve}/{self.system}"


class Shelf:
    """The file, and the notes beside it about what was given to whom."""

    def __init__(self, path: Path) -> None:
        self.path, self.notes = path, path.with_suffix(".given.jsonl")
        if not path.is_file():
            raise PipelineError(f"{VARIABLE} names no file")
        self.all: list[Known] = []
        for number, line in enumerate(path.read_bytes().splitlines(), 1):
            try:
                one = parse_json(line)
                if not str(one["proof"]).strip() or not one["all"] and not one["open"]:
                    raise ValueError("no proof, or an answer without a condition that is not open")
                self.all.append(Known(one["package"], one["cve"], one["system"], one["version"], unpacked(one["all"]), bool(one["open"])))
            except (ValueError, KeyError, TypeError) as exc:
                raise PipelineError(f"line {number} of the known answers has another form: {exc}") from None

    def given(self) -> dict[str, list[str]]:
        """A packet to the keys of its known answers."""
        return {one["packet"]: one["keys"] for one in map(parse_json, self.notes.read_bytes().splitlines())} if self.notes.is_file() else {}

    def pick(self, packet: str, programs: list[str] | None, avoid: set[str], can: set[str] | None = None) -> list[Known]:
        """Five for a packet, and at least two that are open. Of its own program, or of any for a packet of many programs, where
        nobody notices one more. can: those whose code is at hand. The choice rests on the name of the packet and on the file, so
        nobody can look at a packet and guess it. Fewer than five: none at all."""
        seal = hashlib.sha256(self.path.read_bytes()).hexdigest()
        order = lambda k: hashlib.sha256(f"{seal} {packet} {k.key}".encode()).hexdigest()  # noqa: E731
        some = sorted((k for k in self.all if (programs is None or k.package in programs) and k.cve not in avoid and (can is None or k.key in can)), key=order)
        once = list({(k.package, k.cve): k for k in reversed(some)}.values())[::-1]
        opened = [k for k in once if k.open][:OPEN]
        rest = [k for k in once if k not in opened]
        chosen = [*opened, *rest][:MANY]
        return chosen if len(chosen) == MANY and sum(k.open for k in chosen) >= OPEN else []

    def note(self, packet: str, some: list[Known]) -> None:
        with open(self.notes, "ab") as handle:
            handle.write(json.dumps({"packet": packet, "keys": [k.key for k in some]}).encode() + b"\n")

    def of(self, packet: str) -> list[Known]:
        keys = self.given().get(packet, [])
        return [k for k in self.all if k.key in keys]


def shelf() -> Shelf | None:
    path = os.environ.get(VARIABLE, "").strip()
    return Shelf(Path(path)) if path else None


@dataclass
class Verdict:
    """How one reader did with the known answers."""

    right: int = 0
    careful: int = 0  # lets in more than was proven, or could not tell
    shut: int = 0  # calls something a condition that is none, for a flaw that is open
    calm: int = 0  # the same for a flaw that is shut anyway

    def about(self) -> dict[str, int]:
        return {"right": self.right, "careful": self.careful, "shut": self.shut, "calm": self.calm}


def letters(some: list[Known], groups: dict[str, list[list[str]]], names: dict[str, dict[str, str]]) -> dict[str, str]:
    """A known flaw to the letter under which a reader answers for the system where it was proven. In the folder it stands with all
    of its systems, as every other flaw does, and the others are nobody's business here."""
    return {k.cve: names[f"CVE-{k.cve}"][next(g for g in groups[f"CVE-{k.cve}"] if k.system in g)[0]] for k in some}


def judge(some: list[Known], readings: dict[str, Reading], conditions: Conditions, where: dict[str, str]) -> Verdict:
    """What a reader said about the known ones. Anything in "shut" throws the packet away. where: letters()."""
    out = Verdict()
    for one in some:
        reading = readings.get(f"CVE-{one.cve}")
        said: Any = reading.takes.get(where[one.cve]) if reading else None
        if said is None or any(name not in conditions for group in one.takes for name in group):
            out.careful += 1
        elif same(said, one.takes, conditions):
            out.right += 1
        elif lets_in_as_much(said, one.takes, conditions):
            out.careful += 1
        elif one.open:
            out.shut += 1
        else:
            out.calm += 1
    return out
