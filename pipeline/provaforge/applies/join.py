"""What the readers of a packet said, compared by code, and written down as one file.

    python -m provaforge.applies join openssh-1 --work DIR

Exit status 3: somebody has to read, and the folders are named. 4: the packet was thrown away. 0: data/applies/packets/NAME.jsonl
has its answers, and the version data takes them from there (whole.py).

- Two readings that do the same on every machine are one answer, whatever its conditions are called.
- A third reader gets a folder for every answer that can become "Protected" or "Not in use", and for every difference.
- Where readers differ, the answer that lets more in counts. Nobody is outvoted.
- A reader who could not tell leaves nothing calm behind: the flaw is "Not checked" then.
- No line has the name of a checker. That comes from the lot alone (lot.py).
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from ..bundles import files
from ..util import PipelineError, parse_json, read_json, write_json, write_text
from . import answers, by_code, known, lot, packets, whole
from .answers import Conditions, Groups, Heard

WAITS, THROWN, DONE = 3, 4, 0
THIRD = "third"
MOST_CALM = 1  # conditions too many about known flaws that are shut anyway. With more of them the reader guesses


@dataclass
class Joined:
    """What became of one flaw in one case."""

    cve: str
    systems: list[str]
    said: list[Groups | None]
    takes: Groups = field(default_factory=list)
    needs: str = ""
    way: str = ""


def _letters(about: dict[str, Any]) -> dict[str, str]:
    return about["letters"]


def asked(about: dict[str, Any], flaws: list[str] | None = None) -> dict[str, list[str]]:
    """Each flaw with the letters that need an answer."""
    letters = _letters(about)
    return {cve: [letters[group[0]] for group in one["groups"]] for cve, one in about["flaws"].items() if flaws is None or cve in flaws}


def unchanged(folder: Path, key: str) -> bool:
    """Whether a reader had the files that were written for it, and no others."""
    there = {p.name: p.read_text(encoding="utf-8") for p in folder.iterdir() if p.suffix == ".md"}
    return packets.key_of(there) == key


def hear(place: Path, about: dict[str, Any], who: str, conditions: Conditions, day: str) -> Heard | None:
    folder = place / who
    if not unchanged(folder, about["readers"][who]):
        raise PipelineError(f"{folder} has other files than those that were made for it. What was read there counts for nothing")
    some = about.get(THIRD) if who == THIRD else None
    sources = {cve: next((r[1] for r in one["repair"] if r[1].startswith("https://")), f"https://security-tracker.debian.org/tracker/{cve}") for cve, one in about["flaws"].items()}
    return answers.hear(folder, asked(about, some), conditions, sources, day)


def needs_third(one: list[Groups | None], conditions: Conditions) -> bool:
    """Every answer that can be calm, and every difference."""
    return not answers.same(one[0], one[1], conditions) or answers.calm(answers.more_open(one, conditions), conditions)


def _throw(place: Path, work: Path, about: dict[str, Any], verdicts: dict[str, known.Verdict], now: datetime) -> Path:
    away = work / "thrown" / f"{about['name']}-{now:%Y%m%d-%H%M%S}"
    away.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(place), away)
    write_json(away / "why.json", {who: v.about() for who, v in verdicts.items()})
    return away


def _cost(about: dict[str, Any], joined: list[Joined], conditions: Conditions, verdicts: dict[str, known.Verdict], dollars: float, day: str) -> list[dict[str, Any]]:
    """One line for each system: what the readings of a packet cost, and how far the readers went together. The price of a packet is
    shared out by the flaws of each system. python -m provaforge.daily progress makes a page of these lines."""
    out = []
    every = sum(len(one.systems) for one in joined) or 1
    for system in sorted({s for one in joined for s in one.systems}):
        mine = [one for one in joined if system in one.systems]
        out.append({
            "packet": about["name"], "day": day, "system": system.replace("-", " "), "flaws": len(mine), "dollars": round(dollars * len(mine) / every, 2), "agreed": sum(answers.same(one.said[0], one.said[1], conditions) for one in mine),
            "accepted": sum([answers.UNKNOWN] not in one.takes for one in mine), "known": sum(sum(v.about().values()) for v in verdicts.values()), "known_wrong": sum(v.shut + v.calm for v in verdicts.values()), "found_wrong": 0, "again": 0,
        })
    return out


def join(name: str, work: Path, now: datetime, *, dollars: float = 0.0, data: Path = whole.DATA, say: Any = print) -> int:
    """One step of a packet. dollars is what its readings cost, all of them together."""
    lot.go_on(data)
    place, out = work / "packets" / name, data / "packets" / f"{name}.jsonl"
    about, day = read_json(place / "packet.json"), f"{now:%Y-%m-%d}"
    have = whole.known_conditions(data)
    uses = whole.uses(data)
    shelf = known.shelf()
    if about["guarded"] and shelf is None:
        raise PipelineError(f"the packet has hidden known answers, and {known.VARIABLE} names no file with them")
    hidden = shelf.of(name) if shelf is not None else []
    if about["guarded"] and len(hidden) < known.MANY:
        raise PipelineError("nobody knows which known answers this packet has. It cannot be judged")
    who = [*packets.READERS, *([THIRD] if THIRD in about["readers"] else [])]
    heard: dict[str, Heard] = {}
    for reader in who:
        said = hear(place, about, reader, have, day)
        if said is None:
            say(f"waiting for an answer in {place / reader}")
            continue
        heard[reader] = said
        for text in said.wrong:
            say(f"{reader}: {text}")
    if len(heard) < len(who):
        return WAITS
    conditions = dict(have)
    for said in heard.values():
        conditions |= {n: c for n, c in said.new.items() if n not in conditions}
    clash = [n for a in heard.values() for b in heard.values() for n in a.new.keys() & b.new.keys() if answers.normal([[n]], a.new) != answers.normal([[n]], b.new)]
    if clash:
        raise PipelineError(f"two readers gave the name {', '.join(sorted(set(clash)))} to different conditions. Rename it in one answer.json, and only the name")
    where = known.letters(hidden, {cve: one["groups"] for cve, one in about["flaws"].items()}, dict.fromkeys(about["flaws"], _letters(about)))
    verdicts = {reader: known.judge([k for k in hidden if f"CVE-{k.cve}" in said.flaws], said.flaws, conditions, where) for reader, said in heard.items()}
    if bad := [reader for reader, v in verdicts.items() if v.shut or v.calm > MOST_CALM]:
        away = _throw(place, work, about, verdicts, now)
        say(f"{name} was thrown away: the {' and the '.join(bad)} reader called a known answer calmer than it is. Nothing of it counts. It lies in {away}. Make a packet with another name for its flaws")
        return THROWN
    mine = {f"CVE-{k.cve}" for k in hidden}
    joined = []
    third = []
    for cve, one in about["flaws"].items():
        if cve in mine:
            continue
        for group in one["groups"]:
            letter = _letters(about)[group[0]]
            said_ = [said.flaws[cve].takes[letter] for said in heard.values() if cve in said.flaws]
            joined.append(Joined(cve, group, said_))
            if len(said_) < 3 and needs_third(said_, conditions) and cve not in third:
                third.append(cve)
    if third and THIRD not in about["readers"]:
        _third(place, about, third, hidden, shelf)
        say(f"{len(third)} flaws need a third reader: every answer that can be \"Protected\" or \"Not in use\", and every difference. Waiting for an answer in {place / THIRD}")
        return WAITS
    for one in joined:
        one.takes = answers.more_open(one.said, conditions, uses)
        texts = [said.flaws[one.cve] for said in heard.values() if one.cve in said.flaws]
        letter = _letters(about)[one.systems[0]]
        fitting = next((t for t in texts if t.takes.get(letter) is not None and answers.same(t.takes[letter], one.takes, conditions)), next((t for t in texts if t.takes.get(letter) is not None), None))
        if fitting is not None:
            one.needs, one.way = fitting.needs, fitting.way
    lines = written(about, joined, conditions, have, verdicts, day)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(b"".join(files.dump(line) + b"\n" for line in lines))
    whole.check(data)
    cost = out.parent / whole.COST
    kept = [parse_json(line) for line in cost.read_bytes().splitlines()] if cost.is_file() else []
    cost.write_bytes(b"".join(files.dump(line) + b"\n" for line in [*(line for line in kept if line["packet"] != name), *_cost(about, joined, conditions, verdicts, dollars, day)]))
    counts = Counter("calm" if answers.calm(j.takes, conditions) else "nobody knows" if j.takes == [[answers.UNKNOWN]] else "the version alone" if not j.takes else "only if" for j in joined)
    say(f"{out}: {len(about['flaws']) - len(mine)} flaws, {len(joined)} answers ({', '.join(f'{n} {what}' for what, n in counts.most_common())}), {len(third)} with a third reader")
    return DONE


def _third(place: Path, about: dict[str, Any], third: list[str], hidden: list[known.Known], shelf: known.Shelf | None) -> None:
    """A folder with the flaws that need another reader, and the known answers again. It says nothing of what was said before."""
    texts = read_json(place / "cases.json")
    some = sorted([*third, *(f"CVE-{k.cve}" for k in hidden)], key=lambda cve: hashlib.sha256(f"{about['name']} {cve}".encode()).hexdigest())
    given = packets.again(read_json(place / "readme.json"), texts, some)
    for name, text in given.items():
        write_text(place / THIRD / name, text)
    about[THIRD] = some
    about["readers"][THIRD] = packets.key_of(given)
    write_json(place / "packet.json", about)


def written(about: dict[str, Any], joined: list[Joined], conditions: Conditions, have: Conditions, verdicts: dict[str, known.Verdict], day: str) -> list[dict[str, Any]]:
    """The file of a packet. No line has a checker, and a condition that a reader made has no proof."""
    used = {name for one in joined for group in one.takes for name in group}
    lines: list[dict[str, Any]] = [{
        "kind": "applies-packet", "packet": about["name"], "made": day, "guarded": about["guarded"], "readers": {who: v.about() for who, v in verdicts.items()},
        "versions": {key: v for key, v in about["versions"].items() if any(key == f"{about['flaws'][one.cve]['program']}/{s}" for one in joined for s in one.systems)},
    }]
    lines += [conditions[name] for name in sorted(used - have.keys())]
    made: Conditions = {}
    for one in joined:
        flaw = about["flaws"][one.cve]
        by_package: dict[str, list[str]] = {}
        for system in one.systems:
            by_package.setdefault(json.dumps(flaw["in"].get(system, [])), []).append(system)
        for packages_, systems in by_package.items():
            takes = list(one.takes)
            if found := json.loads(packages_):  # the package with its file has to be installed, whatever else it takes
                c = by_code.installed(found, flaw["program"], day, "https://wiki.debian.org/AutomaticDebugPackages")
                made[c["condition"]] = c
                takes.append([c["condition"]])
            lines.append({
                "id": one.cve[4:], "program": flaw["program"], "systems": systems, "all": answers.packed(takes), **({"needs": one.needs} if one.needs else {}), "by": "readers",
                "said": [None if said is None else answers.packed(said) for said in one.said], **({"way": one.way} if one.way else {}), "code": {s: flaw["code"][s] for s in systems if flaw["code"].get(s)},
            })
    return [lines[0], *[c for _, c in sorted({**{line["condition"]: line for line in lines if "condition" in line}, **{n: c for n, c in made.items() if n not in have}}.items())], *[line for line in lines if "id" in line]]


def read(path: Path) -> tuple[dict[str, Any], Conditions, list[dict[str, Any]]]:
    """(the first line, the conditions, the answers) of the file of a packet."""
    lines = [parse_json(line) for line in path.read_bytes().splitlines()]
    return lines[0], {line["condition"]: line for line in lines if "condition" in line}, [line for line in lines if "id" in line]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def show(about: dict[str, Any]) -> str:
    return json.dumps({k: v for k, v in about.items() if k != "flaws"}, indent=2)
