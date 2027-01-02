"""The lot: 300 calm answers of each system are read once more by somebody fresh, before any of them may say "Protected".

    python -m provaforge.applies lot draw debian-12 --work DIR     draws, writes the seed down, and makes the folders
    python -m provaforge.applies lot hear 1 --work DIR             compares what came back
    python -m provaforge.applies lot settle 1 CVE-2026-1 --wrong fresh --why TEXT
    python -m provaforge.applies lot wrong debian-12 openssh CVE-2026-1 --why TEXT     somebody found a wrong one after a release
    python -m provaforge.applies lot cause 3 --test NAME           the cause is found, and this test holds it

Calm is an answer that can become "Protected" or "Not in use". 300 without a mistake mean that under 1 in 100 is wrong. Three
rules hold, and all of them by code:

- **Nobody draws again until it fits.** data/applies/lots.jsonl only grows. Each line has the digest of the one before it, and the
  seed of a lot comes from that, from the packets and from the system. So everybody can draw it again and gets the same. There is
  no new lot while one is open, and none after a wrong one until its packet was read again and the cause is written down.
- **One wrong answer in the lot** fails it. Nothing of its packets gets a checker.
- **Two wrong answers after a release** stop everything: no packet, no join, no lot, and no answer of a packet has a checker, until
  the cause of each is found and a test holds it.

The names of the checkers are never written into a packet. checked() says which answers have one, from this file and from the
packets as they are now: a packet that has changed since its lot has none.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from ..bundles import files
from ..util import PipelineError, parse_json, read_json, write_json, write_text
from . import answers, known

FILE = "lots.jsonl"
SIZE, FOR_A_PERSON = 300, 10
STOP = 2  # wrong answers after a release
FOLDER = 60  # flaws for one reader


@dataclass
class Lot:
    """One lot, put together from the lines about it."""

    number: int
    system: str
    packets: dict[str, str]  # name to the digest of its file when the lot was drawn
    seed: str
    pool: int
    drawn: list[str]  # "PACKET/CVE"
    read: bool = False
    differs: dict[str, dict[str, Any]] = field(default_factory=dict)
    settled: dict[str, str] = field(default_factory=dict)  # key to who was wrong: ours, fresh
    cause: str = ""

    @property
    def wrong(self) -> list[str]:
        return sorted(key for key, who in self.settled.items() if who == "ours")

    @property
    def open(self) -> list[str]:
        return sorted(self.differs.keys() - self.settled.keys())

    @property
    def state(self) -> str:
        return "failed" if self.wrong else "not read" if not self.read else "not settled" if self.open else "clean"


@dataclass
class Record:
    """Everything that lots.jsonl says."""

    lots: list[Lot] = field(default_factory=list)
    after: list[dict[str, Any]] = field(default_factory=list)  # wrong answers that somebody found after a release
    last: str = ""

    @property
    def stopped(self) -> list[dict[str, Any]]:
        return [one for one in self.after if not one.get("cause")]


def _sum(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def record(data: Path) -> Record:
    """lots.jsonl, read with every check that needs no packet."""
    out = Record()
    path = data / FILE
    for number, raw in enumerate(path.read_bytes().splitlines() if path.is_file() else (), 1):
        line = parse_json(raw)
        if line["before"] != out.last:
            raise PipelineError(f"line {number} of {FILE} does not follow the one before it. Somebody has taken a line out or changed one. Take the file of main")
        event = line["event"]
        if event == "drawn":
            out.lots.append(Lot(line["lot"], line["system"], line["packets"], line["seed"], line["pool"], line["drawn"]))
        elif event == "wrong":
            out.after.append({**line, "number": number})
        elif event == "cause":
            if "line" in line:
                next(one for one in out.after if one["number"] == line["line"])["cause"] = line["test"]
            else:
                out.lots[line["lot"] - 1].cause = line["test"]
        else:
            lot = out.lots[line["lot"] - 1]
            if event == "read":
                lot.read, lot.differs = True, line["differs"]
            elif event == "settled":
                lot.settled[line["key"]] = line["wrong"]
        out.last = hashlib.sha256(raw).hexdigest()
    return out


def _add(data: Path, line: dict[str, Any], now: datetime) -> None:
    last = record(data).last
    data.mkdir(parents=True, exist_ok=True)
    with open(data / FILE, "ab") as handle:
        handle.write(files.dump({**line, "on": f"{now:%Y-%m-%d}", "before": last}) + b"\n")


def go_on(data: Path) -> None:
    """Stops everything after two wrong answers that reached a scanner."""
    stopped = record(data).stopped
    if len(stopped) >= STOP:
        raise PipelineError(f"{len(stopped)} answers were wrong after a release ({', '.join('CVE-' + one['id'] for one in stopped)}). Nothing is read and nothing is joined until the cause of each is found and a test holds it: lot cause LINE --test NAME")


# --- what can be drawn ------------------------------------------------------------------------------


def _calm(data: Path, system: str, names: list[str] | None = None, *, whole: bool = False) -> tuple[dict[str, str], list[str]]:
    """(packet to the digest of its file, the keys of its calm answers about a system). A packet without hidden known answers is never
    in it. whole: with those that are calm only because code has added a package that has to be installed. Nobody has to read these."""
    from .join import digest, read
    from .whole import known_conditions, packet_files

    conditions = known_conditions(data)
    sums, keys = {}, []
    for path in packet_files(data):
        if names is not None and path.stem not in names:
            continue
        head, _, some = read(path)
        mine = [one for one in some if system in one["systems"] and answers.calm(answers.unpacked(one["all"]), conditions, code=one["by"] == "code" or whole)]
        if head["guarded"] and mine:
            sums[path.stem] = digest(path)
            keys += [f"{path.stem}/{one['id']}" for one in mine]
    return sums, keys


def seed_of(before: str, number: int, system: str, packets: dict[str, str]) -> str:
    return _sum(json.dumps([before, number, system, packets], sort_keys=True))


def draw(keys: list[str], seed: str) -> list[str]:
    """SIZE of them, in an order that nobody chose. All of them when there are fewer."""
    return sorted(keys, key=lambda key: _sum(f"{seed} {key}"))[:SIZE]


def checked(data: Path) -> set[tuple[str, str, str]]:
    """(packet, flaw, system) of every calm answer that may name a checker today."""
    from .join import digest

    now = record(data)
    if len(now.stopped) >= STOP:
        return set()
    back = {(one["packet"], one["id"], one["system"]) for one in now.after}
    out = set()
    for lot in now.lots:
        if lot.state != "clean":
            continue
        same = [name for name, known_sum in lot.packets.items() if (path := data / "packets" / f"{name}.jsonl").is_file() and digest(path) == known_sum]
        out |= {(*key.split("/"), lot.system) for key in _calm(data, lot.system, same, whole=True)[1]}
    return {one for one in out if one not in back}  # type: ignore[misc]


def verify(data: Path) -> None:
    """Draws every lot again whose packets are still the same. Anything else than what is written down is an error."""
    before = ""
    path = data / FILE
    raws = path.read_bytes().splitlines() if path.is_file() else []
    record(data)
    for raw in raws:
        line = parse_json(raw)
        if line["event"] == "drawn":
            if line["seed"] != seed_of(before, line["lot"], line["system"], line["packets"]):
                raise PipelineError(f"lot {line['lot']} has another seed than the one that follows from its packets and the line before it")
            sums, keys = _calm(data, line["system"], list(line["packets"]))
            if sums == line["packets"] and (draw(keys, line["seed"]) != line["drawn"] or len(keys) != line["pool"]):
                raise PipelineError(f"lot {line['lot']} names other flaws than its seed draws")
        before = hashlib.sha256(raw).hexdigest()


# --- one lot from its beginning to its end --------------------------------------------------------------


def start(system: str, work: Path, now: datetime, *, data: Path, say: Any = print) -> int:
    """Draw a lot and make the folders for fresh readers."""
    go_on(data)
    have = record(data)
    if waiting := [lot for lot in have.lots if lot.state in ("not read", "not settled")]:
        raise PipelineError(f"lot {waiting[0].number} of {waiting[0].system} is {waiting[0].state}. There is no other one before it has ended")
    done = {name: total for lot in have.lots if lot.system == system and lot.state == "clean" for name, total in lot.packets.items()}
    sums, _ = _calm(data, system)
    for lot in have.lots:
        if lot.system == system and lot.state == "failed":
            bad = {key.split("/")[0] for key in lot.wrong}
            if not lot.cause or any(sums.get(name) == lot.packets[name] for name in bad):
                raise PipelineError(f"lot {lot.number} had a wrong answer ({', '.join(lot.wrong)}). First write down its cause (lot cause), and read again what is behind it: {', '.join(sorted(bad))}")
    fresh = [name for name, total in sums.items() if done.get(name) != total]
    sums, keys = _calm(data, system, fresh)
    if not keys:
        say(f"{system} has no calm answer that waits for a lot")
        return 0
    number = len(have.lots) + 1
    seed = seed_of(have.last, number, system, sums)
    drawn = draw(keys, seed)
    folders = _folders(number, drawn, work)  # before the line is written: a lot that nobody can read would block every other one
    _add(data, {"event": "drawn", "lot": number, "system": system, "packets": sums, "pool": len(keys), "seed": seed, "drawn": drawn}, now)
    say(f"lot {number}: {len(drawn)} of {len(keys)} calm answers of {system}, seed {seed[:12]}. Waiting for a fresh reader in {', '.join(str(f) for f in folders)}")
    return 3


def _folders(number: int, drawn: list[str], work: Path) -> list[Path]:
    """Folders for one reader, mixed with known answers of which some are open, so that nobody can say "all of these are shut"."""
    from . import packets

    shelf = known.shelf()
    if shelf is None:
        raise PipelineError(f"a lot needs the hidden known answers: {known.VARIABLE} names no file")
    by_packet: dict[str, list[str]] = {}
    for key in drawn:
        name, cve = key.split("/")
        by_packet.setdefault(name, []).append(f"CVE-{cve}")
    missing = [name for name in by_packet if not (work / "packets" / name / "cases.json").is_file()]
    if missing:
        raise PipelineError(f"the text of {', '.join(missing)} is not in {work}. Make the packet again from the same versions, or go on where it was made")
    groups: list[list[tuple[str, str]]] = []
    for name, cves in sorted(by_packet.items()):
        for cve in cves:
            if not groups or len(groups[-1]) >= FOLDER or groups[-1][0][0].rpartition("-")[0] != name.rpartition("-")[0]:
                groups.append([])
            groups[-1].append((name, cve))
    out = []
    for n, group in enumerate(groups, 1):
        names = sorted({name for name, _ in group})
        abouts = {name: read_json(work / "packets" / name / "packet.json") for name in names}
        hidden = [k for name in names for k in shelf.of(name)][: known.MANY]
        texts = {cve: one for name in names for cve, one in read_json(work / "packets" / name / "cases.json").items()}
        some = sorted({*(cve for _, cve in group), *(f"CVE-{k.cve}" for k in hidden)}, key=lambda cve: _sum(f"{number} {cve}"))
        given = packets.again(packets.joint([read_json(work / "packets" / name / "readme.json") for name in names]), texts, some)
        folder = work / "lots" / str(number) / f"part-{n}"
        for file, text in given.items():
            write_text(folder / file, text)
        from .join import asked

        write_json(folder.with_suffix(".json"), {"key": packets.key_of(given), "asked": {cve: letters for about in abouts.values() for cve, letters in asked(about).items() if cve in some}, "letters": {cve: about["letters"] for about in abouts.values() for cve in about["flaws"] if cve in some}, "packets": {cve: name for name, cve in group}, "groups": {cve: about["flaws"][cve]["groups"] for about in abouts.values() for cve in about["flaws"] if cve in some}, "hidden": len(hidden)})
        out.append(folder)
    return out


def hear(number: int, work: Path, now: datetime, *, data: Path, say: Any = print) -> int:
    """Compare what the fresh readers said with what would be published."""
    from .join import read, unchanged
    from .whole import known_conditions

    lot = _one(data, number)
    if lot.read:
        raise PipelineError(f"lot {number} was read already. It is {lot.state}")
    have = known_conditions(data)
    ours = {f"{name}/{one['id']}": one for name in lot.packets for one in read(data / "packets" / f"{name}.jsonl")[2] if lot.system in one["systems"]}
    differs: dict[str, dict[str, Any]] = {}
    seen = set()
    for place in sorted((work / "lots" / str(number)).glob("part-*.json")):
        about, folder = read_json(place), place.with_suffix("")
        if not unchanged(folder, about["key"]):
            raise PipelineError(f"{folder} has other files than those that were made for it")
        said = answers.hear(folder, about["asked"], have, {}, f"{now:%Y-%m-%d}")
        if said is None:
            say(f"waiting for an answer in {folder}")
            return 3
        conditions = {**said.new, **have}
        shelf = known.shelf()
        hidden = [k for k in shelf.all if f"CVE-{k.cve}" in said.flaws and f"CVE-{k.cve}" not in about["packets"]] if shelf else []
        verdict = known.judge(hidden, said.flaws, conditions, known.letters(hidden, about["groups"], about["letters"]))
        if len(hidden) < about["hidden"] or verdict.shut:
            (folder / "answer.json").rename(folder / f"answer-not-believed-{now:%H%M%S}.json")
            say(f"{folder}: this reader called a known answer calmer than it is. Somebody else has to read it")
            return 3
        for cve, name in about["packets"].items():
            key = f"{name}/{cve[4:]}"
            group = next(g for g in about["groups"][cve] if lot.system in g)
            theirs = said.flaws[cve].takes.get(about["letters"][cve][group[0]])
            mine = answers.unpacked(ours[key]["all"])
            seen.add(key)
            if theirs is None or not answers.lets_in_as_much(mine, theirs, conditions):
                differs[key] = {"ours": ours[key]["all"], "fresh": None if theirs is None else answers.packed(theirs), "why": said.flaws[cve].way or said.flaws[cve].wrong, "line": said.flaws[cve].line}
    if missing := set(lot.drawn) - seen:
        raise PipelineError(f"{len(missing)} flaws of the lot were in no folder")
    _add(data, {"event": "read", "lot": number, "right": len(lot.drawn) - len(differs), "differs": differs}, now)
    say(f"lot {number}: {len(lot.drawn) - len(differs)} of {len(lot.drawn)} say the same or are more careful than the fresh reader" + (f". {len(differs)} let less in than that one saw: {', '.join(sorted(differs)[:8])}. Look at the source of each, and settle it" if differs else ". It is clean"))
    return 0


def settle(number: int, cve: str, wrong: str, why: str, now: datetime, *, data: Path, say: Any = print) -> int:
    """Write down who was wrong about one flaw of a lot. It stands in the pull request, and a person reads it."""
    lot = _one(data, number)
    keys = [key for key in lot.differs if key.endswith(f"/{cve.removeprefix('CVE-')}")]
    if len(keys) != 1 or keys[0] in lot.settled:
        raise PipelineError(f"{cve} does not wait in lot {number}")
    text = answers.plain(why, 300)
    if wrong not in ("ours", "fresh") or len(text) < 30:
        raise PipelineError("say with --wrong who was wrong, ours or fresh, and with --why which line of the source shows it")
    _add(data, {"event": "settled", "lot": number, "key": keys[0], "wrong": wrong, "why": text}, now)
    lot = _one(data, number)
    say(f"lot {number} is {lot.state}" + (f", {len(lot.open)} flaws wait" if lot.open else ""))
    return 0


def found(system: str, packet: str, cve: str, why: str, now: datetime, *, data: Path, say: Any = print) -> int:
    """Somebody has found a wrong answer after a release. It loses its checker at once, and two of them stop everything."""
    text = answers.plain(why, 300)
    if not (data / "packets" / f"{packet}.jsonl").is_file() or len(text) < 20:
        raise PipelineError("name the packet that has the answer, and say with --why what is right")
    _add(data, {"event": "wrong", "system": system, "packet": packet, "id": cve.removeprefix("CVE-"), "why": text}, now)
    have = record(data)
    say(f"written down. {len(have.stopped)} wrong answers wait for their cause" + (". Everything stops now" if len(have.stopped) >= STOP else ""))
    return 0


def cause(which: int, test: str, now: datetime, *, after: bool, data: Path, say: Any = print) -> int:
    """The cause is known, and a test holds it. which is a lot, or with after the line of a wrong answer."""
    have = record(data)
    if not test.strip() or not (any(one["number"] == which for one in have.after) if after else 0 < which <= len(have.lots) and have.lots[which - 1].wrong):
        raise PipelineError("name a lot that failed, or with --after the line of a wrong answer in lots.jsonl, and the test that holds its cause")
    _add(data, {"event": "cause", ("line" if after else "lot"): which, "test": answers.plain(test, 200)}, now)
    say("written down")
    return 0


def _one(data: Path, number: int) -> Lot:
    lots = record(data).lots
    if not 0 < number <= len(lots):
        raise PipelineError(f"there is no lot {number}")
    return lots[number - 1]


def for_a_person(lot: Lot) -> list[str]:
    """Ten of a lot for the person who takes it in, drawn with the same seed."""
    return sorted(lot.drawn, key=lambda key: _sum(f"{lot.seed} person {key}"))[:FOR_A_PERSON]


def status(data: Path) -> list[str]:
    have = record(data)
    out = [f"lot {lot.number}, {lot.system}: {len(lot.drawn)} of {lot.pool}, {lot.state}. For a person: {', '.join(for_a_person(lot))}" for lot in have.lots]
    return out + [f"line {one['number']}: CVE-{one['id']} of {one['system']} was wrong after a release" + (f", held by {one['cause']}" if one.get("cause") else "") for one in have.after]
