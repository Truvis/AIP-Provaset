"""The way from "what is open" to folders for readers: one program after the other, and then the packets.

A program is read once: its source in each system, its repairs, its debug symbols. What came of it stays in work/programs, so a
run that broke off goes on, and several runs can take a part each (--only). Archives are deleted when they were read, and a
repository of the makers when its program is done.
"""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from ..bundles import files
from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..util import PipelineError, info, read_json, write_json, write_text
from . import answers, blocks, built, by_code, cases, choice, known, lot, packets, pages, repairs, sources, whole
from .cases import Case
from .choice import Flaw

SYSTEMS = ("debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04")
LARGEST = 130_000_000  # bytes of one source package
OWN_PACKET = 20  # flaws from which a program has a packet of its own
POLICY = pages.POLICY


@dataclass
class Plan:
    """What is read, and where everything is."""

    work: Path
    systems: dict[str, sources.System]
    programs: list[str]
    fresh: dict[str, list[Flaw]]
    read: dict[str, list[Flaw]]  # flaws that somebody has read for one system, and that another one has too
    packages: dict[str, dict[str, str]] = field(default_factory=dict)  # program to system to its package there
    homes: dict[str, str] = field(default_factory=dict)

    @property
    def letters(self) -> dict[str, str]:
        return dict(zip(self.systems, packets.LETTERS, strict=False))


def plan(rows: Path, servers: Path, work: Path, first: list[str], most: int, names: tuple[str, ...] = SYSTEMS, data: Path = whole.DATA) -> Plan:
    systems = {name: sources.system(name) for name in names}
    version_data = {name: choice.rows(rows / f"{name}.jsonl.gz") for name in names}
    there = {name: choice.servers(servers, name) for name in names}
    lines = [whole.lines_of(release, data) for release in whole.releases(data)]
    fresh, read = choice.unread(version_data, there, choice.read_by_somebody(lines))
    programs = choice.choose(fresh, first, most)
    out = Plan(work, systems, programs, fresh, read)
    for program in programs:
        out.packages[program] = {}
        for name in names:
            mine = sorted(p for p in there[name] & version_data[name].keys() if choice.family(p) == program and not choice.KERNELS.fullmatch(p))
            if mine:
                out.packages[program][name] = mine[-1]
    homes = data / "upstream.json"
    out.homes = read_json(homes) if homes.is_file() else {}
    return out


def gather(what: Plan, program: str, downloads: Downloads, symbols: dict[str, built.Symbols], now: datetime, *, data: Path = whole.DATA) -> dict[str, Any]:
    """Everything about one program, written to work/programs/PROGRAM.json."""
    work, day = what.work, f"{now:%Y-%m-%d}"
    place = work / "programs" / f"{program}.json"
    wanted = {s: p for s, p in what.packages[program].items()}
    trees = packets.newest_trees(program, wanted, what.systems, downloads, work, LARGEST)
    sights = {s: cases.code_of(t) for s, t in trees.items()}
    shelf = known.shelf()
    hidden = [k for k in shelf.all if k.package == program and k.system in trees and trees[k.system].version == k.version] if shelf else []
    apart = {k.cve for k in hidden}  # somebody has proven these. They go to no reader as a flaw to read
    flaws, old = [f for f in what.fresh[program] if f.cve not in apart], [f for f in what.read.get(program, []) if f.cve not in apart]
    page = pages.of(work, downloads, [f.cve for f in [*flaws, *old]] + [k.cve for k in hidden])
    kept: dict[str, repairs.Repository] = {}
    home = repairs.home(next(iter(trees.values())), what.homes)
    some = packets.build(flaws, page, what.systems, trees, sights, work, home, kept)
    again = packets.build(old, page, what.systems, trees, sights, work, home, kept)
    secret = []
    for k in hidden:
        one = packets.build([Flaw(program, k.cve, {k.system: trees[k.system].package})], page, what.systems, trees, sights, work, home, kept)
        secret += [c for c in one if k.system in c.at]  # with all of its systems, so that nothing sets it apart from the others
    made: dict[str, built.Built] = {}
    for system, tree in trees.items():
        if any(path.endswith(built.COMPILED) for path in tree.raw):
            try:
                made[system] = symbols[system].of(tree)
            except FeedError as exc:
                info(f"{program}, {system}: {exc}")
    nothing = [c.cve for c in some if not c.page.text and not c.page.posts and not c.repairs]  # a number, and no word about it anywhere
    code, left = _answer(what, program, [c for c in some if c.cve not in nothing], trees, sights, made)
    # No system has a place for these: the repair is unknown, or it is in code that a program takes from another source. A reader
    # would have the description alone, and that is where wrong answers come from.
    unseen = [c for c in left if not c.files]
    left = [c for c in left if c.files]
    carried = _carry(what, program, again, trees, data)
    where = {(program, path): found for path, found in built.names(made, {spot.block.path for c in [*some, *secret] for mine in c.spots.values() for spot in mine}).items()}
    letters = what.letters
    versions_ = {(program, s): t.version for s, t in trees.items()}
    in_program = {(program, s): x for s, x in sights.items()}
    own = sorted({p for t in trees.values() for p in t.with_code if not re.search(r"-dev$|-doc$|-data$|^gir1", p)})
    alone = packets.Writer(in_program, letters, where, versions_, own)
    together = packets.Writer(in_program, letters, where, None, own)
    within = {c.cve: {s: found for s in c.at if (found := by_code.packages_with(c, s, trees[s], made.get(s)))} for c in [*left, *secret]}
    about = {
        "program": program, "versions": {s: {"package": t.package, "version": t.version} for s, t in trees.items()}, "home": home, "broken": {s: t.broken for s, t in trees.items() if t.broken},
        "symbols": {s: b.whole for s, b in made.items()}, "asked": len(flaws), "proven_apart": len(what.fresh[program]) - len(flaws), "nothing_to_read": nothing, "no_code": [{"cve": c.cve, "systems": list(c.at), "repair": [[r.how, r.where] for r in c.repairs], "lost": sorted({x for p in c.places.values() for x in p.lost})[:6]} for c in unseen], "gone": sorted({f.cve for f in flaws} - {c.cve for c in some}), "findings": sum(len(c.at) for c in some),
        "by_code": code, "carried": carried, "read_elsewhere": sum(len(c.at) for c in again), "left": [_meta(c, within) for c in left], "packets": [],
        "texts": {} if len(left) >= OWN_PACKET else {c.cve: {"text": alone.flaw(c, {}), "code": alone.code([c])} for c in left},
        "sections": [] if len(left) >= OWN_PACKET else [{"flaws": [c.cve for c in group], "text": packets.part(alone, group)} for group in packets.neighbours(alone, left)],
    }
    if shelf and secret:  # beside the file with the known answers, and nowhere else
        write_json(shelf.path.with_suffix(".texts") / f"{program}.json", {c.cve: {"text": alone.flaw(c, {}), "code": alone.code([c]), **_meta(c, within)} for c in secret})
    if len(left) >= OWN_PACKET:
        conditions, users = whole.known_conditions(data), whole.packages_of_conditions(data)
        for number, group in enumerate(packets.divide(left, together), 1):
            name = f"{program}-{number}"
            extra = shelf.pick(name, [program], {c.cve for c in left}, {k.key for k in hidden if any(c.cve == k.cve for c in secret)}) if shelf else []
            mine = [*group, *(c for c in secret if any(c.cve == k.cve and k.system in c.at for k in extra))]
            one = packets.write_up(name, mine, {(program, s): t for s, t in trees.items()}, together, conditions, users)
            packets.write(one, work, {(program, s): t for s, t in trees.items()}, letters, within, guarded=bool(extra))
            if shelf and extra:
                shelf.note(name, extra)
            about["packets"].append({"name": name, "flaws": len(group), "tokens": one.tokens, "guarded": bool(extra)})
    write_json(place, about)
    shutil.rmtree(work / "upstream" / program, ignore_errors=True)
    return about


def _meta(case: Case, within: dict[str, dict[str, list[str]]]) -> dict[str, Any]:
    return {"cve": case.cve, "program": case.program, "groups": case.groups, "code_of": {s: case.places[s].digest() for s in case.at}, "files": case.files, "in": within.get(case.cve, {}), "repair": [[r.how, r.where] for r in case.repairs]}


def _answer(what: Plan, program: str, some: list[Case], trees: dict[str, sources.Tree], sights: dict[str, blocks.Sight], made: dict[str, built.Built]) -> tuple[list[dict[str, Any]], list[Case]]:
    """(what code answers, the cases that are left for readers)."""
    code, left = [], []
    for case in some:
        for system in list(case.at):
            said = by_code.not_here(case, system, trees[system], sights[system], made.get(system))
            if said:
                code.append({"id": case.cve, "program": program, "system": system, "why": said.why, "all": answers.packed(said.takes), "proof": said.proof})
                del case.at[system], case.spots[system], case.places[system]
        if case.at:
            case.groups = [group for g in case.groups if (group := [s for s in g if s in case.at])]
            left.append(case)
    return code, left


def _carry(what: Plan, program: str, again: list[Case], trees: dict[str, sources.Tree], data: Path) -> list[dict[str, Any]]:
    """Answers that hold for another system too, because everything that counts is the same code there."""
    out = []
    for release in whole.releases(data):
        if release not in trees:
            continue
        lines = whole.lines_of(release, data)
        mine = {cve: line for line in lines[1 + lines[0]["conditions"] :] if line["package"] == trees[release].package and trees[release].version in line["versions"] for cve in line["ids"]}
        conditions = {c["condition"]: c for c in lines[1 : 1 + lines[0]["conditions"]]}
        for case in again:
            line = mine.get(case.cve)
            if line is None or release not in case.at or any(conditions[n]["shape"] in ("not-read-yet", "build-part") for g in answers.unpacked(line["all"]) for n in g):
                continue
            if any(r.how == repairs.GUESSED for r in case.repairs) or not case.repairs:
                continue
            for system in next((g for g in case.groups if release in g), []):
                if system != release and not any(o["id"] == case.cve and o["system"] == system for o in out):
                    out.append({"id": case.cve, "program": program, "system": system, "why": by_code.SAME, "all": line["all"], "needs": line.get("needs", ""), "proof": f"read for {trees[release].package} {trees[release].version} of {release}. The code of the flaw, all that leads to it and what stands beside it are the same"})
    return out


def pack(what: Plan, *, data: Path = whole.DATA) -> list[dict[str, Any]]:
    """The packets of the programs that are too small for one of their own: many of them in one folder."""
    work = what.work
    shelf = known.shelf()
    metas: dict[str, dict[str, Any]] = {}
    texts: dict[str, dict[str, str]] = {}
    versions_: dict[str, Any] = {}
    sections: list[dict[str, Any]] = []
    for program in what.programs:
        path = work / "programs" / f"{program}.json"
        if not path.is_file():
            continue
        about = read_json(path)
        versions_ |= {f"{program}/{s}": v for s, v in about["versions"].items()}
        if about["sections"]:
            metas |= {one["cve"]: one for one in about["left"]}
            texts |= about["texts"]
            sections += about["sections"]
    secret: dict[str, dict[str, Any]] = {}
    if shelf:
        for path in sorted(shelf.path.with_suffix(".texts").glob("*.json")):
            there = read_json(path)
            secret |= {k.key: there[k.cve] for k in shelf.all if k.package == path.stem and k.cve in there}
    sections.sort(key=lambda one: (_kind([f for cve in one["flaws"] for f in metas[cve]["files"]]), metas[one["flaws"][0]]["program"]))
    groups = _groups(sections)
    conditions, users = whole.known_conditions(data), whole.packages_of_conditions(data)
    out = []
    for number, group in enumerate(groups, 1):
        name = f"many-{number}"
        if (work / "packets" / name / "packet.json").is_file():
            continue
        cves = [cve for one in group for cve in one["flaws"]]
        extra = shelf.pick(name, None, set(cves), set(secret)) if shelf else []
        mine = {**{f"CVE-{c}": metas[c] for c in cves}, **{f"CVE-{k.cve}": secret[k.key] for k in extra}}
        mixed = {**{f"CVE-{c}": texts[c] for c in cves}, **{f"CVE-{k.cve}": {key: secret[k.key][key] for key in ("text", "code")} for k in extra}}
        some = [(metas[one["flaws"][0]]["program"], one["text"]) for one in group] + [(k.package, f"{secret[k.key]['text']}\n\n## The code\n\n{secret[k.key]['code']}\n") for k in extra]
        programs = list(dict.fromkeys(m["program"] for m in mine.values()))
        words = {
            "what": f"{len(programs)} programs", "versions": "\n".join(f"- {letter}: {s.replace('-', ' ').capitalize()}" for s, letter in what.letters.items()) + "\n\nThe version of the program stands with each flaw.",
            "conditions": packets.table(packets.conditions_for(conditions, users, programs, set())), "questions": answers.questions(programs),
        }
        place = work / "packets" / name
        readers, size = {}, 0
        for n, who in enumerate(packets.READERS):
            given = packets.bound(words, [text for _, text in sorted(some, key=lambda one: one[0], reverse=n % 2 == 1)], len(mine))
            for file, text in given.items():
                write_text(place / who / file, text)
            readers[who], size = packets.key_of(given), sum(map(len, given.values()))
        keep = ("program", "groups", "code_of", "files", "in", "repair")
        write_json(place / "cases.json", mixed)
        write_json(place / "readme.json", words)
        write_json(place / "packet.json", {
            "name": name, "programs": programs, "guarded": bool(extra), "tokens": round(size / packets.PER_TOKEN), "letters": what.letters, "versions": {k: v for k, v in versions_.items() if k.split("/")[0] in programs},
            "flaws": {cve: {("code" if k == "code_of" else k): m[k] for k in keep} for cve, m in mine.items()}, "readers": readers,
        })
        if shelf and extra:
            shelf.note(name, extra)
        out.append({"name": name, "flaws": len(cves), "tokens": round(size / packets.PER_TOKEN), "guarded": bool(extra)})
    return out


def _groups(sections: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Sections in packets, in their order. A reader answers by the number of a flaw, so two programs with one flaw, such as
    containerd and containerd-app, never stand in one packet."""
    groups: list[list[dict[str, Any]]] = []
    for one in sections:
        for group in groups:
            there = {cve for other in group for cve in other["flaws"]}
            if not there & set(one["flaws"]) and len(there) + len(one["flaws"]) <= packets.MOST_FLAWS and sum(len(other["text"]) for other in group) + len(one["text"]) <= packets.MOST_PACKET:
                group.append(one)
                break
        else:
            groups.append([one])
    return groups


def _kind(paths: list[str]) -> str:
    """Programs of one language stand together, because a reader thinks in one language at a time."""
    ends = Counter(re.sub(r".*\.", "", p) for p in paths)
    return ends.most_common(1)[0][0] if ends else "~"


def code_packet(what: Plan, now: datetime, *, data: Path = whole.DATA) -> Path | None:
    """The answers of code as a file of their own. They wait for the same lot as the others."""
    day = f"{now:%Y-%m-%d}"
    some, versions_ = [], {}
    for program in what.programs:
        path = what.work / "programs" / f"{program}.json"
        if path.is_file():
            about = read_json(path)
            some += [*about["by_code"], *about["carried"]]
            versions_ |= {f"{program}/{s}": v for s, v in about["versions"].items()}
    if not some:
        return None
    lines: list[dict[str, Any]] = [{"kind": "applies-packet", "packet": "by-code", "made": day, "guarded": True, "readers": {}, "versions": {k: v for k, v in versions_.items() if any(f"{o['program']}/{o['system']}" == k for o in some)}}]
    for one in sorted(some, key=lambda o: (o["program"], o["id"], o["system"])):
        lines.append({"id": one["id"], "program": one["program"], "systems": [one["system"]], "all": one["all"], **({"needs": one["needs"]} if one.get("needs") else {}), "by": "code", "way": one["proof"]})
    out = data / whole.PACKETS / "by-code.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(b"".join(files.dump(line) + b"\n" for line in lines))
    whole.check(data)
    return out


def count(what: Plan, cents: float = 12.0) -> dict[str, Any]:
    """How many flaws code answers, how many readings are left, and what they cost at a price for one reading."""
    out: dict[str, Any] = defaultdict(int)
    why: Counter[str] = Counter()
    rows = []
    for program in what.programs:
        path = what.work / "programs" / f"{program}.json"
        if not path.is_file():
            out["programs_not_done"] += 1
            out["flaws_of_these"] += len(what.fresh[program])
            continue
        about = read_json(path)
        whole_by_code = {o["id"] for o in about["by_code"]} - {m["cve"] for m in about["left"]}
        out["programs"] += 1
        out["flaws"] += about["asked"]
        out["not_open_today"] += len(about["gone"])
        out["nothing_to_read"] += len(about["nothing_to_read"])
        out["proven_apart"] += about["proven_apart"]
        out["code_not_found"] += len(about["no_code"])
        out["findings"] += about["findings"]
        out["answered_by_code"] += len(whole_by_code)
        out["findings_by_code"] += len(about["by_code"])
        out["carried_from_another_system"] += len(about["carried"])
        out["read_elsewhere_and_open"] += about["read_elsewhere"]
        out["flaws_left"] += len(about["left"])
        out["findings_left"] += sum(len(g) for m in about["left"] for g in m["groups"])
        out["same_code_in_several"] += sum(any(len(g) > 1 for g in m["groups"]) for m in about["left"])
        for m in about["left"]:
            why[m["repair"][0][0] if m["repair"] else "none"] += 1
        for o in about["by_code"]:
            why[o["why"]] += 1
    for path in sorted((what.work / "packets").glob("*/packet.json")):
        about = read_json(path)
        rows.append((about["name"], len(about["flaws"]), about["tokens"], about["guarded"]))
    readings = 2 * out["flaws_left"]
    return {**out, "why": dict(why), "packets": rows, "readings": readings, "dollars_for_two": round(readings * cents / 100, 2)}


def run(what: Plan, now: datetime, *, only: list[str] | None = None, offline: bool = False, data: Path = whole.DATA, say: Any = print) -> None:
    """Gather every program that is not done."""
    lot.go_on(data)
    downloads = Downloads(what.work / "feeds", policy=POLICY, offline=offline, pause_seconds=1)
    try:
        for name, system in what.systems.items():  # every package at once: a list is 40 MB and is read once
            sources.index(downloads, system, {p[name] for p in what.packages.values() if name in p}, what.work / "lists" / f"{name}.json")
        symbols = {name: built.Symbols(downloads, system) for name, system in what.systems.items()}
        todo = [p for p in only or what.programs if not (what.work / "programs" / f"{p}.json").is_file()]
        shelf = known.shelf()
        # Every page at once, because the archive of Ubuntu has 16 GB unpacked and is read as a whole each time.
        pages.of(what.work, downloads, dict.fromkeys([f.cve for p in todo for f in (*what.fresh[p], *what.read.get(p, ()))] + [k.cve for k in (shelf.all if shelf else ()) if k.package in todo]))
        for program in todo:
            if (what.work / "programs" / f"{program}.json").is_file():
                continue
            try:
                about = gather(what, program, downloads, symbols, now, data=data)
            except (FeedError, PipelineError, MemoryError) as exc:
                say(f"{program}: left out: {str(exc)[:300]}")
                continue
            say(f"{program}: {about['asked']} flaws, {len(about['gone'])} not open today, {len(about['by_code'])} findings by code, {len(about['left'])} for readers, {len(about['no_code'])} whose code nobody finds" + (f", packets {', '.join(p['name'] + ' ' + str(p['tokens']) + ' tokens' for p in about['packets'])}" if about["packets"] else ""))
    finally:
        downloads.close()


def show(counted: dict[str, Any]) -> str:
    return json.dumps(counted, indent=2)
