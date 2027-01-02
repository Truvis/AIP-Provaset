"""Packets for the readers of flaws of the kernel: the same folders as for every other program (packets.py), made from other sources.

    python -m provaforge.applies kernel --release ubuntu-24.04 --build 6.8.0-163.163 --rows DIR --work DIR --most 200

What a flaw of the kernel is, who can reach it and which commit repairs it stands in the records of its developers. The code is
the one of the build that is read. Nobody reads what code can say, or what will be gone before the next build:

- a flaw that somebody has read for any release, one of a part that this kernel does not have, or of another processor
- one that the build repairs which Ubuntu is about to bring ("Proposed"). On 2 January 2027 these were 276 of 640
- one whose record is younger than 15 days. Four in five of these were repaired a week later. An attacked one is read at once

What is left is put together by folder, those first that most of the other systems have open too. A change that stands before
many flaws is found by follow, and not here.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..util import PipelineError, info
from . import answers, blocks, carry, cases, choice, debian, known, packets, places, repair, repairs, same, ubuntu, whole
from . import rules as rules_
from .blocks import Block, Sight
from .cases import Case
from .ccode import Code, Unreadable
from .pages import Page
from .sources import Tree

PROGRAM = debian.PACKAGE
DAYS = 15
FILES = 200  # that stay taken apart. Most take 1 MB, and one of them can take 20
MOST_REASON = 420  # characters of one sentence of the developers
# Said to every reader of the kernel, behind the versions. Each sentence stands for a mistake that readers of Debian 13 made.
ABOUT = """

This is the Linux kernel. An account on the machine can open sockets of any kind, call every system call and have the kernel load what it asks for by name. So none of that is a condition.

- A filter of a socket is a program of BPF in the old form, and every account can attach one. A repair in the code that runs or frees programs is reached that way too.
- Who makes a space of users of its own is root in there, over a network of its own. A check with `ns_capable` or `netlink_net_capable` lets him through: `["own-networks-for-accounts", "network-right-given"]` and `["user-namespaces-allowed", "network-right-given"]`. A check with `capable` or `netlink_capable` does not.
- A packet from outside takes no account. Say who sends it, and leave `account-here` out.
- `kernel-has-the-part` says only that the part was built. That a part is not loaded shuts nothing out when an account can have it loaded, and then no condition stands for it. For code that runs only while a device with this driver is in the machine take `special-network-cards`, `graphics-card` or `driver-of-a-device`, and for a part that only root loads `parts-that-only-root-loads`. The machine is asked for each of them whether it is loaded, and who can have it loaded.
- What the developers say about a flaw is a good start and no proof. They rate the worst case."""


@dataclass
class Chosen:
    """Which flaws are read, and why the others are not."""

    flaws: list[str] = field(default_factory=list)
    left_out: dict[str, int] = field(default_factory=dict)
    folders: dict[str, int] = field(default_factory=dict)


def built(rules: Iterable[dict[str, Any]], settings: dict[str, str]) -> bool:
    """Whether a file with these build rules can be in a kernel with these settings. Yes when nobody can say."""
    some = list(rules)
    return not some or any(rule.get("unsure") or all(settings.get(need, "not set") != "not set" for need in rule.get("needs", ())) for rule in some)


def folder(files: Iterable[str]) -> str:
    """The folder of the kernel that most files of a flaw are in: net/core, drivers/net/wireless."""
    def of(path: str) -> str:
        parts = path.split("/")[:-1]
        return "/".join(parts[: 3 if parts[:1] in (["drivers"], ["arch"], ["sound"]) else 2]) or path

    found = list(files)
    some = Counter(of(path) for path in found if not path.startswith("include/")) or Counter(of(path) for path in found)
    return min(some, key=lambda name: (-some[name], name), default="")


def choose(
    fresh: Iterable[str], told: dict[str, places.Record], *, rules: dict[str, dict[str, list[dict[str, Any]]]], series: str, settings: dict[str, str] | None,
    coming: set[str], young: set[str], attacked: set[str], others: Iterable[set[str]], most: int,
) -> Chosen:
    """Flaws that are worth a reading. fresh are open and read by nobody, others has the open flaws of each other system."""
    out = Chosen()
    others = list(others)
    groups: dict[str, list[str]] = defaultdict(list)
    dropped: Counter[str] = Counter()
    for cve in fresh:
        record = told.get(f"CVE-{cve}")
        why = (
            "repaired in the build that comes next" if cve in coming else
            f"younger than {DAYS} days" if cve in young and cve not in attacked else
            "no record of the developers, so nobody knows its repair" if record is None else
            "for another processor alone" if record.files and all(same._X86.match(path) for path in record.files) else
            "a part that this kernel does not have" if settings is not None and not built(rules.get(cve, {}).get(series) or [], settings) else "")
        if why:
            dropped[why] += 1
        else:
            assert record is not None
            groups["" if cve in attacked else folder(record.files)].append(cve)
    found = lambda cve: 1 + sum(cve in other for other in others)  # noqa: E731
    order = sorted(groups, key=lambda name: (name != "", -sum(map(found, groups[name])), name))
    for name in order:
        mine = sorted(groups[name], key=lambda cve: (-found(cve), [int(n) for n in cve.split("-")]))[: most - len(out.flaws)]
        out.flaws += mine
        if mine:
            out.folders[name or "attacked"] = len(mine)
    left = sum(map(len, groups.values())) - len(out.flaws)
    out.left_out = {**dict(dropped.most_common()), **({"for a later packet": left} if left else {})}
    return out


# --- the code around a flaw -----------------------------------------------------------------------


class _Sight(Sight):
    """The same for thousands of files of 40 KB: few of them stay taken apart, who has a word is kept as numbers, and who names a block is
    looked up once."""

    def __init__(self, text: Callable[[str], str | None], paths: Iterable[str]) -> None:
        super().__init__(text, paths)
        self._numbers: dict[str, list[int]] | None = None
        self._users: dict[tuple[str, str], list[Block]] = {}

    def file(self, path: str) -> blocks.File | None:
        found = self._files.pop(path) if path in self._files else None if (text := self._text(path)) is None else blocks.File(path, text)
        self._files[path] = found  # the one that was used last stands last
        if len(self._files) > FILES:
            del self._files[next(iter(self._files))]
        return found

    def where(self, word: str) -> set[str]:
        if self._numbers is None:
            self._numbers = defaultdict(list)
            for number, path in enumerate(self._paths):
                for one in set(re.findall(r"[A-Za-z_]\w{2,}", self._text(path) or "")):
                    self._numbers[one].append(number)
        return {self._paths[number] for number in self._numbers.get(word, ())}

    def users(self, block: Block) -> list[Block]:
        if block.key not in self._users:
            self._users[block.key] = super().users(block)
        return self._users[block.key]


def _leads(source: debian.Source, touched: dict[str, dict[str, repair.Touched]]) -> set[str]:
    """What another file can name to get to a flaw: everything on its way in its own file that is no name of that file alone."""
    out: set[str] = set()
    names: dict[str, set[str]] = defaultdict(set)
    for one in touched.values():
        for path, what in one.items():
            names[path] |= what.names
    for path, mine in names.items():
        try:
            code = Code(source.text(path) or "")
        except Unreadable:
            continue
        way = same._up(code, {i for i in code.named(mine) if same._runs(code.pieces[i])})
        out |= {name for i in way if same._seen_outside(path, code.pieces[i], False) and same._runs(code.pieces[i]) for name in code.pieces[i].names}
    return {name for name in out if len(name) > 3}


def sight_of(read: Callable[[places.Keep], debian.Source], touched: dict[str, dict[str, repair.Touched]]) -> tuple[Sight, debian.Source, set[str]]:
    """(the files of the repairs and everything that names what leads to them, the source, the names that were looked for in all of it)."""
    paths = {path for one in touched.values() for path in one}
    source = read(lambda name, *_: name in paths)
    asked = _leads(source, touched)
    wanted = {name.encode() for name in asked}

    def keep(name: str, _: str, body: bytes) -> bool:
        if name not in source.raw and name.endswith((".c", ".h")) and not name.startswith(debian.OUTSIDE) and same._X86.match(name) is None and not wanted.isdisjoint(re.findall(rb"[A-Za-z_]\w*", body)):
            source.raw[name] = body
        return False

    if wanted:
        read(keep)
    return _Sight(source.text, source.raw), source, asked


def _notes(record: places.Record, rules: list[dict[str, Any]], settings: dict[str, str] | None) -> list[str]:
    out = [f"The developers about {line[:MOST_REASON]}" for line in record.reasons]
    for rule in rules:
        needs = {need: (settings or {}).get(need, "not set") for need in rule.get("needs", ())}
        alone = rule.get("part") and "m" in needs.values()
        out.append((f"Its file is in `{rule['part']}`, a part that is loaded when something asks for it" if alone else "Its file is in the kernel itself") + (f" ({', '.join(f'{k}={v}' for k, v in needs.items())})" if needs else ""))
    return list(dict.fromkeys(out))


def case_of(cve: str, release: str, record: places.Record, diff: str, rules: list[dict[str, Any]], settings: dict[str, str] | None, sight: Sight, asked: set[str]) -> Case:
    text = record.text.partition("has been resolved:")[2].strip() or record.text
    text = text if text.startswith(record.title) else f"{record.title}\n{text}"
    found = Case(PROGRAM, cve, {release: PROGRAM}, Page(cve, "\n".join(line.rstrip() for line in text.splitlines()), notes=_notes(record, rules, settings)))
    found.repairs = [repairs.Repair(repairs.SAID, places.PAGE.format(commit=record.repair), diff)]
    cases.find(found, {release: sight})
    place = found.places[release]
    place.whole = place.whole and all(block.static or block.name in asked for block in (*place.touched, *(b for _, b in place.way)))  # the others can be called from files that nobody has looked at
    return found


# --- the folders -----------------------------------------------------------------------------------


def conditions_of(known_: dict[str, dict[str, Any]], users: dict[str, set[str]], distro: str) -> dict[str, dict[str, Any]]:
    """The conditions that flaws of the kernel take, without those that say something false about the kernel of this distribution."""
    return {name: c for name, c in known_.items() if (PROGRAM in users.get(name, ()) or name.endswith(f"-on-{distro}")) and c["shape"] != "not-read-yet" and not rules_.wrong_on(distro, c)}


def make(
    release: str, build: str, work: Path, rows: Path, now: datetime, *, most: int = 200, only: list[str] | None = None, attacked: set[str] | None = None, name: str = "", data: Path = whole.DATA, say: Any = print,
) -> list[packets.Made]:
    """Choose flaws of one build, and write a folder for each reader of each packet."""
    distro, _, number = release.partition("-")
    head = {"distro": distro, "release": number}
    statements = choice.rows(rows / f"{release}.jsonl.gz").get(PROGRAM)
    if statements is None:
        raise PipelineError(f"{rows} says nothing about the kernel of {release}")
    fixed = {cve: version for version, cves in statements.get("fixed", {}).items() for cve in cves}
    open_ = {*statements.get("unfixed", ()), *statements.get("undetermined", ()), *(cve for cve, version in fixed.items() if debian.order(build) < debian.order(version))}
    read_ = {cve for program, cve in choice.read_by_somebody(whole.lines_of(r, data) for r in whole.releases(data)) if program == PROGRAM}
    fresh = [cve for cve in only if cve in open_ - read_] if only is not None else sorted(open_ - read_, key=lambda cve: [int(n) for n in cve.split("-")])
    say(f"{release}, {PROGRAM} {build}: {len(open_)} flaws are open, {len(open_ & read_)} of them were read for some release" + (f", {len(only) - len(fresh)} of the {len(only)} that were named are not to be read" if only is not None else ""))
    series = debian.series(build)
    told = places.records(work, (f"CVE-{cve}" for cve in fresh), series)
    downloads = Downloads(work / "feeds", pause_seconds=1)
    try:
        archive = carry.archive_of([head], downloads, ubuntu.builds(downloads, number, series, since=build) if distro == "ubuntu" else debian.builds(downloads, number, series))
        text = archive.settings(build)
        settings = debian.read_settings(text) if text else None
        coming: set[str] = set()
        if distro == "ubuntu" and (later := ubuntu.builds(downloads, number, series, since=build, pockets=ubuntu.PROPOSED)):
            newest = max(later, key=debian.order)
            if debian.order(newest) > debian.order(build):
                coming = ubuntu.repaired(ubuntu.difference(downloads.path(ubuntu.fetch(downloads, later[newest])[1])), build)
                say(f"{newest} is on its way and repairs {len(coming & open_)} of them")
        rules = same.read_rules()
        others = []
        for path in sorted(rows.glob("*.jsonl.gz")):
            if path.name != f"{release}.jsonl.gz" and re.fullmatch(r"(?:debian|ubuntu|rhel)-[0-9.]+\.jsonl\.gz", path.name):
                there = choice.rows(path)
                others.append({cve for package in (PROGRAM, "kernel") for cve in there.get(package, {}).get("unfixed", ())})
        young = places.younger_than(work, DAYS, now) if only is None else set()
        chosen = choose(fresh, told, rules=rules, series=series, settings=settings, coming=coming, young=young, attacked=attacked or set(), others=others, most=most)
        say(f"{len(chosen.flaws)} to read ({', '.join(f'{n} {name}' for name, n in chosen.folders.items())})")
        for why, count in chosen.left_out.items():
            say(f"  left out: {count} {why}")
        shelf = known.shelf()
        hidden = [k.cve for k in shelf.all if (k.package, k.system, k.version) == (PROGRAM, release, build)] if shelf else []
        told |= places.records(work, (f"CVE-{cve}" for cve in hidden if f"CVE-{cve}" not in told), series, offline=True) if hidden else {}
        diffs: dict[str, str] = {}
        for cve in dict.fromkeys([*chosen.flaws, *(cve for cve in hidden if f"CVE-{cve}" in told)]):
            try:
                diffs[cve] = places.diff(work, downloads, told[f"CVE-{cve}"].repair)
            except FeedError as exc:
                info(f"CVE-{cve}: {exc}")
        reader = places.reader(downloads, head, build)
        touched = {cve: repair.touched(diff) for cve, diff in diffs.items()}
        sight, _, asked = sight_of(reader, touched)
    finally:
        downloads.close()
    every = {cve: case_of(cve, release, told[f"CVE-{cve}"], diffs[cve], rules.get(cve, {}).get(series) or [], settings, sight, asked) for cve in diffs}
    # The code that the repair changes is not in this source, or stood in another file. A reader would have the description alone.
    unseen = [cve for cve in chosen.flaws if cve in every and not every[cve].files]
    if unseen:
        say(f"  left out: {len(unseen)} whose code nobody finds in {build} ({', '.join(unseen)})")
    return write_all(release, build, [every[cve] for cve in chosen.flaws if cve in every and cve not in unseen], sight, work, name or f"kernel-{release}", secret={cve: every[cve] for cve in hidden if cve in every}, data=data, say=say)


def write_all(release: str, build: str, some: list[Case], sight: Sight, work: Path, name: str, *, secret: dict[str, Case] | None = None, data: Path = whole.DATA, say: Any = print) -> list[packets.Made]:
    """The packets of some cases. secret are flaws with a hidden known answer for this build, when the one who leads the lane has any."""
    letters = {release: packets.LETTERS[0]}
    writer = packets.Writer({(PROGRAM, release): sight}, letters, {})
    known_, users = whole.known_conditions(data), whole.packages_of_conditions(data)
    words = {
        "what": f"the Linux kernel of {release.replace('-', ' ').capitalize()}", "versions": f"- {letters[release]}: {release.replace('-', ' ').capitalize()}, {PROGRAM} {build}{ABOUT}",
        "conditions": packets.table(conditions_of(known_, users, release.partition("-")[0])), "questions": answers.questions([PROGRAM]),
    }
    tree = Tree(build, package=PROGRAM)
    out = []
    shelf = known.shelf()
    for number, group in enumerate(packets.divide(some, writer), 1):
        extra = shelf.pick(f"{name}-{number}", [PROGRAM], {c.cve for c in group}, {f"{PROGRAM}/{cve}/{release}" for cve in secret or ()}) if shelf else []
        group = [*group, *((secret or {})[k.cve] for k in extra)]
        made = packets.Made(f"{name}-{number}", [PROGRAM], sorted(group, key=lambda c: (c.files[:1], c.cve)), words=words)
        made.parts = [packets.part(writer, neighbours) for neighbours in packets.neighbours(writer, made.cases)]
        made.readme = packets.NOTE.format(n=len(group), files=", ".join(f"part-{n}.md" for n in range(1, len(made.parts) + 1)), **words)
        made.texts = {f"CVE-{case.cve}": {"text": writer.flaw(case, {}), "code": writer.code([case])} for case in made.cases}
        place = packets.write(made, work, {(PROGRAM, release): tree}, letters, {}, guarded=bool(extra))
        if shelf and extra:
            shelf.note(made.name, extra)
        say(f"{place}: {len(group) - len(extra)} flaws, {made.tokens} tokens in {len(made.parts)} parts" + ("" if extra else ", without hidden known answers: nothing of it goes into a lot"))
        out.append(made)
    return out
