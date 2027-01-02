"""From the records of the CVE List and the typed lines of table.yaml to statements about versions."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Iterable

from ..bundles.model import CVE_RE, Notes
from ..cvelist.record import Record, text
from ..cvelist.schemes import SCHEMES, branch, compare, parse
from ..util import PipelineError, read_yaml

TABLE = Path(__file__).with_name("table.yaml")
LIBRARIES = Path(__file__).with_name("libraries.yaml")
KINDS = ("maven", "npm", "pypi", "composer")
NOT_READ = "a version that the scheme cannot read"
FORM = "versions in a form that this reader does not know"
START = ("", "0", "0.0", "0.0.0", "unspecified", "n/a", "*", "-", "all", "none")


@dataclass
class Said:
    """What the sources say about one flaw in one program."""

    ranges: set[tuple[str, str]] = field(default_factory=set)  # (first affected, first repaired or "")
    last: set[tuple[str, str]] = field(default_factory=set)  # (first affected, last affected): what comes behind it is unknown
    versions: set[str] = field(default_factory=set)
    good: set[tuple[str, str]] | None = None  # typed. None: it follows from the repaired versions
    fixed: set[str] = field(default_factory=set)  # the maker calls them good, beside the ends of ranges
    unless: list[dict[str, Any]] = field(default_factory=list)
    doubts: set[str] = field(default_factory=set)
    same: set[str] = field(default_factory=set)  # "9.0, below 9.0", where the maker means "before 9.0"
    whole: set[str] = field(default_factory=set)  # names of branches without an end: "4.2" beside "8.0 below 8.0.17"
    ends: set[str] = field(default_factory=set)  # where such a branch ends. No repair, and nobody speaks about the next one
    older: str = ""  # "< 8.0.0" is unaffected, by the record of the maker
    closed: bool = False  # the maker says that every version he does not name is good

    @property
    def empty(self) -> bool:
        return not (self.ranges or self.last or self.versions)


@dataclass
class Program:
    id: str
    name: str
    scheme: str
    records: list[tuple[str, re.Pattern[str], re.Pattern[str]]]  # (CNA, product, vendor)
    clean: list[tuple[re.Pattern[str], str]]  # rewrites a version of a record into the form of the scheme
    ends_here: bool  # the maker writes the repaired version twice: "from 148.0.7778.216, below 148.0.7778.216" means every one before it
    typed: dict[str, Said]
    left_out: dict[str, str]
    sources: set[str]
    systems: re.Pattern[str] | None = None  # finds in the sentence of a record the systems that it speaks about. Without Linux among them the record is left out
    kind: str = ""  # of a library: the ecosystem that its name belongs to


# --- the table -------------------------------------------------------------------------------


def _pairs(scheme: str, where: str, items: Iterable[Any]) -> set[tuple[str, str]]:
    out = set()
    for item in items:
        start, end = (str(v) if v is not None else "" for v in item)
        if parse(scheme, start) is None or (end and parse(scheme, end) is None):
            raise PipelineError(f"{where}: {item} holds no version of the scheme {scheme}")
        if end and compare(scheme, start, end) not in (-1, 0):
            raise PipelineError(f"{where}: {item} ends before it begins")
        out.add((start, end))
    return out


def load(path: Path = TABLE) -> list[Program]:
    """The table, checked: a typed line needs its source and versions that the scheme reads."""
    document = read_yaml(path)
    out: list[Program] = []
    for entry in document["programs"]:
        where, scheme = f"{Path(path).name}: {entry.get('id')}", entry.get("scheme", "")
        if set(entry) - {"id", "kind", "name", "scheme", "records", "clean", "same", "systems", "flaws", "left_out"} or scheme not in SCHEMES or not entry.get("name") or entry.get("kind", "maven") not in KINDS:
            raise PipelineError(f"{where}: a key that is not known, or no name or scheme")
        typed, sources = {}, set()
        for cve, line in (entry.get("flaws") or {}).items():
            at = f"{where} {cve}"
            if not CVE_RE.fullmatch(f"CVE-{cve}") or set(line) - {"affected", "last", "versions", "good", "fixed", "unless", "from", "why"}:
                raise PipelineError(f"{at}: no id without CVE-, or a key that is not known")
            if not line.get("from") or not all(re.match(r"https://|the (?:record|NVD)$", s) for s in line["from"]):
                raise PipelineError(f"{at}: the source is missing")
            sources.update("nvd" for s in line["from"] if s == "the NVD")
            sources.update("ghsa" for s in line["from"] if s.startswith("https://osv.dev/"))
            said = Said(_pairs(scheme, at, line.get("affected", [])), _pairs(scheme, at, line.get("last", [])), {str(v) for v in line.get("versions", [])}, unless=line.get("unless", []))
            said.fixed = {str(v) for v in line.get("fixed", [])}
            if "good" in line:
                said.good = _pairs(scheme, at, line["good"])
            if any(parse(scheme, v) is None for v in said.versions | said.fixed):
                raise PipelineError(f"{at}: a version that the scheme {scheme} cannot read")
            typed[str(cve)] = said
        out.append(Program(
            entry["id"], entry["name"], scheme, [(r["cna"].lower(), re.compile(r["product"], re.IGNORECASE), re.compile(r.get("vendor", ".*"), re.IGNORECASE)) for r in entry.get("records", [])],
            [(re.compile(a), b) for a, b in entry.get("clean", [])], entry.get("same") == "repaired", typed, {str(k): v for k, v in (entry.get("left_out") or {}).items()}, sources, re.compile(entry["systems"]) if "systems" in entry else None, entry.get("kind", ""),
        ))  # fmt: skip
    names = [f"{p.kind} {p.id}".strip() for p in out]
    if len(set(names)) != len(names):
        raise PipelineError(f"{path}: a program stands twice: {[n for n, c in Counter(names).items() if c > 1]}")
    return out


# --- the records -----------------------------------------------------------------------------

_V = r"v?([0-9][0-9A-Za-z.+_-]*)"
_AND = re.compile(r"\s*(?:,\s*and\s+|,|;|\band\b|\bor\b)\s*")


def _named(entry: dict[str, Any]) -> tuple[str, str]:
    """(product, vendor) of an entry of a record, on one line."""
    return " ".join(text(entry.get("product")).split()), " ".join(text(entry.get("vendor")).split())


class Reader:
    def __init__(self, programs: list[Program]) -> None:
        self.programs = programs
        self.said: dict[str, dict[str, Said]] = {p.id: dict(p.typed) for p in programs}
        self.notes: dict[str, Notes] = defaultdict(Notes)
        self.read: Counter[str] = Counter()
        self._records: dict[str, list[tuple[re.Pattern[str], re.Pattern[str]]]] = defaultdict(list)
        for program in programs:
            for cna, form, house in program.records:
                self._records[cna].append((form, house))

    def wants(self, record: Record) -> bool:
        """Whether a product of the record is one of the programs. A record that this refuses says nothing here, so nobody has to keep it."""
        forms = self._records.get(record.cna, ())
        return bool(forms) and any(form.fullmatch(name) and house.fullmatch(vendor) for name, vendor in map(_named, record.affected) for form, house in forms)

    def take(self, record: Record) -> None:
        if not self.wants(record):
            return
        for program in self.programs:
            if record.id in program.typed or not any(cna == record.cna for cna, _, _ in program.records):
                continue
            if why := program.left_out.get(record.id):
                self.notes[program.id].add(why, f"CVE-{record.id}")
                continue
            if program.systems and (named := program.systems.search(record.words)) and not re.search("Linux|Desktop|desktop", next(filter(None, named.groups()))):
                self.notes[program.id].add("only on other systems, by its own words", f"CVE-{record.id}")
                continue
            points: list[tuple[str, str]] = []
            for entry in record.affected:
                name, vendor = _named(entry)
                if any(cna == record.cna and form.fullmatch(name) and house.fullmatch(vendor) for cna, form, house in program.records):
                    said = self.said[program.id].setdefault(record.id, Said())
                    self.read[program.id] += 1
                    points += self._entry(program, said, entry)
            if made := self.said[program.id].get(record.id):
                if points:
                    self._points(program, made, points)
                self._branches(program, made)
                for doubt in sorted(made.doubts):
                    self.notes[program.id].add(doubt, f"CVE-{record.id}")

    def _clean(self, program: Program, version: str) -> str:
        version = re.sub(r"(?<=[0-9])\.$|(?<=[0-9])\.x$", "", version.strip())  # "8.6.6." and "8.6.x"
        for form, to in program.clean:
            version = form.sub(to, version)
        return version

    def _entry(self, program: Program, said: Said, entry: dict[str, Any]) -> list[tuple[str, str]]:
        """Read one entry, and return its points: ">= 8.3.3" and what holds from there. Those of all entries are read
        together. Atlassian writes one entry for Confluence Data Center and one for Confluence Server, which ended with 8.5:
        alone, the second one has ">= 8.6.0 affected" without a repair."""
        versions = entry.get("versions")
        if not isinstance(versions, list) or not versions or not all(isinstance(v, dict) for v in versions):
            said.doubts.add(FORM)
            return []
        said.closed = entry.get("defaultStatus") == "unaffected"
        if entry.get("defaultStatus") == "affected":
            said.doubts.add("the record says that every version it does not name is affected")
        # "4.2" is a branch when the same record writes "8.0 below 8.0.17", and a version when all of them look like that.
        train = SCHEMES[program.scheme].train
        longer = any(len(_numbers(v)) > train for item in versions for key in ("version", "lessThan", "lessThanOrEqual") if re.match(r"v?[0-9]", v := self._clean(program, text(item.get(key)))))
        points: list[tuple[str, str]] = []
        ends: dict[str, list[str]] = defaultdict(list)  # start -> first repaired versions. Several with one start are those of several branches
        begun = ""  # the first half of "from 6.7.0" and "below 6.12.3", which Atlassian writes as two entries
        for item in versions:
            status = item.get("status")
            start, below, last = (self._clean(program, text(item.get(key))) for key in ("version", "lessThan", "lessThanOrEqual"))
            changes = item.get("changes")
            if changes and below and changes == [{"at": below, "status": "unaffected"}]:
                changes = None  # it says again where the range ends
            elif changes and last and len(changes) == 1 and isinstance(changes[0], dict) and changes[0].get("status") == "unaffected":
                changes, good = None, self._clean(program, text(changes[0].get("at")))  # "up to 7.4.11", and 7.4.12 is good
                if parse(program.scheme, good):
                    said.fixed.add(good)
                else:
                    said.doubts.add(NOT_READ)
            if changes or status not in ("affected", "unaffected"):
                if status != "unknown":
                    said.doubts.add(FORM)
                continue
            if status == "unaffected":
                if match := re.fullmatch(rf">= ?{_V}", start):
                    points.append((match.group(1), status))
                elif match := re.fullmatch(rf"< ?{_V}", start):
                    said.older = match.group(1) if parse(program.scheme, match.group(1)) else ""
                elif below.lower() in ("*", "unspecified") and parse(program.scheme, start) or not below and not last and parse(program.scheme, start):
                    said.fixed.add(start)
                continue
            if below.lower() == "unspecified":  # "from 6.7.0", and the next entry says where it ends
                begun = re.sub(r"^next of ", "", start)
                continue
            if below and below != "*":
                ends[begun or start] += [self._clean(program, e) for e in re.split(r"\s*[,\n]\s*", below) if e]
                begun = ""
            elif last:
                self._last(program, said, begun or start, last)
                begun = ""
            elif match := re.fullmatch(rf">= ?{_V}", start):
                points.append((match.group(1), status))
            elif below == "*":
                self._range(program, said, start, "")
            elif longer and train and program.scheme != "drupal" and re.fullmatch(rf"[0-9]+(?:\.[0-9]+){{{train - 1}}}", start):
                said.whole.add(start)
            elif not self._words(program, said, start):
                said.doubts.add(FORM)
        if begun:
            self._range(program, said, begun, "")
        for start, several in ends.items():
            self._ends(program, said, start, sorted(set(several)))
        return points

    def _start(self, program: Program, start: str) -> str | None:
        if start.lower() in START:
            return first_version(program.scheme)
        return start if parse(program.scheme, start) is not None else None

    def _range(self, program: Program, said: Said, start: str, end: str) -> None:
        first = self._start(program, start)
        if first is None or (end and parse(program.scheme, end) is None):
            said.doubts.add(NOT_READ)
        elif not end or compare(program.scheme, first, end) == -1:
            said.ranges.add((first, end))
        elif compare(program.scheme, first, end) == 0 and len(_numbers(first)) < len(_numbers(end)):
            said.fixed.add(end)  # "10.0, below 10.0.0": the first version of the branch is good, so nothing of it is affected
        elif compare(program.scheme, first, end) == 0 and program.ends_here:
            said.same.add(end)
        elif compare(program.scheme, first, end) == 0:
            said.versions.add(first)  # a range that ends where it begins names one version (ATTACKED_FIRST 2.3)
        else:
            said.doubts.add("a range that ends before it begins")

    def _branches(self, program: Program, said: Said) -> None:
        """A branch without an end is affected as a whole, up to the first version of it that the record calls good."""
        scheme = program.scheme
        for start in said.whole:
            behind_ = next_branch(scheme, start)
            good = [v for v in said.fixed if _in(scheme, v, start, behind_)]
            if not any(_in(scheme, a, start, behind_) for a, _ in said.ranges):
                said.ranges.add((start, min(good, key=_order(scheme), default=behind_)))
                said.ends |= set() if good else {behind_}
        for end in said.same:
            if said.ranges or said.last or said.versions:
                said.fixed.add(end)  # "8.1 below 8.1.10.1, 8.2 below 8.2.6.1, 9.0 below 9.0": each branch has its own line
            else:
                said.ranges.add((first_version(scheme), end))
        said.whole, said.same = set(), set()

    def _last(self, program: Program, said: Said, start: str, last: str) -> None:
        first = self._start(program, start)
        if first is None or parse(program.scheme, last) is None or compare(program.scheme, first, last) not in (-1, 0):
            said.doubts.add(NOT_READ)
        else:
            said.last.add((first, last))

    def _ends(self, program: Program, said: Said, start: str, ends: list[str]) -> None:
        """ "0" to "2026.3, 2026.2.3, 2026.1.7": the first repaired versions of several branches. The lowest one ends the
        range that begins at the start, and every other one the range that begins with its own branch."""
        if any(parse(program.scheme, e) is None for e in ends):
            said.doubts.add(NOT_READ)
            return
        ends = sorted(ends, key=_order(program.scheme))
        self._range(program, said, start, ends[0])
        for end in ends[1:]:
            begin = branch_start(program.scheme, end)
            if begin and compare(program.scheme, begin, end) == -1:
                said.ranges.add((begin, end))
            said.fixed.add(end)

    def _points(self, program: Program, said: Said, points: list[tuple[str, str]]) -> None:
        """ ">= 8.0.0 affected, >= 8.3.3 unaffected, >= 8.4.0 affected". Where two repaired versions follow each other, the
        first one speaks for its own branch only, and the next branch is affected up to the second one."""
        scheme = program.scheme
        points = [(self._clean(program, v), status) for v, status in points]
        if any(parse(scheme, v) is None for v, _ in points):
            said.doubts.add(NOT_READ)
            return
        affected = {v for v, status in points if status == "affected"}
        points = [(v, status) for v, status in dict.fromkeys(points) if status == "affected" or v not in affected]  # two editions can disagree
        points.sort(key=lambda p: _order(scheme)(p[0]))
        start = ""
        for n, (version, status) in enumerate(points):
            if status == "affected":
                start = start or version
                continue
            if start:
                self._range(program, said, start, version)
            said.fixed.add(version)
            start = ""
            if n + 1 < len(points) and points[n + 1][1] == "unaffected":
                following = next_branch(scheme, version)
                if following and compare(scheme, following, points[n + 1][0]) == -1:
                    start = following
        if start:
            said.ranges.add((start, ""))

    def _words(self, program: Program, said: Said, words: str) -> bool:
        """The version field as a sentence. False for a form that is not known."""
        scheme = program.scheme
        words = " ".join(words.split())
        if parse(scheme, words) is not None:
            said.versions.add(words)
            return True
        found: list[tuple[str, str, str]] = []
        if match := re.fullmatch(rf"before {_V} and {_V}", words):  # "before 5.6.15 and 6.6.1": one for each branch
            several = [self._clean(program, v) for v in match.groups()]
            if any(parse(scheme, v) is None for v in several):
                return False
            self._ends(program, said, "0", several)
            return True
        if (listed := _AND.split(words)) and len(listed) > 1 and all(parse(scheme, v) is not None for v in listed):
            said.versions |= set(listed)
            return True
        if match := re.fullmatch(rf"(?:>=? ?{_V},? ?)?<(=?) ?{_V}", words):
            found.append((match.group(1) or "0", match.group(2), match.group(3)))
        elif match := re.fullmatch(rf"= ?{_V}", words):
            if parse(scheme, match.group(1)) is None:
                return False
            said.versions.add(match.group(1))
            return True
        elif match := re.fullmatch(rf"(?:from )?{_V} ?(?:-|to|through|up to(?: and including)?) ?{_V}", words):
            found.append((match.group(1), "=", match.group(2)))
        elif match := re.fullmatch(rf"{_V} (?:and earlier|and below|and prior|or earlier)|(?:through|up to and including) {_V}", words):
            found.append(("0", "=", match.group(1) or match.group(2)))
        elif match := re.fullmatch(rf"(?:all versions )?(?:before|prior to)(?: version)? {_V}", words, re.IGNORECASE):
            found.append(("0", "", match.group(1)))
        else:
            for part in _AND.split(words):  # "7.x before 7.0.73, 8.x before 8.0.39"
                match = re.fullmatch(rf"([0-9]+(?:\.[0-9]+){{0,2}})(?:\.x)?(?: versions)? (?:before|prior to) {_V}|(before) {_V}", part)
                if not match:
                    return False
                found.append(("0" if match.group(3) else match.group(1), "", match.group(2) or match.group(4)))
        for start, equal, end in found:
            if parse(scheme, end) is None or self._start(program, start) is None:
                return False
        for start, equal, end in found:
            (self._last if equal else self._range)(program, said, start, end)
        return True


# --- versions --------------------------------------------------------------------------------


def _order(scheme: str) -> Any:
    return cmp_to_key(lambda a, b: compare(scheme, a, b) or 0)


def first_version(scheme: str) -> str:
    return {"drupal": "0.0", "nagiosxi": "2009R0", "jenkins": "0.0"}.get(scheme, "0")


def _numbers(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"[0-9]+", re.match(r"[0-9.]*", version).group())]  # type: ignore[union-attr]


def branch_start(scheme: str, version: str) -> str:
    """The first version of the branch of a version, "" where a program has one line."""
    train = SCHEMES[scheme].train
    if not train:
        return ""
    if scheme == "drupal" and _numbers(version)[0] < 8:
        return f"{_numbers(version)[0]}.0"
    return ".".join(map(str, (_numbers(version) + [0, 0])[: max(train, 2 if scheme == "drupal" else train)]))


def next_branch(scheme: str, version: str) -> str:
    """The first version of the branch behind the one of a version. "" where a program has one line."""
    start = branch_start(scheme, version)
    if not start:
        return ""
    numbers = _numbers(start)
    if scheme == "drupal" and numbers[0] < 8:
        return "8.0" if numbers[0] == 7 else f"{numbers[0] + 1}.0"
    return ".".join(map(str, [*numbers[:-1], numbers[-1] + 1]))


def behind(scheme: str, last: str) -> str:
    """A version right behind the last affected one."""
    head, number, tail = re.fullmatch(r"(.*?)([0-9]+)([^0-9]*)", last).groups()  # type: ignore[union-attr]
    after = f"{head}{str(int(number) + 1).zfill(len(number))}{tail}"
    if parse(scheme, after) is None:
        raise PipelineError(f"nothing comes behind {last} in the scheme {scheme}")
    return after


def _in(scheme: str, version: str, start: str, below: str) -> bool:
    return compare(scheme, start, version) in (-1, 0) and (not below or compare(scheme, version, below) == -1)


@dataclass
class Statements:
    ranges: list[tuple[str, str]]
    versions: list[str]
    good: list[tuple[str, str]]
    unknown: list[str]
    else_unknown: bool


def statements(program: Program, said: Said) -> Statements:
    """What the sources say about one flaw, in the statements that the scanner judges."""
    scheme = program.scheme
    ranges = set(said.ranges)
    unknown = [end for end in said.ends if not any(a == end for a, _ in said.ranges)]
    for start, last in said.last:
        end = behind(scheme, last)
        ranges.add((start, end))
        if said.good is None and not said.closed and not any(_in(scheme, end, a, b) for a, b in said.ranges) and not any(branch(scheme, f) == branch(scheme, end) for f in said.fixed):
            unknown.append(end)
    affected = [*said.versions, *(b or a for a, b in ranges)]
    good = said.good
    if good is None:
        good = set()
        repairs = {b for _, b in said.ranges if b and b not in said.ends} | said.fixed
        for version in repairs:
            # Where the maker calls a later version of the branch affected again, this one is no repair.
            if any(_in(scheme, version, a, b) for a, b in ranges) or version in said.versions:
                continue
            above = [a for a, _ in ranges if compare(scheme, version, a) == -1] + [v for v in said.versions if compare(scheme, version, v) == -1]
            # The newest repair counts for everything behind it. A program with two lines has one in each: Jenkins 2.154 of the
            # weekly releases and 2.138.4 of the long term ones, and neither stands in front of the other.
            if not above and not any(compare(scheme, version, other) == -1 for other in repairs):
                good.add((version, ""))
                continue
            ends = [e for e in (next_branch(scheme, version), *above) if e and compare(scheme, version, e) == -1]
            if ends:
                good.add((version, min(ends, key=_order(scheme))))
        # Believed where nothing below it is called affected or repaired: CVE-2023-22503 says "< 7.20.2" and names a repair in 7.13.5.
        if said.older and all(compare(scheme, said.older, v) in (-1, 0) for v in [*said.versions, *(a for a, _ in ranges), *repairs]):
            good.add((first_version(scheme), said.older))
        # A version that nobody names stays unknown behind the last affected one when a higher version is affected.
        unknown = [u for u in unknown if not any(_in(scheme, u, a, b) for a, b in good)]
    # A typed "good" is complete: what it does not name is unknown.
    silent = bool(said.doubts) or said.good is not None or bool(said.versions and not said.ranges)
    key = _order(scheme)
    assert affected
    return Statements(sorted(ranges, key=lambda r: (key(r[0]), key(r[1] or r[0]))), sorted(said.versions, key=key), sorted(good, key=lambda r: key(r[0])), sorted(set(unknown), key=key), silent)


def line(program: Program, flaws: dict[str, Said]) -> dict[str, Any]:
    """The line of one program in a rows file."""
    ranges: dict[tuple[str, str], list[str]] = defaultdict(list)
    good: dict[tuple[str, str], list[str]] = defaultdict(list)
    unknown: dict[str, list[str]] = defaultdict(list)
    listed: dict[str, list[str]] = defaultdict(list)
    unless: dict[tuple[str, ...], list[str]] = defaultdict(list)
    silent, open_ = [], []
    for cve, said in sorted(flaws.items()):
        if said.empty:
            open_.append(cve)
            continue
        made = statements(program, said)
        for item in made.ranges:
            ranges[item].append(cve)
        for item in made.good:
            good[item].append(cve)
        for version in made.unknown:
            unknown[version].append(cve)
        for version in made.versions:
            listed[version].append(cve)
        if made.else_unknown:
            silent.append(cve)
        for patch in said.unless:
            unless[tuple(str(patch.get(k) or "") for k in ("patch", "where", "from", "below"))].append(cve)
    out: dict[str, Any] = {"package": program.id, "name": program.name, "scheme": program.scheme}
    if open_:
        out["undetermined"] = open_
    if ranges:
        out["ranges"] = [{"introduced": a, **({"fixed": b} if b else {}), "ids": ids} for (a, b), ids in sorted(ranges.items())]
    if listed:
        out["listed"] = dict(sorted(listed.items()))
    if good:
        out["repaired"] = [{"from": a, **({"below": b} if b else {}), "ids": ids} for (a, b), ids in sorted(good.items())]
    if unknown:
        out["unknown"] = [{"from": a, "ids": ids} for a, ids in sorted(unknown.items())]
    if silent:
        out["else_unknown"] = silent
    if unless:
        out["unless"] = [{**{k: v for k, v in zip(("patch", "where", "from", "below"), key) if v}, "ids": ids} for key, ids in sorted(unless.items())]
    return out
