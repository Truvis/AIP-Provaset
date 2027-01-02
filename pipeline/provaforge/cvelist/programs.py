"""Rows about programs on Windows, from the records of the CVE List and from statements typed by hand.

    python -m provaforge.cvelist programs cvelist.tar.gz /tmp/work/new --feed-time 2026-12-25T00:00:00Z

data/windows_programs.yaml names the programs. One file holds them all, a line for each.

What a record says, and what it means here:

    from A, below B      affected. B is the first good version, whoever wrote the record
    from A, up to B      affected, and so is every build of B: "up to 23.9.7" holds 23.9.7.8804. What comes after
                         it is unknown, because B is often only the newest version of that day
    B, up to B           the builds of B, and nothing about older ones
    B, below B           for most writers one version that was tried. Google writes every repair like that, and its
                         sentence says "prior to B": then everything below B is affected
    one version          affected, and every other one is unknown
    "WinRAR before 6.23" the same as "below 6.23", when the sentence begins with the name of the program
    anything else        the program has the flaw, and nobody can say in which version

Adobe writes one sentence for several lines of Acrobat and Reader: "21.001.20150 (and earlier), 2020.001.30020 (and
earlier)". Its last number tells the lines apart (ADOBE), and its bulletins come with the repair, so the version behind
the last affected one is good.

What lies in front of the first affected version is always unknown: silence about an old version is no statement.

Silence about a new version is none either, and a version far above the last affected one is no proof. 7-Zip 26.07 still
does what CVE-2018-10172 says about "through 18.01" (NSecurity::AddLockMemoryPrivilege in CPP/7zip/UI/FileManager/FM.cpp),
and of Wing FTP Server one record names 6.0.7 alone, while the repair came in 6.1.9. So somebody has to name the version with
the repair: the record with its word "unaffected", a sentence of its writer ("upgrade to 2026.4", "fixed in 8.9.6.2",
"prior to 6.2.7"), or a person in the table with the words of the maker.

How far such a version reaches depends on the program. Where the maker goes on with one line of versions ("one_line"
in the table), every later version came after the repair and has it. Where he cares for several lines at once, a
repair went back into an older line as well, and says nothing about the next one: 5.0.19 of Zabbix is repaired, and
5.4.8 is not. There it counts for the builds of that version only, as the record says it.
Versions of other systems than Windows are left out. A record that only mentions a program is counted and named.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..bundles import files
from ..bundles.model import CVE_RE, Notes
from ..util import PipelineError, read_yaml, write_json
from .record import Record, text
from .schemes import SCHEMES, compare, parse
from .write import FEED, FORMAT, LICENCE, SUMMARY, URL, check_directory

TABLE = Path(__file__).resolve().parents[1] / "data" / "windows_programs.yaml"
DISTRO = "windows-programs"
SCHEME = "dotted"
_TYPED = {"id", "name", "products", "spoken", "scheme", "flaws", "maker", "one_line", "patches_hide", "years"}
_FLAW = {"ranges", "repaired", "listed", "unknown", "undetermined", "unless", "source", "other", "left_out"}

NO_VERSION = "the record names the program and no version that can be read"
MENTIONED = "a sentence begins with the name of the program, and its version was not understood"
OTHER_SYSTEM = "an entry about another system than Windows"

_BEGINNING = {"", "0", "0.0", "*", "-", "n/a", "unspecified", "all", "any"}
_NUMBER = r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,5}"
_FORM = re.compile(rf"(?:v|= ?|version |ver\. ?)?({_NUMBER})(?: ?\((?:32|64)-bit\)| ?\(x(?:64|86)\)| ?x64)?", re.IGNORECASE)
# "2023.0.6 (15.0.6)" and "2024 Q1 (10.0.24.130)" have the number of the program behind its name for customers.
_BEHIND_NAME = re.compile(rf"[0-9][0-9A-Za-z. ]{{0,20}} ?\(({_NUMBER})\)")
_ALL = r"(?:all )?(?:server )?(?:versions? )?"
_UP_TO = re.compile(rf"{_ALL}(?:(?:prior to and including|up to and including|through|<=) ?v?({_NUMBER})|v?({_NUMBER})(?: (?:HF|Hotfix) ?[0-9]| \(.{{0,20}}\))? and (?:earlier|below|prior|older|lower|previous)(?: versions)?)", re.IGNORECASE)
_BELOW = re.compile(rf"{_ALL}(?:prior to|before|below|earlier than|<) ?v?({_NUMBER})", re.IGNORECASE)
_LINE = re.compile(rf"([0-9]{{1,4}}(?:\.[0-9]{{1,4}})?)\.x(?: prior to ({_NUMBER}))?", re.IGNORECASE)
# "in Google Chrome on Android prior to 134.0.1": the sentence names every system that has the flaw, and Windows is none of them.
_SYSTEM = r"(?:Android|iOS|iPadOS|Mac|macOS|Mac OS X|OS X|Linux|ChromeOS|Chrome OS|Fuchsia|LaCrOS)"
_ELSEWHERE = re.compile(rf"\bon {_SYSTEM}(?:(?:, and |, | and ){_SYSTEM})*,? prior to|^Google Chrome through [0-9.]+ on {_SYSTEM} allows", re.IGNORECASE)
_BETWEEN = re.compile(rf">= ?({_NUMBER}), ?< ?({_NUMBER})")
# What a sentence says about the repair. "Upgrade to Serv-U version 15.4 Hotfix 2" names no version that the machine would show.
_REPAIR = re.compile(
    rf"(?:\b(?:upgrad|updat)[a-z]*\b[^.;\n]{{0,60}}?\bto\b|\b(?:fixed|patched|resolved|corrected|addressed) (?:in|by|with)\b|\b(?:before|prior to|earlier than)\b)"
    r"[^.;\n0-9]{0,60}?\bv?([0-9]{1,6}(?:\.[0-9]{1,9}){1,5})(?![0-9]|\.[0-9]|[a-z])(?!\W{0,3}(?:hot ?fix|HF|SP|RC|beta|alpha|patch|build)(?![a-z]))", re.IGNORECASE,
)  # fmt: skip
_LIST = re.compile(rf"(?:[A-Za-z]+ )?({_NUMBER}(?:, {_NUMBER})+)")


# A version of Acrobat or Reader. From 30000 on the last number is of a line that is named after its year, and below it of
# the line that goes on. "2021" and "21" are the same year.
ADOBE = re.compile(r"(?<![0-9.])(?:20)?([12][0-9])\.([0-9]{3})\.([23][0-9]{4})(?![0-9])")


@dataclass
class Said:
    """What is said about one flaw in one program."""

    ranges: set[tuple[str, str]] = field(default_factory=set)  # (first, first good one or "")
    repaired: set[tuple[str, str]] = field(default_factory=set)  # (first, end or "")
    listed: set[str] = field(default_factory=set)
    unknown: bool = False  # whatever is not named is unknown
    unless: list[dict[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class Program:
    id: str
    name: str
    scheme: str = SCHEME
    products: tuple[str, ...] = ()
    spoken: tuple[str, ...] = ()
    maker: str = ""  # the short name of the maker in the list of those who write records: only its records count
    years: int | None = None  # 2008: the 2023.0 of the records is the 15.0 of the machine
    one_line: str = ""  # the list of the maker that shows that no version came out after a higher one
    patches_hide: str = ""  # where a person sees a patch that the list of programs of Windows does not show
    flaws: dict[str, dict[str, Any]] = field(default_factory=dict, hash=False)

    def bare(self, value: str) -> str:
        """A version field without the name of the program in front: "SolarWinds Serv-U 15.5.3 and prior versions"."""
        value = " ".join(value.split())
        return next((value[len(name) + 1 :] for name in (*self.products, *self.spoken) if value.lower().startswith(name.lower() + " ")), value)


def load(path: Path = TABLE) -> tuple[Program, ...]:
    """The table, checked. A typing mistake stops here and not at a customer."""
    out: list[Program] = []
    try:
        for entry in read_yaml(path):
            if set(entry) - _TYPED or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", entry["id"]):
                raise ValueError(f"{entry.get('id')}: a member or the id is not known")
            program = Program(entry["id"], entry["name"], entry.get("scheme", SCHEME), tuple(entry.get("products") or ()), tuple(entry.get("spoken") or ()),
                              entry.get("maker", ""), entry.get("years"), entry.get("one_line", ""), entry.get("patches_hide", ""), entry.get("flaws") or {})  # fmt: skip
            if program.one_line and not program.one_line.startswith("https://"):
                raise ValueError(f"{program.id}: one_line is the address of the list of its versions")
            for cve, flaw in program.flaws.items():
                _check(program, str(cve), flaw)
            out.append(program)
        ids = [p.id for p in out]
        if ids != sorted(set(ids)):
            raise ValueError("the programs are in the order of the alphabet, and none stands twice")
        if missing := {f["other"] for p in out for f in p.flaws.values() if "other" in f} - set(ids):
            raise ValueError(f"{missing} is no program of the table")
    except (OSError, yaml.YAMLError, KeyError, TypeError, ValueError) as exc:
        raise PipelineError(f"{path}: {exc}") from None
    return tuple(out)


def _check(program: Program, cve: str, flaw: dict[str, Any]) -> None:
    where = f"{program.id}, {cve}"
    if not CVE_RE.fullmatch(f"CVE-{cve}") or set(flaw) - _FLAW or not str(flaw.get("source", "")).startswith("https://"):
        raise ValueError(f"{where}: no id, a member that is not known, or no address")
    spans = [*flaw.get("ranges", []), *flaw.get("repaired", []), *([u.get("from") or "0", u.get("below")] for u in flaw.get("unless", []) if u.get("below"))]
    for span in spans:
        if not 1 <= len(span) <= 2 or any(not isinstance(v, str) or parse(program.scheme, v) is None for v in span) or len(span) == 2 and compare(program.scheme, *span) != -1:
            raise ValueError(f"{where}: {span} are no two versions in their order, written as text")
    for start, *_ in flaw.get("repaired", []):
        if any(_holds(program.scheme, span, start) for span in flaw.get("ranges", [])):
            raise ValueError(f"{where}: {start} is called affected and repaired")
    if "left_out" in flaw and (set(flaw) != {"left_out", "source"} or not isinstance(flaw["left_out"], str) or len(flaw["left_out"].split()) < 5):
        raise ValueError(f"{where}: left_out is the reason in a sentence, and nothing else stands beside it")
    if not {"ranges", "listed", "undetermined", "other", "left_out"} & set(flaw):
        raise ValueError(f"{where}: it says of no version that it is affected")


def _holds(scheme: str, span: list[str], version: str) -> bool:
    return compare(scheme, span[0], version) in (-1, 0) and (len(span) == 1 or compare(scheme, version, span[1]) == -1)


def behind(last: str) -> str:
    """The first version that is not covered by "up to". "Up to 12.1.2" holds 12.1.2.172 as well."""
    head, dot, number = last.rpartition(".")
    return f"{head}{dot}{str(int(number) + 1).zfill(len(number))}"


def _short(program: Program, version: str) -> str:
    year, dot, rest = version.partition(".")
    if program.years is None or not re.fullmatch("20[0-9]{2}", year):
        return version
    return f"{int(year) - program.years}{dot}{rest}"


class Reader:
    def __init__(self, table: tuple[Program, ...] | None = None) -> None:
        self.programs = table if table is not None else load()
        self.said: dict[str, dict[str, Said]] = {p.id: {} for p in self.programs}
        self.notes = Notes()
        self.by_others: dict[str, int] = defaultdict(int)
        self._products: dict[str, list[Program]] = defaultdict(list)
        for program in self.programs:
            for name in program.products:
                self._products[name].append(program)
        self._spoken = [(p, re.compile(rf"(?:{'|'.join(map(re.escape, p.spoken))})(?: for Windows)?,? ", re.IGNORECASE)) for p in self.programs if p.spoken]
        self._any_spoken = re.compile("|".join(form.pattern for _, form in self._spoken) or "(?!)", re.IGNORECASE)

    def _adobe(self, record: Record) -> None:
        """The lines of Acrobat that the sentence of a record names. Of several versions of a line the highest one counts:
        Windows and macOS can have other last numbers."""
        last: dict[str, str] = {}
        for year, middle, build in ADOBE.findall(record.words.split(" affected")[0].split(" have ")[0]):
            line = f"acrobat-20{year}" if int(build) >= 30000 else "acrobat"
            version = f"{year}.{middle}.{build}"
            if line in self.said and (line not in last or compare(SCHEME, last[line], version) == -1):
                last[line] = version
        for line, version in last.items():
            self.said[line][record.id] = Said({("0", behind(version))}, {(behind(version), "")})
        if not last:
            self.notes.add(NO_VERSION, f"CVE-{record.id}: acrobat")

    def _is_acrobat(self, record: Record) -> bool:
        return record.cna == "adobe" and "acrobat" in self.said and any(re.search(r"\b(?:acrobat|reader)\b(?!.*(?:mobile|android|edge|chrome))", text(e.get("product")).lower()) for e in record.affected)

    def wants(self, record: Record) -> bool:
        """Whether a product of the record or the beginning of its sentence can be one of the programs. A record that this
        refuses says nothing here, so nobody has to keep it."""
        return any(" ".join(text(e.get("product")).lower().split()) in self._products for e in record.affected) or bool(self._any_spoken.match(record.words)) or self._is_acrobat(record)

    def take(self, record: Record) -> None:
        if not self.wants(record):
            return
        met = set()
        if self._is_acrobat(record):
            self._adobe(record)
        for entry in record.affected:
            name = " ".join(text(entry.get("product")).lower().split())
            for program in self._products.get(name, ()):
                if program.maker and record.cna != program.maker:
                    self.notes.add("a record of somebody else than the maker", f"CVE-{record.id}: {program.id}, {record.cna}")
                    continue
                systems = [str(s).lower() for s in entry.get("platforms") or [] if isinstance(s, str)]
                if _ELSEWHERE.search(record.words) or systems and not any("windows" in s or "x64" in s or "x86" in s or "32 bit" in s or "64 bit" in s or "n/a" in s or "all" in s for s in systems):
                    self.notes.add(OTHER_SYSTEM, f"CVE-{record.id}: {program.id}")
                    continue
                met.add(program.id)
                said = self.said[program.id].setdefault(record.id, Said())
                self._entry(program, said, entry, record)
                self._goes_on(program, said, record)
        if met or not any(text(e.get("product")).lower() in ("n/a", "") for e in record.affected or [{}]):
            return
        for program, form in self._spoken:
            if match := form.match(record.words):
                if _ELSEWHERE.search(record.words):
                    self.notes.add(OTHER_SYSTEM, f"CVE-{record.id}: {program.id}")
                    continue
                rest = record.words[match.end() :]
                if (end := _BELOW.match(rest)) and re.match(r"[\s,.;]", rest[end.end() :] + " "):
                    said = self.said[program.id].setdefault(record.id, Said())
                    self._below(program, said, "0", end.group(1))
                elif (end := _UP_TO.match(rest)) and re.match(r"[\s,.;]", rest[end.end() :] + " "):
                    self._up_to(program, self.said[program.id].setdefault(record.id, Said()), "0", end.group(1) or end.group(2))
                else:
                    self.notes.add(MENTIONED, f"CVE-{record.id}: {program.id}")
                    continue
                self._goes_on(program, self.said[program.id][record.id], record)
                self.by_others[program.id] += 1

    def _goes_on(self, program: Program, said: Said, record: Record) -> None:
        """With one line of versions the first repaired one that somebody names ends the flaw for every later one too."""
        scheme = program.scheme
        if not program.one_line or not (said.ranges or said.listed) or any(not end for _, end in said.ranges):
            return
        named = {start for start, end in said.repaired if end} | {_short(program, found) for found in _REPAIR.findall(f"{record.words}\n{record.remedy}")}
        affected = [*(end for _, end in said.ranges), *map(behind, said.listed)]
        good = [v for v in named if parse(scheme, v) is not None and all(compare(scheme, end, v) in (-1, 0) for end in affected)]
        if good:
            said.repaired.add((min(good, key=lambda v: parse(scheme, v) or ()), ""))

    def _below(self, program: Program, said: Said, start: str, end: str) -> None:
        if compare(program.scheme, start, end) == -1:
            said.ranges.add((start, end))
            said.repaired.add((end, ""))

    def _up_to(self, program: Program, said: Said, start: str, last: str) -> None:
        end = behind(last)
        if compare(program.scheme, start, end) == -1:
            said.ranges.add((start, end))
            said.unknown = True

    def _version(self, program: Program, value: str) -> str | None:
        """The version that a field holds, "0" for one that stands for the beginning, None for anything else."""
        value = " ".join(value.split()).strip()
        if value.lower() in _BEGINNING:
            return "0"
        if (line := _LINE.fullmatch(value)) and not line.group(2):
            value = f"{line.group(1)}.0"
        match = _BEHIND_NAME.fullmatch(value) or _FORM.fullmatch(value)
        return _short(program, match.group(1)) if match and parse(program.scheme, match.group(1)) else None

    def _entry(self, program: Program, said: Said, entry: dict[str, Any], record: Record) -> None:
        self._read(program, said, entry, record)
        if entry.get("defaultStatus") == "affected" and said.ranges:
            # "Whatever is not named is affected": that is every version in front of the first range. Behind the last one the
            # sentence of the same record speaks of a repair, so nothing is taken from it there.
            first = min(said.ranges, key=lambda span: parse(program.scheme, span[0]) or ())
            said.ranges.remove(first)
            said.ranges.add(("0", first[1]))

    def _read(self, program: Program, said: Said, entry: dict[str, Any], record: Record) -> None:
        versions = entry.get("versions")
        for item in versions if isinstance(versions, list) else []:
            if not isinstance(item, dict):
                said.unknown = True
                continue
            raw = program.bare(text(item.get("version")))
            first, below, last = self._version(program, raw), text(item.get("lessThan")), text(item.get("lessThanOrEqual"))
            status = item.get("status")
            if status == "unaffected":
                if first not in (None, "0") and not below and not last:
                    said.repaired.add((str(first), behind(str(first))))
                continue
            if status != "affected":
                said.unknown = True
                continue
            if below or last:
                end = self._version(program, below or last)
                if end in (None, "0"):
                    said.unknown = True
                    continue
                assert end is not None
                if first is None:
                    # A name in the place of the beginning ("2407 Current Release") says nothing about older versions.
                    said.ranges.add((end, behind(end))) if last else None
                    said.unknown = True
                elif below and compare(program.scheme, first, end) == 0:
                    if re.search(rf"(?:prior to|before) v?{re.escape(end)}(?![0-9.]*[0-9])", record.words):
                        self._below(program, said, "0", end)
                    else:
                        said.unknown = True
                elif last and compare(program.scheme, first, end) == 0:
                    said.ranges.add((first, behind(end)))  # "12.2, up to 12.2" holds 12.2.0.334, and what stands in front of it is not known
                    said.unknown = True
                elif below:
                    self._below(program, said, first, end)
                else:
                    self._up_to(program, said, first, end)
            elif (match := _LINE.fullmatch(raw)) and not match.group(2):
                said.ranges.add((f"{match.group(1)}.0", behind(match.group(1))))
                said.unknown = True
            elif first not in (None, "0"):
                said.listed.add(str(first))
                said.unknown = True
            elif (match := _LINE.fullmatch(raw)) and match.group(2):
                self._below(program, said, f"{match.group(1)}.0", match.group(2))
            elif match := _BETWEEN.fullmatch(raw):
                self._below(program, said, match.group(1), match.group(2))
            elif match := _LIST.fullmatch(raw):
                said.listed |= set(match.group(1).split(", "))
                said.unknown = True
            elif match := _UP_TO.fullmatch(raw):
                self._up_to(program, said, "0", match.group(1) or match.group(2))
            elif match := _BELOW.fullmatch(raw):
                self._below(program, said, "0", match.group(1))
            else:
                said.unknown = True

    def typed(self) -> None:
        """Put the statements of the table in the place of the records."""
        for program in self.programs:
            for cve, flaw in program.flaws.items():
                if "other" in flaw or "left_out" in flaw:
                    self.said[program.id].pop(str(cve), None)
                    continue
                self.said[program.id][str(cve)] = Said(
                    {(a, *rest, "")[:2] for a, *rest in flaw.get("ranges", [])}, {(a, *rest, "")[:2] for a, *rest in flaw.get("repaired", [])},  # type: ignore[misc]
                    set(flaw.get("listed", [])), bool(flaw.get("unknown") or flaw.get("listed")), list(flaw.get("unless", [])),
                )  # fmt: skip

    def line(self, program: Program) -> dict[str, Any] | None:
        """The line of one program, None when nothing is said about it."""
        lists: dict[str, dict[tuple[str, ...], list[str]]] = {key: defaultdict(list) for key in ("ranges", "repaired", "unless")}
        listed: dict[str, list[str]] = defaultdict(list)
        silent, before, open_ = [], [], []
        scheme = program.scheme
        for cve, said in sorted(self.said[program.id].items()):
            if not said.ranges and not said.listed:
                open_.append(cve)
                self.notes.add(NO_VERSION, f"CVE-{cve}: {program.id}")
                continue
            for span in said.ranges:
                lists["ranges"][span].append(cve)
            for version in said.listed:
                listed[version].append(cve)
            for start, end in _ends(scheme, said):
                lists["repaired"][(start, end)].append(cve)
            if said.unknown:
                silent.append(cve)
            elif not any(parse(scheme, start) == parse(scheme, "0") for start, _ in said.ranges):
                before.append(cve)
            patches = list(said.unless)
            if program.patches_hide and not patches:
                patches = [p for _, end in said.ranges if (p := _hidden(program, end))]
            for item in patches:
                lists["unless"][(item["patch"], item.get("where", ""), item.get("from", ""), item.get("below", ""))].append(cve)
        if not (lists["ranges"] or listed or open_):
            return None
        out: dict[str, Any] = {"package": program.id, "name": program.name, **({"scheme": scheme} if scheme != SCHEME else {})}
        if open_:
            out["undetermined"] = open_
        if lists["ranges"]:
            out["ranges"] = [{"introduced": a, **({"fixed": b} if b else {}), "ids": ids} for (a, b), ids in sorted(lists["ranges"].items())]
        if listed:
            out["listed"] = dict(sorted(listed.items()))
        if lists["repaired"]:
            out["repaired"] = [{"from": a, **({"below": b} if b else {}), "ids": ids} for (a, b), ids in sorted(lists["repaired"].items())]
        if before:
            out["unknown"] = [{"from": "0", "ids": before}]
        if silent:
            out["else_unknown"] = silent
        if lists["unless"]:
            out["unless"] = [{"patch": p, **({"where": w} if w else {}), **({"from": a} if a else {}), **({"below": b} if b else {}), "ids": ids} for (p, w, a, b), ids in sorted(lists["unless"].items())]
        return out


def _hidden(program: Program, end: str) -> dict[str, str] | None:
    """A repair whose number differs only in the last place came as a patch: the list of programs still has the old number."""
    head, _, number = end.rpartition(".")
    if end.count(".") != 3 or parse(program.scheme, head) is None:
        return None
    return {"patch": f"{program.name} {end}", "where": program.patches_hide, "from": head, "below": end}


def _ends(scheme: str, said: Said) -> list[tuple[str, str]]:
    """The spans of good versions. A repair of one range is none for the next one, and ends where that begins."""
    out = []
    for start, end in sorted(said.repaired):
        inside = any(_holds(scheme, [a, *([b] if b else [])], start) for a, b in said.ranges) or any(compare(scheme, start, v) == 0 for v in said.listed)
        if inside:
            continue
        later = [a for a, _ in said.ranges if compare(scheme, start, a) == -1] + [v for v in said.listed if compare(scheme, start, v) == -1]
        for version in later:
            if not end or compare(scheme, version, end) == -1:
                end = version
        out.append((start, end))
    return out


def write(directory: Path, reader: Reader, feed_time: str) -> dict[str, Any]:
    """Write the file, and what a person has to know about it into the summary."""
    directory = check_directory(directory)
    reader.typed()
    made = [line for program in sorted(reader.programs, key=lambda p: p.id) if (line := reader.line(program))]
    header = {
        "kind": "rows", "schema_version": FORMAT, "distro": DISTRO, "release": "all", "ecosystem": "program", "package_kind": "binary",
        "scheme": SCHEME, "feed": FEED, "feed_time": feed_time, "url": URL, "licence": LICENCE,
    }  # fmt: skip
    files.write(directory, f"rows/{DISTRO}-all.jsonl.gz", b"\n".join([files.dump(header), *map(files.dump, made)]) + b"\n", len(made), header)
    summary = {
        "programs": {line["package"]: {"flaws": len(reader.said[line["package"]]), "without_a_version": len(line.get("undetermined", [])), "else_unknown": len(line.get("else_unknown", [])), "only_from_a_sentence": reader.by_others.get(line["package"], 0)} for line in made},
        "typed": sum(len(p.flaws) for p in reader.programs), "notes": reader.notes.as_list(),
    }  # fmt: skip
    write_json(directory / SUMMARY, summary)
    return summary


assert SCHEME in SCHEMES
