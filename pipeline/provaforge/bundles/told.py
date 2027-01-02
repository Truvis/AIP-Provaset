"""What a machine is told by the old and by the new file about Windows, a system, a program or a library.

Nobody sees from two lines whether a flaw was taken away. "Fixed in 5.0" in the place of "no fix" is the best news of
the day when 5.0 came out today, and it hides the flaw on every machine when 5.0 is ten years old. A branch of a product
that is new takes versions over from the branch before it. So the two files are asked about the same versions, with the
rule of the scanner, and what a machine with that version is told is compared:

    less(old, new)     every flaw of which some version is told less than before
    tables(old, new)   in words, what changed in the tables by which versions are placed

The versions are those that either file names, the ones beside them, and the newest known one of each branch. Between two
of them nothing changes. What is called repaired from a version on that is newer than everything that the old file names
for its branch is the ordinary good news, and is counted as such.

Windows has no reference in Python for the whole rule (internal/windows). There each part of a statement is looked at,
and everything that can only end findings counts.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Iterable, Iterator

from ..cvelist import devices, vectors
from ..cvelist.schemes import SCHEMES, branch, parse
from ..microsoft import products
from .model import FIXED, UNDETERMINED
from .summary import FIRST_FIX, KNOWN_FIX, NO_ANSWER, WAS_OPEN, WEAKER

if TYPE_CHECKING:
    from .makers import Said, Statements

KB = "kb"
# The worst comes first: one flaw in one line is counted once.
_ORDER = (WEAKER, KNOWN_FIX, FIRST_FIX, NO_ANSWER, WAS_OPEN)
_SYSTEMS = ("windows", "linux", "macos")


@dataclass(frozen=True)
class Less:
    """One flaw in one line of a file, and a version that is told less about it than before."""

    kind: str  # of summary.KINDS
    package: str
    cve: str
    version: str


def less(old: Statements, new: Statements, *, fixes: Counter[str] | None = None) -> list[Less]:
    """Every flaw that the new file tells less about, one entry for each line and flaw. What is gone as a whole is not in it.

    fixes counts the flaws that got a repair in a version that is newer than every one that was known.
    """
    fixes = Counter() if fixes is None else fixes
    if old.header["ecosystem"] == "windows":
        found = _windows(old, new, fixes)
    elif "name" in old.header:
        found = _branches(old, new, fixes)
    else:
        found = _lines(old, new, fixes)
    worst: dict[tuple[str, str], Less] = {}
    for one in found:
        key = (one.package, one.cve)
        if key not in worst or _ORDER.index(one.kind) < _ORDER.index(worst[key].kind):
            worst[key] = one
    return [worst[key] for key in sorted(worst)]


def _kind(before: str, now: str, known: bool | None, had_a_fix: bool) -> str | None:
    """What a changed answer about one version is, None for the ordinary.

    known says whether the version is not newer than all that the old file names for its branch, and is None when it
    names nothing there.
    """
    if before == devices.AFFECTED and now == devices.UNKNOWN:
        return NO_ANSWER
    if before == devices.AFFECTED:
        return FIRST_FIX if known is None else None if not known else WEAKER if had_a_fix else KNOWN_FIX
    return WAS_OPEN if now == devices.GOOD and known is not False else None


def _has_a_fix(said: Said) -> bool:
    return FIXED in said or "repaired" in said or any("fixed" in item for item in said.get("ranges", []))


# --- lines that stand alone: a system, a program or a library ---------------------------------------


def _newest(line: dict[str, Any], scheme: str) -> dict[Any, str]:
    """Branch -> the newest version of it that the line names, whatever it says about it."""
    out: dict[Any, str] = {}
    for version in vectors.bounds(line):
        key = parse(scheme, version)
        if key is not None and ((where := branch(scheme, version)) not in out or parse(scheme, out[where])[1] < key[1]):  # type: ignore[index, operator]
            out[where] = version
    return out


def _lines(old: Statements, new: Statements, fixes: Counter[str]) -> Iterator[Less]:
    from .makers import _line

    after = {line["package"]: line for line in new.lines}
    was_said, now_said = old.said(), new.said()
    by_line: dict[str, list[str]] = {}
    for package, cve in was_said:
        by_line.setdefault(package, []).append(cve)
    for line in old.lines:
        package = line["package"]
        other = after.get(package)
        if other is None:
            continue
        a, b = line.get("scheme", old.header["scheme"]), other.get("scheme", new.header["scheme"])
        newest = _newest(line, a)
        # Where versions have no order every one of them is a branch of its own, and the lists name them anyway.
        tops = [*newest.values()] if SCHEMES[a].ordered else []
        for cve in by_line.get(package, []):
            was, now = was_said[(package, cve)], now_said.get((package, cve))
            if now is None or was == now and a == b:
                continue
            first, second = _line(package, cve, was, line), _line(package, cve, now, other)
            # Cisco lists thousands of versions one by one. One that the new file lists is affected there, and nothing is asked about it.
            one_by_one, still = was.get("listed", {}), now.get("listed", {}) if a == b else {}
            fixed, ordinary = _has_a_fix(was), False
            for version in _probes(first, second, tops):
                if version in still:
                    continue
                x = devices.AFFECTED if version in one_by_one else devices.judge(first, a, version).get(cve, devices.UNKNOWN)
                y = devices.GOOD if x == devices.GOOD else devices.judge(second, b, version).get(cve, devices.UNKNOWN)
                if x == y or x == devices.GOOD or y == devices.AFFECTED:
                    continue
                top = newest.get(branch(a, version))
                key = parse(a, version)
                known = None if top is None or key is None else key[1] <= parse(a, top)[1]  # type: ignore[index, operator]
                if kind := _kind(x, y, known, fixed):
                    yield Less(kind, package, cve, version)
                    if kind in (WEAKER, KNOWN_FIX):
                        break  # nothing worse can come, and a list that changed as a whole has thousands of them
                elif x == devices.AFFECTED:
                    ordinary = True
            yield from _patches(package, cve, was, now)
            fixes[FIXED] += ordinary


def _probes(first: dict[str, Any], second: dict[str, Any], tops: list[str]) -> Iterable[str]:
    """The versions to ask about: where a range or a span begins and ends, and beside it, what the old file lists, the newest
    one of each branch, and what lies between the versions that the new file lists, when the old one had them in a range."""
    spans = [v for line in (first, second) for v in vectors.bounds({key: value for key, value in line.items() if key != "listed"})]
    between = [v for bound in second.get("listed", {}) for v in vectors.beside(bound)] if "ranges" in first else []
    return dict.fromkeys([*(v for bound in (*spans, *tops) for v in (bound, *vectors.beside(bound))), *first.get("listed", {}), *between])


def _patches(package: str, cve: str, was: Said, now: Said) -> Iterator[Less]:
    """A repair that leaves the version as it was ends the finding where somebody sees it. A new one of an old flaw does so on machines that had it."""
    before = {item["patch"].lower() for item in was.get("unless", [])}
    for item in now.get("unless", []):
        if item["patch"].lower() not in before:
            yield Less(KNOWN_FIX, package, cve, item["patch"])


# --- one program whose branches stand side by side ----------------------------------------------------


def _branches(old: Statements, new: Statements, fixes: Counter[str]) -> Iterator[Less]:
    scheme = old.header["scheme"]
    was_said, now_said = old.said(), new.said()
    only = any("only" in line for file in (old, new) for line in file.lines)
    ordinary = set()
    for package, newest, version, question in _questions(old, new):
        for system in ("", *_SYSTEMS) if only else ("",):
            before = products.judge(old.header, old.lines, version, system=system, **question)
            after = products.judge(new.header, new.lines, version, system=system, **question)
            if before is None:
                continue
            shown = version or "KB" + question["kbs"][0]
            known = True if scheme == KB else _not_above(scheme, version, newest)
            for cve, x in before.items():
                if x == devices.GOOD or (package, cve) not in now_said:
                    continue  # the branch does not name the flaw any more: it is gone, and stands in the report as that
                # In another branch now, and that one does not name it: no finding at all.
                y = devices.UNKNOWN if after is None else after.get(cve, devices.GOOD)
                if y in (x, devices.AFFECTED):
                    continue
                if kind := _kind(x, y, known, _has_a_fix(was_said[(package, cve)])):
                    yield Less(kind, package, cve, shown)
                elif x == devices.AFFECTED:
                    ordinary.add((package, cve))
    for package, cve in was_said.keys() & now_said.keys():
        if was_said[(package, cve)] != now_said[(package, cve)]:
            yield from _patches(package, cve, was_said[(package, cve)], now_said[(package, cve)])
    fixes[FIXED] += len(ordinary)


def _questions(old: Statements, new: Statements) -> Iterator[tuple[str, str, str, dict[str, Any]]]:
    """(line of the old file, the newest version that it names, version, what else the question has) for every version worth asking about."""
    if old.header["scheme"] == KB:
        for line in old.lines:
            for kb in line["updates"]:
                yield line["package"], "", "", {"branch": line["package"], "kbs": [kb]}
        return
    scheme = old.header["scheme"]
    named = {v for file in (old, new) for line in file.lines for v in vectors.bounds(line)}
    named |= {f"{line['line']}.0" + (".0" if line["line"].count(".") < 2 else "") for file in (old, new) for line in file.lines if "line" in line}
    top = {line["package"]: max((v for v in vectors.bounds(line) if parse(scheme, v)), key=lambda v: parse(scheme, v)[1], default="") for line in old.lines}  # type: ignore[index]
    for version in dict.fromkeys(v for bound in sorted(named) for v in (bound, *vectors.beside(bound))):
        package = _branch_of(scheme, old.lines, version)
        if package is not None:
            yield package, top[package], version, {}


def _branch_of(scheme: str, lines: Iterable[dict[str, Any]], version: str) -> str | None:
    """The line that a version belongs to, as judge() of provaforge/microsoft/products.py finds it."""
    key = parse(scheme, version)
    if key is None:
        return None
    found = None
    for line in lines:
        begins = "line" in line and key[1][: line["line"].count(".") + 1] == tuple(map(int, line["line"].split(".")))
        if begins or "from" in line and (start := parse(scheme, line["from"])) is not None and start[1] <= key[1]:  # type: ignore[operator]
            found = line["package"]
    return found


def _not_above(scheme: str, version: str, newest: str) -> bool | None:
    a, b = parse(scheme, version), parse(scheme, newest) if newest else None
    return None if a is None or b is None else a[1] <= b[1]  # type: ignore[operator]


# --- Windows itself ---------------------------------------------------------------------------------


def _number(build: str) -> int:
    return int(build.rpartition(".")[2])


def _last(header: dict[str, Any]) -> int:
    """The number of the newest update that a file knows."""
    return max((*map(_number, header.get("months", {})), *header.get("updates", []), *map(int, header.get("hotpatches", {}))), default=-1)


def _only(said: Said, key: str) -> str:
    """The one build or day of a statement, "" without one."""
    return next(iter(said.get(key, {})), "")


def _windows(old: Statements, new: Statements, fixes: Counter[str]) -> Iterator[Less]:
    last, now_said = _last(old.header), new.said()
    for (package, cve), was in old.said().items():
        now = now_said.get((package, cve))
        if now is None or was == now:
            continue
        before, after = _only(was, FIXED), _only(now, FIXED)
        if before and not after:
            yield Less(NO_ANSWER, package, cve, before)
            continue
        if before and _number(after) < _number(before):
            yield Less(WEAKER, package, cve, after)
        if not before and after:  # nobody knew the build
            if _number(after) <= last:
                yield Less(WAS_OPEN, package, cve, after)
            else:
                fixes[FIXED] += 1
        if before:
            # What a machine with hotpatches is told. The update that holds everything can be far above its number.
            a, b = _only(was, "hotpatch"), _only(now, "hotpatch")
            if b and (not a or _number(b) < _number(a)) and _number(b) <= last:
                yield Less(WEAKER if a else KNOWN_FIX, package, cve, b)
            if more := now.get("hotpatch_kb", {}).keys() - was.get("hotpatch_kb", {}).keys():
                yield Less(KNOWN_FIX, package, cve, "KB" + min(more))
            if "step" in was and "step" not in now:
                yield Less(WAS_OPEN, package, cve, after)
        else:
            a, b = _only(was, "day"), _only(now, "day")
            if a and a != b and not after:
                # An earlier day calls more updates "from a later month". Without one nobody knows.
                yield Less(NO_ANSWER if not b else WEAKER if b < a else WAS_OPEN, package, cve, b or a)
            elif b and not a:
                yield Less(WAS_OPEN, package, cve, b)


_TABLES = {"months": "the month of an update", "updates": "the list of updates", "hotpatches": "what a hotpatch is built on", "days": "the day of an update"}


def tables(old: Statements, new: Statements) -> list[str]:
    """What changed in the tables by which a version is placed, in words. Every answer of the file rests on them, so there is no small change.

    An update that is newer than all others is no change. A branch that came or went changes answers, and less() sees them.
    """
    out = []
    if old.header.get("scheme") != new.header.get("scheme"):
        out.append(f"versions were compared as {old.header.get('scheme')} and are compared as {new.header.get('scheme')}")
    after = {line["package"]: line for line in new.lines}
    for line in old.lines:
        other = after.get(line["package"], line)
        if line.get("scheme") != other.get("scheme"):
            out.append(f"{line['package']}: versions were compared as {line.get('scheme') or old.header['scheme']} and are compared as {other.get('scheme') or new.header['scheme']}")
        if (known := line.get("updates")) and other["updates"][: len(known)] != known:
            out.append(f"{line['package']}: the order of its updates is another one")
    if old.header["ecosystem"] != "windows":
        return out
    last = _last(old.header)
    for name, words in _TABLES.items():
        before, now = old.header.get(name), new.header.get(name)
        if before is None or now is None:
            if before or now and name != "days":
                out.append(f"{words}: the table {'is gone' if now is None else 'is new'}")
            continue
        was, is_ = ({_number(str(build)): said for build, said in (table.items() if isinstance(table, dict) else ((n, True) for n in table))} for table in (before, now))
        other_ = sorted(n for n in was.keys() | is_.keys() if n <= last and was.get(n) != is_.get(n))
        if other_:
            shown = ", ".join(f"{n} ({_say(was.get(n))} before, {_say(is_.get(n))} now)" for n in other_[:3])
            out.append(f"{words}: {len(other_)} entries about updates that were known are others: {shown}" + (f" and {len(other_) - 3} more" if len(other_) > 3 else ""))
    return out


def _say(value: object) -> str:
    return "not there" if value is None else "there" if value is True else str(value)
