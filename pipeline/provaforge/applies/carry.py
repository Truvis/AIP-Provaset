"""A new build of a package: which flaws keep what was read about them.

What a flaw takes was read for the versions in its line. The next build can move code, change a default or add another
way in, so its flaws count as not read until somebody reads them again, or until code shows that nothing moved.

For the kernel of Debian this goes by itself (follow): the builds that Debian offers are found, their sources compared
around each flaw (same.py), and every answer that is shown to hold is carried. The others wait for a reader.

For another package nobody has written down where its flaws are and who asks for their conditions. So all files of both
sources have to be the same, byte for byte. Or the one who carries names the files of each flaw and of each condition. Then
the answer is carried without its second reader, and the files that changed beside them are listed for him.
"""

from __future__ import annotations

import dataclasses
import gc
import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..bundles.download import Downloads
from ..bundles.model import FIXED, UNDETERMINED, UNFIXED, FeedError, Statement
from ..util import PipelineError, info, loud_warning
from . import ccode, debian, same
from .rules import in_form

LINUX = same.DATA / "linux"


def _digest(path: Path) -> str | None:
    """None for a file that is not there. A link counts as what it says and is never followed."""
    if path.is_symlink():
        return "link " + str(path.readlink())
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


# Files of debian/ that change no program. Everything else there can: an option of the build, a file of settings, a patch.
_ONLY_WORDS = re.compile(r"debian/(?:changelog|copyright|watch|NEWS|upstream/metadata|README[^/]*|po/.*|tests/.*)|\.pc/.*")


def changed_files(old: Path, new: Path) -> set[str]:
    """Every file of two unpacked sources that is not the same, byte for byte, or is in one of them alone."""
    def files(top: Path) -> set[str]:
        found = {str(p.relative_to(top)) for p in top.rglob("*") if p.is_symlink() or p.is_file()}
        if not found:
            raise PipelineError(f"{top} has no files")
        # A source whose patches are not applied looks like the one without them, and the repair of a flaw is often nothing but a patch.
        series = top / "debian" / "patches" / "series"
        if series.is_file() and series.read_bytes().strip() and not (top / ".pc" / "applied-patches").is_file():
            raise PipelineError(f"the patches in {top}/debian/patches are not applied. Unpack it with dpkg-source -x")
        return found

    return {name for name in files(old) | files(new) if not _ONLY_WORDS.fullmatch(name) and _digest(old / name) != _digest(new / name)}


@dataclass
class OfPackage:
    """What came of carrying a file on to another version of a package that is no kernel."""

    lines: list[dict[str, Any]]
    again: dict[str, str] = field(default_factory=dict)  # a flaw that has to be read again to the reason
    not_looked_at: list[str] = field(default_factory=list)  # files that changed, and that nobody named for a flaw that was carried


def carry(lines: list[dict[str, Any]], package: str, before: str, version: str, old: Path, new: Path, names: dict[str, list[str]] | None = None, gates: dict[str, list[str]] | None = None) -> OfPackage:
    """The lines with a new version of a package. A flaw in both versions is left as it is.

    names are the files that the repair of a flaw changes, and gates the files that ask for a condition, [] when none does.
    Without them everything has to be the same. With them only these files are compared. Another file can have changed what
    they do, so the flaw gets a line of its own for the new version, without the name of a checker: it is never "Protected"
    or "Not in use" there until somebody has confirmed it.
    """
    changed = changed_files(old, new)
    for name in (name for table in (names or {}, gates or {}) for listed in table.values() for name in listed):
        if name.startswith("/") or ".." in Path(name).parts:
            raise PipelineError(f"{name!r} is no file of a source")
    n = lines[0]["conditions"]
    shapes = {c["condition"]: c["shape"] for c in lines[1 : 1 + n]}
    result = OfPackage(lines[: 1 + n])
    looked: set[str] = set()

    def why_not(cve: str, line: dict[str, Any]) -> str:
        if version in line.get("not", ()):
            return "somebody has taken it back for this version"
        if not changed:
            return ""
        if not (mine := (names or {}).get(cve)):
            return "nobody named the files of its repair, and the sources are not the same"
        asks = {name for one in line["all"] for name in ([one] if isinstance(one, str) else one) if shapes[name] != "not-read-yet"}
        if unnamed := sorted(asks - (gates or {}).keys()):
            return f"nobody named the files that ask for {', '.join(unnamed)}"
        files = {*mine, *(path for name in asks for path in (gates or {})[name])}
        looked.update(files)
        if gone := sorted(path for path in files if _digest(old / path) is None or _digest(new / path) is None):
            return f"{', '.join(gone)} is not in both sources"
        if other := sorted(files & changed):
            return f"{', '.join(other)} changed"
        return ""

    newest = flaws_of(lines, package)
    for line in lines[1 + n :]:
        mine = [cve for cve in line["ids"] if newest.get(cve) is line] if line["package"] == package and before in line["versions"] and version not in line["versions"] else []
        why = {cve: why_not("CVE-" + cve, line) for cve in mine}
        result.again.update({"CVE-" + cve: text for cve, text in why.items() if text})
        kept = [cve for cve in mine if not why[cve]]
        rest = [cve for cve in line["ids"] if cve not in kept]
        if kept and not changed:  # the same source: whoever has checked it has checked this one
            result.lines.append({**line, "versions": [*line["versions"], version], "ids": kept})
            if rest:
                result.lines.append({**line, "ids": rest})
            continue
        result.lines.append(line)
        if kept:
            result.lines.append({**{k: v for k, v in line.items() if k not in ("carried", "not")}, "versions": [version], "ids": kept, "checked_by": []})
    result.lines = in_form(result.lines)
    result.not_looked_at = sorted(changed - looked)
    return result


# --- the kernel of Debian ------------------------------------------------------------------
#
# A line names its versions, and in "carried" those of them that no reader has looked at. In the first line of the file "builds"
# says for each build of the kernel which source it was ("source"), with which settings Debian built it ("settings"), and from
# which earlier builds answers were carried to it ("shown"). Behind each of these stands one digest over everything that this
# rested on: both sources, both lists of settings, the tool, the gates, the places, the build rules and the questions of the
# conditions. When one of them is another one today, what was carried is not believed any more and is shown anew, or is gone.


def says(line: dict[str, Any]) -> str:
    """What a line says about its flaws, without the versions and the flaws."""
    return json.dumps({k: v for k, v in line.items() if k not in ("versions", "carried", "not", "ids")}, sort_keys=True)


def flaws_of(lines: list[dict[str, Any]], package: str) -> dict[str, dict[str, Any]]:
    """Flaw to its line. Where a later version takes something else, a flaw has several, and the last one is the newest (rules.py)."""
    return {cve: line for line in lines[1 + lines[0]["conditions"] :] if line["package"] == package for cve in line["ids"]}


def _answers(lines: list[dict[str, Any]], package: str) -> list[dict[str, Any]]:
    """The lines about flaws of which somebody has read something. Of the others the file says only that nobody has."""
    n = lines[0]["conditions"]
    shapes = {c["condition"]: c["shape"] for c in lines[1 : 1 + n]}
    return [line for line in lines[1 + n :] if line["package"] == package and any(shapes[name] != "not-read-yet" for names in line["all"] for name in ([names] if isinstance(names, str) else names))]


def answers_of(lines: list[dict[str, Any]], package: str) -> dict[str, dict[str, Any]]:
    """Flaw to its newest line, for the flaws of which somebody has read something."""
    newest = flaws_of(lines, package)
    return {cve: line for line in _answers(lines, package) for cve in line["ids"] if newest[cve] is line}


def known_of(lines: list[dict[str, Any]], package: str) -> set[str]:
    return {version for line in lines[1 + lines[0]["conditions"] :] if line["package"] == package for version in line["versions"]}


def read_of(line: dict[str, Any]) -> list[str]:
    """The versions that somebody has read."""
    return [version for version in line["versions"] if version not in line.get("carried", ())]


def builds_of(lines: list[dict[str, Any]] | None, package: str) -> dict[str, dict[str, Any]]:
    """A copy of what the first line says about each build."""
    return {b["version"]: {**b, "settings": dict(b.get("settings", {})), "shown": dict(b.get("shown", {}))} for b in (lines[0].get("builds", ()) if lines else ()) if b["package"] == package}


def with_builds(lines: list[dict[str, Any]], package: str, builds: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    others = [b for b in lines[0].get("builds", ()) if b["package"] != package]
    mine = [{k: v for k, v in builds[version].items() if v or k not in ("settings", "shown")} for version in sorted(builds, key=debian.order)]
    head = {k: v for k, v in lines[0].items() if k != "builds"}
    return in_form([{**head, "builds": [*others, *mine]} if others or mine else head, *lines[1:]])


def stopped(line: dict[str, Any], base: str, build: str) -> bool:
    """Whether somebody has taken the answers back between two builds: "not" names the first one in which they are wrong."""
    return any(debian.order(base) < debian.order(version) <= debian.order(build) for version in line.get("not", ()))


def with_carried(lines: list[dict[str, Any]], package: str, carried: dict[str, set[str]]) -> list[dict[str, Any]]:
    """The lines with these versions as the carried ones of each flaw. Flaws of which the same is said for the same versions stand in one line.

    What is carried belongs to the newest line of a flaw. An older one is about its own versions, and keeps those that somebody has read."""
    n = lines[0]["conditions"]
    newest = flaws_of(lines, package)
    out: list[dict[str, Any]] = lines[: 1 + n]
    place: dict[tuple[str, ...], dict[str, Any]] = {}
    for line in lines[1 + n :]:
        if line["package"] != package:
            out.append(line)
            continue
        for cve in line["ids"]:
            more = sorted((carried.get(cve, set()) if newest[cve] is line else set()) - set(read_of(line)), key=debian.order)
            versions = sorted({*read_of(line), *more}, key=debian.order)
            key = (says(line), json.dumps([versions, more, line.get("not", [])]))
            if key not in place:
                rest = {k: v for k, v in line.items() if k not in ("package", "versions", "carried", "not", "ids")}
                place[key] = {"package": package, "versions": versions, **({"carried": more} if more else {}), **({"not": line["not"]} if line.get("not") else {}), "ids": [], **rest}
                out.append(place[key])
            place[key]["ids"].append(cve)
    return out


def can_hold(line: dict[str, Any], build: str) -> bool:
    """Whether the line has an answer for an earlier build that nobody has taken back since."""
    base = max((v for v in line["versions"] if debian.order(v) < debian.order(build)), key=debian.order, default=None)
    return base is not None and not stopped(line, base, build)


def with_read(lines: list[dict[str, Any]], package: str, flaws: set[str], build: str) -> list[dict[str, Any]]:
    """The lines with one more build that readers have looked at, for some flaws. It goes into "versions" of their newest line and never into
    "carried", so nothing of it is believed because of the code. Where somebody has taken the answer back it is refused."""
    n = lines[0]["conditions"]
    newest = flaws_of(lines, package)
    if wrong := sorted(cve for cve in flaws if cve not in newest or not can_hold(newest[cve], build)):
        raise PipelineError(f"nobody has an answer for {', '.join(wrong[:5])} that could hold for {build}: it has no line, or somebody has taken it back")
    out = lines[: 1 + n]
    for line in lines[1 + n :]:
        mine = [cve for cve in line["ids"] if line["package"] == package and cve in flaws and newest[cve] is line]
        rest = [cve for cve in line["ids"] if cve not in mine]
        out += [{**line, "ids": rest}] if rest else []
        if mine:
            out.append({**line, "versions": sorted({*line["versions"], build}, key=debian.order), "carried": [v for v in line.get("carried", ()) if v != build], "ids": mine})
    return in_form(with_carried(out, package, {cve: set(line.get("carried", ())) for cve, line in flaws_of(out, package).items()}))


def code_around(both: same.Compared, place: same.Place | None) -> str:
    """For a reader: the pieces of the new source that the repair of a flaw touches, and everything in their file that leads to them."""
    out: list[str] = []
    for path, names in (place.code() if place else {}).items():
        code, text = both.code(both.new, path), both.new.text(path)
        if code is None or text is None or not names:
            continue
        flaw = code.named(names)
        runs = {i for i in flaw if same._runs(code.pieces[i])}  # the way to a type leads through half of the file
        rows = text.splitlines()
        for i in sorted(same._up(code, runs) | flaw):
            first, last = code.pieces[i].first, code.pieces[i].last
            out += [f"=== {path}, lines {first} to {last}", *rows[first - 1 : last], ""]
    return "\n".join(out)


class Chain:
    """Which build was shown to be like which earlier one, and whether that still holds today."""

    def __init__(self, lines: list[dict[str, Any]], before: list[dict[str, Any]] | None, listed: dict[str, debian.Build], by: str) -> None:
        mine, then = builds_of(lines, debian.PACKAGE), builds_of(before, debian.PACKAGE)
        self.by = by
        self.table = {version: {**then.get(version, {}), **mine.get(version, {})} for version in then.keys() | mine.keys()}
        self.another: set[str] = set()  # builds whose number stands for another source today than the one that was read
        for version, build in listed.items():
            if build.source_sha256 and self.table.get(version, {}).get("source", build.source_sha256) != build.source_sha256:
                loud_warning(f"{debian.PACKAGE} {version} has another source today than the one that was read or compared. Nothing that was known about it is believed")
                self.another.add(version)
                self.table[version] = {"package": debian.PACKAGE, "version": version, "settings": {}, "shown": {}}
        for version, entry in self.table.items():  # an earlier run and the readers can have shown the same thing with two tools
            told = [table.get(version, {}).get("shown", {}) for table in (then, mine)]
            entry["shown"] = {base: digest for one in told for base, digest in one.items() if digest == self._digest(base, version)}

    def know(self, version: str, archive: Archive) -> None:
        """Write down which source and which settings a build has."""
        if version in self.another:
            return
        if digest := archive.build(version).source_sha256:
            self._entry(version)["source"] = digest
        if debian.KIND not in self._entry(version)["settings"] and (text := archive.settings(version)) is not None:
            self._entry(version)["settings"] = {debian.KIND: debian.digest_of(text)}

    def _entry(self, version: str) -> dict[str, Any]:
        return self.table.setdefault(version, {"package": debian.PACKAGE, "version": version, "settings": {}, "shown": {}})

    def _digest(self, base: str, build: str) -> str | None:
        rests = [(self.table.get(v, {}).get("source"), self.table.get(v, {}).get("settings", {}).get(debian.KIND)) for v in (base, build)]
        return None if any(None in pair for pair in rests) else hashlib.sha256(json.dumps([base, build, *rests, self.by]).encode()).hexdigest()

    def show(self, base: str, build: str) -> None:
        if digest := self._digest(base, build):
            self._entry(build)["shown"][base] = digest

    def holds(self, base: str, build: str) -> bool:
        digest = self._digest(base, build)
        return digest is not None and self.table[build]["shown"].get(base) == digest

    def kept(self, line: dict[str, Any], carried: Iterable[str]) -> set[str]:
        """Those of some carried versions that still go back to one that somebody has read."""
        good = set(read_of(line))
        for version in sorted(set(carried) - good, key=debian.order):
            if any(debian.order(base) < debian.order(version) and self.holds(base, version) and not stopped(line, base, version) for base in good):
                good.add(version)
        return good - set(read_of(line))

    def drop(self, known: set[str]) -> None:
        """Forget the builds that no line names, and every sentence about them and about what does not hold."""
        for version in [v for v in self.table if v not in known]:
            del self.table[version]
        for entry in self.table.values():
            entry["shown"] = {base: digest for base, digest in entry["shown"].items() if base in known}
            if entry.get("rules_of") not in self.table:
                entry.pop("rules_of", None)


def take_over(lines: list[dict[str, Any]], before: list[dict[str, Any]] | None, chain: Chain) -> list[dict[str, Any]]:
    """What an earlier run has carried, for every flaw of which the same is said now, as far as it would be carried in the same way today."""
    then = flaws_of(before, debian.PACKAGE) if before else {}
    carried = {}
    for cve, line in flaws_of(lines, debian.PACKAGE).items():
        earlier = then[cve].get("carried", ()) if cve in then and says(then[cve]) == says(line) else ()
        carried[cve] = chain.kept(line, {*line.get("carried", ()), *earlier})
    return with_carried(lines, debian.PACKAGE, carried)


def without_asking(lines: list[dict[str, Any]], before: list[dict[str, Any]] | None, *, places: dict[str, same.Place], gates: dict[str, Any], rules: dict[str, Any]) -> list[dict[str, Any]]:
    """What an earlier run has carried, for a run that cannot ask Debian."""
    chain = Chain(lines, before, {}, by_of(lines, places, gates, rules))
    return with_builds(take_over(lines, before, chain), debian.PACKAGE, chain.table)


def equal(a: list[dict[str, Any]] | None, b: list[dict[str, Any]]) -> bool:
    """Whether two files say the same, apart from their times."""
    return a is not None and a[1:] == b[1:] and all(a[0].get(name) == b[0].get(name) for name in ("builds", "schema_version"))


def by_of(lines: list[dict[str, Any]], places: dict[str, same.Place], gates: dict[str, Any], rules: dict[str, Any]) -> str:
    """One digest over everything but the two builds that decides whether an answer about the kernel is carried."""
    digest = hashlib.sha256()
    for module in (ccode, debian, same):
        digest.update(hashlib.sha256(Path(module.__file__).read_bytes()).digest())
    flaws = flaws_of(lines, debian.PACKAGE)
    names = {name for line in flaws.values() for names in line["all"] for name in ([names] if isinstance(names, str) else names)}
    asks = {c["condition"]: [c["shape"], c.get("fact"), c.get("shut")] for c in lines[1 : 1 + lines[0]["conditions"]] if c["condition"] in names}
    what = [asks, {cve: [line["all"], dataclasses.astuple(places[cve]) if cve in places else None, rules.get(cve)] for cve, line in flaws.items()}, gates]
    digest.update(json.dumps(what, sort_keys=True).encode())
    return digest.hexdigest()


def is_open(statement: Statement | None, version: str) -> bool:
    """Whether the version data calls a build affected. A flaw that it does not know gets no finding."""
    if statement is None:
        return False
    status, fixed = statement
    return status in (UNFIXED, UNDETERMINED) or status == FIXED and debian.order(version) < debian.order(fixed)


@dataclass
class Result:
    """What came of carrying a file on."""

    lines: list[dict[str, Any]]
    carried: dict[str, int] = field(default_factory=dict)  # a build to the number of answers that were carried to it in this run
    code: dict[str, str] = field(default_factory=dict)  # a flaw to its code in the newest build, with what leads to it
    waiting: dict[str, list[str]] = field(default_factory=dict)  # a build to the flaws that were read for an earlier one, and are open in it
    why: dict[tuple[str, str], tuple[str, same.Shown]] = field(default_factory=dict)  # (build, flaw) to the build it was compared with, and what is in the way
    difference: dict[tuple[str, str, str], str] = field(default_factory=dict)  # (from, to, file) to the lines that differ
    failed: dict[str, str] = field(default_factory=dict)  # a build that could not be compared to the reason


class Archive:
    """The sources of some builds. A package stays on the disk only while it is needed."""

    def __init__(self, downloads: Downloads, builds: dict[str, debian.Build], *, folder: Path | None = None) -> None:
        self.downloads, self.builds, self.folder = downloads, builds, folder
        self.told: dict[str, str] = {}  # the digest of the source of a build that no list names any more, as it was when somebody read it
        self._digests: dict[str, debian.Source] = {}
        self._settings: dict[str, str | None] = {}
        self._stored: dict[str, Any] = {}

    def build(self, version: str) -> debian.Build:
        return self.builds.get(version) or debian.older(version, self.told.get(version))

    def _path(self, version: str) -> Path:
        build = self.build(version)
        if self.folder is not None and (path := self.folder / build.source.rpartition("/")[2]).is_file():
            found = _digest(path)
            if build.source_sha256 is None or found != build.source_sha256:
                raise FeedError(f"{path} has sha256 {found}, and " + (f"Debian's list says {build.source_sha256}" if build.source_sha256 else "nobody here knows which one is right"))
            return path
        stored = self._stored[version] = debian.fetch(self.downloads, build.source, build.source_sha256)
        return self.downloads.path(stored)

    def settings(self, version: str) -> str | None:
        if version not in self._settings:
            self._settings[version] = debian.settings(self.downloads, self.build(version))
        return self._settings[version]

    def both(self, old: str, new: str, need: set[str]) -> tuple[debian.Source, debian.Source]:
        """Two sources with the text of every file that differs and of those in need."""
        if old not in self._digests:
            self._digests[old] = debian.read(self._path(old), old, lambda *_: False)
        was = self._digests[old].digests
        after = debian.read(self._path(new), new, lambda name, digest, _: name in need or was.get(name) != digest and not name.startswith(debian.OUTSIDE))
        now = after.digests
        before = debian.read(self._path(old), old, lambda name, digest, _: name in need or now.get(name) != digest and not name.startswith(debian.OUTSIDE))
        for source in (before, after):
            text = self.settings(source.version)
            source.settings = None if text is None else debian.read_settings(text)
        self._digests[new] = debian.Source(new, now)
        return before, after

    def forget(self, version: str) -> None:
        self._digests.pop(version, None)
        if stored := self._stored.pop(version, None):
            self.downloads.forget(stored)


def follow(
    lines: list[dict[str, Any]], before: list[dict[str, Any]] | None, statements: dict[str, Statement], archive: Archive, *, places: dict[str, same.Place], gates: dict[str, Any],
    rules: dict[str, dict[str, list[dict[str, Any]]]], thorough: bool = False,
) -> Result:
    """Carry what was read about the kernel to every build that Debian has now.

    before are the lines in use. statements is what the version data says about each flaw. What an earlier run has looked
    at is not looked at again, so a run without a new build reads no source. thorough also compares the flaws that were
    left behind by an older build with that one, and keeps the lines that differ for the readers.

    A build that cannot be had holds up no other one, and what was shown before it stays.
    """
    package = debian.PACKAGE
    conditions = {c["condition"]: c for c in lines[1 : 1 + lines[0]["conditions"]]}
    chain = Chain(lines, before, archive.builds, by_of(lines, places, gates, rules))
    now = take_over(lines, before, chain)
    result = Result(now)
    if not flaws_of(lines, package):
        return result
    of_file, in_use = flaws_of(lines, package), flaws_of(before, package) if before else {}
    archive.told.update({version: entry["source"] for version, entry in chain.table.items() if entry.get("source")})
    read = known_of(now, package)
    builds = sorted({b for b in archive.builds if debian.order(b) > debian.order(min(read, key=debian.order))} | read, key=debian.order)
    for build in builds:
        chain.know(build, archive)

    told = [(there, builds_of(where, package)) for where, there in ((lines, of_file), (before, in_use))]

    def tried(cve: str, base: str, build: str) -> bool:
        """An earlier run has compared these two builds for this flaw, in the same way as today."""
        return chain.holds(base, build) and any(
            table.get(build, {}).get("shown", {}).get(base) == chain.table[build]["shown"][base] and cve in there and says(there[cve]) == says(of_file[cve]) and base in there[cve]["versions"] for there, table in told)

    last = builds[0]  # the newest build so far that could be had
    for number, build in enumerate(builds):
        if not number:
            continue
        jobs: dict[str, list[str]] = defaultdict(list)
        for cve, line in flaws_of(now, package).items():
            if build in line["versions"] or not is_open(statements.get(cve), build):
                continue
            earlier = [v for v in line["versions"] if debian.order(v) < debian.order(build)]
            base = max(earlier, key=debian.order, default=None)
            if base is not None and not {base, build} & chain.another and not stopped(line, base, build) and (thorough or base == last and not tried(cve, base, build)):
                jobs[base].append(cve)
        shown: dict[str, set[str]] = {}
        for base in sorted(jobs, key=debian.order, reverse=True):
            info(f"{package} {build}: comparing it with {base} for {len(jobs[base])} flaws")
            need = set().union(*(same.need(places.get(cve), gates) for cve in jobs[base]))
            try:
                both = same.Compared(*archive.both(base, build, need), gates=gates, rules=rules)
            except FeedError as exc:
                loud_warning(f"{package} {build}: nothing was carried to it from {base}: {exc}")
                result.failed[build] = str(exc)
                continue
            for cve in sorted(jobs[base], key=lambda c: sorted(places[c].files) if c in places else []):  # those of one file one after the other
                found = both.shows(cve, of_file[cve]["all"], conditions, places.get(cve))
                if found.why:
                    result.why[build, cve] = (base, found)
                    if thorough and build == builds[-1]:
                        result.code[cve] = code_around(both, places.get(cve))
                        for path in found.files:
                            result.difference.setdefault((base, build, path), both.difference(path))
                else:
                    shown[cve] = {build}
            chain.show(base, build)
            if not both.changed_rules():
                chain.table[build]["rules_of"] = base
            del both
            gc.collect()  # the pieces of two sources point at each other
        if shown:
            now = with_carried(now, package, {cve: {*line.get("carried", ()), *shown.get(cve, ())} for cve, line in flaws_of(now, package).items()})
            result.carried[build] = len(shown)
        if build not in result.failed:
            last = build
        for version in builds[:number] if not thorough else []:
            if version != last:
                archive.forget(version)
    for version in builds:
        archive.forget(version)
    known = known_of(now, package)
    chain.drop(known | {b for b in builds if b not in result.failed})
    result.lines = with_builds(now, package, chain.table)
    for build in builds[1:]:
        result.waiting[build] = waiting(now, statements, build)
    return result


def waiting(lines: list[dict[str, Any]], statements: dict[str, Statement], build: str) -> list[str]:
    """The flaws with an answer for an earlier build that are open in this one and have none for it."""
    return sorted(
        (cve for cve, line in answers_of(lines, debian.PACKAGE).items() if build not in line["versions"] and is_open(statements.get(cve), build) and any(debian.order(v) < debian.order(build) for v in line["versions"])),
        key=lambda cve: [int(n) for n in cve.split("-")],
    )


def sentence(build: str, carried: int, read: int, waits: int) -> str:
    """The one line about a build that a person reads: how many answers hold for it, and what each of them rests on."""
    what = ", ".join(text for number, text in ((carried, f"{carried:,} carried by code"), (read, f"{read:,} read for this build")) if number)
    return f"{build}: {'all ' if not waits else ''}{carried + read:,}{f' of {carried + read + waits:,}' if waits else ''} answers hold{f' ({what})' if what else ''}" + (f", {waits:,} {'waits' if waits == 1 else 'wait'} for a reader" if waits else "")


def line_of(build: str, lines: list[dict[str, Any]], statements: dict[str, Statement]) -> str:
    there = [line for line in _answers(lines, debian.PACKAGE) if build in line["versions"] for cve in line["ids"] if is_open(statements.get(cve), build)]
    carried = sum(build in line.get("carried", ()) for line in there)
    return sentence(build, carried, len(there) - carried, len(waiting(lines, statements, build)))


def load() -> dict[str, Any]:
    """What comes with the pipeline: places, gates and build rules."""
    return {"places": same.read_places(LINUX / "places.jsonl"), "gates": same.read_gates(LINUX / "gates.json"), "rules": same.read_rules()}
