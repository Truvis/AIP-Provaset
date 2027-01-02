"""A new build of a package: which flaws keep what was read about them.

What a flaw takes was read for the versions in its line. The next build can move code, change a default or add another
way in, so its flaws count as not read until somebody reads them again, or until code shows that nothing moved.

For the kernel of Debian this goes by itself (follow): the builds that Debian offers are found, their sources compared
around each flaw (same.py), and every answer that is shown to hold is carried. The others wait for a reader.

For another package: every file that the repair of the flaw changes is the same, byte for byte, in the sources of both
versions. Where nobody knows the files of a flaw, all files of the package have to be the same, but for the folder
debian/.
"""

from __future__ import annotations

import gc
import hashlib
import json
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..bundles.download import Downloads
from ..bundles.model import FIXED, UNDETERMINED, UNFIXED, Statement
from ..util import PipelineError, info
from . import debian, same

LINUX = same.DATA / "linux"


def _digest(path: Path) -> str | None:
    """None for a file that is not there. A link counts as what it says and is never followed."""
    if path.is_symlink():
        return "link " + str(path.readlink())
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def same_files(old: Path, new: Path, names: Iterable[str]) -> bool:
    """Every one of the files is in both sources and is the same. False without any name."""
    some = False
    for name in names:
        if name.startswith("/") or ".." in Path(name).parts:
            raise PipelineError(f"{name!r} is no file of a source")
        some = True
        digest = _digest(old / name)
        if digest is None or digest != _digest(new / name):
            return False
    return some


def same_trees(old: Path, new: Path) -> bool:
    """Both sources have the same files with the same bytes, but for debian/."""
    def files(top: Path) -> set[str]:
        return {str(p.relative_to(top)) for p in top.rglob("*") if (p.is_symlink() or p.is_file()) and p.relative_to(top).parts[0] != "debian"}

    here = files(old)
    return bool(here) and here == files(new) and same_files(old, new, here)


def carry(lines: list[dict[str, Any]], package: str, before: str, version: str, holds: Callable[[str], bool]) -> tuple[list[dict[str, Any]], list[str]]:
    """(the lines with the new version, the flaws that have to be read again). A flaw in both versions is left as it is."""
    n = lines[0]["conditions"]
    out, again = lines[: 1 + n], []
    for line in lines[1 + n :]:
        if line["package"] != package or before not in line["versions"] or version in line["versions"]:
            out.append(line)
            continue
        kept = [cve for cve in line["ids"] if holds("CVE-" + cve)]
        rest = [cve for cve in line["ids"] if cve not in set(kept)]
        again += ["CVE-" + cve for cve in rest]
        if kept:
            out.append({**line, "versions": [*line["versions"], version], "ids": kept})
        if rest:
            out.append({**line, "ids": rest})
    return out, again


# --- the kernel of Debian ------------------------------------------------------------------


def says(line: dict[str, Any]) -> str:
    """What a line says about its flaws, without the versions and the flaws."""
    return json.dumps({k: v for k, v in line.items() if k not in ("versions", "ids")}, sort_keys=True)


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


def with_versions(lines: list[dict[str, Any]], package: str, more: dict[str, set[str]]) -> list[dict[str, Any]]:
    """The lines with more versions for some flaws. Flaws of which the same is said for the same versions stand in one line.

    What is carried comes from the newest line of a flaw. An older one is about its own versions and stays as it is."""
    n = lines[0]["conditions"]
    newest = flaws_of(lines, package)
    out: list[dict[str, Any]] = lines[: 1 + n]
    place: dict[tuple[str, tuple[str, ...]], dict[str, Any]] = {}
    for line in lines[1 + n :]:
        if line["package"] != package:
            out.append(line)
            continue
        for cve in line["ids"]:
            versions = tuple(sorted({*line["versions"], *(more.get(cve, ()) if newest[cve] is line else ())}, key=debian.order))
            key = (says(line), versions)
            if key not in place:
                place[key] = {**line, "versions": list(versions), "ids": []}
                out.append(place[key])
            place[key]["ids"].append(cve)
    return out


def take_over(lines: list[dict[str, Any]], before: list[dict[str, Any]], package: str) -> list[dict[str, Any]]:
    """What an earlier run has carried, for every flaw of which the same is said now."""
    then = flaws_of(before, package)
    return with_versions(lines, package, {cve: set(then[cve]["versions"]) for cve, line in flaws_of(lines, package).items() if cve in then and says(then[cve]) == says(line)})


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
    waiting: dict[str, list[str]] = field(default_factory=dict)  # a build to the flaws that were read for an earlier one, and are open in it
    why: dict[tuple[str, str], tuple[str, same.Shown]] = field(default_factory=dict)  # (build, flaw) to the build it was compared with, and what is in the way
    difference: dict[tuple[str, str, str], str] = field(default_factory=dict)  # (from, to, file) to the lines that differ


class Archive:
    """The sources of some builds. A package stays on the disk only while it is needed."""

    def __init__(self, downloads: Downloads, builds: dict[str, debian.Build], *, folder: Path | None = None) -> None:
        self.downloads, self.builds, self.folder = downloads, builds, folder
        self._digests: dict[str, debian.Source] = {}
        self._settings: dict[str, dict[str, str] | None] = {}

    def _path(self, version: str) -> Path:
        build = self.builds.get(version) or debian.older(version)
        if self.folder is not None and (path := self.folder / build.source.rpartition("/")[2]).is_file():
            return path
        return self.downloads.path(self.downloads.get(build.source, debian.MAX_PACKAGE, sha256=build.source_sha256))

    def settings(self, version: str) -> dict[str, str] | None:
        if version not in self._settings:
            self._settings[version] = debian.settings(self.downloads, self.builds.get(version) or debian.older(version))
        return self._settings[version]

    def both(self, old: str, new: str, need: set[str]) -> tuple[debian.Source, debian.Source]:
        """Two sources with the text of every file that differs and of those in need."""
        if old not in self._digests:
            self._digests[old] = debian.read(self._path(old), old, lambda *_: False)
        was = self._digests[old].digests
        after = debian.read(self._path(new), new, lambda name, digest, _: name in need or was.get(name) != digest and not name.startswith(debian.OUTSIDE))
        now = after.digests
        before = debian.read(self._path(old), old, lambda name, digest, _: name in need or now.get(name) != digest and not name.startswith(debian.OUTSIDE))
        before.settings, after.settings = self.settings(old), self.settings(new)
        self._digests[new] = debian.Source(new, now)
        return before, after

    def forget(self, version: str) -> None:
        self._digests.pop(version, None)
        if self.folder is None:
            url = (self.builds.get(version) or debian.older(version)).source
            name = self.downloads.file_name(url)
            for path in (name, f"{name}.json"):
                (self.downloads.directory / path).unlink(missing_ok=True)


def follow(
    lines: list[dict[str, Any]], before: list[dict[str, Any]] | None, statements: dict[str, Statement], archive: Archive, *, places: dict[str, same.Place], gates: dict[str, Any],
    rules: dict[str, dict[str, list[dict[str, Any]]]], thorough: bool = False,
) -> Result:
    """Carry what was read about the kernel to every build that Debian has now.

    before are the lines in use. statements is what the version data says about each flaw. What an earlier run has looked
    at is not looked at again, so a run without a new build reads no source. thorough also compares the flaws that were
    left behind by an older build with that one, and keeps the lines that differ for the readers.
    """
    package = debian.PACKAGE
    of_file, in_use = flaws_of(lines, package), flaws_of(before, package) if before else {}
    known = {id(lines): known_of(lines, package), id(before): known_of(before, package) if before else set()}
    now = take_over(lines, before, package) if before else lines
    result = Result(now)
    if not of_file:
        return result
    conditions = {c["condition"]: c for c in lines[1 : 1 + lines[0]["conditions"]]}
    read = set().union(*known.values())
    builds = sorted({b for b in archive.builds if debian.order(b) > debian.order(min(read, key=debian.order))} | read, key=debian.order)

    def tried(cve: str, base: str, build: str) -> bool:
        return any(build in known[id(where)] and cve in there and says(there[cve]) == says(of_file[cve]) and base in there[cve]["versions"] for where, there in ((lines, of_file), (before, in_use)))

    for number, build in enumerate(builds):
        if not number:
            continue
        jobs: dict[str, list[str]] = defaultdict(list)
        for cve, line in flaws_of(now, package).items():
            if build in line["versions"] or not is_open(statements.get(cve), build):
                continue
            earlier = [v for v in line["versions"] if debian.order(v) < debian.order(build)]
            base = max(earlier, key=debian.order, default=None)
            if base is not None and (thorough or base == builds[number - 1] and not tried(cve, base, build)):
                jobs[base].append(cve)
        shown: dict[str, set[str]] = {}
        for base in sorted(jobs, key=debian.order, reverse=True):
            info(f"{package} {build}: comparing it with {base} for {len(jobs[base])} flaws")
            need = set().union(*(same.need(places.get(cve), gates) for cve in jobs[base]))
            both = same.Compared(*archive.both(base, build, need), gates=gates, rules=rules)
            for cve in sorted(jobs[base], key=lambda c: sorted(places[c].files) if c in places else []):  # those of one file one after the other
                found = both.shows(cve, of_file[cve]["all"], conditions, places.get(cve))
                if found.why:
                    result.why[build, cve] = (base, found)
                    if thorough and build == builds[-1]:
                        for path in found.files:
                            result.difference.setdefault((base, build, path), both.difference(path))
                else:
                    shown[cve] = {build}
            del both
            gc.collect()  # the pieces of two sources point at each other
        if shown:
            now = with_versions(now, package, shown)
            result.carried[build] = len(shown)
        for version in builds[: number - 1] if not thorough else []:
            archive.forget(version)
    for version in builds:
        archive.forget(version)
    result.lines = now
    for build in builds[1:]:
        result.waiting[build] = waiting(now, statements, build)
    return result


def waiting(lines: list[dict[str, Any]], statements: dict[str, Statement], build: str) -> list[str]:
    """The flaws with an answer for an earlier build that are open in this one and have none for it."""
    return sorted(
        (cve for cve, line in answers_of(lines, debian.PACKAGE).items() if build not in line["versions"] and is_open(statements.get(cve), build) and any(debian.order(v) < debian.order(build) for v in line["versions"])),
        key=lambda cve: [int(n) for n in cve.split("-")],
    )


def sentence(build: str, carried: int, waits: int) -> str:
    """The one line about a build that a person reads."""
    if not waits:
        return f"{build}: all {carried:,} answers carried"
    return f"{build}: {carried:,} of {carried + waits:,} answers carried, {waits:,} {'waits' if waits == 1 else 'wait'} for a reader"


def line_of(build: str, lines: list[dict[str, Any]], statements: dict[str, Statement]) -> str:
    there = len({cve for line in _answers(lines, debian.PACKAGE) if build in line["versions"] for cve in line["ids"] if is_open(statements.get(cve), build)})
    return sentence(build, there, len(waiting(lines, statements, build)))


def load() -> dict[str, Any]:
    """What comes with the pipeline: places, gates and build rules."""
    return {"places": same.read_places(LINUX / "places.jsonl"), "gates": same.read_gates(LINUX / "gates.json"), "rules": same.read_rules()}
