"""What is left for readers when Debian or Ubuntu has a new build of the kernel: one job for a build, and not one for each flaw.

    python -m provaforge.applies job FILE      which build waits, and how many flaws. Asks for small lists, and for the version data
    python -m provaforge.applies follow FILE --left LEFT.jsonl
                                               carries what code can show, and writes one line for each flaw that is left
    python -m provaforge.applies back FILE --since VERSION
                                               carries what was read to the builds before it, for a machine that is behind
"""

from __future__ import annotations

import gzip
from datetime import datetime
from pathlib import Path
from typing import Any

from .. import config
from ..bundles import files, readers
from ..bundles.download import Downloads
from ..bundles.model import FIXED, SUBSCRIPTION, UNDETERMINED, UNFIXED, Statement
from ..feeds import debian as tracker
from ..util import PipelineError, parse_json, rfc3339
from . import carry, debian, places, ubuntu

MAX_TRACKER = 512 * 1024 * 1024
MOST_DIFFERENCE = 200_000  # characters of one file. The rest stands in the two sources
CUT = "[cut off]"
MOST_ONCE = 12  # lines about what stands in the way of many flaws


def statements(downloads: Downloads, release: str) -> dict[str, Statement]:
    """What Debian says about every flaw of its kernel, from its one large file. In a bundle the rows say the same."""
    suite = next(name for name, number in tracker.CODENAMES.items() if number == release)
    flaws = parse_json(downloads.path(downloads.get(config.DEBIAN_TRACKER_DATA_URL, MAX_TRACKER)).read_bytes())[debian.PACKAGE]
    out: dict[str, Statement] = {}
    for cve, entry in flaws.items():
        mine = (entry.get("releases") or {}).get(suite)
        said = tracker.decide(mine) if cve.startswith("CVE-") else ""
        if isinstance(said, tuple):
            out[cve[4:]] = (said[0], said[1] or "")
        elif isinstance(mine, dict) and mine.get("status") == "undetermined":
            out[cve[4:]] = (UNDETERMINED, "")
    return out


def said_by(lines: list[dict[str, Any]], downloads: Downloads, rows: Path | None = None) -> dict[str, Statement]:
    """What the version data says about every flaw of the kernel: from a file rows/<distro>-<release>.jsonl.gz when somebody has one, and else
    from the list of the distribution. The one of Ubuntu is an archive of 76 MB, and it takes a minute to read."""
    head = lines[0]
    if rows is not None:
        with gzip.open(rows) as handle:
            first = parse_json(handle.readline())
            if (first.get("distro"), first.get("release"), first.get("package_kind")) != (head["distro"], head["release"], "source"):
                raise PipelineError(f"{rows} is no version data of {head['distro']} {head['release']}")
            line = next((one for one in map(parse_json, handle) if one["package"] == debian.PACKAGE and "module" not in one and "package_kind" not in one), None)
        if line is None:
            raise PipelineError(f"{rows} says nothing about the kernel")
        out: dict[str, Statement] = {cve: (status, "") for status in (UNFIXED, UNDETERMINED) for cve in line.get(status, ())}
        return out | {cve: (status, version) for status in (FIXED, SUBSCRIPTION) for version, cves in line.get(status, {}).items() for cve in cves}
    if carry.maker_of(lines) is ubuntu:
        stored = downloads.get(config.UBUNTU_OSV_ARCHIVE_URL, config.MAX_UBUNTU_ARCHIVE_BYTES)
        return readers.read_ubuntu(downloads.path(stored), (head["release"],)).rows[0].packages.get((debian.PACKAGE, ""), {})
    return statements(downloads, head["release"])


def newest(lines: list[dict[str, Any]], builds: dict[str, debian.Build]) -> str:
    return max({*carry.known_of(lines, debian.PACKAGE), *builds}, key=debian.order)


def _read(file: Path) -> tuple[list[dict[str, Any]], str, str]:
    lines = [parse_json(line) for line in file.read_bytes().splitlines()]
    known = carry.known_of(lines, debian.PACKAGE)
    if not known:
        raise PipelineError(f"{file} says nothing about the kernel")
    return lines, lines[0]["release"], debian.series(max(known, key=debian.order))


def look(file: Path, work: Path, rows: Path | None = None) -> tuple[list[dict[str, Any]], str, str, dict[str, Statement]]:
    """(the file, its release, the newest build, what the version data says about each flaw). Asks for small lists, and reads no source."""
    lines, release, _ = _read(file)
    downloads = Downloads(work / "feeds", pause_seconds=1)
    try:
        builds = carry.offered(lines, downloads)
        said = said_by(lines, downloads, rows)
    finally:
        downloads.close()
    return lines, release, newest(lines, builds), said


def what_waits(build: str, lines: list[dict[str, Any]], said: dict[str, Statement]) -> str:
    return carry.line_of(build, lines, said) if build in carry.known_of(lines, debian.PACKAGE) else f"{build} is new, and no answer was carried to it yet"


def job(file: Path, work: Path, rows: Path | None = None) -> dict[str, Any] | None:
    """The one job for the newest build, null when no flaw waits."""
    lines, release, build, said = look(file, work, rows)
    if not (waits := carry.waiting(lines, said, build)):
        return None
    return {
        "package": debian.PACKAGE, "distro": lines[0]["distro"], "release": release, "build": build, "carried": build in carry.known_of(lines, debian.PACKAGE), "flaws": ["CVE-" + cve for cve in waits],
        "what": what_waits(build, lines, said),
        "first": f"python -m provaforge.applies follow {file} --left LEFT.jsonl",
    }


def follow(file: Path, work: Path, now: datetime, *, left: Path | None = None, folder: Path | None = None, keep: bool = False, build: str | None = None, rows: Path | None = None) -> list[str]:
    """Carry a file on and write it. Returns what to say: one line for each build. With a build it goes as far as this one, and ends with an
    error when its source cannot be had."""
    lines, _, kernel = _read(file)
    downloads = Downloads(work / "feeds", pause_seconds=1)
    try:
        builds = carry.offered(lines, downloads)
        if build is not None:
            builds = {version: one for version, one in builds.items() if debian.order(version) <= debian.order(build)}
            if newest(lines, builds) != build:
                raise PipelineError(f"{lines[0]['distro'].title()} does not offer the kernel {build} any more, or somebody has read a newer one")
        said = said_by(lines, downloads, rows)
        result = carry.follow(lines, None, said, carry.archive_of(lines, downloads, builds, folder=folder), thorough=left is not None, **carry.load_of(lines[0]))
    finally:
        downloads.close()
    if build in result.failed:
        raise PipelineError(f"{build} could not be compared: {result.failed[build]}")
    out = [carry.line_of(version, result.lines, said) for version in result.waiting]
    out += [f"{version} could not be compared: {why}" for version, why in result.failed.items()]
    if not keep:
        _write(file, lines, result.lines, now)
    if result.why and (newest_ := max((v for v, _ in result.why), key=debian.order)):
        out += [f"  look once at {thing}: {some} flaws of {newest_} wait for it, {alone} of them for nothing else" for thing, alone, some in carry.once(result, newest_)[:MOST_ONCE]]
    if left is not None:
        text = [files.dump(one) + b"\n" for one in waits_for_reader(result, newest(result.lines, builds), work, kernel)]
        left.write_bytes(b"".join(text))
        out.append(f"{left}: {len(text)} flaws")
    return out


def _write(file: Path, was: list[dict[str, Any]], lines: list[dict[str, Any]], now: datetime) -> None:
    if carry.equal(was, lines):
        return
    if lines[1:] != was[1:]:
        lines = [{**lines[0], "feed_time": rfc3339(now)}, *lines[1:]]
    file.write_bytes(b"".join(files.dump(line) + b"\n" for line in lines))


def back(file: Path, work: Path, now: datetime, since: str, *, folder: Path | None = None, keep: bool = False, rows: Path | None = None) -> list[str]:
    """Carry a file to the builds before the one that was read and write it after each of them. Returns what to say: one line for each build."""
    lines, _, _ = _read(file)
    downloads = Downloads(work / "feeds", pause_seconds=1)
    try:
        said = said_by(lines, downloads, rows)
        builds = carry.earlier(lines, downloads, since)
        done = None if keep else lambda result: _write(file, lines, result.lines, now)
        result = carry.back(lines, said, carry.archive_of(lines, downloads, builds, folder=folder), done=done, **carry.load_of(lines[0]))
    finally:
        downloads.close()
    if not keep:
        _write(file, lines, result.lines, now)
    return [f"{version}: {len(result.waiting[version])} answers do not hold any more, {result.carried.get(version, 0)} were carried to it" for version in result.waiting] + [
        f"{version} could not be compared: {why}" for version, why in result.failed.items()]


def waits_for_reader(result: carry.Result, build: str, work: Path, kernel: str) -> list[dict[str, Any]]:
    """One entry for each flaw that is left: what was read, its repair, and the difference between the two builds where it matters."""
    told = places.records(work, ("CVE-" + cve for cve in result.waiting[build]), kernel)
    where = carry.load_of(result.lines[0])["places"]
    conditions = {c["condition"]: c for c in result.lines[1 : 1 + result.lines[0]["conditions"]]}
    lines = carry.flaws_of(result.lines, debian.PACKAGE)
    out = []
    for cve in result.waiting[build]:
        line, record, place = lines[cve], told.get("CVE-" + cve), where.get(cve)
        base, shown = result.why.get((build, cve), ("", None))
        names = dict.fromkeys(n for one in line["all"] for n in ([one] if isinstance(one, str) else one))
        code = result.code.get(cve, "")
        difference = {}
        for path in sorted(shown.files) if shown else ():
            if text := result.difference.get((base, build, path), ""):
                difference[path] = text if len(text) <= MOST_DIFFERENCE else f"{text[:MOST_DIFFERENCE]}\n{CUT}\n"
        out.append({
            "cve": "CVE-" + cve, "package": debian.PACKAGE, "read_for": base or line["versions"][-1], "build": build,
            "title": record.title if record else "", "text": record.text if record else "",
            "repair": {"commit": record.repair, "address": places.PAGE.format(commit=record.repair)} if record else None,
            "files": {**{path: names_ for path, names_ in place.files.items()}, **dict.fromkeys(place.missing)} if place else {},
            "old": {**{k: line[k] for k in ("all", "needs", "note", "read_by", "checked_by") if k in line}, "conditions": {name: {k: v for k, v in conditions[name].items() if k not in ("condition", "approved_by")} for name in names}},
            "why": shown.why if shown else ["nobody has compared it"],
            "difference": difference,
            "code": code if len(code) <= MOST_DIFFERENCE else f"{code[:MOST_DIFFERENCE]}\n{CUT}\n",
        })
    return out
