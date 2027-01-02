"""data/applies/linux/places.jsonl: which pieces of the source the repair of each flaw touches, in the build that was read.

The kernel developers say for each of their CVE records which commit repairs it. Its diff names the functions. They are
looked up in the source of the build that somebody has read, and where a file has another name there, in the file that
has these functions. So the next build can be compared without asking anybody again (same.py).

    python -m provaforge.applies places pipeline/provaforge/data/applies/debian-13.jsonl --read 6.12.122-1 --work DIR

Needs git. The records are 90 MB, and each diff is asked for once, with a pause.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import subprocess
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..util import PipelineError, info, parse_json
from . import debian, repair
from .ccode import Code, Unreadable
from .debian import OUTSIDE, Source

RECORDS = "https://git.kernel.org/pub/scm/linux/security/vulns.git"
# git.kernel.org sends readers of single pages to this mirror.
DIFF = "https://kernel.googlesource.com/pub/scm/linux/kernel/git/stable/linux/+/{commit}%5E%21/?format=TEXT"
PAGE = "https://git.kernel.org/stable/c/{commit}"
MAX_DIFF = 4 * 1024 * 1024
_COMMIT = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class Record:
    """What the kernel developers say about a flaw."""

    title: str
    text: str
    repair: str  # the commit for the series of the kernel that was read when there is one, and else the one for the newest kernel
    files: tuple[str, ...]


def records(work: Path, cves: Iterable[str], kernel: str, *, offline: bool = False) -> dict[str, Record]:
    """The records of some flaws, out of the repository of the kernel developers."""
    place = work / "vulns.git"
    if not offline:
        if place.is_dir():
            _git(place, "fetch", "-q", "--depth", "1", RECORDS, "+HEAD:refs/heads/now")
        else:
            work.mkdir(parents=True, exist_ok=True)
            _git(None, "clone", "-q", "--bare", "--depth", "1", RECORDS, str(place))
    top = "refs/heads/now" if (place / "refs" / "heads" / "now").is_file() else "HEAD"
    names: dict[tuple[str, str], str] = {}
    for name in _git(place, "ls-tree", "-r", "--name-only", top).decode().splitlines():
        if found := re.search(r"cve/published/[0-9]{4}/(CVE-[0-9]{4}-[0-9]+)\.(json|sha1|dyad)$", name):
            names[found[1], found[2]] = name
    wanted = [(cve, kind) for cve in sorted(set(cves)) for kind in ("json", "sha1", "dyad") if (cve, kind) in names]
    raw = _git(place, "cat-file", "--batch", give="".join(f"{top}:{names[one]}\n" for one in wanted).encode())
    texts: dict[str, dict[str, str]] = defaultdict(dict)
    at = 0
    for cve, kind in wanted:
        end = raw.index(b"\n", at)
        size = int(raw[at:end].split()[2])
        texts[cve][kind] = raw[end + 1 : end + 1 + size].decode("utf-8", "replace")
        at = end + 2 + size
    out = {}
    for cve, parts in texts.items():
        cna = parse_json(parts["json"])["containers"]["cna"] if "json" in parts else {}
        commits = [line.split(":") for line in parts.get("dyad", "").splitlines() if not line.startswith("#")]
        of_series = [c[3] for c in commits if len(c) == 4 and c[2].startswith(kernel + ".")]
        commit = (of_series or parts.get("sha1", "").split() or [""])[0]
        if not _COMMIT.fullmatch(commit):
            continue
        files = sorted({f for a in cna.get("affected", []) for f in a.get("programFiles") or []})
        out[cve] = Record(cna.get("title", ""), (cna.get("descriptions") or [{"value": ""}])[0]["value"], commit, tuple(files))
    return out


def _git(place: Path | None, *args: str, give: bytes | None = None) -> bytes:
    done = subprocess.run(["git", *(["-C", str(place)] if place else []), *args], input=give, capture_output=True, check=False)
    if done.returncode:
        raise PipelineError(f"git {args[0]}: {done.stderr.decode('utf-8', 'replace').strip()[-300:]}")
    return done.stdout


def diff(work: Path, downloads: Downloads, commit: str) -> str:
    """The diff of a commit. One that was fetched stays in the work directory, because it never changes."""
    path = work / "diffs" / f"{commit}.diff"
    if not path.is_file():
        stored = downloads.get(DIFF.format(commit=commit), MAX_DIFF * 2)
        try:
            raw = base64.b64decode(downloads.path(stored).read_bytes(), validate=True)
        except (binascii.Error, ValueError):
            raise FeedError(f"{stored.url} is no diff") from None
        finally:
            downloads.forget(stored)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    return path.read_bytes().decode("utf-8", "replace")


def make(found: dict[str, repair.Touched], code: Callable[[str], Code | None], has: Callable[[str], bool], defines: dict[str, set[str]]) -> tuple[dict[str, list[str] | None], list[str]]:
    """(file to the pieces that the repair touches, files that are not there). defines: a name to the files of the source that make it."""
    files: dict[str, list[str] | None] = {}
    missing = []
    for path, touched in sorted(found.items()):
        if touched.is_new or debian.outside(path):
            continue
        names = sorted(touched.names)
        if has(path):
            files[path] = None if touched.unsure else names
            continue
        # The same code in a file with another name: every piece that the source has is in this one file.
        places: dict[str, set[str]] = defaultdict(set)
        for name in names:
            for where in defines.get(name, ()):
                if (read := code(where)) is not None and any(read.pieces[i].kind in ("function", "type", "data") for i in read.named([name])):
                    places[where].add(name)
        there = set().union(*places.values()) if places else set()
        where = [p for p, n in places.items() if n == there]
        if len(where) == 1 and there:
            files[where[0]] = sorted(set(files.get(where[0]) or ()) | set(names)) if not touched.unsure and files.get(where[0], []) is not None else None
        elif path.endswith((".c", ".h")):
            missing.append(path)
    if not any(files.values()):  # it adds something and changes nothing that is there, so nobody knows where the flaw is
        files = {path: None if path.endswith((".c", ".h")) else names for path, names in files.items()}
    return files, missing


def wanted_names(found: Iterable[dict[str, repair.Touched]], has: Callable[[str], bool]) -> set[str]:
    return {name for one in found for path, t in one.items() if not has(path) and not t.is_new and not debian.outside(path) for name in t.names}


def update(file: Path, kept: Path, version: str, work: Path, *, only: set[str] | None = None, offline: bool = False, source: Path | None = None) -> dict[str, Any]:
    """Write the places of the flaws that were read for a version and have none yet."""
    lines = [parse_json(line) for line in file.read_bytes().splitlines()]
    conditions = lines[0]["conditions"]
    there = {line["id"]: line for line in map(parse_json, kept.read_bytes().splitlines())} if kept.is_file() else {}
    flaws = {"CVE-" + cve for line in lines[1 + conditions :] if line["package"] == debian.PACKAGE and version in line["versions"] for cve in line["ids"]} - {"CVE-" + cve for cve in there}
    if only is not None:
        flaws &= only
    told = records(work, flaws, debian.series(version), offline=offline)
    downloads = Downloads(work / "feeds", offline=offline, pause_seconds=1)
    try:
        touched = {}
        for cve, record in sorted(told.items()):
            try:
                touched[cve] = repair.touched(diff(work, downloads, record.repair))
            except FeedError as exc:
                info(f"{cve}: {exc}")
        path = source or downloads.path(downloads.get(debian.older(version).source, debian.MAX_PACKAGE))
    finally:
        downloads.close()
    paths = {p for one in touched.values() for p in one}
    whole = debian.read(path, version, lambda name, *_: name in paths)
    names = wanted_names(touched.values(), whole.digests.__contains__)
    defines = _defines(path, version, names, whole) if names else {}
    codes: dict[str, Code | None] = {}

    def code(where: str) -> Code | None:
        if where not in codes:
            try:
                codes[where] = Code(whole.text(where) or "")
            except Unreadable:
                codes[where] = None
        return codes[where]

    for cve, one in touched.items():
        files, missing = make(one, code, whole.digests.__contains__, defines)
        there[cve[4:]] = {"id": cve[4:], "repair": told[cve].repair, "files": files, **({"missing": missing} if missing else {})}
    kept.parent.mkdir(parents=True, exist_ok=True)
    kept.write_text("".join(json.dumps(there[cve], separators=(",", ":"), sort_keys=True) + "\n" for cve in sorted(there, key=lambda c: [int(n) for n in c.split("-")])), encoding="utf-8")
    return {"flaws": len(flaws), "with_a_record": len(told), "places": len(touched), "without": sorted(flaws - touched.keys())}


def _defines(path: Path, version: str, names: set[str], into: Source) -> dict[str, set[str]]:
    """A name to the files that have it. Their texts are kept in into."""
    wanted = {name.encode() for name in names}
    out: dict[str, set[str]] = defaultdict(set)

    def look(name: str, _: str, body: bytes) -> bool:
        if name.endswith((".c", ".h")) and not name.startswith(OUTSIDE) and (found := wanted.intersection(re.findall(rb"[A-Za-z_]\w*", body))):
            into.raw.setdefault(name, body)
            for one in found:
                out[one.decode()].add(name)
        return False

    debian.read(path, version, look)
    return out
