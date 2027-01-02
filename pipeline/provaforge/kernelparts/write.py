"""kernel.jsonl.gz: the bundle file with the parts, and reading it back."""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .. import schemas
from ..bundles import files
from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..util import info, parse_json, pretty_json, write_bytes_atomic
from . import builds, records
from .kbuild import UNSURE, Rule
from .parts import nearest, place
from .tree import Tree

PATH = "kernel.jsonl.gz"
FORMAT = "1.0"
FEED = "kernel-cna"
URL = "https://www.cve.org/CVERecord?id={id}"
LICENCE = "CVE Terms of Use"
_PART = re.compile(r"[A-Za-z0-9_.+@,-]{1,100}")  # as in schema/bundle.schema.json


def _rule(rule: Rule) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if rule.module:
        if not _PART.fullmatch(rule.module):
            raise FeedError(f"the build rules have a part with the name {rule.module[:80]!r}")
        out["part"] = rule.module
    needs, piece = sorted(rule.needs - {UNSURE}), sorted(rule.piece - {UNSURE})
    if needs:
        out["needs"] = needs
    if piece:
        out["piece"] = piece
    if UNSURE in rule.needs | rule.piece:
        out["unsure"] = True
    return out


def raw(found: dict[str, list[str]], trees: list[Tree], versions: dict[str, str], checks: list[builds.Check], time: str) -> tuple[bytes, int, dict[str, Any]]:
    """(text of the file, number of its lines after the first one, its header).

    One line is one way to be in the kernels: for each tree the rules of the files, and
    the CVEs for which that holds. Most flaws are in one file, and most files are in the
    same part in every tree, so a few thousand lines hold all of them.
    """
    order = {t.name: i for i, t in enumerate(trees)}
    others = {t.name: nearest(t.name, trees) for t in trees}
    by_files: dict[tuple[str, ...], list[str]] = {}
    for cve, names in found.items():
        by_files.setdefault(tuple(names), []).append(cve)
    lines: dict[tuple[Any, ...], list[str]] = {}
    numbers: dict[str, int] = {}  # the text of a rule to its number
    for names, cves in by_files.items():
        here: dict[tuple[int, ...], list[int]] = {}
        for tree in trees:
            rules = []
            for rule in place(names, tree, others[tree.name]):
                rules.append(numbers.setdefault(json.dumps(_rule(rule), sort_keys=True), len(numbers)))
            here.setdefault(tuple(sorted(rules)), []).append(order[tree.name])
        lines.setdefault(tuple(sorted((tuple(t), r) for r, t in here.items())), []).extend(cves)
    # The rules get their final numbers by their text, so that the same data gives the same file.
    texts = sorted(numbers)
    final = {numbers[text]: i for i, text in enumerate(texts)}
    header = {
        "kind": "kernel", "schema_version": FORMAT, "feed": FEED, "feed_time": time, "url": URL, "licence": LICENCE,
        "trees": [
            {"name": t.name, "version": versions[t.name],
             "checked": [{k: v for k, v in asdict(c).items() if k not in ("tree", "settings")} for c in checks if c.tree == t.name and c.passed]}
            for t in trees
        ],
        "rules": len(texts),
    }
    out = [files.dump(header)]
    out += [files.dump(json.loads(text)) for text in texts]
    body = []
    for where, cves in lines.items():
        ways = [[list(t), sorted(final[r] for r in rules)] for t, rules in where]
        usual = max(ways, key=lambda w: (len(w[0]), -w[0][0]))
        line: dict[str, Any] = {"ids": sorted(cves), "rules": usual[1]}
        rest = [{"trees": t, "rules": r} for t, r in ways if t != usual[0]]
        if rest:
            line["else"] = rest
        body.append(files.dump(line))
    out += sorted(body)
    return b"\n".join(out) + b"\n", len(out) - 1, header


@dataclass(frozen=True)
class Contents:
    """The file, read back."""

    header: dict[str, Any]
    places: dict[str, str]  # CVE to the text of its place, the same for two files that say the same

    def __len__(self) -> int:
        return len(self.places)


def read(raw_text: bytes, origin: str = PATH) -> Contents:
    """The file with the checks that the scanner makes too: every number leads to a rule or a tree, and no flaw stands twice."""
    try:
        lines = [parse_json(line) for line in raw_text.removesuffix(b"\n").split(b"\n")]
        header = lines[0]
        errors = schemas.schema_errors(schemas.BUNDLE_REF + "#/$defs/kernel_header", header)
        if errors:
            raise ValueError(f"the header: {errors[0]}")
        rules, body = lines[1 : 1 + header["rules"]], lines[1 + header["rules"] :]
        if len(rules) != header["rules"] or not body or not raw_text.endswith(b"\n"):
            raise ValueError("it is cut off")
        texts = []
        for rule in rules:
            if not set(rule) <= {"part", "needs", "piece", "unsure"} or not _PART.fullmatch(rule.get("part", "x")):
                raise ValueError(f"a rule that is none: {str(rule)[:200]}")
            texts.append(json.dumps(rule, sort_keys=True))
        names = [t["name"] for t in header["trees"]]
        places: dict[str, str] = {}
        for line in body:
            ways = {name: line["rules"] for name in names}
            for other in line.get("else", ()):
                ways.update({names[t]: other["rules"] for t in other["trees"]})
            text = json.dumps({name: sorted(texts[n] for n in ways[name]) for name in names})
            for cve in line["ids"]:
                if cve in places or min((n for r in ways.values() for n in r), default=0) < 0:
                    raise ValueError(f"{cve} stands twice, or a rule has a number below 0")
                places[cve] = text
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        raise FeedError(f"{origin} is not the file about the parts of the kernel: {type(exc).__name__}: {exc}") from None
    return Contents(header, places)


def build(work: Path, out: Path, *, offline: bool = False, only: list[str] | None = None) -> dict[str, Any]:
    """Fetch what is new, write the file with its index entry, and return the summary."""
    kept = work / "extracts"
    kept.mkdir(parents=True, exist_ok=True)
    downloads = Downloads(work / "feeds", offline=offline, pause_seconds=1)
    try:
        flaws = records.fetch(downloads, kept / "records.json.gz")
        trees: list[Tree] = []
        versions: dict[str, str] = {}
        for series in only or builds.TREES:
            if series in builds.REDHAT:
                continue
            tree, version = builds.source_tree(downloads, kept, series)
            if tree.name not in versions:
                trees.append(tree)
                versions[tree.name] = version
        trees.sort(key=lambda t: [int(n) for n in t.name.split(".")])
        by_name = {t.name: t for t in trees}
        checks, missing = _checks(downloads, kept, by_name)
        for name in builds.REDHAT if not only else [n for n in only if n in builds.REDHAT]:
            tree, result, version = builds.redhat_tree(downloads, kept, name, by_name)
            trees.append(tree)
            versions[name] = version
            checks.append(result)
    finally:
        downloads.close()
    for c in checks:
        info("kernel parts: " + c.line())
    text, count, header = raw(flaws["files"], trees, versions, checks, flaws["time"])
    entry = files.write(out, PATH, text, count, header)
    (out / "kernel.entry.json").write_bytes(pretty_json(entry))
    return {
        "path": str(out / PATH), "size": entry["size"], "raw_size": entry["raw_size"], "sha256": entry["sha256"], "cves": len(flaws["files"]), "rules": header["rules"],
        "lines": count - header["rules"], "trees": versions, "checked": [asdict(c) for c in checks], "not_checked": missing, "commit": flaws["commit"],
    }


def check_again(path: Path, work: Path, only: list[str], *, offline: bool = False) -> dict[str, Any]:
    """Compares the trees of a file that is there with the builds of BUILDS that it was not compared with, and writes what came of it into its first line.

    A new release of a distribution needs this alone: the flaws and the rules stay as they are, and two source trees are fetched in place of twenty. A tree
    has to have the version that the file names, or its rules are not the ones that the file has."""
    kept = work / "extracts"
    kept.mkdir(parents=True, exist_ok=True)
    first, rest = gzip.decompress(path.read_bytes()).split(b"\n", 1)
    header = parse_json(first)
    trees = {t["name"]: t for t in header["trees"]}
    downloads = Downloads(work / "feeds", offline=offline, pause_seconds=1)
    done: list[builds.Check] = []
    try:
        for name, distro, release, suite in builds.BUILDS:
            if name not in only or any((c["distro"], c["release"]) == (distro, release) for c in trees[name]["checked"]):
                continue
            tree, version = builds.source_tree(downloads, kept, name)
            if version != trees[name]["version"]:
                raise FeedError(f"{path} has the rules of {trees[name]['version']}, and the kernel developers offer {version}. Make the whole file again")
            done.append((builds.debian_build if distro == "debian" else builds.ubuntu_build)(downloads, tree, release, suite))
    finally:
        downloads.close()
    for c in done:
        info("kernel parts: " + c.line())
        if c.passed:
            trees[c.tree]["checked"] = sorted([*trees[c.tree]["checked"], {k: v for k, v in asdict(c).items() if k not in ("tree", "settings")}], key=lambda one: (one["distro"], [int(n) for n in one["release"].split(".")]))
    text = files.dump(header) + b"\n" + rest
    read(text, str(path))
    write_bytes_atomic(path, files.pack(text))
    return {"path": str(path), "checked": [asdict(c) for c in done]}


def _checks(downloads: Downloads, kept: Path, trees: dict[str, Tree]) -> tuple[list[builds.Check], list[str]]:
    """The checks against builds. A build that cannot be had leaves its tree without the right to say "not in this kernel"."""
    path = kept / "checks.json"
    try:
        old = {(c["tree"], c["distro"], c["release"]): builds.Check(**c) for c in json.loads(path.read_text(encoding="utf-8"))}
    except (OSError, ValueError, TypeError):
        old = {}
    done, missing = [], []
    for name, distro, release, suite in builds.BUILDS:
        if name not in trees:
            continue
        known = old.get((name, distro, release))
        if known is None and not downloads.offline:
            try:
                known = (builds.debian_build if distro == "debian" else builds.ubuntu_build)(downloads, trees[name], release, suite)
            except FeedError as exc:
                missing.append(f"{distro} {release}, kernel {name}: {exc}")
        if known is not None:
            done.append(known)
    path.write_bytes(pretty_json([asdict(c) for c in done]))
    return done, missing
