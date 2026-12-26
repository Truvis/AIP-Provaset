"""Questions about rows files with the answers of the reference, for the engine in Go.

    python -m provaforge.cvelist vectors DIRECTORY... --out FILE [--flaws N]

For each file and each version that it names there are questions about that version, the
one below it and the one above it. Beside them stand versions of a branch from before
the first one and from behind the last one, and texts that are no version. The
answers are those of judge(), one letter for each flaw in the order of the ids:
A affected, U unknown, G not affected. "-" says that the version belongs to no branch.

internal/makers/testdata/judge.json holds a part of the real files, internal/makers has
the test, and PROVASET_JUDGE_VECTORS names a file with all of them.
"""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..microsoft import products
from . import devices

LETTER = {devices.AFFECTED: "A", devices.UNKNOWN: "U", devices.GOOD: "G"}
NO_VERSION = ("", "x", "not a version", "0", "7.4.", "-7.4.1", "7.4.1\u200b", "9" * 70)
MOST = 150  # questions about one file in testdata
ENDED, NEWER = 0, 98  # numbers of branches that no file has


def cves_of(line: dict[str, Any]) -> list[str]:
    found: set[str] = set()
    for key, value in line.items():
        if key in ("fixed", "since", "listed", "only"):
            found.update(cve for cves in value.values() for cve in cves)
        elif key in ("ranges", "repaired", "unknown", "unless"):
            found.update(cve for item in value for cve in item["ids"])
        elif key in ("unfixed", "undetermined", "else_unknown", "step"):
            found.update(value)
    return sorted(found)


def bounds(line: dict[str, Any]) -> list[str]:
    """Every version that a line names."""
    found = {*line.get("fixed", {}), *line.get("since", {}), *line.get("listed", {}), line.get("from", "")}
    for key in ("ranges", "repaired", "unknown", "unless"):
        for item in line.get(key, []):
            found.update(item.get(name, "") for name in ("introduced", "fixed", "from", "below"))
    return sorted(found - {""})


def beside(version: str) -> Iterator[str]:
    """The versions one below and one above: the last number, and the one before it."""
    for match in list(re.finditer("[0-9]+", version))[-2:]:
        number = int(match.group())
        for other in (number - 1, number + 1):
            if other >= 0:
                yield version[: match.start()] + str(other).zfill(len(match.group())) + version[match.end() :]


def other_branches(version: str) -> Iterator[str]:
    first = re.search("[0-9]+", version)
    if first:
        for number in (ENDED, NEWER):
            yield version[: first.start()] + str(number).zfill(len(first.group())) + version[first.end() :]


def cut(line: dict[str, Any], keep: set[str]) -> dict[str, Any]:
    """The line with the statements about some flaws only."""
    out: dict[str, Any] = {}
    for key, value in line.items():
        if key in ("fixed", "since", "listed", "only"):
            value = {k: left for k, cves in value.items() if (left := [c for c in cves if c in keep])}
        elif key in ("ranges", "repaired", "unknown", "unless"):
            value = [{**item, "ids": left} for item in value if (left := [c for c in item["ids"] if c in keep])]
        elif key in ("unfixed", "undetermined", "else_unknown", "step"):
            value = [c for c in value if c in keep]
        if value or key in ("package", "name", "line", "from", "updates", "scheme"):
            out[key] = value
    return out


def some(lines: list[dict[str, Any]], flaws: int) -> list[dict[str, Any]]:
    """Few flaws, and of each kind of statement: the ones with the most to say, and every tenth of the others."""
    out = []
    for line in lines:
        said: dict[str, set[str]] = {}
        for key in line:
            for cve in cves_of({key: line[key]}):
                said.setdefault(cve, set()).add(key)
        ranked = sorted(said, key=lambda cve: (-len(said[cve]), cve))
        kinds = {tuple(sorted(kinds)): cve for cve, kinds in sorted(said.items(), reverse=True)}
        keep = {*list(kinds.values())[:flaws], *ranked[: flaws // 2], *ranked[flaws :: max(1, len(ranked) // flaws)][: flaws // 2]}
        if keep:
            out.append(cut(line, keep))
    return out


def ask(head: dict[str, Any], lines: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """The questions about one file with their answers."""
    if "name" in head:
        yield from _ask_branches(head, lines)
        return
    for line in lines:
        scheme = line.get("scheme", head["scheme"])
        order, named = cves_of(line), bounds(line)
        versions = [*named, *(v for bound in named for v in (*beside(bound), *other_branches(bound))), *NO_VERSION]
        patches = sorted({item["patch"] for item in line.get("unless", [])})
        for version in dict.fromkeys(versions):
            for seen in (None, *([[], patches[:1]] if patches else [])):
                answers = devices.judge(line, scheme, version, seen)
                question: dict[str, Any] = {"name": line["package"], "version": version, "said": "".join(LETTER[answers[cve]] for cve in order)}
                if seen is not None:
                    question["patches"] = seen
                elif open_ := {cve: names for cve, names in devices.unless(line, scheme, version).items() if answers[cve] == devices.AFFECTED}:
                    question["unless"] = open_
                yield question


def _ask_branches(head: dict[str, Any], lines: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    name = head["distro"]
    if head["scheme"] == "kb":
        questions = [{"branch": line["package"], "kbs": [kb]} for line in lines for kb in line["updates"]]
        questions += [{"branch": lines[0]["package"], "kbs": []}, {"branch": "windows-server-1999 windows-x64 9.9", "kbs": lines[0]["updates"]}]
    else:
        named = sorted({v for line in lines for v in bounds(line)} | {f"{line['line']}.1" + (".0" if line["line"].count(".") < 2 else "") for line in lines if "line" in line})
        versions = dict.fromkeys([*named, *(v for bound in named for v in (*beside(bound), *other_branches(bound))), *NO_VERSION])
        systems = ("", "windows", "linux") if any("only" in line for line in lines) else ("",)
        questions = [{"version": v, **({"system": s} if s else {})} for v in versions for s in systems]
    for question in questions:
        answers = products.judge(head, lines, question.get("version", ""), system=question.get("system", ""), branch=question.get("branch", ""), kbs=question.get("kbs", ()))
        yield {"name": name, **question, "said": "-" if answers is None else "".join(LETTER[answers[cve]] for cve in sorted(answers))}


def read(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    head, *lines = map(json.loads, gzip.decompress(Path(path).read_bytes()).splitlines())
    return head, lines


def make(directories: Iterable[Path], flaws: int | None = None) -> list[dict[str, Any]]:
    """One entry for each file about something else than packages and Windows itself."""
    out = []
    for path in sorted((p for d in directories for p in Path(d).rglob("*-all.jsonl.gz")), key=lambda p: p.name):
        head, lines = read(path)
        if head.get("ecosystem") not in ("device", "program", "lib"):
            continue
        if flaws is not None:
            # Every fourth part of a long file, and the first line of each scheme that a line names for itself.
            schemes = {line["scheme"]: n for n, line in reversed(list(enumerate(lines))) if "scheme" in line}
            lines = some([lines[n] for n in sorted({*range(0, len(lines), max(1, len(lines) // 4)), *schemes.values()})], flaws)
        questions = list(ask(head, lines))
        if flaws is not None:  # evenly from all, and every text that is no version
            step = max(1, len(questions) // MOST)
            questions = [q for n, q in enumerate(questions) if n % step == 0 or q.get("version") in NO_VERSION]
        out.append({"head": head, "lines": lines, "questions": questions})
    return out


def dump(entries: list[dict[str, Any]]) -> str:
    """One entry on a line, so that a change can be seen."""
    return "[" + ",\n".join(json.dumps(entry, separators=(",", ":"), ensure_ascii=False) for entry in entries) + "]\n"
