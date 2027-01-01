#!/usr/bin/env python3
"""Mutation check for detections (docs/research/coverage.md, section D4).

Changes one thing at a time in the conditions of a detection and runs its
embedded tests on every changed copy. At least one test has to fail for each
change. A change that no test notices is a survivor: a test is missing, or
the part that was changed does nothing.

    make build
    lab/tools/mutate.py content/detections/CVE-2019-15107.json ...
    lab/tools/mutate.py --list content/detections/CVE-2019-15107.json

What is changed, each once and alone:

  comparison   == and !=, < <= > >=, and "x in y" becomes "!(x in y)"
  logic        && becomes ||, || becomes &&, all() becomes exists() and back
  negation     a "!" is removed
  constant     a string gets a suffix, a number is raised by one, true becomes
               false and back. In a matches() pattern each alternative is also
               removed on its own
  term         one side of an && or || is removed
  rows         a name in "binaries" is removed from every row that has it, and
               every "introduced" is cleared

Fixed versions are not changed: they come from the feeds, and comparing them
with the feed is another check.

Nothing is written next to the detection. The copies live in a temporary
directory. Exit status: 0 no survivor, 1 survivors, 2 a detection or the
scanner cannot be used.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOKEN = re.compile(
    r"""\s+|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\d+(?:\.\d+)?|[A-Za-z_]\w*|==|!=|<=|>=|&&|\|\||.""", re.S
)
COMPARE = {"==": ["!="], "!=": ["=="], "<": ["<=", ">="], "<=": ["<", ">"], ">": [">=", "<="], ">=": [">", "<"]}
SWAP = {"&&": "||", "||": "&&", "true": "false", "false": "true", "all": "exists", "exists": "all"}
OPEN, CLOSE = "([{", ")]}"


def tokens(expr: str) -> list[str]:
    found = TOKEN.findall(expr)
    if "".join(found) != expr:
        raise ValueError("the expression could not be split into tokens")
    return found


def neighbour(toks: list[str], i: int, step: int) -> int:
    """Index of the next token in one direction that is not white space, or -1."""
    i += step
    while 0 <= i < len(toks):
        if not toks[i].isspace():
            return i
        i += step
    return -1


def edge(toks: list[str], i: int, step: int, stops: set[str]) -> int:
    """Index of the last token of the operand that starts next to token i.

    The operand ends before a token of stops, a comma, a "?" or a ":" on the
    same level, or before the bracket that encloses it.
    """
    up, down = (set(OPEN), set(CLOSE)) if step > 0 else (set(CLOSE), set(OPEN))
    depth, last = 0, i
    j = i + step
    while 0 <= j < len(toks):
        tok = toks[j]
        if tok in down:
            if depth == 0:
                break
            depth -= 1
        elif tok in up:
            depth += 1
        elif depth == 0 and tok in stops | {",", "?", ":"}:
            break
        last = j
        j += step
    return last


def alternatives(pattern: str) -> list[str]:
    """The parts of a pattern between "|" signs that are not in brackets."""
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(pattern):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append(pattern[start:i])
            start = i + 1
    return [*parts, pattern[start:]]


def mutants(expr: str) -> list[tuple[str, str, str]]:
    """Every (kind, description, changed expression)."""
    toks = tokens(expr)
    out: list[tuple[str, str, str]] = []

    def put(kind: str, text: str, start: int, end: int, new: str) -> None:
        """Replace tokens start to end, both included. The same result is kept once."""
        changed = "".join(toks[:start]) + new + "".join(toks[end + 1 :])
        if all(changed != seen for _, _, seen in out):
            out.append((kind, f"{text} at {len(''.join(toks[:start]))}", changed))

    for i, tok in enumerate(toks):
        before, after = neighbour(toks, i, -1), neighbour(toks, i, 1)
        if tok in COMPARE:
            for new in COMPARE[tok]:
                put("comparison", f"{tok} to {new}", i, i, new)
        elif tok == "in":
            stops = {"&&", "||", "!"}
            left, right = edge(toks, i, -1, stops), edge(toks, i, 1, stops)
            put("comparison", "in to not in", left, right, " !(" + "".join(toks[left : right + 1]).strip() + ") ")
        elif tok in ("&&", "||"):
            put("logic", f"{tok} to {SWAP[tok]}", i, i, SWAP[tok])
            stops = {"||"} if tok == "&&" else set()
            left, right = edge(toks, i, -1, stops | {tok}), edge(toks, i, 1, stops | {tok})
            for a, b, x, y in ((left, i - 1, left, i), (i + 1, right, i, right)):
                put("term", f'without "{"".join(toks[a : b + 1]).strip()}"', x, y, "")
        elif tok in ("all", "exists") and before >= 0 and toks[before] == "." and after >= 0 and toks[after] == "(":
            put("logic", f"{tok} to {SWAP[tok]}", i, i, SWAP[tok])
        elif tok == "!":
            put("negation", "! removed", i, i, "")
        elif tok in ("true", "false"):
            put("constant", f"{tok} to {SWAP[tok]}", i, i, SWAP[tok])
        elif tok[0].isdigit():
            put("constant", f"{tok} raised by one", i, i, str(int(tok) + 1) if tok.isdigit() else str(float(tok) + 1))
        elif tok[0] in "\"'":
            put("constant", f"{tok} with a suffix", i, i, tok[:-1] + "x" + tok[-1])
            if after >= 0 and toks[before] == "(" and toks[neighbour(toks, before, -1)] == "matches":
                parts = alternatives(tok[1:-1])
                for n, part in enumerate(parts if len(parts) > 1 else []):
                    rest = "|".join(parts[:n] + parts[n + 1 :])
                    put("constant", f"pattern {tok} without {part}", i, i, tok[0] + rest + tok[-1])
    return out


def changed_copies(det: dict) -> list[tuple[str, str, dict]]:
    out = []
    conditions = [("exposure", det["exposure"])] if det.get("exposure") else []
    conditions += [(f"mitigation {m['id']}", m) for m in det.get("mitigations") or []]
    for where, cond in conditions:
        for kind, text, expr in mutants(cond["expr"]):
            new = copy.deepcopy(det)
            target = new["exposure"] if where == "exposure" else next(
                m for m in new["mitigations"] if m["id"] == cond["id"]
            )
            target["expr"] = expr
            out.append((where, f"{kind}: {text}", new))
    names = sorted({b for r in det["applicability"]["rows"] for b in r.get("binaries") or []})
    for name in names:
        new = copy.deepcopy(det)
        for row in new["applicability"]["rows"]:
            if name in (row.get("binaries") or []):
                # An empty list would mean "every package", so a name that no
                # system has takes its place.
                row["binaries"] = [b for b in row["binaries"] if b != name] or ["no-such-package"]
        out.append(("rows", f"binaries without {name}", new))
    if any(r.get("introduced") for r in det["applicability"]["rows"]):
        new = copy.deepcopy(det)
        for row in new["applicability"]["rows"]:
            row["introduced"] = None
        out.append(("rows", "introduced cleared", new))
    return out


def run_tests(binary: str, det: dict, directory: Path) -> tuple[bool, str]:
    directory.mkdir(parents=True)
    path = directory / f"{det['id']}.json"
    path.write_text(json.dumps(det), encoding="utf-8")
    done = subprocess.run([binary, "test", str(path)], capture_output=True, text=True, timeout=120, check=False)
    if done.returncode not in (0, 1):
        raise RuntimeError(f"{binary} test ended with {done.returncode}: {done.stderr.strip()[:300]}")
    return done.returncode == 0, (done.stdout + done.stderr).strip()


def check(binary: str, path: Path, jobs: int, show: bool) -> int:
    det = json.loads(path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="provaset-mutate-") as tmp:
        passed, output = run_tests(binary, det, Path(tmp) / "original")
        if not passed:
            raise RuntimeError(f"{path}: the tests of the unchanged detection fail\n{output}")
        copies = changed_copies(det)
        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            results = list(pool.map(lambda c: run_tests(binary, c[1][2], Path(tmp) / str(c[0])), enumerate(copies)))
    survivors = broken = 0
    for (where, text, _), (passed, output) in zip(copies, results):
        # A change that makes the expression invalid says little about the tests.
        invalid = "evaluation failed" in output
        survivors += passed
        broken += invalid
        if passed or show:
            word = "SURVIVED" if passed else "invalid " if invalid else "noticed "
            print(f"  {word}  {where}: {text}")
    print(
        f"{path.name}: {len(copies)} changes, {len(copies) - survivors} noticed "
        f"({broken} of them because the expression became invalid), {survivors} survived"
    )
    return survivors


def main() -> int:
    parser = argparse.ArgumentParser(description="Change each part of a condition once and expect a failing test.")
    parser.add_argument("detections", nargs="+", type=Path)
    parser.add_argument("--binary", default=str(ROOT / "bin" / "provaset"), help="scanner binary (default: bin/provaset)")
    parser.add_argument("--jobs", type=int, default=2, help="tests run at the same time (default: 2)")
    parser.add_argument("--list", action="store_true", help="print every change, not only the survivors")
    args = parser.parse_args()
    try:
        survivors = [check(args.binary, path, args.jobs, args.list) for path in args.detections]
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as err:
        print(f"mutate: {err}", file=sys.stderr)
        return 2
    return 1 if any(survivors) else 0


if __name__ == "__main__":
    sys.exit(main())
