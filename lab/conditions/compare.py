#!/usr/bin/env python3
"""compare.py OLD NEW: what came back in two runs of the lab, state by state. Both are directories with the answers of run.sh.

A condition is proven again for a new build when every state has the same answers as before: the door that was open is
open, and the one that was shut is shut. Each difference is printed, and a person looks at it. The exit code is 0 when there is none."""
from __future__ import annotations

import re
import sys
from pathlib import Path

Key = tuple[str, str, str, str]  # condition, state, who asks, question


def read(path: Path) -> tuple[dict[Key, str], dict[str, set[str]], dict[tuple[str, str], str]]:
    """(each answer, which parts of the kernel came in, each state with "open" or "shut")."""
    answers: dict[Key, str] = {}
    loaded: dict[str, set[str]] = {}
    states: dict[tuple[str, str], str] = {}
    at = ("", "")
    for line in path.read_text("utf-8", "replace").splitlines():
        kind, _, rest = line.partition("|")
        if kind == "@@":
            condition, state, door = rest.split("|")[:3]
            at = (condition, state)
            states[at] = door
        elif kind == "A":
            who, question, came, *more = rest.split("|")
            if question.startswith("knock"):
                continue  # how many questions, and how long it took
            question = re.sub(r"/proc/[0-9]+/", "/proc/N/", question)
            # A number, a place in memory and the name of the build are others each time.
            detail = re.sub(r"\b[0-9][0-9a-fx.+]*(?:deb13-amd64)?\b", "N", "|".join(more)) if came == "no" else ""
            answers[*at, who, question] = f"{came} {detail}".strip()
        elif kind == "F" and rest.startswith(("loaded ", "parts ")):
            what, _, names = rest.partition("|")
            loaded[what] = set(names.split())
    return answers, loaded, states


def compare(old: Path, new: Path) -> list[str]:
    out = []
    a, parts_a, states_a = read(old)
    b, parts_b, states_b = read(new)
    out += [f"{' '.join(s)}: not tried again" for s in states_a if s not in states_b]
    for key in a:
        if key not in b:
            if key[:2] in states_b:
                out.append(f"{' | '.join(key)}: no answer, and it was: {a[key]}")
        elif a[key] != b[key]:
            out.append(f"{' | '.join(key)}: {b[key]}, and it was: {a[key]}")
    for what, names in parts_a.items():
        if what in parts_b and names != parts_b[what]:
            out.append(f"{what}: more {sorted(parts_b[what] - names)}, fewer {sorted(names - parts_b[what])}")
    return out


def main(old: str, new: str) -> int:
    found = 0
    for path in sorted(Path(old).glob("*.txt")):
        other = Path(new) / path.name
        if not other.is_file():
            print(f"{path.stem}: not run")
            found += 1
            continue
        lines = compare(path, other)
        found += len(lines)
        _, _, states = read(other)
        print(f"{path.stem}: {len(states)} states, {len(lines)} differences")
        print("".join(f"  {line}\n" for line in lines), end="")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:3]) if len(sys.argv) == 3 else (print(__doc__), 2)[1])
