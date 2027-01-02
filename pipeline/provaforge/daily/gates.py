"""A gate that changed: the place in the kernel that asks for a condition, when a new build has other code there (docs/AUTHORING.md section 9.1).

Dozens of flaws can wait for one gate. A run may read it and have it tried in the lab. Then the build goes into "read_again" of the gate, and
what changed, why it still asks for the same and what the lab answered goes into "tried". Both stand in the pull request before everything
else, because nobody else looks at it. Of the rest of the file a run changes nothing.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

from ..applies import debian
from ..util import PipelineError, parse_json
from . import tree

FILE = "linux/gates.json"  # below the directory of the answers
LAB = tree.CODE / "lab" / "conditions"
COMMAND = "python -m provaforge.daily readings --gate {name} --lab DIR --why TEXT"
MOST_OTHERS = 40  # answers of the lab that are others than before, in full


def changed(why: str) -> str:
    """The gate of which a program says that its code is another one now. "" for everything else, also for a gate that is not there any more:
    a person writes down where it is."""
    found = re.match(r"the gate of (\S+) changed: ", why)
    return found[1] if found else ""


def lab(build: str, folder: Path) -> dict[str, Any]:
    """What the lab answered for this build, beside the last build before it that the repository has answers of. Every part has to be there."""
    spec = importlib.util.spec_from_file_location("lab_conditions_compare", LAB / "compare.py")
    assert spec is not None and spec.loader is not None
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)
    before = max((path for path in (LAB / "results").iterdir() if path.is_dir() and debian.order(path.name) < debian.order(build)), key=lambda path: debian.order(path.name), default=None)
    if before is None:
        raise PipelineError(f"lab/conditions/results has no answers of a build before {build}, so there is nothing to compare")
    parts, found = {path.stem: path for path in sorted(before.glob("*.txt"))}, {path.stem: path for path in sorted(folder.rglob("*.txt"))}
    if missing := [name for name in parts if name not in found]:
        raise PipelineError(f"the lab did not answer for the part{'s' if len(missing) > 1 else ''} {', '.join(missing)}. Every one of the {len(parts)} parts is wanted in {folder}")
    for name in parts:
        text = found[name].read_text("utf-8", "replace")
        if not re.search(rf"\bDebian {re.escape(build)} \(", text.partition("\n")[0]) or "\nEND|" not in text:
            raise PipelineError(f"{found[name]} is no whole answer of a machine with the kernel {build}")
    others = [f"{name}: {_plain(line)}" for name in parts for line in compare.compare(parts[name], found[name])]
    return {"compared_with": before.name, "parts": len(parts), "states": sum(len(compare.read(found[name])[2]) for name in parts), "others": others}


def _plain(text: str) -> str:
    return " ".join("".join(c if c.isprintable() and c not in "\u2013\u2014`<>@" else " " for c in text).split())[:300]


def write(path: Path, name: str, build: str, tried: dict[str, Any]) -> None:
    document = parse_json(path.read_bytes())
    gate = document["gates"][name]
    gate["read_again"] = sorted({*gate.get("read_again", ()), build}, key=debian.order)
    gate["tried"] = {**gate.get("tried", {}), build: tried}
    path.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def _without(gate: dict[str, Any], build: str) -> dict[str, Any]:
    again, tried = [v for v in gate.get("read_again", ()) if v != build], {v: what for v, what in gate.get("tried", {}).items() if v != build}
    return {**{k: v for k, v in gate.items() if k not in ("read_again", "tried")}, **({"read_again": again} if again else {}), **({"tried": tried} if tried else {})}


def compare(now: bytes, main: bytes, build: str) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """(each gate that a branch calls read again for this build and main does not, what else it has changed)"""
    if now == main:
        return {}, []
    try:
        new, old = parse_json(now), parse_json(main)
        said, wrong = {}, [] if {k: v for k, v in new.items() if k != "gates"} == {k: v for k, v in old.items() if k != "gates"} else [f"{FILE} says something else than in main"]
        for name in sorted(new["gates"].keys() | old["gates"].keys()):
            gate, before = new["gates"].get(name, {}), old["gates"].get(name, {})
            if gate == before:
                continue
            tried = gate.get("tried", {}).get(build)
            if not gate or not before or _without(gate, build) != _without(before, build) or build in before.get("read_again", ()):
                wrong.append(f"{FILE}: the gate of {name} is another one than in main, and a run writes down only that it has read a gate again")
            elif build not in gate.get("read_again", ()) or not tried or not all(tried.get(key) for key in ("changed", "why", "lab")):
                wrong.append(f"{FILE}: the gate of {name} is called read again for {build}, and nobody wrote down what changed there and what the lab answered. That is done by {COMMAND.format(name=name)}")
            else:
                said[name] = {"asks": gate["asks"], **tried}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {}, [f"{FILE} has lost its form"]
    return said, wrong


def text(name: str, said: dict[str, Any], build: str, flaws: list[str]) -> list[str]:
    """What the owner reads about one gate."""
    got, others = said["lab"], said["lab"]["others"]
    with_ = f"{got['parts']} parts with {got['states']} states"
    return [
        f"### The gate of {name}: {len(flaws)} {'flaw counts' if len(flaws) == 1 else 'flaws count'} as read for {build} because of it",
        "\n".join([
            f"- What it asks for: {said['asks']}", f"- What changed there: {'; '.join(said['changed'])}", f"- Why it still asks for the same, in the words of the run: {said['why']}",
            f"- The lab with {build}, {with_}: " + (f"every answer is the one of {got['compared_with']}" if not others else f"{len(others)} {'answer is another one' if len(others) == 1 else 'answers are others'} than with {got['compared_with']}"),
            *(f"  - {line}" for line in others[:MOST_OTHERS]), *([f"  - and {len(others) - MOST_OTHERS} more in {FILE}"] if len(others) > MOST_OTHERS else []),
            f"- The flaws: {', '.join(flaws) or 'none'}",
        ]),
    ]  # fmt: skip
