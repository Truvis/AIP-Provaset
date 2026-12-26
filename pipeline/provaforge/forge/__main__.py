"""python -m provaforge.forge <command>

    check [FILE...]   the data files of the engine, and documents by the name of their file (claims.json, form.json, ...)
    tables            the counts of docs/DETECTION_ENGINE.md, made from the data
    render FORM       the expression, the fact requests and the short texts of a form

The two halves add their own commands here without touching this file: when
forge/front/cli.py or forge/back/cli.py exists, its register(subparsers) is
called. Each command sets "func", which gets the arguments and returns an exit
code.
"""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import sys
from pathlib import Path

from ..util import PipelineError, read_json
from . import contracts, library, templates

HALVES = ("front", "back", "bench", "public", "safe")


def tables() -> str:
    lines = ["| Shape | Samples | Batch 1 | Batch 2 | Today | Wanted | Of these blocked |", "| --- | --- | --- | --- | --- | --- | --- |"]
    counts = library.counts()
    columns = ("samples", "batch-1", "batch-2", "today", "wanted", "blocked")
    for name, row in counts.items():
        lines.append(f"| `{name}` | " + " | ".join(str(row[column]) for column in columns) + " |")
    lines.append("| Sum | " + " | ".join(str(sum(row[column] for row in counts.values())) for column in columns) + " |")
    lines += ["", "| Missing | Flaws with a better check | Could say \"not exposed\" as well |", "| --- | --- | --- |"]
    for name, opens in library.gap_counts().items():
        lines.append(f"| `{name}` | {len(opens['check'])} | {len(opens['not_exposed'])} |")
    return "\n".join(lines)


def _check(args: argparse.Namespace) -> int:
    found = [f"data: {problem}" for problem in library.problems()]
    documents = {}
    for name in args.files:
        path = Path(name)
        if path.stem not in contracts.DOCUMENTS:
            raise PipelineError(f"{path}: no document of the engine is called {path.stem!r}")
        document = read_json(path)
        found += [f"{path}: {problem}" for problem in contracts.errors(path.stem, document)]
        documents[path.stem] = document
    if not found:
        if "form" in documents:
            found += [f"form: {problem}" for problem in contracts.form_problems(documents["form"], documents.get("claims"))]
        if "states" in documents:
            found += [f"states: {problem}" for problem in contracts.states_problems(documents["states"], documents.get("form"))]
        found += [f"chain: {problem}" for problem in contracts.chain_problems(documents)]
    for problem in found:
        print(problem)
    print("ok" if not found else f"{len(found)} problems")
    return 1 if found else 0


def _tables(args: argparse.Namespace) -> int:
    print(tables())
    return 0


def _render(args: argparse.Namespace) -> int:
    form = read_json(Path(args.form))
    problems = contracts.form_problems(form)
    if problems:
        raise PipelineError("; ".join(problems))
    out = templates.render(form["shape"]["id"], contracts.slot_values(form), complete_statement=form["complete_statement"]["value"],
                           flat=args.flat)
    print(json.dumps({"expr": out.expr, "requires": out.requires, "may_say_not_exposed": out.may_say_not_exposed, "texts": out.texts},
                     indent=2))
    return 0


def parser() -> argparse.ArgumentParser:
    out = argparse.ArgumentParser(prog="python -m provaforge.forge", description="The detection engine (docs/DETECTION_ENGINE.md).")
    commands = out.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="check the data files and any documents")
    check.add_argument("files", nargs="*")
    check.set_defaults(func=_check)
    commands.add_parser("tables", help="print the counts of the contract").set_defaults(func=_tables)
    render = commands.add_parser("render", help="print the expression of a form")
    render.add_argument("form")
    render.add_argument("--flat", action="store_true", help="the cheaper form for a section over the cost limit")
    render.set_defaults(func=_render)
    for half in HALVES:
        name = f"{__package__}.{half}.cli"
        if importlib.util.find_spec(f"{__package__}.{half}") and importlib.util.find_spec(name):
            importlib.import_module(name).register(commands)
    return out


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
