"""The scanner in Go and the reference in Python give the same answers: both are held against one file of questions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from provaforge.cvelist import devices, vectors
from provaforge.cvelist.schemes import SCHEMES
from provaforge.microsoft import products

FILE = Path(__file__).resolve().parents[2] / "internal" / "makers" / "testdata" / "judge.json"
ENTRIES = json.loads(FILE.read_text(encoding="utf-8"))
PROGRAMS = json.loads(FILE.with_name("judge-windows-programs.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("entry", [*ENTRIES, *PROGRAMS], ids=lambda e: e["head"]["distro"])
def test_the_file_has_the_answers_of_the_reference(entry: dict) -> None:
    head, lines = entry["head"], entry["lines"]
    by_name = {line["package"]: line for line in lines}
    for question in entry["questions"]:
        if "name" in head:
            answers = products.judge(
                head, lines, question.get("version", ""), system=question.get("system", ""), patches=question.get("patches"), branch=question.get("branch", ""), kbs=question.get("kbs", ()),
            )
        else:
            line = by_name[question["name"]]
            answers = devices.judge(line, line.get("scheme", head["scheme"]), question["version"], question.get("patches"))
        assert ("-" if answers is None else "".join(vectors.LETTER[answers[cve]] for cve in sorted(answers))) == question["said"], question


def test_every_scheme_is_in_the_file() -> None:
    used = {line.get("scheme", entry["head"]["scheme"]) for entry in ENTRIES for line in entry["lines"]}
    assert SCHEMES.keys() - used == {"winbuild"}  # Windows has a comparator of its own (internal/windows)
    asked = {q["said"][:1] for entry in ENTRIES for q in entry["questions"]}
    assert asked == {"A", "U", "G", "-"}


def test_questions_stand_on_both_sides_of_a_bound() -> None:
    line = {"package": "fortios", "ranges": [{"introduced": "7.4.0", "fixed": "7.4.8", "ids": ["2099-0001"]}], "unless": [{"patch": "x", "ids": ["2099-0001"]}]}
    said = {(q["version"], "patches" in q): q["said"] for q in vectors.ask({"distro": "fortios", "scheme": "fortios"}, [line])}
    assert [said[(v, False)] for v in ("7.4.7", "7.4.8", "7.4.9", "0.4.8", "98.4.8", "not a version")] == ["A", "G", "G", "U", "G", "U"]
    assert said[("7.4.7", True)] == "G"  # the patch is there
