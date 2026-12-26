"""The data files of the engine agree with each other, with the contract and with what a reader may see."""

import re

import pytest

from provaforge.forge import __main__ as cli
from provaforge.forge import contracts, library, templates
from provaforge.schemas import find_schema_dir

F4 = ("package only", "package and running program", "one directive in a file", "one of several directives", "module loaded",
      "kernel setting", "role of a server", "listening service", "several instances", "answer from outside", "harmless test",
      "Windows build and setting", "device version and setting")


def test_no_contradictions():
    assert library.problems() == []


@pytest.mark.parametrize("name", list(library.shapes()))
def test_shape_fits_its_schema(name):
    assert contracts.errors("shape", library.shape(name)) == []


def test_every_name_of_the_contract_has_a_shape():
    named = {entry for shape in library.shapes().values() for entry in shape["f4"]}
    assert named == set(F4)


def test_every_known_flaw_is_there_once():
    flaws = library.known_flaws()["flaws"]
    assert len(flaws) == len({flaw["cve"] for flaw in flaws}) == 67
    assert [sum(f["set"] == s for f in flaws) for s in ("samples", "batch-1", "batch-2")] == [7, 12, 48]
    # Version only means tier T2 or no check of our own, a condition means T1 or T3.
    for flaw in flaws:
        assert (flaw["shape"] == "package-only") == (flaw["tier"] in ("T2", "none")), flaw


def test_the_contract_shows_the_counts_of_the_data():
    text = (find_schema_dir().parent / "docs" / "DETECTION_ENGINE.md").read_text(encoding="utf-8")
    for line in cli.tables().splitlines():
        assert line in text


def test_a_reader_sees_no_flaw_and_no_answer():
    seen = library.reader_catalogue()
    assert "CVE-" not in seen
    assert "windows" not in seen
    for word in ("T1", "T3", "tier", "attack", "not exposed"):
        assert word not in seen
    # The names that decide the flaws of the blind trial stay out of the text.
    for name in ("chacha", "readonly", "AJP", "zlib", "fruit", "alias", "dav_methods", "smtpd", "algif", "sudo", "authorization-plugin"):
        assert name.lower() not in seen.lower()


def test_no_file_that_a_reader_gets_names_a_known_flaw():
    for path in (library.HERE / "rules").glob("*.md"):
        assert not re.search(r"CVE-\d{4}", path.read_text(encoding="utf-8")), path


@pytest.mark.parametrize("name", [n for n, s in library.shapes().items() if s["example"]])
def test_example_fills_the_slots(name):
    entry = library.shape(name)
    declared = {slot["slot"]: slot for slot in entry["form"]}
    assert set(entry["example"]) <= set(declared)
    for slot, value in entry["example"].items():
        problems = contracts._errors_at(f"{contracts.BASE_URL}form.schema.json#/$defs/{declared[slot]['type']}", value)
        assert problems == [], slot
    templates.render(name, entry["example"], complete_statement=True)


def test_a_shape_that_may_not_say_not_exposed_never_expects_it():
    for name in library.shapes():
        for template in library.state_templates(name):
            for view in template["answers"]:
                answers = library.allowed_answers(name, template, view, may_say_not_exposed=False)
                assert "affected_not_exposed" not in answers or template["truth"] == "absent"


def test_files_hold_no_long_dash():
    for path in [*library.HERE.rglob("*.yaml"), *library.HERE.rglob("*.md"), *library.HERE.rglob("*.py"),
                 *(find_schema_dir() / "forge").rglob("*.json")]:
        assert "\u2014" not in path.read_text(encoding="utf-8"), path
