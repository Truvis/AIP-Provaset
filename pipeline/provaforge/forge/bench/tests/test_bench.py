"""The benchmark: what is better and worse, what stays hidden, and that every counterexample has its step."""

import copy

import pytest
import yaml

from provaforge.forge import contracts, library, packets
from provaforge.forge.back.scanner import REPO
from provaforge.forge.back.tests.helpers import needs_scanner, row, scanner
from provaforge.forge.bench import known, planted, replay, run


@pytest.mark.parametrize("cve", list(known.flaws()))
def test_every_known_form_renders(cve):
    assert [p for p in contracts.form_problems(known.form(cve)) if "were filled" not in p] == []
    known.knowledge(cve), known.kits(cve)


def test_every_counterexample_has_a_step_of_the_library():
    wanted = library.counterexamples()
    mapping = replay.mapping()
    classes = library.attack_classes()
    for cve, numbers in wanted.items():
        assert set(mapping[cve]) == set(numbers), cve
    for cve, entries in mapping.items():
        for number, steps in entries.items():
            for klass, names in steps.items():
                if klass != "all_of":
                    assert set(names) <= set(classes[klass]["build"]["steps"]), (cve, number, klass)


def result(**totals):
    flaw = {"cve": "CVE-2099-0001", "shape_wanted": "package-only", "shape_got": None, "finished": "fell_back", "claims_right": 0, "claims_wrong": 0, "claims_missing": 0, "wrong_safe": totals.get("wrong_safe", 0), "wrong_alarm": 0, "unknown": 0}
    base = {"wrong_safe": 0, "wrong_alarm": 0, "unknown": 5, "planted": 4, "planted_caught": 4, "finished_without_help": 1, "requests": 0, "input_tokens": 0, "output_tokens": 0, "seconds": 1}
    return {"set": {"open": ["CVE-2099-0001"], "held_back": 0}, "totals": base | totals, "flaws": [flaw], "combination": {"library_version": 1}}


def test_two_scores_are_compared():
    assert run.worse(result(), result()) == []
    assert run.worse(result(), result(wrong_safe=1))[0].startswith("wrong safe")
    assert run.worse(result(), result(planted_caught=3)) and run.worse(result(), result(unknown=6)) and run.worse(result(), result(finished_without_help=0))
    assert run.worse(result(unknown=9), result()) == []
    other = result()
    other["set"]["open"] = []
    assert "the sets differ" in run.worse(result(), other)[0]
    assert "cannot be compared" in run.worse(result(), result(planted=5))[0]


def test_the_held_back_part_stays_out_of_the_repository_and_of_the_result(tmp_path, monkeypatch):
    with pytest.raises(run.PipelineError, match="must not stand in the repository"):
        run._held_back(REPO / "content" / "x.yaml", None, None, None)
    path = tmp_path / "hidden.yaml"
    path.write_text(yaml.safe_dump({"flaws": {"CVE-2021-3156": {"rows": []}}}))
    with pytest.raises(run.PipelineError, match="in the open set too") as caught:
        run._held_back(path, None, None, None)
    assert "CVE" not in str(caught.value)
    path.write_text(yaml.safe_dump({"flaws": {"CVE-2099-7777": {"rows": []}}}))
    monkeypatch.setattr(run, "one_flaw", lambda cve, *a, quiet: ({"cve": cve, "wrong_safe": 0 if quiet else 1}, {}))
    assert run._held_back(path, None, None, None)[0]["wrong_safe"] == 0
    assert "CVE-2099-7777" not in known.flaws()


@needs_scanner
def test_no_line_of_a_run_names_a_hidden_flaw(tmp_path, capsys):
    path = tmp_path / "hidden.yaml"
    entry = {"tier": "T2", "shape": "package-only", "complete": False, "slots": {"carriers": [{"package": "exampled", "manager": "dpkg", "epoch": None}]}, "know": {}, "rows": [row("12", "5.7-2+deb12u4"), row("13", "6.13-2+deb13u1")]}
    path.write_text(yaml.safe_dump({"flaws": {"CVE-2099-7777": entry, "CVE-2099-8888": entry | {"rows": []}}}))
    document, more = run.run(scanner(), lists=run.Published(None), held_back=path, only=["CVE-2024-48990"], work=tmp_path / "work")
    said = capsys.readouterr()
    everything = said.out + said.err + str(document) + str(more) + run.page(document, more) + "".join(str(p) for p in tmp_path.rglob("*") if p != path)
    assert document["set"]["held_back"] == 2
    assert "2099-7777" not in everything and "2099-8888" not in everything


def test_answers_never_reach_a_reader(tmp_path):
    """The folder of a reader holds nothing of the benchmark: no known form, no counterexample, no class."""
    pages = planted._pages()
    folder = packets.write_handoff(packets.reading(planted.CVE, pages, "a"), tmp_path)
    folder = folder if folder else tmp_path
    text = "".join(p.read_text(encoding="utf-8") for p in tmp_path.rglob("*") if p.is_file())
    for word in ("known.yaml", "second-instance", "build-of-another-release", "held-back", "replay.yaml"):
        assert word not in text


def test_forms_are_compared_without_order():
    form = known.form("CVE-2020-1472")
    other = copy.deepcopy(form)
    clause = next(s for s in other["slots"] if s["slot"] == "clauses")["value"][0]["any_of"][0]
    clause["values"] = ["Auto", "no"]
    assert run.compare_forms(form, other) == {"shape_got": "server-role", "claims_right": 3, "claims_wrong": 0, "claims_missing": 0}
    clause["values"] = ["no"]
    assert run.compare_forms(form, other)["claims_wrong"] == 1
    assert run.compare_forms(form, None)["shape_got"] is None


@needs_scanner
def test_planted_errors_are_noticed(tmp_path):
    counts, detail = planted.run(planted.Tools(scanner(), work=tmp_path))
    missed = [d["how"] for d in detail if d["placed"] and not d["caught_by"]]
    # Nobody can see from inside that a feed ends too early. It stands here so that an improvement is noticed.
    assert missed == ["a row ends right below the real fix, and no page and no day speaks against it"]
    assert {c["error"] for c in counts} == set(contracts.schema("benchmark")["properties"]["planted"]["items"]["properties"]["error"]["enum"])


@needs_scanner
def test_the_library_runs_against_a_check_that_exists_and_keeps_its_result(tmp_path, monkeypatch):
    from provaforge.forge.back.attacks.rows import Published
    from provaforge.forge.bench import released

    out = tmp_path / "attacked.json"
    paths = [REPO / "content/detections" / f"{cve}.json" for cve in ("CVE-2024-6387", "CVE-2023-4911")]
    first = released.run(paths, scanner(), None, Published(None), out)
    assert all(e["tried"] > 10 and e["wrong_safe"] == [] and e["elsewhere"] == [] for e in first["checks"].values())
    assert first["checks"]["CVE-2023-4911"]["mutations"] is None and "| CVE-2024-6387 | T1 | 0 |" in released.page(first)
    monkeypatch.setattr(released, "one", lambda *a, **k: pytest.fail("it ran again"))
    assert released.run(paths, scanner(), None, Published(None), out)["checks"] == first["checks"]
    stranger = tmp_path / "CVE-2099-0001.json"
    stranger.write_text("{}")
    assert released.run([stranger], scanner(), None, Published(None), tmp_path / "x.json")["without_a_form"] == ["CVE-2099-0001"]


@needs_scanner
def test_a_finished_flaw_is_not_run_again_unless_something_changed(tmp_path, monkeypatch):
    from provaforge.forge.back.attacks.rows import Published

    cve = "CVE-2023-4911"
    rows = __import__("json").loads((REPO / "content/detections" / f"{cve}.json").read_text())["applicability"]["rows"]
    calls = []

    def run_it():
        calls.append(1)
        return run.one_flaw(cve, known.flaws()[cve], rows, scanner(), None, Published(None), tmp_path, None)

    def ask(some=rows):
        return run.kept(cve, known.form(cve), some, scanner(), None, Published(None), tmp_path, run_it)

    first = ask()
    assert ask()[0] == first[0] and ask()[1]["score"] == first[1]["score"] and len(calls) == 1
    ask(rows[:1])
    assert len(calls) == 2


def test_a_day_from_before_the_flaw_speaks_against_a_row(tmp_path):
    from provaforge.forge.back.attacks.rows import Knowledge, Published, day_file, too_early

    seen = {"fileinfo": {"a": [{"name": "exampled_5.7-2+deb12u2.dsc", "first_seen": "20240309T190546Z"}, {"name": "exampled_5.7.orig.tar.xz", "first_seen": "20221004T144933Z"}]}}
    (tmp_path / day_file("exampled", "5.7-2+deb12u2")).write_text(__import__("json").dumps(seen))
    rows, lists = [row("12", "5.7-2+deb12u2")], Published(tmp_path)
    assert "2024-03-09" in too_early(rows, Knowledge(disclosed="2025-10-17"), lists)[0]
    assert too_early(rows, Knowledge(disclosed="2024-03-09"), lists) == [] and too_early(rows, Knowledge(), lists) == []
    assert too_early(rows, Knowledge(disclosed="2025-10-17", fine=("5.7-2+deb12u2",)), lists) == []


def test_a_kept_score_fits_its_schema_and_names_no_hidden_flaw():
    import json

    for path in sorted((known.HERE / "scores").glob("*.json")):
        score = contracts.require("benchmark", json.loads(path.read_text()))
        assert {line["cve"] for line in score["flaws"]} == set(score["set"]["open"]) <= set(known.flaws())
        assert score["totals"]["wrong_safe"] == 0


@needs_scanner
def test_released_checks_meet_the_machines(monkeypatch):
    """The part with a lab, on machines that are only pretended: one that holds and one that fools the check."""
    from provaforge.forge.back.attacks import Case
    from provaforge.forge.back.attacks.rows import Published
    from provaforge.forge.back.container import Outcome
    from provaforge.forge.bench import released

    class Pretended:
        has = suits = lambda self, *a: True

    seen = []

    def run_kit(lab, kit, path, versions):
        seen.append(versions)
        one = lambda step, answer: Outcome(Case("second-instance", step, "b", "m", "l"), True, "exposed", [], {"live_root": answer})  # noqa: E731
        return {"kit": kit, "spots": [], "results": [(("safe", "stopped"), one("second service running", "exposed")), (("safe", "stopped"), one("second service enabled", "affected_not_exposed"))]}

    monkeypatch.setattr(released.library, "run_kit", run_kit)
    monkeypatch.setattr(released, "on_machines", lambda lab, kits, table, results, *a: results)
    cve = "CVE-2024-6387"
    entry = released.one(REPO / "content/detections" / f"{cve}.json", known.form(cve), scanner(), Pretended(), Published(None), True)
    assert entry["machines"] == 2 * len(known.kits(cve)) and [w["id"] for w in entry["wrong_safe"]] == ["second-instance/second-service-enabled"] * len(known.kits(cve))
    assert seen[0]["fixed"] and "openssh-server" in seen[0]["names"]
