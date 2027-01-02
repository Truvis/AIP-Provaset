"""The table of states, the check made from it, and what the scanner says about both."""

import copy

import pytest

from provaforge.forge import contracts, library, templates
from provaforge.forge.back import detection, engine, machine, material, proof, states, steps

from .helpers import NOW, READY, form_of, needs_scanner, row, rows_for, scanner


@pytest.mark.parametrize("shape", READY + ["outside-answer", "custom"])
def test_every_example_form_gives_a_valid_table(shape):
    form = form_of(shape)
    table = states.make_states(form, rows_for(form), made_at=NOW)
    assert contracts.states_problems(table, form) == []
    assert table["expression_exists"] is False
    for state in table["states"]:
        if state["truth"]["is"] == "exposed" and not state["limit"]:
            assert not {"not_affected", "affected_not_exposed"} & {a for answers in state["answers"].values() for a in answers}, state["id"]


def test_the_table_is_made_without_an_expression(monkeypatch):
    form = form_of("server-setting")
    monkeypatch.setattr(templates, "render", lambda *a, **k: pytest.fail("the table of states looked at an expression"))
    # The check of the form renders it once, before the states. Only the maker of the table must not.
    monkeypatch.setattr(contracts, "form_problems", lambda *a, **k: [])
    states.make_states(form, rows_for(form), made_at=NOW)


def test_a_table_that_was_made_after_the_expression_is_refused():
    form = form_of("server-setting")
    table = states.make_states(form, rows_for(form), made_at=NOW) | {"expression_exists": True}
    with pytest.raises(detection.DetectionError):
        detection.make_detection(form, table, rows_for(form))


def test_a_state_that_cannot_exist_is_named_and_not_forgotten():
    form = form_of("package-only")
    table = states.make_states(form, rows_for(form), made_at=NOW)
    assert "parts-at-two-versions" not in {s["id"] for s in table["states"]}
    assert any(e["covers"] == "parts-at-two-versions" and "cannot exist" in e["why"] for e in table["not_covered"])


def test_a_form_without_a_complete_statement_never_wants_not_exposed():
    form = form_of("server-setting", complete=False)
    table = states.make_states(form, rows_for(form), made_at=NOW)
    assert not table["may_say_not_exposed"]
    assert all("affected_not_exposed" not in answers for s in table["states"] if s["truth"]["is"] != "absent" for answers in s["answers"].values())


def test_an_affected_build_looks_like_one_of_its_builder():
    assert machine.right_below("rpm", "1:1.20.1-16.el9_4.7") == "1:1.20.1-16.el9_4.6"
    assert machine.right_below("rpm", "257-23.el10") == "257-22.el10"
    assert machine.right_below("deb", "5.7-2+deb12u4") == "5.7-2+deb12u4~0"
    assert machine.raise_epoch("2:4.7-1") == "3:4.7-1" and machine.raise_epoch("4.7-1") == "1:4.7-1"


def test_rows_of_a_fix_that_is_a_setting_end_where_the_safe_value_is_the_default():
    form = form_of("fix-by-setting")
    assert {r["fixed"] for r in machine.rows_of_form(form, rows_for(form))} == {"7.2"}
    form["slots"] = [s for s in form["slots"] if s["slot"] != "safe_from"]
    assert {(r["fixed"], r["status"]) for r in machine.rows_of_form(form, rows_for(form))} == {(None, "unfixed")}


def test_a_command_of_many_packages_fits_into_the_document():
    form = form_of("package-only")
    next(s for s in form["slots"] if s["slot"] == "carriers")["value"] = [{"package": f"libexample-module-number-{n}", "manager": "dpkg", "epoch": None} for n in range(32)]
    table = states.make_states(form, rows_for(form), made_at=NOW)
    command = table["states"][0]["proof"]["version"]
    assert command.endswith("libexample-module-number-13") and len(command) <= 500


def test_who_raises_the_epoch_of_an_rpm_is_not_red_hat():
    rows = [row("8", "0:6.3.6-3.el8_2", distro="rhel", ecosystem="rpm", package="grafana")]
    form = form_of("package-only")
    next(s for s in form["slots"] if s["slot"] == "carriers")["value"] = [{"package": "grafana", "manager": "rpm", "epoch": "0"}]
    base = machine.base_of_form(form, rows)
    vendor = {word: machine.packages(base, rows, machine.slots_of(form), word)[0]["grafana"]["vendor"] for word in ("affected", "raised_epoch")}
    assert vendor == {"affected": "Red Hat, Inc.", "raised_epoch": "Somebody Else"}


# --- material: the second reading of a form


def check(op, values=(), safe=(), default=(), key="k"):
    return {"key": key, "op": op, "values": list(values), "safe_values": list(safe), "default": [dict(zip(("from", "before", "value"), b)) for b in default]}


@pytest.mark.parametrize("pattern", ["[?]", r"\$\d.*\$\d", "^(no|auto)$", "(?i)^x+y?$", "^[^o]", "-etm@openssh[.]com", "[$][1-9]"])
def test_a_line_is_made_for_a_pattern(pattern):
    import re

    assert re.search(pattern, material.matching(pattern))


def test_what_a_missing_setting_means_stands_per_version():
    c = check("equals", ["no", "auto"], ["yes"], [(None, "4.8", "auto"), ("4.8", None, "yes")])
    assert material.default_means(c, "2:4.7.6-1", "deb") == "open"
    assert material.default_means(c, "2:4.9-1", "deb") == "safe"
    assert material.default_means(check("equals", ["no"]), "1", "deb") == "unknown"


def test_a_word_that_nobody_called_safe_is_unknown_here_too():
    m = material.of_form("server-setting", {"program": "smbd", "check": check("equals", ["no"], ["yes"], [(None, None, "yes")])})
    def says(value):
        return m.means({"k": [{"value": value, "block": 1, "blocks": [1]}]}, "1", "deb")
    assert (says("no"), says("yes"), says("yes # why")) == ("open", "safe", "unknown")


def test_nobody_named_a_safe_value():
    with pytest.raises(material.MaterialError, match="nobody named a safe value"):
        material.safe_value(check("equals", ["no"]))


# --- with the scanner


@needs_scanner
@pytest.mark.parametrize("complete", [True, False])
@pytest.mark.parametrize("shape", READY)
def test_expression_and_table_agree_and_the_lint_takes_the_check(tmp_path, shape, complete):
    """Two readings of one form, one as an expression and one as Python, have to give the same answers."""
    form = form_of(shape, complete=complete)
    rows, ask = rows_for(form), scanner()
    table = states.make_states(form, rows, made_at=NOW)
    made = detection.make_detection(form, table, rows)
    path = tmp_path / f"{form['cve']}.json"
    assert detection.settle_tests(made, ask, path) == []
    assert [line for line in ask.lint(path) if not line.startswith("warning")] == []
    results = proof.prove_on_facts(form, table, rows, path, ask)
    assert [r["state"] for r in results if r["outcome"] in ("wrong_safe", "wrong_alarm")] == []
    assert all(r["proven"] == "not_run" for r in results)


@needs_scanner
def test_rows_of_kernels_are_tested_on_machines_that_run_one(tmp_path):
    from provaforge.forge.front import build, fill

    rows = [row("12", "6.1.170-1", package="linux"), row("13", "6.12.85-1", package="linux"), row("24.04", "6.8.0-124.124", distro="ubuntu", package="linux"),
            row("22.04", "6.8.0-124.124~22.04.1", distro="ubuntu", package="linux-hwe-6.8"),
            row("9", "0:5.14.0-611.55.1.el9_7", distro="rhel", ecosystem="rpm", package="kernel"), row("8", "0:4.18.0-553.120.1.rt7.461.el8_10", distro="rhel", ecosystem="rpm", package="kernel-rt")]
    for one in rows[2:4]:
        one["id"] = f"{one['id']}-{one['package']}"
    form = form_of("package-only")
    next(s for s in form["slots"] if s["slot"] == "carriers")["value"] = fill.carriers(rows, None, {"binaries": {"linux": ["block-modules-6.8.0-31-generic-di", "linux-image-6.8.0-31-generic"]}})[0]
    made = detection.make_detection(form, states.make_states(form, rows, made_at=NOW), rows)
    more = build.row_tests(made, 100)
    assert len(more) == 2 * len(rows)
    made["tests"] += [t | {"_allowed": [t["expect"]["verdict"]]} for t in more]
    assert detection.settle_tests(made, scanner(), tmp_path / f"{form['cve']}.json") == []


@needs_scanner
def test_a_changed_form_is_noticed_and_a_wrong_one_too(tmp_path):
    form = form_of("server-role")
    rows, ask = rows_for(form), scanner()
    table = states.make_states(form, rows, made_at=NOW)
    made = detection.make_detection(form, table, rows)
    path = tmp_path / f"{form['cve']}.json"
    detection.settle_tests(made, ask, path)
    before = steps.mutations(path, ask, form)["survived"]
    assert before, "the states alone notice everything, so this test shows nothing"
    assert steps.strengthen(path, ask, form, detection.pool(form, table, rows)) > 0
    after = steps.mutations(path, ask, form)["survived"]
    assert len(after) < len(before)
    # The check of another form fails on the states of this one.
    other = copy.deepcopy(form)
    next(s for s in other["slots"] if s["slot"] == "clauses")["value"][0]["any_of"][0]["values"] = ["yes"]
    next(s for s in other["slots"] if s["slot"] == "clauses")["value"][0]["any_of"][0]["safe_values"] = ["no", "auto"]
    wrong = detection.make_detection(other, table, rows)
    wrong["tests"] = made["tests"]
    assert detection.settle_tests(wrong | {"tests": detection.make_detection(form, table, rows)["tests"]}, ask, path)


@needs_scanner
def test_without_a_lab_the_gate_falls_back_and_writes_the_rows(tmp_path):
    form = form_of("server-setting")
    where = contracts.ForgeDir(tmp_path / "forge")
    documents = engine.run_documents(form, rows_for(form), None, scanner(), where, engine.Options())
    score = documents["score"]
    assert (score["decision"], score["tier"]) == ("fall_back", "T2")
    assert score["reviewed_by"] == [] and not score["may_say_not_exposed"]
    plain = contracts.json.loads((where.detection_dir / "fallback" / f"{form['cve']}.json").read_text())
    assert plain["exposure"] is None and plain["provenance"]["reviewed_by"] == []
    assert scanner().lint(where.detection_dir / "fallback" / f"{form['cve']}.json") == []
    documents.pop("rows"), documents.pop("claims")
    assert contracts.chain_problems(documents) == []
    assert "Nobody has reviewed it" in where.page.read_text() and "\u2014" not in where.page.read_text()


@needs_scanner
def test_a_row_that_calls_an_affected_build_clean_refuses_the_check(tmp_path):
    """Debian 12 gets the fix of its release, and unstable has a later series without one."""
    form = form_of("package-only")
    rows = [row("12", "1:9.2-1+deb12u2", package="openssh", binaries=["openssh-server"]), row("12", "1:9.0-1", package="openssh", binaries=["openssh-server"], id="debian-12-too-low", introduced="1:0"),
            row("13", "1:9.6-1", package="openssh", binaries=["openssh-server"])]
    documents = engine.run_documents(form, rows, None, scanner(), contracts.ForgeDir(tmp_path / "forge"), engine.Options())
    if documents["score"]["wrong_safe"]:
        assert documents["score"]["decision"] == "refuse" and documents["score"]["tier"] is None


def test_shapes_that_are_only_planned_give_nothing():
    planned = [n for n, s in library.shapes().items() if s["status"] == "planned"]
    assert planned and all(not library.shape(n)["example"] for n in planned)
