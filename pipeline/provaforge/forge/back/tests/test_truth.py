"""What is true on a machine of the lab: said by the program and by both readings, never by the form that is tried there."""

import json
from dataclasses import replace

import pytest

from provaforge.forge.back import container, kits, library, proof, prove_states, states
from provaforge.forge.back.attacks import Case
from provaforge.forge.back.container import BUSY, NOBODY_KNOWS, Lab, Outcome, Records
from provaforge.forge.front.said import Said, holds

NO_ONE = {"program": None, "package": None, "module": None, "role": None, "service": None, "platform": None}


def claim(number, kind, setting=None, test=None, values=(), *, quote="", lists=(), basis="quoted", statement="A sentence.", state="agreed", versions=None, **about):
    return {"id": f"c{number:02d}", "kind": kind, "state": state, "readers": ["a", "b"], "setting": setting, "test": test, "values": list(values), "versions": versions, "basis": basis, "completeness": "unclear", "statement": statement,
            "about": NO_ONE | {"program": "sshd"} | about, "sources": [{"page": 1, "quote": quote}], "lists": [{"reader": r, "name": n, "joined": j} for r in ("a", "b") for n, j in lists], "place": None, "group": None}


def said(*claims, shape="server-setting"):
    return Said({"claims": list(claims), "shape": {"chosen": shape}})


def shows(**settings):
    return {key: [{"value": value}] for key, value in settings.items()}


GSSAPI = [claim(1, "precondition", "GSSAPIKeyExchange", "is_on", ["yes"], quote="where the GSSAPIKeyExchange setting is enabled"), claim(2, "mitigation", "GSSAPIKeyExchange", "is_off", ["no"], quote="GSSAPIKeyExchange no")]


# --- what the pages say


@pytest.mark.parametrize(("op", "values", "value", "wanted"), [
    ("is_on", [], "yes", True), ("is_on", [], "No", False), ("is_on", [], "maybe", None), ("is_off", [], "off", True), ("equals", ["no", "auto"], "AUTO", True), ("equals", ["0"], "1", False),
    ("contains", ["zlib"], "snappy,zstd,zlib", True), ("contains", ["zlib"], "snappy, zlibx", False), ("contains_not", ["zlib"], "snappy", True), ("contains", ["%u"], "/bin/x '%u'", True), ("contains", ["%u"], "/bin/x %%u", False),
    ("matches", ["^(yes|no)$"], "no", True), ("matches", ["("], "no", None), ("is_set", [], "", True), ("is_not_empty", [], "", False), ("not_equals", ["cups"], "lprng", True), ("other", ["x"], "x", None),
])  # fmt: skip
def test_a_test_of_a_claim_on_a_value(op, values, value, wanted):
    assert holds(op, values, value) is wanted


def test_open_shut_and_what_nobody_says():
    it = said(*GSSAPI)
    assert it.keys == ("gssapikeyexchange",)
    assert [it.means(shows(gssapikeyexchange=v)).means for v in ("yes", "no", "perhaps")] == ["open", "safe", "unknown"]
    assert it.means({}).means == "unknown" and "neither the program nor a page" in it.means({}).why
    assert it.means({}, {"gssapikeyexchange": "yes"}).means == "open", "the program says what holds without it"


def test_a_condition_in_words_only_leaves_every_machine_unknown():
    it = said(*GSSAPI, claim(3, "precondition", None, "other", statement="A broad pattern of users is allowed.", lists=[("a", "all")]))
    assert it.means(shows(gssapikeyexchange="yes")).means == "unknown"
    assert it.means(shows(gssapikeyexchange="no")).means == "safe", "a part that has to hold does not, whatever the other one is"


@pytest.mark.parametrize(("joined", "only_one", "both"), [("all", "safe", "open"), ("any", "open", "open"), (None, "unknown", "open")])
def test_two_settings_and_how_the_readers_join_them(joined, only_one, both):
    lists = [("a", joined)] if joined else []
    it = said(claim(1, "precondition", "One", "is_on", ["yes"], lists=lists), claim(2, "precondition", "Two", "is_on", ["yes"], lists=lists), shape="setting-combination")
    assert it.means(shows(one="yes", two="no")).means == only_one and it.means(shows(one="yes", two="yes")).means == both


def test_a_second_condition_that_the_form_leaves_out_is_still_one():
    """The planted error "left_out": both readers have UsePAM, and no slot of the form does."""
    it = said(*GSSAPI, claim(3, "precondition", "UsePAM", "is_on", ["yes"], lists=[("a", "all")]))
    assert it.keys == ("gssapikeyexchange", "usepam") and it.means(shows(gssapikeyexchange="yes", usepam="no")).means == "safe"


def test_only_what_both_have_counts():
    it = said(claim(1, "precondition", "GSSAPIKeyExchange", "is_on", state="one_reader"), claim(2, "precondition", "Port", "equals", ["22"], state="open"))
    assert it.parts == [] and it.means(shows(port="22")).means == "unknown"


def test_a_sentence_about_the_default_counts_and_a_conclusion_does_not():
    plain = claim(3, "default", "GSSAPIKeyExchange", "equals", ["no"], quote="By default GSSAPIKeyExchange is no.")
    guessed = claim(3, "default", "GSSAPIKeyExchange", "equals", ["yes"], quote="affecting non-default configurations with the GSSAPIKeyExchange setting enabled.")
    assert said(*GSSAPI, plain).means({}).means == "safe"
    assert said(*GSSAPI, guessed).means({}).means == "unknown" and said(*GSSAPI, plain | {"basis": "model"}).means({}).means == "unknown"


# --- the lab: the words of the program, and nothing of the form


CHECK = {"key": "gssapikeyexchange", "op": "is_on", "values": [], "safe_values": [], "default": [{"from": None, "before": None, "value": None}]}


def kit_of(check=None, claims=GSSAPI, name="sshd-debian"):
    form = {"shape": {"id": "server-setting"}, "slots": [{"slot": "program", "value": "sshd"}, {"slot": "check", "value": CHECK | (check or {})}]}
    return next(k for k in kits.for_form(form, None, said(*claims)) if k.name == name)


def machine(shown, **more):
    return {"failed": "", "shown": shown, "up": 0, "version": "OpenSSH_9.2", "default": "\n", "says": "", "status": None, "missing": 0} | more


def read(kit, raw, state="set-to-vulnerable"):
    word, running, case = prove_states.machine_for(kit, state)[0]
    lab = Lab.__new__(Lab)
    return lab._read(kit, case, raw)


def test_a_right_form_is_proven():
    kit = kit_of()
    assert read(kit, machine("gssapikeyexchange\tyes\n")).truth == "exposed"
    assert read(kit, machine("gssapikeyexchange\tno\n"), "set-to-safe").truth == "not_exposed" and read(kit, machine("gssapikeyexchange\tno\n"), "not-set").truth == "not_exposed"


@pytest.mark.parametrize(("check", "shown"), [
    ({"op": "is_off"}, "gssapikeyexchange\tno\n"),  # the condition is turned round
    ({"key": "passwordauthentication"}, "gssapikeyexchange\tno\npasswordauthentication\tyes\n"),  # another setting of the same program
    ({"key": "gssapikeyexchang"}, "gssapikeyexchange\tno\n"),  # a spelling mistake
    ({"op": "equals", "values": ["no"], "default": [{"from": None, "before": None, "value": "no"}]}, "gssapikeyexchange\tno\n"),
])
def test_a_form_that_says_something_else_than_the_pages_proves_no_open_machine(check, shown):
    """The form chooses how the machine is built. Whether it is open then, it does not say."""
    kit = kit_of(check)
    assert "gssapikeyexchange" in kit.look("") and check.get("key", "gssapikeyexchange") in kit.look("")
    got = read(kit, machine(shown))
    assert not got.reached and got.harmless and "call this machine safe" in got.why_not
    if check.get("key") != "gssapikeyexchang":
        assert kit.material.means(kit.settings(shown), "9.2", "deb") == "open", "by its own form it was open"


def test_nobody_knows_is_no_proof():
    """MongoDB as it comes: the test command shows nothing, no page states the default. Before, such a machine counted as proven."""
    mongo = [claim(1, "precondition", "net.compression.compressors", "contains", ["zlib"], program="mongod"), claim(2, "mitigation", "net.compression.compressors", "contains_not", ["zlib"], program="mongod")]
    form = {"shape": {"id": "server-setting"}, "slots": [{"slot": "program", "value": "mongod"}, {"slot": "check", "value": CHECK | {"key": "net.compression.compressors", "op": "contains", "values": ["zlib"], "safe_values": ["*"]}}]}
    kit = kits.for_form(form, {"mongodb-debian": {"tag": "x", "release": "debian 12", "version": "8.2.2"}}, said(*mongo))[0]
    got = read(kit, machine("\n"), "not-set")
    assert not got.reached and got.why_not.startswith(NOBODY_KNOWS) and got.truth is None
    # The program's own list of options says it, and then the machine is open.
    shown = read(kit, machine("\n", default="net.compression.compressors\tsnappy,zstd,zlib\n"), "not-set")
    assert (shown.reached, shown.truth) == (True, "exposed")
    assert kit.default and "--help" in kit.default


def test_without_claims_the_form_has_to_do():
    """The known set of the benchmark has forms and no claims. Such a check never passes the gate."""
    kit = kit_of()
    kit.said = None
    assert read(kit, machine("gssapikeyexchange\tyes\n")).truth == "exposed"


# --- machines that did not come up


@pytest.mark.parametrize(("more", "lost", "refused"), [
    ({"up": 1}, True, False),  # it does not run and did not say why: a busy computer looks like this
    ({"up": 1, "status": 1, "says": "error: bad value"}, False, True),
    ({"up": 1, "status": 0, "says": ""}, True, False),
    ({"up": 1, "status": 137, "says": "Killed"}, True, False),
    ({"up": 1, "status": 1, "says": "Job for sshd.service failed because a timeout was exceeded."}, True, False),
    ({"failed": f"{BUSY} the state was not built in 240 seconds"}, True, False),
])
def test_a_slow_lab_is_no_refusal(more, lost, refused):
    got = read(kit_of(), machine("gssapikeyexchange\tyes\n", **more))
    assert (got.reached, got.lost, got.refused) == (False, lost, refused)


def test_the_program_is_waited_for_and_looked_at_twice(tmp_path):
    import subprocess

    flag = tmp_path / "up"
    late = subprocess.Popen(["sh", "-c", f"sleep 1; touch {flag}"])
    assert subprocess.run(["sh", "-c", f"( {container.until(f'test -e {flag}')} )"]).returncode == 0
    late.wait()
    assert subprocess.run(["sh", "-c", f"( {container.until('false', 2)} )"]).returncode == 1
    once = f"test -e {flag} && rm {flag}"  # a program that ends right after its start
    assert subprocess.run(["sh", "-c", f"( {container.until(once, 2)} )"]).returncode == 1


def test_every_recipe_can_be_started_once_more():
    import subprocess

    for name in kits.recipes():
        entry = kits.recipes()[name]
        kit = kits.Kit(name=name, material=None, **{k: v for k, v in entry.items() if k not in ("prefer", "shut", "words")})
        script = kit.once_more()
        assert subprocess.run(["sh", "-n"], input=script, text=True).returncode == 0 and "exit $s" in script, name


def attacks(results, tmp_path):
    from provaforge.forge.back.attacks import rows as rows_module

    from .helpers import form_of, rows_for

    form = form_of("server-setting")
    path = tmp_path / "CVE-2099-0001.json"
    path.write_text(json.dumps({"id": "CVE-2099-0001", "applicability": {"rows": rows_for(form)}, "exposure": {"expr": "true"}, "mitigations": [], "requires": []}))

    class Silent:
        def version(self): return "scanner 1"  # noqa: E704
        def ask(self, path, documents): return ["version_unknown"] * len(documents)  # noqa: E704

    kit = kit_of()
    return library.attack(path, form, rows_for(form), Silent(), know=rows_module.Knowledge(), lists=rows_module.Published(None), made_at="2027-01-01T00:00:00Z", machines=[{"kit": kit, "spots": [], "results": [(("safe", "stopped"), r) for r in results], "lost": []}])


def test_one_machine_does_not_speak_for_those_that_the_lab_lost(tmp_path):
    """58 of 73 machines ran out of time, and every class was "held"."""
    some = [Case("invisible-characters", "zero byte", f"text {n}", "", "") for n in range(3)]
    up = Outcome(some[0], True, "exposed", [], {"live_root": "exposed"})
    lost = Outcome(some[1], False, None, [], why_not=f"{BUSY} the state was not built in 240 seconds", lost=True)
    refused = Outcome(some[2], False, None, [], why_not="the program does not start with this text. It ends with status 1", refused=True)
    of = lambda *results: next(c for c in attacks(results, tmp_path)["classes"] if c["class"] == "invisible-characters")  # noqa: E731
    whole = of(up, refused)
    assert whole["status"] == "held" and whole["machines"] == {"wanted": 2, "came_up": 1, "refused": 1, "not_open": 0, "not_known": 0, "other": 0, "lost": 0}
    half = of(up, lost, refused)
    assert half["status"] == "not_run" and half["machines"]["lost"] == 1 and "1 of 3 machines were lost by the lab" in half["why"]


class Stub:
    """A lab that gives back one outcome for each state."""

    def __init__(self, outcome):
        self.outcome, self.inside, self.images = outcome, {}, {}

    def wait(self): ...
    def has(self, kit): return True  # noqa: E704
    def image(self, kit): return kit.image  # noqa: E704

    def run(self, kit, base, cases, detections):
        return {detections[0].stem: [self.outcome(kit, cases[0])]}


def table(*names):
    return {"states": [{"id": name, "level": "container", "truth": {"is": "by_test"}, "answers": {"live_root": ["affected_exposure_unknown"]}, "limit": False, "never": []} for name in names]}


def blank(*names):
    return [{"state": name, "proven": "not_run", "proof": [], "runs": [], "outcome": "not_run", "why_not": None} for name in names]


def test_a_program_that_was_slow_does_not_make_a_state_impossible(tmp_path):
    names = prove_states.TEXTS
    slow = Stub(lambda kit, case: Outcome(case, False, None, [], why_not=container.SILENT, lost=True))
    for entry in prove_states.on_machines(slow, [kit_of()], table(*names), blank(*names), tmp_path / "x.json"):
        assert entry["lost"] and "cannot_exist" not in entry and entry["proven"] == "no"
    refuses = Stub(lambda kit, case: Outcome(case, False, None, [], why_not="the program does not start with this text. It ends with status 1", refused=True))
    assert all(entry["cannot_exist"] for entry in prove_states.on_machines(refuses, [kit_of()], table(*names), blank(*names), tmp_path / "x.json"))


def test_a_reason_is_one_line(tmp_path):
    """A form with a setting of another program: the scanner says no in two lines, and the whole run ended with an error about a schema."""
    answer = f"{BUSY} facts: lint errors\nprovaset facts: key \"ssl_protocols\" must be a keyword\x1b[0m"
    (entry,) = prove_states.on_machines(Stub(lambda kit, case: Outcome(case, False, None, [], why_not=answer, lost=True)), [kit_of()], table("not-set"), blank("not-set"), tmp_path / "x.json")
    assert "\n" not in entry["why_not"] and "must be a keyword" in entry["why_not"] and "\x1b" not in entry["why_not"]
    lost = Outcome(Case("invisible-characters", "zero byte", "text", "", ""), False, None, [], why_not=answer, lost=True)
    assert all("\n" not in (c.get("why") or "") for c in attacks([lost], tmp_path)["classes"])


def test_the_default_of_the_form_is_laid_beside_the_program(tmp_path):
    lab = Stub(lambda kit, case: Outcome(case, True, "not_exposed", [{"command": case.look[:480], "output": "gssapikeyexchange\tno", "as_wanted": True}]))
    lab.inside = {"ssh-vuln-off": ("", "9.2")}
    wrong = kit_of({"default": [{"from": None, "before": None, "value": "yes"}]})
    (got,) = prove_states.defaults(lab, [wrong], tmp_path / "x.json")
    assert (got["program"], got["form"], got["words"]) == ("safe", "open", "gssapikeyexchange no")
    assert prove_states.defaults(lab, [kit_of()], tmp_path / "x.json")[0]["form"] == "unknown"


# --- the judge


def test_only_if_about_the_plain_open_machine_is_too_weak():
    U = "affected_exposure_unknown"
    assert proof.judge("exposed", U, ["exposed"], limit=False) == "too_weak" and proof.judge("exposed", "version_unknown", ["exposed"], limit=False) == "too_weak"
    assert proof.judge("exposed", U, ["exposed", U], limit=False) == "accepted", "where a file is closed or too large an unknown is honest"
    by_test = {"id": "not-set", "truth": {"is": "by_test"}, "answers": {"live_root": [U], "offline": [U]}}
    assert states.allowed(by_test, "live_root", "exposed") == ["exposed"] and states.allowed(by_test, "offline", "exposed") == ["exposed", U]
    assert states.allowed(by_test | {"id": "odd-spelling"}, "live_root", "exposed") == ["exposed", U]
    may = by_test | {"id": "odd-spelling", "answers": {"live_root": ["affected_not_exposed", U]}}
    assert states.allowed(may, "live_root", "exposed") == ["exposed"], "a check that may call the safe twin safe has read the file"


# --- the records, and the second look at them


class Answers:
    """A scanner that knows the setting, and counts how often it was asked."""

    def __init__(self):
        self.asked = 0

    def version(self): return "scanner 1"  # noqa: E704

    def ask(self, path, documents):
        self.asked += len(documents)
        return [d["says"] for d in documents]


def test_a_finished_machine_is_read_again_and_nothing_else_is(tmp_path):
    kit, case, path = kit_of(), prove_states.machine_for(kit_of(), "set-to-vulnerable")[0][2], tmp_path / "CVE-2026-3497.json"
    path.write_text(json.dumps({"requires": ["x"]}))
    lab = Lab.__new__(Lab)
    lab.kept, lab.images, lab.image_prefix, lab.scanner, lab.ids, lab.inside = tmp_path / "lab", {}, "p", Answers(), {"p/ssh-vuln-off:lab": "sha256:1"}, {}
    raw = machine("gssapikeyexchange\tyes\n") | {"facts": {path.stem: {view: {"says": "exposed"} for view in case.views}}, "marker": {path.stem: False}, "seconds": 3}
    lab._note_images()
    lab._keep(lab._key(kit, "base", case, [path]), raw)
    got = lab._kept(kit, "base", case, [path])[path.stem]
    assert (got.reached, got.truth, set(got.answers.values())) == (True, "exposed", {"exposed"}) and got.machine == lab._key(kit, "base", case, [path])
    assert lab._kept(kit, "another base", case, [path]) is None

    records = Records.__new__(Records)
    records.__dict__ |= lab.__dict__ | {"missed": [], "used": set(), "_verdict_of": {}, "scanner": Answers()}
    done = records.run(kit, "base", [case, replace(case, make="another")], [path])[path.stem]
    assert done[0].answers == got.answers and records.missed == [case.id] and done[1].lost
    # Another check, another image, or a record of it that is gone: then there is no record of this machine.
    path.write_text(json.dumps({"requires": ["y"]}))
    assert records._kept(kit, "base", case, [path]) is None
    path.write_text(json.dumps({"requires": ["x"]}))
    records.ids = {"p/ssh-vuln-off:lab": "sha256:2"}
    assert records._kept(kit, "base", case, [path]) is None


def test_the_answer_comes_from_the_facts_and_not_from_the_record(tmp_path):
    """Somebody writes another answer, another truth and another outcome into the record. None of them is read."""
    kit, case, path = kit_of(), prove_states.machine_for(kit_of(), "set-to-safe")[0][2], tmp_path / "CVE-2026-3497.json"
    path.write_text("{}")
    lab = Lab.__new__(Lab)
    lab.kept, lab.images, lab.image_prefix, lab.scanner, lab.ids, lab.inside = tmp_path / "lab", {}, "p", Answers(), {"p/ssh-vuln-off:lab": "sha256:1"}, {}
    raw = machine("gssapikeyexchange\tno\n") | {"facts": {path.stem: {view: {"says": "exposed"} for view in case.views}}, "marker": {}, "seconds": 3, "answers": {"live_root": "affected_exposure_unknown"}, "truth": "exposed", "outcome": "as_wanted"}
    lab._keep(lab._key(kit, "base", case, [path]), raw)
    got = lab._kept(kit, "base", case, [path])[path.stem]
    assert (got.truth, got.answers["live_root"]) == ("not_exposed", "exposed") and library.outcome_of(got)[0] == "wrong_alarm"
