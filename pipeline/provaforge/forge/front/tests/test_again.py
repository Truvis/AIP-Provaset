"""Claims, form and rows made again from what stands before them, and the versions of the pages against the rows of a maker."""

import pytest

from provaforge.forge import contracts
from provaforge.forge.back.kits import recipes
from provaforge.forge.front import again, chain, compare, fill, pages, witness
from provaforge.scope import load_scope
from provaforge.util import read_json, write_json

from .captured import CVE, FIXTURES, handed, work  # noqa: F401 (work is a fixture)
from .material import NOW, both, claim, page, reading
from .test_compare import ROWS


@pytest.fixture
def filled(work, monkeypatch):  # noqa: F811
    monkeypatch.setattr(again, "load_scope", lambda path: load_scope(FIXTURES / "scope.yaml"))
    chain.run(work, CVE, handed(work))
    return work, chain.forge_dir(work, CVE)


def look(work):  # noqa: F811
    document, out = again.claims(work, CVE)
    return out + (again.form(work, CVE, document) if document else []) + again.rows(work, CVE)


def change(path, how):
    document = read_json(path)
    how(document)
    write_json(path, document)


def test_nothing_was_changed(filled):
    assert look(filled[0]) == []


@pytest.mark.parametrize(("name", "how", "why"), [
    ("claims", lambda d: d["claims"][0].update(test="is_not_set"), "the claims are not those that the stored readings give"),
    ("claims", lambda d: d["claims"].pop(), "the claims are not those"),
    ("form", lambda d: next(s for s in d["slots"] if s["slot"] == "check")["value"].update(op="is_not_set"), "the form is not the one that the claims fill: check"),
    ("form", lambda d: d.update(not_read=[{"what": "condition", "claims": [], "why": "x"}]), "the form is not the one that the claims fill: not_read"),
    ("form", lambda d: d["complete_statement"].update(value=False), "complete_statement"),
    ("rows", lambda d: d["rows"][0].update(fixed="1.0-1"), "the rows of the check are not those of the feeds"),
    ("rows", lambda d: d["rows"].pop(0), "not there here"),
])
def test_a_document_that_somebody_changed(filled, name, how, why):
    work, folder = filled  # noqa: F811
    change(getattr(folder, name), how)
    assert any(why in text for text in look(work)), look(work)


def test_rows_that_were_changed_in_both_places(filled):
    """The planted error "fixed too early": forge/rows.json and rows.json say the same, and the feed does not."""
    work, folder = filled  # noqa: F811
    for path in (folder.rows, chain.WorkDir(work).cve(CVE).rows):
        change(path, lambda d: d["rows"][0].update(fixed="1.0-1"))
    assert "rows.json is not what the feeds say" in look(work)[0]


def test_a_reading_that_is_gone(filled):
    work, folder = filled  # noqa: F811
    (folder.readings / "b.json").unlink()
    assert again.claims(work, CVE) == (None, ["the readings behind the claims are not there"])


def test_a_second_reading_that_is_the_first_one(filled):
    work, folder = filled  # noqa: F811
    first = read_json(folder.readings / "a.json")
    change(folder.readings / "b.json", lambda d: d.update(output=first["output"]))
    assert again.claims(work, CVE) == (None, ["the two readings are one answer, word by word, so nobody has read the pages a second time"])


# --- the packages of a maker


class Rows:
    """A scanner that answers by the rows alone."""

    def __init__(self, rows):
        self.rows = rows

    def ask(self, detection, documents):
        from provaforge.versions import compare as order

        out = []
        for facts in documents:
            (name, entry), = ((n, p) for n, p in facts["pkg"].items() if n != "base-files")
            hit = [r for r in self.rows if r["package"] == name and order("deb", entry["version"], r["introduced"]) >= 0 and order("deb", entry["version"], r["fixed"]) < 0]
            out.append("exposed" if hit else "not_affected")
        return out


def maker(*spans, package="mongodb-org-server"):
    return [{"id": f"debian-12-{package}-vendor-{n}", "ecosystem": "deb", "distro": "debian", "release": "12", "package": package, "package_kind": "binary", "introduced": low, "fixed": high, "status": "fixed"} for n, (low, high) in enumerate(spans, 1)]


def said(*entries):
    return {"claims": [{"id": f"c{n:02d}", "kind": kind, "state": "agreed", "about": {"platform": None}, "versions": dict(zip(("from", "before", "through"), versions))} for n, (kind, versions) in enumerate(entries, 1)]}


PAGES = said(("fixed_version", ("7.0.28", None, None)), ("fixed_version", ("6.0.27", None, None)), ("affected_range", ("7.0.0", None, "7.0.26")))


@pytest.mark.parametrize(("rows", "against", "not_compared"), [
    (maker(("6.0", "6.0.27"), ("7.0", "7.0.28")), [], []),
    (maker(("6.0", "6.0.27"), ("7.0", "7.0.25")), ["c01: the pages call 7.0.27 affected, and the rows say nothing about it", "c03: the pages call 7.0.26 affected"], []),
    (maker(("6.0", "6.0.27"), ("7.0", "7.0.30")), ["c01: the pages call 7.0.28 repaired, and the rows say that it is open"], []),
    (maker(("7.0", "7.0.28")), [], ["6.0.26 of mongodb-org-server (c02)"]),  # the maker may not build this branch, so it is no contradiction
])
def test_every_agreed_version_is_asked(rows, against, not_compared, tmp_path):
    got = again.versions(PAGES, rows, Rows(rows), tmp_path / "x.json")
    assert got.asked == 6 and got.not_compared == not_compared
    assert len(got.against) == len(against) and all(any(text in line for line in got.against) for text in against), got.against


def test_without_a_package_of_the_maker_nothing_is_asked(tmp_path):
    assert again.versions(PAGES, ROWS, None, tmp_path).asked == 0


# --- a sentence that two readers turn round


ON = "In non-default configurations where the GSSAPIKeyExchange setting is enabled, a remote attacker could crash the server."


@pytest.mark.parametrize(("quote", "op", "turned"), [
    (ON, "is_off", True), (ON, "is_on", False), ("disable GSSAPIKeyExchange in the configuration", "is_on", True), ("when GSSAPIKeyExchange is not enabled", "is_on", True),
    ("when GSSAPIKeyExchange is not disabled", "is_on", False), ("GSSAPIKeyExchange decides", "is_off", False), ("GSSAPIKeyExchange can be enabled or disabled", "is_off", False), (ON, "equals", False),
])
def test_the_words_around_a_switch(quote, op, turned):
    assert pages.turned_round(quote, ["gssapikeyexchange"], op) is turned


def test_two_readers_who_make_the_same_mistake_are_asked_about_it():
    wrong = claim("precondition", ON, setting="GSSAPIKeyExchange", test="is_off", values=["no"], program="sshd")
    given = [page("https://example.org/a", f"CVE-2026-3497: a flaw.\n\n{ON}")]
    document = compare.compare("CVE-2026-3497", given, both("CVE-2026-3497", given, reading(wrong), reading(wrong)), made_at=NOW)
    (open_,) = compare.open_differences(document)
    assert open_["field"] == "direction" and document["claims"][0]["state"] == "open"
    (question,) = compare.questions(document, given)
    assert "is_off" not in question.task and "opposite" not in question.task, "the third reader is not told what is doubted"
    right = compare.compare("CVE-2026-3497", given, both("CVE-2026-3497", given, *[reading(wrong | {"test": "is_on", "values": ["yes"]})] * 2), made_at=NOW)
    assert compare.open_differences(right) == []


# --- what holds without a setting


def test_a_default_that_was_read_in_the_source_goes_before_a_conclusion():
    bands = fill.known_default("mongod", "net.compression.compressors")
    assert [(b["from"], b["value"]) for b in bands] == [(None, None), ("3.6", "snappy"), ("4.1", None), ("4.2", "snappy,zstd,zlib")]
    assert fill.known_default("mongod", "net.port") is None and fill.known_default(None, "x") is None
    lines = []
    check, used = fill.check_of([], [{"id": "c01", "setting": "net.compression.compressors", "test": "contains", "values": ["zlib"]}], "mongod", set(), lines)
    assert check["default"] == bands and used == ["c01"] and "was read in the source code of mongod" in lines[0]


def test_every_entry_of_the_defaults_is_a_chain_with_its_source():
    from provaforge.forge import templates

    for (program, setting), entry in fill._defaults().items():
        assert templates._is_a_chain(entry["bands"]), setting
        assert program in fill.instance_programs() and all(source["url"].startswith("https://") and source["versions"] and source["words"] for source in entry["read_in"])


@pytest.mark.parametrize(("quote", "value", "wanted"), [
    ("affecting non-default configurations with the GSSAPIKeyExchange setting enabled.", "yes", False), ("X is enabled by default", "yes", True), ("In the default configuration X is on", "on", True), ("not by default: X is on", "on", False),
])
def test_a_configuration_that_is_not_the_default_names_none(quote, value, wanted):
    assert pages.names_a_default(quote, value) is wanted and pages.about_unset(quote) is wanted


def test_an_opening_default_needs_a_sentence_about_machines_without_the_setting():
    """Both readers wrote "the default is yes" beside a quote that says the opposite, and every healthy server without the setting was called open."""
    def band(quote, basis):
        document = {"id": "c06", "kind": "default", "state": "agreed", "setting": "GSSAPIKeyExchange", "test": "is_on", "values": ["yes"], "versions": None, "basis": basis, "about": {"platform": None, "program": "sshd", "package": None, "module": None, "role": None, "service": None},
                    "statement": "x", "sources": [{"page": 1, "quote": quote}], "completeness": "unclear", "place": None}
        return fill._band([document], [document], set(), [], {"key": "gssapikeyexchange", "op": "is_on", "values": [], "safe_values": [], "default": []})[0]["value"]

    assert band("affecting non-default configurations with the GSSAPIKeyExchange setting enabled.", "quoted") is None
    assert band("All sshd without GSSAPIKeyExchange are vulnerable.", "quoted") == "yes" and band("All sshd without GSSAPIKeyExchange are vulnerable.", "model") is None


# --- what the check leaves out


def test_a_form_says_what_it_does_not_read():
    text = "CVE-2099-0001: a flaw in Samba.\n\nThe server smbd is open where vfs objects has fruit and ea support is yes."
    needs = lambda setting, **more: claim("precondition", "The server smbd is open where vfs objects has fruit and ea support is yes.", setting=setting, program="smbd", **more)  # noqa: E731
    given = [page("https://example.org/a", text)]
    rows = [ROWS[0] | {"package": "samba", "fixed": "2:4.17.12-1"}]
    both_ = [needs("vfs objects", test="contains", values=["fruit"], group="A", joined="all"), needs("ea support", test="is_on", values=["yes"], group="A", joined="all")]
    document = compare.compare("CVE-2099-0001", given, both("CVE-2099-0001", given, *[reading(*both_, shape="setting-combination")] * 2), made_at=NOW)
    form = fill.fill(document, rows, made_at=NOW)
    if form["shape"]["id"] == "setting-combination":
        assert any("section global" in line for line in form["known_limits"]) and form["not_read"] == []
    words = [both_[0], needs("ea support", test="other", group="A", joined="all")]
    document = compare.compare("CVE-2099-0001", given, both("CVE-2099-0001", given, *[reading(*words, shape="setting-combination")] * 2), made_at=NOW)
    form = fill.fill(document, rows, made_at=NOW)
    assert "c02" in [name for entry in form["not_read"] for name in entry["claims"]], "whatever the line for a person says about it"
    contracts.require("form", form)


# --- a reader who sees only the sentences and the words of the program


def test_the_witness_is_told_what_holds_where_nothing_is_set():
    """Two commands of one program: what is set, and what it takes otherwise. Nothing tells the reader what the lab thinks."""
    unset = recipes()["mongod-none"]["default"]
    shown = [{"command": "mongod --outputConfig", "output": "", "ok": True}, {"command": unset, "output": "compressors\tsnappy,zlib", "ok": True}, {"command": "pgrep -f mongod", "output": "status 0", "ok": True}]
    proof = {"results": [{"state": "not-set", "proven": "yes", "truth": "exposed", "proof": shown}]}
    claims = {"cve": "CVE-2099-0001", "claims": [], "evidence": {"pages": []}}
    _, machines, truth = witness.task(claims, proof)
    assert truth == {"1": "open"} and "open" not in machines and "exposed" not in machines and "pgrep" not in machines
    assert "# what is set\n$ mongod --outputConfig\n(it printed nothing)" in machines and f"# what the program takes where nothing is set\n$ {unset[:100]}" in machines
    assert witness.against({"machines": [{"machine": 1, "is": "cannot_tell", "why": ""}]}, truth) and not witness.against({"machines": [{"machine": 1, "is": "open", "why": ""}]}, truth)


def test_a_condition_that_both_readers_name_and_no_page_has():
    """Two readers wrote "and UsePAM has to be on", and the name stands on no page. Code threw both away, and the check looked as if nothing was missing."""
    first = claim("precondition", ON, setting="GSSAPIKeyExchange", test="is_on", values=["yes"], program="sshd")
    second = first | {"setting": "UsePAM", "statement": "UsePAM has to be on as well."}
    given = [page("https://example.org/a", f"CVE-2026-3497: a flaw.\n\n{ON}")]

    def form(a, b):
        document = compare.compare("CVE-2026-3497", given, both("CVE-2026-3497", given, reading(*a), reading(*b)), made_at=NOW)
        contracts.require("claims", document)
        return fill.fill(document, ROWS, made_at=NOW)

    (entry,) = form([first, second], [first, second])["not_read"]
    assert entry["what"] == "condition" and "UsePAM has to be on as well" in entry["why"] and "thrown away" in entry["why"]
    assert form([first, second], [first])["not_read"] == [], "what one reader alone invents is not waited for"
    bad_quote = first | {"quote": "GSSAPIKeyExchange is enabled and the moon is full."}
    assert form([first, bad_quote], [first, bad_quote])["not_read"] == [], "the check reads this setting already"
