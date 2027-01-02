"""The worked example fits the schemas and the checks across files, and broken copies of it do not."""

import copy
import json

import pytest
from jsonschema import Draft202012Validator

from provaforge.forge import contracts, library
from provaforge.schemas import DETECTION_REF, find_schema_dir, schema_errors

EXAMPLES = find_schema_dir() / "forge" / "examples"
NAMES = ("reading", "answer", "claims", "form", "states", "proof", "attacks", "score", "workorders")


def example(name):
    return json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.fixture
def chain():
    return {name: example(name) for name in ("claims", "form", "states", "proof", "attacks", "score")}


@pytest.mark.parametrize("path", sorted((find_schema_dir() / "forge").glob("*.schema.json")), ids=lambda p: p.stem)
def test_schemas_are_schemas(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(document)
    assert document["$id"] == contracts.BASE_URL + path.name


@pytest.mark.parametrize("name", NAMES)
def test_example_is_valid(name):
    assert contracts.errors(name, example(name)) == []


def test_example_belongs_together(chain):
    assert contracts.form_problems(chain["form"], chain["claims"]) == []
    assert contracts.states_problems(chain["states"], chain["form"]) == []
    assert contracts.chain_problems(chain) == []
    detection = example("detection")
    assert schema_errors(DETECTION_REF, detection) == []
    assert contracts.digest(detection) == chain["score"]["inputs"]["detection_sha256"]


def test_example_was_reviewed_by_nobody(chain):
    assert chain["score"]["reviewed_by"] == [] and example("detection")["provenance"]["reviewed_by"] == []
    chain["score"]["reviewed_by"] = ["somebody"]
    assert contracts.errors("score", chain["score"])


@pytest.mark.parametrize("name", ["claims", "form", "states", "proof", "attacks"])
def test_a_changed_document_breaks_the_chain(chain, name):
    chain[name]["made_at"] = "2026-12-26T00:00:00Z"
    assert contracts.chain_problems(chain)


def test_a_wrong_safe_answer_is_never_accepted(chain):
    chain["score"] |= {"decision": "accept_for_review", "wrong_safe": [{"where": "attack", "name": "x", "answer": "not_affected", "cause": None}]}
    assert "a wrong safe answer and no refusal" in contracts.chain_problems(chain)


# --- what the provider gets


@pytest.mark.parametrize("name", ["reading", "answer"])
def test_output_schema_is_one_that_the_provider_takes(name):
    document = contracts.provider_schema(name)
    assert contracts.provider_problems(document) == []
    anthropic = pytest.importorskip("anthropic")
    # The SDK takes out what structured output does not know. Nothing may be lost.
    assert anthropic.transform_schema(document) == document


def test_provider_check_finds_what_would_be_refused():
    bad = {"type": "object", "properties": {"a": {"type": "string", "maxLength": 3}}, "required": []}
    assert len(contracts.provider_problems(bad)) == 3


def test_both_output_schemas_have_the_same_claim():
    assert contracts.schema("reading")["$defs"] == contracts.schema("answer")["$defs"]
    ready = [name for name, shape in library.shapes().items() if shape["status"] != "planned"]
    assert contracts.schema("reading")["properties"]["shape"]["enum"] == ready


# --- claims of a reader

TEXT = ("Exampled up to and including 7.1 with `share_all on` is vulnerable. Exampled with `share_all off` is not vulnerable. "
        "The bug is fixed in 7.2.")
PAGES = [{"url": "https://example.org/a", "text": TEXT}, {"url": "https://example.org/b", "text": "Nothing about it on this page."}]


def claim(**change):
    out = dict.fromkeys(contracts.schema("reading")["$defs"]["claim"]["required"])
    return out | {"kind": "precondition", "statement": "s", "document": 1, "quote": "with `share_all on` is vulnerable", "basis": "quoted",
                  "completeness": "unclear", "program": "exampled", "setting": "share_all", "test": "is_on", "values": ["on"]} | change


def test_a_claim_with_its_quote_stands():
    assert contracts.claim_problem(claim(), PAGES) is None


@pytest.mark.parametrize(("change", "says"), [
    ({"quote": "with `share_all yes` is vulnerable"}, "does not appear"),
    ({"document": 2}, "does not appear"),
    ({"document": 3}, "not in the packet"),
    ({"setting": "share_everything"}, "stands in no document"),
    ({"before_version": "7.3"}, "the version '7.3' stands in no document"),
])
def test_an_invention_is_thrown_away(change, says):
    assert says in contracts.claim_problem(claim(**change), PAGES)


# --- forms


def refused(form, claims=None):
    return " ".join(contracts.form_problems(form, claims))


@pytest.mark.parametrize("name", [n for n, s in library.shapes().items() if s["example"]])
def test_every_shape_has_a_form_to_test_with(name):
    assert contracts.form_problems(contracts.example_form(name)) == []


def test_a_form_needs_its_slots(chain):
    form = chain["form"]
    form["slots"] = [slot for slot in form["slots"] if slot["slot"] != "check"]
    assert "'check' is empty" in refused(form)


def test_a_form_takes_no_open_claim(chain):
    claims = chain["claims"]
    next(c for c in claims["claims"] if c["id"] == "c05")["state"] = "open"
    chain["form"]["claims_sha256"] = contracts.digest(claims)
    assert "c05 is open" in refused(chain["form"], claims)


def test_not_exposed_needs_a_complete_statement(chain):
    claims = chain["claims"]
    next(c for c in claims["claims"] if c["id"] == "c07")["completeness"] = "example"
    chain["form"]["claims_sha256"] = contracts.digest(claims)
    assert "no claim behind it is complete" in refused(chain["form"], claims)


def test_a_model_claim_makes_the_form_a_model_form(chain):
    claims = chain["claims"]
    next(c for c in claims["claims"] if c["id"] == "c04")["basis"] = "model"
    chain["form"]["claims_sha256"] = contracts.digest(claims)
    assert "origin is quoted" in refused(chain["form"], claims)


def test_a_pattern_has_to_pass_the_examples_of_the_documents():
    entry = library.shape("rule-text")["example"]
    assert contracts._example_problems(entry["rules"], entry["examples"]) == []
    wrong = copy.deepcopy(entry)
    wrong["rules"][0]["match"][0]["pattern"] = "^/new"
    assert len(contracts._example_problems(wrong["rules"], wrong["examples"])) == 2


# --- states


def test_a_state_that_allows_what_it_forbids(chain):
    states = chain["states"]
    states["states"][0]["never"].append(states["states"][0]["answers"]["live_root"][0])
    assert "on its never list" in " ".join(contracts.states_problems(states))


def test_states_of_a_form_without_a_complete_statement(chain):
    chain["states"]["may_say_not_exposed"] = False
    assert "which this form may not say" in " ".join(contracts.states_problems(chain["states"]))


def test_states_answer_all_questions(chain):
    chain["states"]["states"] = [s for s in chain["states"]["states"] if s["covers"] != "unreadable"]
    assert "no state and no reason for 'unreadable'" in contracts.states_problems(chain["states"])


def test_an_attribute_of_xml_is_named_by_its_page_without_the_element():
    """Of the second set after the first blind trial: Tomcat and Connector@address. The page writes address="127.0.0.1"."""
    pages = [PAGES[0] | {"text": PAGES[0]["text"] + "\n\nBind the connector with address set to the machine itself."}]
    said = claim(setting="Connector@address", quote="Bind the connector with address set to the machine itself.", values=[])
    assert contracts.claim_problem(said, pages) is None
    assert "stands in no document" in contracts.claim_problem(said | {"setting": "Connector@secretRequired"}, pages)


def test_the_engine_has_the_same_hash_wherever_its_tree_lies(tmp_path):
    """The clone makes a score, and the last gate reads it from the clean tree below the clone. Both are one commit, and the gate called it another engine."""
    def tree(at, text="x = 1\n"):
        for name, inner in (("pipeline/a.py", text), ("pipeline/front/b.yaml", "a: 1\n"), ("pipeline/front/tests/test_a.py", str(at)), ("schema/c.schema.json", "{}"), ("schema/forge/d.schema.json", "{}"), ("schema/forge/e.json", str(at))):
            (at / name).parent.mkdir(parents=True, exist_ok=True)
            (at / name).write_text(inner)
        return at

    clone, clean = tree(tmp_path), tree(tmp_path / "work/gate")
    one = contracts.code_of(clone / "pipeline", clone / "schema")
    assert one == contracts.code_of(clean / "pipeline", clean / "schema") == contracts.code_of(clean / "pipeline", clone / "schema")
    assert one != contracts.code_of(tree(tmp_path / "other", "x = 2\n") / "pipeline", clone / "schema")
    (clean / "schema/c.schema.json").write_text('{"a": 1}')
    assert one != contracts.code_of(clean / "pipeline", clean / "schema")
    assert contracts.code_sha256() == contracts.code_of(find_schema_dir().parent / "pipeline/provaforge", find_schema_dir())
