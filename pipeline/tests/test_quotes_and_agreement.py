"""Verbatim quote verification and the field-by-field agreement check."""

from __future__ import annotations

import copy
import json

import pytest
from conftest import FIXTURES, run_stages

from provaforge.catalogue import load_catalogue
from provaforge.extract import compare_drafts, quote_problem, validate_draft
from provaforge.research import load_evidence

URL = "https://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html"
DOCS = [
    {
        "id": "e01",
        "kind": "advisory",
        "url": URL,
        "text": 'Hello!\n\nThe issue only affects nginx if the "resolver" directive is used in\nthe configuration file.  Further, the attack is only possible if an\nattacker is able to forge UDP packets from the DNS server.\n',
    },
    {"id": "e02", "kind": "advisory", "url": "https://ubuntu.com/security/CVE-2021-23017", "text": "A different page about nginx.\n"},
]
TRUE_QUOTE = 'The issue only affects nginx if the "resolver" directive is used in the configuration file.'


def test_true_quote_is_accepted_across_line_breaks_and_double_spaces():
    assert quote_problem(TRUE_QUOTE, URL, DOCS) is None
    assert quote_problem("the configuration file. Further, the attack is only possible", URL, DOCS) is None
    assert quote_problem("  The issue only\taffects nginx  ", URL, DOCS) is None


@pytest.mark.parametrize(
    "quote",
    [
        'The issue only affects nginx if the "resolver" directive is used in a configuration file.',  # one word changed
        'The issue only affects nginx if the resolver directive is used in the configuration file.',  # quote marks dropped
        'the issue only affects nginx if the "resolver" directive is used in the configuration file.',  # case changed
        'The issue only affects nginx if the "resolver" directive is used ... if an attacker is able',  # ellipsis
        'The issue affects nginx only if the "resolver" directive is used in the configuration file.',  # reordered
        "The issue affects every nginx installation regardless of configuration.",  # invented
    ],
)
def test_altered_quote_is_rejected(quote):
    assert quote_problem(quote, URL, DOCS) == "quote does not appear verbatim in the document it names"


def test_quote_must_come_from_the_document_it_names():
    assert "not a document of the evidence bundle" in quote_problem(TRUE_QUOTE, "https://example.org/other", DOCS)
    assert quote_problem(TRUE_QUOTE, "https://ubuntu.com/security/CVE-2021-23017", DOCS) == (
        "quote does not appear verbatim in the document it names"
    )


def test_quote_length_limits():
    assert "shorter than" in quote_problem("nginx", URL, DOCS)
    assert "shorter than" in quote_problem("   \n  ", URL, DOCS)
    assert "longer than" in quote_problem("x" * 2001, URL, DOCS)


def _authored(cve_id, run):
    return json.loads((FIXTURES / "authored" / f"{cve_id}.{run}.json").read_text())


@pytest.fixture
def clean_pair(work, scope):
    run_stages(work, scope, "CVE-2024-6387", upto="research")
    documents = load_evidence(work, "CVE-2024-6387").documents()
    catalogue = load_catalogue()
    a, problems_a = validate_draft(_authored("CVE-2024-6387", "a"), documents, catalogue)
    b, problems_b = validate_draft(_authored("CVE-2024-6387", "b"), documents, catalogue)
    assert problems_a == [] and problems_b == []
    return a, b


def test_two_runs_that_differ_only_in_wording_agree(clean_pair):
    a, b = clean_pair
    result = compare_drafts(a, b)
    assert result["agree"] is True
    status = {f["field"]: f["status"] for f in result["fields"]}
    assert status["exposure.expr"] == "agree"  # different quote style and spacing, same tokens
    assert status["requires"] == "agree"  # different order
    assert status["mitigations.expr"] == "agree"
    assert status["exposure.description"] == "differs"
    assert status["evidence.quotes"] == "differs"
    assert status["scenarios.verdicts"] == "differs"


@pytest.mark.parametrize(
    "change, field",
    [
        (lambda d: d["exposure"].update(expr='unit["ssh.service"].enabled || proc["sshd"].running'), "exposure.expr"),
        (lambda d: d["exposure"].update(origin="quoted"), "exposure.origin"),
        (lambda d: d.update(exposure=None, mitigations=[]), "exposure.present"),
        (lambda d: d["mitigations"][0].update(expr='sshd["logingracetime"] == "1"'), "mitigations.expr"),
        (lambda d: d["mitigations"][0].update(origin="model"), "mitigations.origin"),
        (lambda d: d["requires"].append({"fact": "listeners"}), "requires"),
    ],
)
def test_a_difference_in_logic_is_a_disagreement(clean_pair, change, field):
    a, b = clean_pair
    b = copy.deepcopy(b)
    change(b)
    result = compare_drafts(a, b)
    assert result["agree"] is False
    disagreeing = [f["field"] for f in result["fields"] if f["status"] == "disagree"]
    assert field in disagreeing


def test_a_different_kv_format_is_a_disagreement(clean_pair):
    """The format decides how the scanner reads the file, so two drafts that differ in it do not agree."""
    a, b = (copy.deepcopy(d) for d in clean_pair)
    a["requires"].append({"fact": "kv", "path": "/etc/app.conf", "format": "equals"})
    b["requires"].append({"fact": "kv", "path": "/etc/app.conf", "format": "space"})
    result = compare_drafts(a, b)
    assert result["agree"] is False
    assert [f["field"] for f in result["fields"] if f["status"] == "disagree"] == ["requires"]


def test_a_quote_may_not_run_over_a_gap_in_an_excerpt():
    from provaforge.research import OMISSION_MARK

    documents = [{"id": "e01", "kind": "advisory", "url": URL, "text": f"The first passage ends here.\n{OMISSION_MARK}\nThe second passage starts here."}]
    assert quote_problem("The first passage ends here.", URL, documents) is None
    for quote in (OMISSION_MARK, f"ends here. {OMISSION_MARK} The second", "ends here. The second passage"):
        assert "verbatim" in quote_problem(quote, URL, documents)
