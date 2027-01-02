"""A kind of line that is open in one form only, in words on which two readers can agree. CVE-2024-38475 and CVE-2024-38474 of Apache."""

import pytest

from provaforge.forge import contracts, lines, templates
from provaforge.forge.back import material, steps
from provaforge.forge.front import compare, fill, said

from .material import NOW, both, claim, page, reading

CVE = "CVE-2024-38475"
ROWS = [{"id": "debian-12", "ecosystem": "deb", "distro": "debian", "release": "12", "package": "apache2", "package_kind": "source", "binaries": ["apache2-bin"],
         "introduced": None, "fixed": "2.4.61-1~deb12u1", "status": "fixed", "source": {"name": "x", "url": "https://example.org/", "licence": "x"}}]
# The first sentence stands in the record and in every advisory, the second one in the manual that came with the repair.
RECORD = "Substitutions in server context that use a backreferences or variables as the first segment of the substitution are affected."
REPAIR = "Setting this flag is required in server-scoped substitutions start with a variable or backreference and resolve to a filesystem path."
MANUAL = "Syntax: RewriteRule Pattern Substitution [flags]"
PAGE = f"{CVE}: mod_rewrite in Apache HTTP Server 2.4.59 and earlier.\n\n{RECORD}\n\n{REPAIR}\n\n{MANUAL}"


def rule(quote=RECORD, **change):
    return claim("precondition", quote, program="httpd", module="mod_rewrite", setting="RewriteRule", test="begins_with", argument=2, context="server",
                 values=["<back reference>", "<variable>"], basis="model") | change


def read(first, second, rows=ROWS):
    given = [page("https://example.org/a", PAGE)]
    claims = compare.compare(CVE, given, both(CVE, given, reading(first, shape="rule-text"), reading(second, shape="rule-text")), made_at=NOW, rows=rows)
    return claims, fill.fill(claims, rows, made_at=NOW)


@pytest.mark.parametrize("values", [["$1", "%{HTTP_HOST}"], ["variable", "backreference"], ["`<variable>`", "back-reference"], ["%1", "variables"]])
def test_two_readers_agree_although_they_write_it_differently(values):
    claims, form = read(rule(), rule(REPAIR, values=values))
    (agreed,) = claims["claims"]
    assert (agreed["state"], agreed["argument"], agreed["context"], len(agreed["sources"])) == ("agreed", 2, "server", 2)
    assert form["shape"]["id"] == "rule-text" and form["not_read"] == [] and not contracts.form_problems(form, claims)
    slots = contracts.slot_values(form)
    assert slots["rules"] == [{"key": "rewriterule", "match": [{"argument": 1, "pattern": "^/?([$%][0-9]|[$%][{])"}], "context": "server"}]
    assert [e["open"] for e in slots["examples"]] == [True, True, False]


@pytest.mark.parametrize("change", [{"argument": 1}, {"context": None}, {"test": "contains"}, {"values": ["$1"]}])
def test_another_word_another_place_or_another_form_is_a_difference(change):
    claims, form = read(rule(), rule(**change))
    assert {c["state"] for c in claims["claims"]} == {"open"} and compare.questions(claims, [page("https://example.org/a", PAGE)])
    assert form["shape"]["id"] == "package-only"


def test_the_expression_counts_a_line_only_where_it_stands_for_the_server():
    _, form = read(rule(), rule())
    expr = templates.render("rule-text", contracts.slot_values(form), complete_statement=False).expr
    assert '!r.context.matches("(^|/)(directory|' in expr and 'r.args[1].matches("^/?([$%][0-9]|[$%][{])")' in expr
    made = material.of_form("rule-text", contracts.slot_values(form))
    for context, args, means in (("", ["^/(.*)$", "/$1"], "open"), ("virtualhost", ["^/(.*)$", "%{DOCUMENT_ROOT}/$1"], "open"), ("virtualhost/directory", ["^(.*)$", "$1"], "unknown"),
                                 ("", ["^/(.*)$", "/srv/$1"], "unknown"), ("", ["^/old$", "/new"], "unknown")):
        place = {"value": " ".join(args), "args": args, "context": context, "block": 1, "blocks": [1]}
        assert made.means({"rewriterule": [place]}, "2.4.59-1", "deb") == means, (context, args)
    assert made.means({"rewriterule": []}, "2.4.59-1", "deb") == "safe"
    assert any("wherever the line stands" in name for name, _ in steps.form_changes(form))


def test_what_is_true_on_a_machine_comes_from_the_words_of_the_readers():
    claims, _ = read(rule(), rule())
    word = said.Said(claims)
    lines_ = lambda *values: {"rewriterule": [{"value": v, "args": v.split()} for v in values]}  # noqa: E731
    assert word.keys == ("rewriterule",)
    assert word.means(lines_("^/a$ /b", "^/x/(.*)$ $1")).means == "open"
    assert word.means(lines_("^/a$ /b")).means == "safe" and word.means({"rewriterule": []}).means == "safe"


def test_a_line_that_nobody_has_written_down_or_a_word_that_is_none_stays_open():
    assert "no word that stands for" in lines.problem("httpd", rule(values=["<session>"]))
    for change, why in (({"values": []}, "no claim says"), ({"argument": None}, "no claim says which word")):
        claims, form = read(rule(**change), rule(**change))
        assert form["shape"]["id"] == "package-only" and any(why in e["why"].lower() for e in form["open"]), (change, form["open"])


def test_a_program_without_a_table_gets_no_guess():
    assert "nobody has written down" in lines.problem("squid", rule())


def test_a_condition_about_one_word_never_becomes_one_about_the_whole_value():
    """server-setting compares the value as a whole. There the words of the readers would be another condition."""
    given = [page("https://example.org/a", PAGE)]
    claims = compare.compare(CVE, given, both(CVE, given, reading(rule(), shape="server-setting"), reading(rule(), shape="server-setting")), made_at=NOW, rows=ROWS)
    form = fill.fill(claims, ROWS, made_at=NOW)
    assert form["shape"]["id"] == "package-only" and "about one word of a line" in form["open"][0]["why"]


def test_every_table_makes_lines_that_its_own_pattern_tells_apart():
    for program, entry in lines.table().items():
        for key, line in entry["lines"].items():
            for values in (["<back reference>"], ["<variable>"], ["<back reference>", "<variable>"], ["/srv"]):
                for test in lines.TESTS:
                    one = rule(setting=key, argument=line["word"], values=values, test=test, context=None)
                    problems = contracts._example_problems([{"key": key, "match": [lines.match(program, one)]}], lines.examples(program, key, one))
                    assert problems == [], (program, key, values, test)
        for where in ("server", "directory"):
            assert lines.stands(program, where, lines.a_place(program, where)) and not lines.stands(program, where, lines.a_place(program, {"server": "directory", "directory": "server"}[where]))


def test_the_module_of_a_line_is_said_once_and_needs_no_third_reading():
    """Apache refuses a line of a module that is not loaded. One reader wrote "is_on" and the other one no test, and the day lost a round of questions."""
    loaded = claim("precondition", f"{CVE}: mod_rewrite in Apache HTTP Server 2.4.59 and earlier.", program="httpd", module="mod_rewrite")
    flawed = claim("flawed_part", f"{CVE}: mod_rewrite in Apache HTTP Server 2.4.59 and earlier.", program="httpd", module="mod_rewrite")
    given = [page("https://example.org/a", PAGE)]
    pair = [reading(flawed, rule(), loaded | {"test": test}, shape="rule-text") for test in ("is_on", None)]
    claims = compare.compare(CVE, given, both(CVE, given, *pair), made_at=NOW, rows=ROWS)
    form = fill.fill(claims, ROWS, made_at=NOW)
    assert {c["state"] for c in claims["claims"]} == {"agreed"} and not claims["differences"] and form["shape"]["id"] == "rule-text" and form["not_read"] == []
    other = [reading(flawed, rule(), loaded | {"module": "mod_proxy", "quote": MANUAL}, shape="rule-text")] * 2
    claims = compare.compare(CVE, [page("https://example.org/a", PAGE + " mod_proxy")], both(CVE, [page("https://example.org/a", PAGE + " mod_proxy")], *other), made_at=NOW, rows=ROWS)
    assert fill.fill(claims, ROWS, made_at=NOW)["not_read"], "another module is a condition of its own"


def test_a_line_that_can_stand_in_an_htaccess_file_never_gives_not_exposed():
    """The scanner does not read these files. "No such line" in the configuration of the server says nothing about them."""
    words = "Only servers with a RewriteRule in server context whose substitution begins with a variable are affected, and a RewriteRule is required."
    given = [page("https://example.org/a", f"{PAGE}\n\n{words}")]
    for context, may in (("server", True), (None, False)):
        one = rule(words, basis="quoted", completeness="complete", values=["<variable>"], context=context, module=None)
        claims = compare.compare(CVE, given, both(CVE, given, reading(one, shape="rule-text"), reading(one, shape="rule-text")), made_at=NOW, rows=ROWS)
        form = fill.fill(claims, ROWS, made_at=NOW)
        assert form["shape"]["id"] == "rule-text" and form["complete_statement"]["value"] is may, (context, form["needs_person"])
        assert may or any(".htaccess" in line for line in form["needs_person"])


def test_a_sentence_about_a_line_is_no_line_and_a_line_on_a_page_is_tried():
    """Red Hat writes "substitution rules used in the RewriteRule directive using backreferences". Taken for a line, its second word is "using"."""
    sentence = "This issue affects configurations with substitution rules used in the RewriteRule directive using backreferences or variables."
    shown = 'An open line is RewriteRule "^/html/(.*)$" "/$1.html" and nothing else.'
    against = 'An open line is RewriteRule "^/html/(.*)$" "/srv/$1.html" and nothing else.'
    for quote, fine in ((sentence, True), (shown, True), (against, False)):
        given = [page("https://example.org/a", f"{PAGE}\n\n{quote}")]
        claims = compare.compare(CVE, given, both(CVE, given, reading(rule(quote), shape="rule-text"), reading(rule(quote), shape="rule-text")), made_at=NOW, rows=ROWS)
        form = fill.fill(claims, ROWS, made_at=NOW)
        assert (form["shape"]["id"] == "rule-text") is fine, (quote, form["open"])
        assert fine or "does not pass the lines that the pages give" in form["open"][0]["why"]
