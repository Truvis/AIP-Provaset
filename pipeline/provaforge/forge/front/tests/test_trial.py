"""What the first blind trial showed (docs/research/engine-trial-1.md), one test for each cause that lies in the front half."""

import pytest

from provaforge.forge import contracts
from provaforge.forge.front import compare, fill, names, pages

from .material import NOW, both, claim, page, reading

CVE = "CVE-2099-0001"


def row(release="12", fixed="4.8-1", package="exampled", **more):
    return {"id": f"debian-{release}", "ecosystem": "deb", "distro": "debian", "release": release, "package": package, "package_kind": "source", "binaries": None, "introduced": None,
            "fixed": fixed, "status": "fixed", "source": {"name": "x", "url": "https://example.org/", "licence": "x"}} | more


def run(text, first, second=None, rows=None, **more):
    given = [page("https://example.org/a", text)]
    claims = compare.settle(compare.compare(CVE, given, both(CVE, given, first, second or first), made_at=NOW, rows=rows), given, [], **more)
    return claims, fill.fill(claims, rows or [row()], made_at=NOW), given


def slots(form):
    return contracts.slot_values(form)


TEXT = "Squid is open with one on and with two on. Squid is open only when one is on and two is on. Whoever has three on needs nothing else."
ONE, TWO = "Squid is open only when one is on", "and two is on. Whoever"


def needs(setting, letter=None, joined=None, quote="Squid is open only when one is on and two is on.", **more):
    return claim("precondition", quote, setting=setting, test="is_on", program="squid", group=letter, joined=joined, **more)


# --- lists of conditions: causes 3, 4 and 5


def test_a_capital_letter_is_a_letter():
    claims, form, _ = run(TEXT, reading(needs("one", "A", "all"), needs("two", "A", "all"), shape="setting-combination"), reading(needs("one", "k", "all"), needs("two", "K", "all"), shape="setting-combination"))
    assert [c["group"] for c in claims["claims"]] == [{"name": "a", "joined": "all"}] * 2
    assert len(slots(form)["clauses"]) == 2 and claims["differences"] == []


def test_a_list_is_no_part_of_what_a_condition_says():
    """One reader draws a list and the other does not. The conditions stay the same two, and only the list is open."""
    claims, form, given = run(TEXT, reading(needs("one", "A", "any"), needs("two", "A", "any"), shape="setting-combination"), reading(needs("one"), needs("two"), shape="setting-combination"))
    assert [c["state"] for c in claims["claims"]] == ["agreed", "agreed"] and compare.open_differences(claims) == []
    # Nobody is sure, so the check wants both before it says "exposed" and never says "not exposed".
    assert len(slots(form)["clauses"]) == 2 and not form["complete_statement"]["value"]
    assert any("have to hold together or one is enough" in line for line in form["needs_person"])
    (question,) = compare.questions(claims, given)
    assert "any one enough" in question.task and compare.optional(claims) == {question.label}


def three(letters):
    return reading(*(needs(s, *(letters[s] or (None, None)), quote=TEXT) for s in ("one", "two", "three")), shape="setting-combination")


@pytest.mark.parametrize("a", [
    {"one": ("A", "all"), "two": ("A.1", "any"), "three": ("A.1", "any")},  # the list inside is an entry of the list outside
    {"one": ("A", "all"), "two": ("B", "any"), "three": ("B", "any")},  # "all" of a list of one points at the conditions beside it
])
def test_this_and_that_or_that(a):
    _, form, _ = run(TEXT, three(a), three({"one": ("X", "all"), "two": ("X.a", "any"), "three": ("X.a", "any")}))
    assert [[p["key"] for p in c["any_of"]] for c in slots(form)["clauses"]] == [["one"], ["two", "three"]]


def test_two_readers_who_join_in_opposite_ways():
    claims, form, _ = run(TEXT, reading(needs("one", "A", "any"), needs("two", "A", "any"), shape="setting-combination"), reading(needs("one", "A", "all"), needs("two", "A", "all"), shape="setting-combination"))
    assert compare.joined(claims["claims"], *claims["claims"]) == (None, False) and not form["complete_statement"]["value"]


# --- what was thrown away: causes 10 and 11


def test_a_quote_that_does_not_name_the_setting_makes_a_concluded_claim():
    given = [page("https://example.org/a", "Squid is open with writes enabled for everybody. The setting is one.")]
    said = claim("precondition", "with writes enabled for everybody", setting="one", test="is_on", program="squid")
    assert contracts.claim_problem(said, given) is None and pages.concluded(said)
    claims, form, _ = run(given[0]["text"], reading(said, shape="server-setting"))
    assert claims["claims"][0]["basis"] == "model" and claims["rejected"] == [] and form["origin"] == "model"


def test_what_a_reader_says_is_missing_reaches_the_person():
    said = reading(needs("one"), shape="server-setting") | {"missing": "Only one page names the setting one, and the maker does not."}
    claims, form, _ = run(TEXT, said)
    assert [m["reader"] for m in claims["missing"]] == ["a", "b"] and any("the maker does not" in line for line in form["needs_person"])


# --- defaults: cause 13


ADVICE = "Squid is open with one on. Start it with an option that leaves one out. By default two is on. (enabled by default)"


@pytest.mark.parametrize("quote,known", [("Start it with an option that leaves one out.", None), ("(enabled by default)", "on")])
def test_a_default_is_not_taken_from_advice(quote, known):
    _, form, _ = run(ADVICE, reading(needs("one", quote="Squid is open with one on."), claim("default", quote, setting="one", values=["on"], program="squid", basis="model"), shape="server-setting"))
    assert slots(form)["check"]["default"] == [{"from": None, "before": None, "value": known}]


# --- values that close it: cause 9


def test_every_value_without_the_word_is_safe_when_both_readers_quote_it():
    text = "Squid is open when one contains zlib. Set one to a list that does not contain zlib."
    opens = claim("precondition", "Squid is open when one contains zlib.", setting="one", test="contains", values=["zlib"], program="squid")
    closes = claim("mitigation", "Set one to a list that does not contain zlib.", setting="one", test="contains_not", values=["zlib"], program="squid")
    assert slots(run(text, reading(opens, closes, shape="server-setting"))[1])["check"]["safe_values"] == ["*"]
    assert slots(run(text, reading(opens, closes | {"basis": "model"}, shape="server-setting"))[1])["check"]["safe_values"] == []


# --- an update that leaves the setting off: cause 1


FIX = ("The update brings guard. guard = yes was new in 3.7.9 and in 3.8.4, and 3.9 has guard = normal. The default is guard = no before 3.9. guard = normal is the default from 3.9 on. "
       "Set guard = normal. guard = yes helps as well. Set other = on together with third = on for a part of the attacks.")


def fix(program="postfix", *more):
    def says(kind, quote, **what):
        return claim(kind, quote, program=program, **what)

    versions = [says("fixed_version", "in 3.7.9 and in 3.8.4, and 3.9", from_version=v) for v in ("3.7.9", "3.8.4", "3.9")]
    return reading(
        *versions, says("default", "The default is guard = no before 3.9.", setting="guard", test="equals", values=["no"], before_version="3.9"),
        says("default", "guard = normal is the default from 3.9 on.", setting="guard", test="equals", values=["normal"], from_version="3.9"),
        says("mitigation", "Set guard = normal.", setting="guard", test="equals", values=["normal"]), says("mitigation", "guard = yes helps as well.", setting="guard", test="is_on", values=["yes"]),
        says("mitigation", "Set other = on together with third = on", setting="other", test="is_on", group="A", joined="all"),
        says("mitigation", "Set other = on together with third = on", setting="third", test="is_on", group="A", joined="all"), *more, shape="fix-by-setting")


ENDS = [row(fixed="3.7.9-0+deb12u1", package="postfix")]


def test_the_form_of_a_fix_that_has_to_be_switched_on():
    claims, form, _ = run(FIX, fix(), rows=ENDS)
    got = slots(form)
    (check,) = got["clauses"][0]["any_of"]
    assert form["shape"]["id"] == "fix-by-setting" and compare.open_differences(claims) == []
    assert (check["key"], check["op"], check["values"]) == ("guard", "not_equals", ["normal", "yes"])
    assert check["default"] == [{"from": None, "before": "3.9", "value": "no"}, {"from": "3.9", "before": None, "value": "normal"}]
    assert got["safe_from"] == "3.9" and [b["from"] for b in got["known_from"]] == ["3.7.9", "3.8.4", "3.9"]


def test_without_a_reader_for_the_setting_the_rows_still_do_not_end_at_the_update():
    """The scanner cannot read the settings of a program that nobody knows. The check is the version alone, and says "exposed" about an updated machine."""
    _, form, _ = run(FIX, fix("exim"), rows=ENDS)
    assert form["shape"]["id"] == "package-only" and slots(form)["open_after_update"] == [{"from": None, "before": "3.9"}]
    assert form["open"][0]["work_order"] and any("The update alone does not end this flaw" in line for line in form["needs_person"])


def test_one_reader_who_says_so_is_enough():
    _, form, _ = run(FIX, fix("exim"), fix("exim") | {"shape": "package-only"}, rows=ENDS)
    assert form["shape"]["id"] == "package-only" and "open_after_update" in slots(form)


# --- a module in use, and the shares of Samba


def test_a_module_that_has_to_be_used():
    text = "The flaw is in mod_proxy of httpd. It is open only if mod_proxy is in use (e.g. ProxyPass is used)."
    said = (claim("flawed_part", "The flaw is in mod_proxy of httpd.", program="httpd", module="mod_proxy"),
            claim("precondition", "only if mod_proxy is in use (e.g. ProxyPass is used)", program="httpd", module="mod_proxy", setting="ProxyPass", test="is_set", completeness="example"))
    _, form, _ = run(text, reading(*said, shape="program-module"), rows=[row(package="apache2")])
    assert slots(form)["modules"] == ["proxy_module"] and slots(form)["used_with"] == [{"key": "proxypass", "match": []}]


def test_a_setting_that_a_share_can_have():
    assert [names.key_for("smbd", n) for n in ("vfs objects", "fruit:metadata", "server role", "homes/path")] == ["*/vfs objects", "*/fruit:metadata", "global/server role", "homes/path"]
    text = "Samba is open with fruit in vfs objects, when fruit:metadata = netatalk or fruit:resource = file. The default is fruit:metadata = netatalk and fruit:resource = file."
    opened, default = "with fruit in vfs objects, when fruit:metadata = netatalk or fruit:resource = file.", "The default is fruit:metadata = netatalk and fruit:resource = file."

    def smb(kind, quote, setting, value, letter=None, joined=None):
        return claim(kind, quote, program="smbd", setting=setting, test="contains" if setting == "vfs objects" else "equals", values=[value], group=letter, joined=joined)

    said = reading(smb("precondition", opened, "vfs objects", "fruit", "A", "all"), smb("precondition", opened, "fruit:metadata", "netatalk", "A.1", "any"), smb("precondition", opened, "fruit:resource", "file", "A.1", "any"),
                   smb("default", default, "fruit:metadata", "netatalk"), smb("default", default, "fruit:resource", "file"), shape="setting-combination")
    _, form, _ = run(text, said, rows=[row(package="samba")])
    section = slots(form)["section"]
    assert section["first"]["key"] == "*/vfs objects" and [c["key"] for c in section["with"]] == ["*/fruit:metadata", "*/fruit:resource"] and section["all"] is False
    assert not form["complete_statement"]["value"]
