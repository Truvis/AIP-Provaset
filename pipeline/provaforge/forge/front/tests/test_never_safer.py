"""Ways in which two readers who agree could still give a "not exposed" that no page supports. Each one worked before it stood here."""

import pytest

from provaforge.forge import contracts
from provaforge.forge.front import compare, fill, pages, review

from .material import NOW, both, claim, got, page, reading

CVE = "CVE-2099-0001"


def rows(package):
    return [{"id": "debian-12", "ecosystem": "deb", "distro": "debian", "release": "12", "package": package, "package_kind": "source", "binaries": [package],
             "introduced": None, "fixed": "5.7-2+deb12u4", "status": "fixed", "source": {"name": "x", "url": "https://example.org/", "licence": "x"}}]


def filled(text, first, second=None, *, shape="server-setting", package="squid"):
    given = [page("https://example.org/a", f"{CVE}: a flaw in {package}.\n\n{text}")]
    pair = [reading(*said, shape=shape) for said in (first, second or first)]
    claims = compare.compare(CVE, given, both(CVE, given, *pair), made_at=NOW, rows=rows(package))
    assert not claims["rejected"]
    form = fill.fill(claims, rows(package), made_at=NOW)
    assert contracts.form_problems(form, claims) == []
    return claims, form


def may_say_not_exposed(*args, **more):
    return filled(*args, **more)[1]["complete_statement"]["value"]


def is_on(quote, **change):
    return claim("precondition", quote, setting="email_err_data", test="is_on", values=["on"], program="squid", completeness="complete", **change)


SAFE = "All Squid with email_err_data off are not vulnerable."


def safe_when(quote, **change):
    return claim("safe_when", quote, **({"setting": "email_err_data", "test": "is_off", "values": ["off"], "program": "squid", "completeness": "complete"} | change))


# --- one of several conditions


ONLY = "Only servers with email_err_data on are vulnerable."
MODULE = "Servers with the module basic_ldap_auth are vulnerable."


@pytest.mark.parametrize(("joined", "allowed"), [("any", False), (None, False), ("all", True)])
def test_a_condition_that_no_slot_holds(joined, allowed):
    group = {"group": "a", "joined": joined} if joined else {}
    said = [is_on(ONLY, **group), claim("precondition", MODULE, module="basic_ldap_auth", program="squid", completeness="complete", **group)]
    _, form = filled(f"{ONLY}\n\n{MODULE}", said)
    assert form["shape"]["id"] == "server-setting" and form["complete_statement"]["value"] == allowed
    assert any("never says \"not exposed\"" in line for line in form["needs_person"]) != allowed


def test_one_of_several_whose_partner_was_thrown_away():
    assert may_say_not_exposed(ONLY, [is_on(ONLY)]) and not may_say_not_exposed(ONLY, [is_on(ONLY, group="a", joined="any")])


@pytest.mark.parametrize("quote", [
    "Only servers with email_err_data on or with the module basic_ldap_auth loaded are vulnerable.",
    "Only servers with basic_ldap_auth or with email_err_data on are vulnerable.",
])
def test_an_alternative_that_neither_reader_wrote_down(quote):
    assert not may_say_not_exposed(quote, [is_on(quote)])


def test_another_value_is_no_alternative():
    quote = "Squid is vulnerable only if mode is open or loose."
    said = claim("precondition", quote, setting="mode", test="equals", values=["open", "loose"], program="squid", completeness="complete")
    assert may_say_not_exposed(quote, [said])


def test_the_vendor_calls_every_machine_without_it_safe():
    said = [is_on(ONLY), safe_when(SAFE), claim("precondition", MODULE, module="basic_ldap_auth", program="squid")]
    assert may_say_not_exposed("\n\n".join((ONLY, SAFE, MODULE)), said)


ROLE = "Only servers that are a domain controller {} have client schannel off are vulnerable."


@pytest.mark.parametrize(("word", "joined", "shape", "allowed"), [("or", "any", "package-only", False), ("and", "all", "server-role", True), ("and", None, "server-role", False)])
def test_a_role_and_a_setting(word, joined, shape, allowed):
    quote = ROLE.format(word)
    group = {"program": "smbd", "completeness": "complete"} | ({"group": "a", "joined": joined} if joined else {})
    said = [claim("precondition", quote, role="domain controller", **group), claim("precondition", quote, setting="client schannel", test="is_off", values=["off"], **group)]
    _, form = filled(quote, said, shape="server-role", package="samba")
    assert form["shape"]["id"] == shape and form["complete_statement"]["value"] == allowed


# --- words that only sound like a condition


@pytest.mark.parametrize("quote", [
    "Vulnerable servers with email_err_data on must be updated to 7.2.",
    "Administrators need to update every vulnerable Squid with email_err_data on.",
    "With email_err_data on an attacker only has to send one request to exploit it.",
    "With email_err_data on no authentication is required to exploit it.",
    "Not only servers with email_err_data on are vulnerable.",
    "An attacker must have access to a vulnerable server with email_err_data on.",
    "Only version 7.1 is affected, regardless of whether email_err_data is on.",
    "The only known workaround for affected servers is email_err_data off, not on.",
    "With read-only on and email_err_data on the server is vulnerable.",
    "We have only tested affected servers with email_err_data on.",
    "Servers are vulnerable even without email_err_data on, so this must not be relied on.",
])
def test_no_needed_condition(quote):
    assert not pages.necessary(quote, ["email_err_data"]) and not may_say_not_exposed(quote, [is_on(quote)])


@pytest.mark.parametrize(("quote", "thing"), [
    # As they stand in the evidence of the known set.
    ("Samba versions 4.7 and below are vulnerable unless they have 'server schannel = yes' in the smb.conf.", "server schannel"),
    ("Therefore versions 4.8 and above are not vulnerable unless they have the smb.conf lines 'server schannel = no' or 'server schannel = auto'.", "server schannel"),
    ("The issue only affects nginx if the \"resolver\" directive is used in the configuration file.", "resolver"),
    ("The issues only affect nginx if it is built with the ngx_http_mp4_module (the module is not built by default) and the \"mp4\" directive is used in the configuration file.", "mp4"),
    ("the vulnerable wins hook execution path exists only when Samba is configured as a domain controller with WINS support enabled.", "wins support"),
    ("Exploitation requires specific, non-default NGINX rewrite configurations involving unnamed PCRE captures and a question mark in the replacement string.", "rewrite"),
    ("To exploit this vulnerability, a rewrite directive must be configured with a regex pattern that uses distinct, overlapping PCRE captures", "rewrite"),
    # Written for the test.
    ("An attacker can only exploit this if UsePAM is on.", "UsePAM"),
    ("Samba is affected as a domain controller only.", "domain controller"),
    ("Without mod_dav the server is not affected.", "mod_dav"),
])
def test_words_of_vendors_that_do_make_it_one(quote, thing):
    assert pages.necessary(quote, [thing])
    assert not pages.necessary(quote, ["another"]) and not pages.necessary(quote, [thing + "x"])


# --- a safe sentence about something else


def test_a_value_that_is_safe_says_nothing_about_a_missing_setting():
    needs, safe = "All Squid with cache_mgr set are vulnerable.", "All Squid with cache_mgr none are not vulnerable."
    condition = claim("precondition", needs, setting="cache_mgr", test="is_set", program="squid")
    assert not may_say_not_exposed(f"{needs}\n\n{safe}", [condition, claim("safe_when", safe, setting="cache_mgr", test="equals", values=["none"], program="squid", completeness="complete")])
    unset = "No Squid without cache_mgr is vulnerable."
    assert may_say_not_exposed(f"{needs}\n\n{unset}", [condition, claim("safe_when", unset, setting="cache_mgr", test="is_not_set", program="squid", completeness="complete")])


def test_a_value_that_an_example_calls_safe_stays_unknown():
    needs, whole, example = "Squid is vulnerable only if mode is open.", "All Squid with mode closed are not vulnerable.", "For example, mode strict is not vulnerable."
    base = {"setting": "mode", "test": "equals", "program": "squid", "completeness": "complete"}
    said = [claim("precondition", needs, values=["open"], **base), claim("safe_when", whole, values=["closed"], **base), claim("safe_when", example, values=["strict"], **base)]
    _, form = filled(f"{needs}\n\n{whole}\n\n{example}", said)
    assert contracts.slot_values(form)["check"]["safe_values"] == ["closed"] and form["complete_statement"]["value"]


def test_a_safe_version_is_no_stopped_program():
    needs, version = "All Squid are vulnerable.", "Squid 8 is not vulnerable."
    condition = claim("precondition", needs, program="squid")
    said = [condition, claim("safe_when", version, program="squid", completeness="complete")]
    assert not may_say_not_exposed(f"{needs}\n\n{version}", said, shape="service-used")
    stopped = "Machines on which Squid does not run are not vulnerable."
    assert may_say_not_exposed(f"{needs}\n\n{stopped}", [condition, claim("safe_when", stopped, program="squid", completeness="complete")], shape="service-used")


# --- a sentence about a part


@pytest.mark.parametrize("quote", [
    "Most Squid with email_err_data off are not vulnerable.",
    "Squid with email_err_data off is usually not vulnerable.",
    "Squid with email_err_data off should not be vulnerable.",
    "We believe that Squid with email_err_data off is not vulnerable.",
    "Squid with email_err_data off is not vulnerable to remote attackers.",
    "Squid with email_err_data off is not exploitable in the default configuration.",
    "Squid with email_err_data off is not affected by the first variant.",
    "All Squid with email_err_data off that run as a reverse proxy are not vulnerable.",
    "All Squid with email_err_data off and mode strict are not vulnerable.",
    "All Squid with mode strict and email_err_data off are not vulnerable.",
    "Squid is not vulnerable with email_err_data off if mode is strict.",
])
def test_a_safe_sentence_with_a_limit(quote):
    assert not may_say_not_exposed(f"{ONLY.replace('Only', 'All')}\n\n{quote}", [is_on(ONLY.replace("Only", "All")), safe_when(quote)])


@pytest.mark.parametrize("quote", [
    SAFE,
    "Squid with email_err_data off is not affected by this vulnerability.",
    "Versions 5 and above with email_err_data off are not vulnerable to CVE-2099-0001.",
    "If email_err_data is off, Squid is not vulnerable.",
])
def test_a_safe_sentence_without_one(quote):
    assert may_say_not_exposed(f"{ONLY.replace('Only', 'All')}\n\n{quote}", [is_on(ONLY.replace("Only", "All")), safe_when(quote)])


@pytest.mark.parametrize("group", [{}, {"group": "a", "joined": "all"}])
def test_two_settings_that_are_safe_together_only(group):
    quote = "With these values Squid is not vulnerable: email_err_data off, mode strict."
    said = [is_on(ONLY.replace("Only", "All")), safe_when(quote, **group), safe_when(quote, setting="mode", test="equals", values=["strict"], **group)]
    assert not may_say_not_exposed(f"{ONLY.replace('Only', 'All')}\n\n{quote}", said)
    # One reader may have left the second setting out.
    assert not may_say_not_exposed(f"{ONLY.replace('Only', 'All')}\n\n{quote}", said, said[:2])


def test_a_role_that_a_reader_noted_next_to_the_setting():
    assert not may_say_not_exposed(f"{ONLY}\n\n{SAFE}", [is_on(ONLY.replace("Only s", "S").replace("only", ""), role="reverse proxy") | {"quote": "servers with email_err_data on are vulnerable."}, safe_when(SAFE, role="reverse proxy")])


def test_the_flaw_is_in_another_program_too():
    part = "The flaw is in squid and in cups-browsed."
    here, there = claim("flawed_part", part, program="squid"), claim("flawed_part", part, program="cups-browsed")
    said = [is_on(ONLY), here]
    assert may_say_not_exposed(f"{ONLY}\n\n{part}", said)
    _, form = filled(f"{ONLY}\n\n{part}", said, [*said, there])
    assert not form["complete_statement"]["value"] and any("cups-browsed" in line for line in form["needs_person"])


# --- advice that was taken back


@pytest.mark.parametrize("later", [
    "Update: setting email_err_data to off is not sufficient to prevent this flaw.",
    "Correction: Squid is vulnerable regardless of email_err_data.",
    "The workaround with email_err_data off is incomplete.",
    "The protection by email_err_data off can be bypassed.",
    "Setting email_err_data to off does not fully mitigate the flaw.",
    "Earlier we advised to set email_err_data to off. This is no longer sufficient.",
    "Squid is vulnerable even with email_err_data off.",
    "Servers with email_err_data off are still vulnerable.",
])
def test_a_page_that_takes_the_advice_back(later):
    given = [page("https://example.org/a", f"{CVE}: a flaw in squid.\n\n{ONLY}\n\n{SAFE}"), page("https://example.org/b", f"{CVE}, one week later.\n\n{later}")]
    pair = reading(is_on(ONLY), safe_when(SAFE))
    claims = compare.compare(CVE, given, both(CVE, given, pair, pair), made_at=NOW, rows=rows("squid"))
    form = fill.fill(claims, rows("squid"), made_at=NOW)
    assert [(d["page"], d["about"]) for d in claims["doubts"]] == [(2, "email_err_data")] and not form["complete_statement"]["value"]
    # The person sees the sentence with its address.
    shown = review.page({"claims": claims, "form": form})
    assert later.split(". ")[0] in shown and "speak against the condition" in shown and "https://example.org/b" in shown


@pytest.mark.parametrize("harmless", [
    "Servers with email_err_data on are still vulnerable.",
    "Set email_err_data to off until you can update.",
    "The default of email_err_data is on.",
    "The first patch was not sufficient. Use version 7.2.",
])
def test_a_page_that_takes_nothing_back(harmless):
    claims, form = filled(f"{ONLY}\n\n{SAFE}\n\n{harmless}", [is_on(ONLY), safe_when(SAFE)])
    assert "doubts" not in claims and form["complete_statement"]["value"]


# --- the default, which decides about every machine that does not name the setting


def unset_means(quote, extra="", value="off"):
    said = [is_on(ONLY), safe_when(SAFE), claim("default", quote, setting="email_err_data", values=[value], program="squid")]
    _, form = filled("\n\n".join((ONLY, SAFE, quote, extra)), said)
    return contracts.slot_values(form)["check"]["default"][0]["value"], form


@pytest.mark.parametrize("quote", [
    "The default of email_err_data is off.", "By default email_err_data is off.", "If email_err_data is not set, it is off.", "Default: email_err_data off",
])
def test_a_plain_default(quote):
    value, form = unset_means(quote)
    assert value == "off" and form["complete_statement"]["value"]


@pytest.mark.parametrize("quote", [
    "email_err_data is usually off by default.",
    "In most installations the default of email_err_data is off.",
    "On Debian the default of email_err_data is off.",
    "The packages of the vendor set email_err_data off by default.",
    "The default of email_err_data is off since 7.0.",
    "In the example configuration email_err_data is off.",
    "We recommend email_err_data off by default.",
    "email_err_data is off by default unless ldap is used.",
    "email_err_data is not off by default.",
    "Set email_err_data to off.",
])
def test_no_plain_default(quote):
    value, form = unset_means(quote)
    assert value is None and any("a sentence that does not say so for every machine" in line for line in form["needs_person"])


def test_a_default_that_opens_the_flaw_needs_no_such_sentence():
    assert unset_means("email_err_data is usually on by default.", value="on")[0] == "on"


def test_a_page_that_knows_another_default():
    _, form = unset_means("The default of email_err_data is off.", "Some systems ship email_err_data on by default.")
    assert not form["complete_statement"]["value"] and any("another default" in line for line in form["needs_person"])


# --- modules


BOTH = "The flaw is in the kernel modules esp4 and esp6."
CANNOT = "A machine that cannot load esp4 is not vulnerable."


def module(name, **change):
    return claim("flawed_part", BOTH, module=name, **change)


def test_a_module_that_one_reader_left_out():
    safe = claim("safe_when", CANNOT, module="esp4", completeness="complete")
    text = f"{BOTH}\n\n{CANNOT}"
    claims, form = filled(text, [module("esp4"), safe], [module("esp4"), module("esp6"), safe], shape="kernel-module", package="linux")
    (difference,) = [d for d in claims["differences"] if d["matters"]]
    assert difference["field"] == "flawed_part" and not form["complete_statement"]["value"] and any("esp6" in line for line in form["needs_person"])
    given = [page("https://example.org/a", f"{CVE}: a flaw in linux.\n\n{text}")]
    (question,) = compare.questions(claims, given)
    assert "esp6" not in question.task and "modules" in question.task
    answer = {"found": "stated", "claims": [module("esp6.ko")], "reason": "It names both.", "instructions_found": []}
    settled = compare.settle(claims, given, [got(CVE, given, "q01", answer)])
    form = fill.fill(settled, rows("linux"), made_at=NOW)
    assert contracts.slot_values(form)["modules"] == ["esp4", "esp6"] and not form["complete_statement"]["value"], "the safe sentence speaks about one of the two"


def test_one_module_under_several_names():
    safe = claim("safe_when", CANNOT, module="esp4", completeness="complete")
    claims, form = filled(f"{BOTH}\n\n{CANNOT}", [module("esp4", package="linux"), safe], [module("esp4"), safe], shape="kernel-module", package="linux")
    assert claims["differences"] == [] and contracts.slot_values(form)["modules"] == ["esp4"] and form["complete_statement"]["value"]
