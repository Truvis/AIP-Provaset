"""Ways in which two readers who agree could still give a "not exposed" that no page supports. Each one worked before it stood here."""

import pytest

from provaforge.forge import contracts
from provaforge.forge.front import compare, fill, pages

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


# --- one of several conditions


EITHER = "Only servers with email_err_data on or with the module basic_ldap_auth loaded are vulnerable."


@pytest.mark.parametrize(("joined", "allowed"), [("any", False), (None, False), ("all", True)])
def test_a_condition_that_no_slot_holds(joined, allowed):
    group = {"group": "a", "joined": joined} if joined else {}
    said = [is_on(EITHER, **group), claim("precondition", EITHER, module="basic_ldap_auth", program="squid", completeness="complete", **group)]
    _, form = filled(EITHER, said)
    assert form["shape"]["id"] == "server-setting" and form["complete_statement"]["value"] == allowed
    assert any("never says \"not exposed\"" in line for line in form["needs_person"]) != allowed


def test_one_of_several_whose_partner_was_thrown_away():
    assert not may_say_not_exposed(EITHER, [is_on(EITHER, group="a", joined="any")])


def test_the_vendor_calls_every_machine_without_it_safe():
    safe = "All Squid with email_err_data off are not vulnerable."
    other = "The flaw needs the module basic_ldap_auth."
    said = [is_on(EITHER), claim("safe_when", safe, setting="email_err_data", test="is_off", values=["off"], program="squid", completeness="complete"),
            claim("precondition", other, module="basic_ldap_auth", program="squid")]
    assert may_say_not_exposed("\n\n".join((EITHER, safe, other)), said)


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
    ("versions 4.7 and below are vulnerable unless they have 'server schannel = yes' in the smb.conf.", "server schannel"),
    ("As the problematic code is only reached when the LoginGraceTime signal-based timer fires, it can be avoided.", "LoginGraceTime"),
    ("The issues only affect nginx if it is built with the ngx_http_mp4_module (the module is not built by default).", "ngx_http_mp4_module"),
    ("Only configurations that use the mp4 directive are affected.", "mp4"),
    ("Samba is affected as a domain controller only, Active Directory or classic.", "domain controller"),
    ("To exploit this vulnerability, a rewrite directive must be configured with a regex pattern.", "rewrite"),
    ("An attacker can only exploit this if UsePAM is on.", "UsePAM"),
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
