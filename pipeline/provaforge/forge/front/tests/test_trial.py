"""What the first blind trial showed (docs/research/engine-trial-1.md), one test for each cause that lies in the front half."""

import pytest

from provaforge.forge import contracts
from provaforge.forge.front import chain, compare, fill, manuals, names, pages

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
    assert [c["state"] for c in claims["claims"]] == ["agreed", "agreed"] and [d["field"] for d in compare.open_differences(claims)] == ["joined"]
    # Nobody is sure, so the check wants both before it says "exposed" and never says "not exposed".
    assert len(slots(form)["clauses"]) == 2 and not form["complete_statement"]["value"]
    assert any("have to hold together or one is enough" in line for line in form["needs_person"])
    (question,) = compare.questions(claims, given)
    # It matters: a form that asks for both says "only if" where one of them is enough, and names a condition that is not true.
    assert "any one enough" in question.task and compare.optional(claims) == set()
    assert [entry["what"] for entry in form["not_read"]] == ["joined"]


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


# --- the manual: a setting that somebody invented, and a condition that is told in words


class Web:
    """Pages of a manual by their address. Everything else is not there."""

    def __init__(self, pages_):
        self.pages, self.asked = pages_, []

    def get(self, url, *, max_bytes, purpose):
        from provaforge.fetch import FetchError, FetchResult

        self.asked.append(url)
        if url not in self.pages:
            raise FetchError("status", "not there", status=404)
        body = self.pages[url].encode()
        return FetchResult(url=url, final_url=url, status=200, content_type="text/plain", body=body, fetched_at=NOW, sha256="a" * 64)


SMB_CONF = "https://manpages.debian.org/bookworm/samba-common-bin/smb.conf.5.en.html"


def test_a_setting_that_the_manual_does_not_know(tmp_path):
    """The invented setting of the trial: both readers and the third one took it from the page, and nothing noticed."""
    web = Web({SMB_CONF: "nt pipe support (G)\nBoolean parameter controlling whether smbd will allow clients to connect to pipes. Default: nt pipe support = yes"})
    asked = [("smbd", "global/nt pipe support"), ("smbd", "global/restrict module path"), ("tomcat", "readonly"), ("smbd", "fruit:metadata")]
    assert manuals.unknown(tmp_path, asked, web) == [{"setting": "global/restrict module path", "manual": SMB_CONF}]
    assert manuals.unknown(tmp_path, asked, Web({})) == [{"setting": "global/restrict module path", "manual": SMB_CONF}] and len(web.asked) == 2  # kept, and asked once each
    assert manuals.unknown(tmp_path / "other", asked, Web({})) == []  # a manual that does not answer accuses nobody
    text = "Samba is open only when restrict module path is no. By default restrict module path is no. Samba is not vulnerable with restrict module path = yes."
    said = [claim("precondition", "Samba is open only when restrict module path is no.", setting="restrict module path", test="is_off", program="smbd", completeness="complete"),
            claim("default", "By default restrict module path is no.", setting="restrict module path", values=["no"], program="smbd")]
    given = [page("https://example.org/a", text.replace("open", "vulnerable"))]
    said[0]["quote"] = said[0]["quote"].replace("open", "vulnerable")
    claims = compare.settle(compare.compare(CVE, given, both(CVE, given, reading(*said), reading(*said)), made_at=NOW), given, [])
    assert fill.fill(claims, [row(package="samba")], made_at=NOW)["complete_statement"]["value"]
    form = fill.fill(claims | {"unknown_settings": [{"setting": "restrict module path", "manual": SMB_CONF}]}, [row(package="samba")], made_at=NOW)
    assert not form["complete_statement"]["value"] and any("may be invented" in line for line in form["needs_person"])


def test_the_page_of_a_module_for_a_directive_that_no_page_names(tmp_path):
    """nginx CVE-2026-27654: "uses DAV module MOVE or COPY methods". The directive dav_methods stood on no page."""
    address = "https://nginx.org/en/docs/http/ngx_http_dav_module.html"
    web = Web({address: "Module ngx_http_dav_module\nSyntax: dav_methods off | method ...;\nDefault: dav_methods off;"})
    said = claim("precondition", "uses DAV module MOVE or COPY methods", program="nginx", module="ngx_http_dav_module", test="contains", values=["MOVE", "COPY"])
    given = [page("https://example.org/a", "nginx is open when it uses DAV module MOVE or COPY methods.")]
    claims = compare.compare(CVE, given, both(CVE, given, reading(said, shape="related-directives"), reading(said, shape="related-directives")), made_at=NOW)
    assert chain._without_name(claims) == ("nginx", "ngx_http_dav_module")
    assert manuals.of_module(tmp_path, "nginx", "ngx_http_dav_module", web) and "dav_methods" in manuals.load(tmp_path)[0]["text"] and manuals.tried(tmp_path, "ngx_http_dav_module")
    assert not manuals.of_module(tmp_path / "b", "nginx", "ngx_http_other_module", web)


@pytest.mark.parametrize("said,shape,order", [
    ({"program": "tomcat", "setting": "readonly", "test": "is_off"}, "file-setting", "wo-tomcat-instances"),
    ({"program": "dockerd", "setting": "authorization-plugins", "test": "is_set"}, "custom", "wo-dockerd-instances"),
    ({"program": "sudo", "place": "/etc/sudoers", "test": "other"}, "rule-text", "wo-sudoers"),  # of the second set: the condition is told in words
    ({"program": "exim", "setting": "auth_advertise_hosts", "test": "is_set"}, "package-only", "wo-exim-config"),
])
def test_what_the_scanner_cannot_read_becomes_a_work_order(said, shape, order):
    """Cause 16: the list of what the scanner lacks stayed empty."""
    text = f"It is open with {said.get('setting', 'an entry')} there."
    _, form, _ = run(text, reading(claim("precondition", text, **said), shape=shape))
    assert form["shape"]["id"] == "package-only" and [o["work_order"] for o in form["open"]] == [order]


def test_an_answer_to_older_rules_counts_only_when_it_is_asked_for(tmp_path, monkeypatch):
    from provaforge.forge import packets
    from provaforge.forge.front import readers
    from provaforge.util import write_json, write_text

    given = [page("https://example.org/a", TEXT)]
    first = packets.reading(CVE, given, "a")
    folder = packets.write_handoff(first, tmp_path / "a" / CVE)
    write_json(folder / "answer.json", reading(needs("one")))
    write_text(folder / "model.txt", "somebody\n")
    book = packets.rules("reader")
    monkeypatch.setattr(packets, "rules", lambda kind: packets.Rules("reader", "99", book.text + "\nOne more rule."))
    now = packets.reading(CVE, given, "a")
    (answer,) = readers.make("handoff", tmp_path, apart=True, older=True).ask([now])
    assert answer.status == "ok" and answer.older == {"key": first.key(), "rules_version": book.version}
    other = packets.reading(CVE, [page("https://example.org/a", TEXT + " More.")], "a")
    assert readers.make("handoff", tmp_path, apart=True, older=True).ask([other])[0].status == "waiting"  # other documents were read
    write_json(folder / "answer.json", reading(needs("one")))
    assert readers.make("handoff", tmp_path, apart=True).ask([now])[0].status == "waiting"


def test_a_condition_without_a_setting_is_named_to_the_person():
    """Of the second set: Tomcat is open by a connector for AJP on an address that others reach. Only the address has a name."""
    text = "Tomcat is open when an AJP port is there and address is not 127.0.0.1."
    said = [claim("precondition", text, program="mongod", test="other", group="A", joined="all", statement="A connector for AJP is there."),
            claim("precondition", text, program="mongod", setting="net.address", test="not_equals", values=["127.0.0.1"], group="A", joined="all")]
    _, form, _ = run(text.replace("address is", "net.address is"), reading(*[c | {"quote": text.replace("address is", "net.address is")} for c in said], shape="server-setting"))
    assert slots(form)["check"]["key"] == "net.address" and any("A connector for AJP is there." in line for line in form["needs_person"])
