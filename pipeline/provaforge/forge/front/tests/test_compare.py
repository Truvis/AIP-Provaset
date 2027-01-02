"""Two readings become claims, differences and questions. The worked example of the contract is the first case."""

import copy

import pytest

from provaforge.forge import contracts, library
from provaforge.forge.front import compare, fill, names

from .material import NOW, both, claim, example, got, page, reading, squid_pages, squid_readings

CVE = "CVE-2099-0001"
ROWS = [
    {"id": f"debian-{release}", "ecosystem": "deb", "distro": "debian", "release": release, "package": "squid", "package_kind": "source",
     "binaries": ["squid", "squid-openssl"], "introduced": None, "fixed": fixed, "status": "fixed", "source": {"name": "x", "url": "https://example.org/", "licence": "x"}}
    for release, fixed in (("12", "5.7-2+deb12u4"), ("13", "6.13-2+deb13u1"))]


@pytest.fixture
def squid():
    given = squid_pages()
    claims = compare.compare("CVE-2025-62168", given, both("CVE-2025-62168", given, *squid_readings()), made_at=NOW, rows=ROWS,
                             unread=example("claims")["evidence"]["not_read"])
    return given, claims


def strip(document):
    """Without what depends on the bytes of the pages, and without what the example says in other words."""
    out = copy.deepcopy(document)
    for entry in out["evidence"]["pages"]:
        entry["characters"] = 0
    out["evidence"]["documents_sha256"] = ""
    for entry in out["readings"]:
        entry |= {"packet_sha256": "", "way": "", "model": "", "rules_version": ""}  # the example keeps the number of the rules it was made under
    for entry in out["rows_check"]:
        entry["note"] = ""
    return out


def test_the_example_readings_give_the_example_claims_and_form(squid):
    given, claims = squid
    (question,) = compare.questions(claims, given)
    assert question.label == "q01" and "squid, the setting email_err_data" in question.task and "off" not in question.task.split()
    answer = got("CVE-2025-62168", given, "q01", example("answer"))
    settled = compare.settle(claims, given, [answer])
    assert strip(settled) == strip(example("claims"))
    form = fill.fill(settled, ROWS, made_at=NOW)
    wanted = example("form")
    assert {k: v for k, v in form.items() if k != "claims_sha256"} == {k: v for k, v in wanted.items() if k != "claims_sha256"}
    assert contracts.form_problems(form, settled) == []


def test_without_an_answer_the_check_falls_back_and_says_why(squid):
    _, claims = squid
    form = fill.fill(claims, ROWS, made_at=NOW)
    assert form["shape"]["id"] == "server-setting"
    value = contracts.slot_values(form)["check"]
    assert value["default"] == [{"from": None, "before": None, "value": None}]
    assert any("d02" in line for line in form["needs_person"])


def test_not_stated_leaves_the_slot_open(squid):
    given, claims = squid
    answer = got("CVE-2025-62168", given, "q01", {"found": "not_stated", "claims": [], "reason": "Nobody says it.", "instructions_found": []})
    settled = compare.settle(claims, given, [answer])
    d02 = settled["differences"][1]
    assert (d02["settled_by"], d02["result"]) == ("third_reading", None) and compare.open_differences(settled) == []
    assert contracts.slot_values(fill.fill(settled, ROWS, made_at=NOW))["check"]["default"][0]["value"] is None


def test_a_third_answer_that_nobody_gave_waits_for_a_person(squid):
    given, claims = squid
    other = example("answer")
    other["claims"][0]["values"] = ["off"]
    settled = compare.settle(claims, given, [got("CVE-2025-62168", given, "q01", other)])
    assert [d["id"] for d in compare.open_differences(settled)] == ["d02"]
    decided = compare.settle(claims, given, [got("CVE-2025-62168", given, "q01", other)], [{"difference": "d02", "result": "c05"}])
    assert decided["differences"][1]["settled_by"] == "person" and "person" in decided["claims"][4]["readers"]
    form = fill.fill(decided, ROWS, made_at=NOW)
    assert next(s for s in form["slots"] if s["slot"] == "check")["by"] == "person"
    with pytest.raises(compare.CompareError, match="not one of the claims"):
        compare.settle(claims, given, [], [{"difference": "d02", "result": "c01"}])
    with pytest.raises(compare.CompareError, match="no open difference"):
        compare.settle(claims, given, [], [{"difference": "d01", "result": "c01"}])


# --- what counts as the same


TEXT = """CVE-2099-0001: a flaw in Exampled.

Exampled is vulnerable only if share_all is yes. Exampled 1.0 to 4.7 is affected.

By default share_all is no. In version 4.6 and before the default of share_all is yes.

The flaw is fixed in Exampled 4.8.

Set share_all to no until you update.
"""
PAGES = [page("https://example.org/a", TEXT)]
ONLY = "Exampled is vulnerable only if share_all is yes."
DEFAULT = "By default share_all is no."
OLD = "In version 4.6 and before the default of share_all is yes."


def condition(**change):
    return claim("precondition", ONLY, setting="share_all", test="is_on", values=["yes"], program="exampled", completeness="complete", **change)


def run(first, second, given=PAGES, rows=None):
    return compare.compare(CVE, given, both(CVE, given, first, second), made_at=NOW, rows=rows)


def test_other_words_for_the_same_thing():
    a = condition()
    b = condition(statement="Quite another sentence.") | {"test": "equals", "values": ["YES"], "setting": "Share_All", "program": None}
    claims = run(reading(a), reading(b))
    (one,) = claims["claims"]
    assert one["state"] == "agreed" and one["readers"] == ["a", "b"] and claims["differences"] == []


@pytest.mark.parametrize(("one", "other"), [
    ("OpenSSH server", "sshd"), ("openssh-server", "/usr/sbin/sshd"), ("Apache HTTP Server", "apache2"), ("Docker Engine", "dockerd"),
])
def test_names_of_programs(one, other):
    assert names.program(one) == names.program(other)


@pytest.mark.parametrize(("one", "other"), [
    ("Red Hat Enterprise Linux 9", "RHEL 9"), ("Debian bookworm", "Debian 12"), ("Ubuntu 22.04 LTS", "ubuntu jammy"),
])
def test_names_of_platforms(one, other):
    assert names.platform(one) == names.platform(other)
    assert names.platform(one) != names.platform("Alpine 3.22")


def test_sections_of_a_setting():
    assert names.setting("[global] Server  Schannel") == names.setting("global / server schannel") == "global/server schannel"
    assert names.key_for("smbd", "server schannel") == "global/server schannel" and names.key_for("sshd", "LoginGraceTime") == "logingracetime"


def test_the_weaker_word_counts():
    claims = run(reading(condition()), reading(condition() | {"completeness": "unclear"}))
    assert claims["claims"][0]["completeness"] == "unclear"
    claims = run(reading(condition()), reading(condition() | {"basis": "model"}))
    assert claims["claims"][0]["basis"] == "model"


# --- differences that matter


def test_a_condition_that_only_one_reader_saw_is_asked():
    claims = run(reading(condition()), reading(shape="package-only"))
    (difference,) = [d for d in claims["differences"] if d["matters"]]
    assert difference["field"] == "precondition" and claims["claims"][0]["state"] == "open"
    (question,) = compare.questions(claims, PAGES)
    # What one reader said is not told to the third one.
    assert "share_all" not in question.task
    answer = {"found": "stated", "claims": [condition()], "reason": "It says so.", "instructions_found": []}
    settled = compare.settle(claims, PAGES, [got(CVE, PAGES, "q01", answer)])
    assert settled["claims"][0]["state"] == "settled" and settled["shape"] == settled["shape"] | {"chosen": "server-setting", "by": "third_reading"}
    nothing = {"found": "not_stated", "claims": [], "reason": "No.", "instructions_found": []}
    settled = compare.settle(claims, PAGES, [got(CVE, PAGES, "q01", nothing)])
    assert settled["shape"]["chosen"] == library.FALLBACK


def test_a_bound_of_a_row_is_no_question():
    claims = run(reading(claim("fixed_version", "The flaw is fixed in Exampled 4.8.", from_version="4.8")),
                 reading(claim("affected_range", "Exampled 1.0 to 4.7 is affected.", from_version="1.0", through_version="4.7")))
    assert not [d for d in claims["differences"] if d["matters"]] and compare.questions(claims, PAGES) == []


def test_two_defaults_that_follow_each_other_are_no_contradiction():
    new = claim("default", DEFAULT, setting="share_all", values=["no"], from_version="4.7")
    old = claim("default", OLD, setting="share_all", values=["yes"], through_version="4.6")
    given = [page("https://example.org/a", TEXT + "\nThe new default came with 4.7.\n")]
    pair = reading(condition(), new, old, claim("affected_range", "Exampled 1.0 to 4.7 is affected.", through_version="4.7"))
    claims = run(pair, pair, given)
    assert claims["differences"] == []
    form = fill.fill(claims, [ROWS[0] | {"package": "exampled", "binaries": ["exampled"]}], made_at=NOW)
    assert form["shape"]["id"] == "package-only", "exampled is no program that the scanner knows"


def test_pages_that_contradict_each_other_go_to_a_person():
    pair = reading(condition(), claim("default", DEFAULT, setting="share_all", values=["no"]), claim("default", OLD, setting="share_all", values=["yes"]))
    claims = run(pair, pair)
    (difference,) = [d for d in claims["differences"] if d["matters"]]
    assert difference["question"] is None and difference["settled_by"] == "nobody" and len(difference["claims"]) == 2


def test_a_value_that_opens_and_closes_the_flaw_goes_to_a_person():
    pair = reading(condition(), claim("safe_when", ONLY, setting="share_all", test="is_on", values=["yes"], completeness="complete"))
    claims = run(pair, pair)
    assert [d["field"] for d in claims["differences"] if d["matters"]] == ["contradiction"]


def test_a_reader_that_failed():
    given = PAGES
    readings = [got(CVE, given, "a", reading(condition())), got(CVE, given, "b", None, status="refused")]
    claims = compare.compare(CVE, given, readings, made_at=NOW)
    assert claims["claims"][0]["state"] == "open" and [r["status"] for r in claims["readings"]] == ["ok", "refused"]
    nobody = [got(CVE, given, label, None, status="cut_off") for label in "ab"]
    claims = compare.compare(CVE, given, nobody, made_at=NOW)
    form = fill.fill(claims, ROWS, made_at=NOW)
    assert claims["claims"] == [] and form["shape"]["id"] == "package-only" and "No usable answer came from: a, b." in form["needs_person"]


# --- rows


def test_the_row_of_another_package_flavour_or_release_contradicts_nothing():
    """Cause 8 of the first blind trial: five checks were refused for a page that spoke of something else."""
    def against(version, platform, rows, **about):
        return compare._against(version, {"platform": platform, "package": None, "program": None} | about, rows)["agrees"]

    lua = [ROWS[0] | {"id": "ubuntu-22.04", "distro": "ubuntu", "release": "22.04", "package": "lua5.1", "binaries": None, "fixed": "5.1.5-8.1ubuntu0.22.04.1~esm1"}]
    assert against("5:6.0.16-1ubuntu1.1", "Ubuntu 22.04", lua) == against("5:6.0.16-1ubuntu1.1", "Ubuntu 22.04", lua, package="redis") == "cannot_tell"
    aws = [ROWS[0] | {"id": "ubuntu-24.04", "distro": "ubuntu", "release": "24.04", "package": "linux-aws", "binaries": None, "fixed": "6.17.0-1013.15"}]
    assert against("6.17.0-29.29", "Ubuntu 24.04", aws, package="linux") == against("6.17.0-29.29", "Ubuntu 24.04", aws) == "cannot_tell"
    samba = [ROWS[0] | {"id": "debian-9", "release": "9", "package": "samba", "binaries": None, "fixed": "2:4.5.8+dfsg-2"}]
    assert against("2:4.2.14+dfsg-0+deb8u6", "Debian", samba) == against("2:4.2.14+dfsg-0+deb8u6", "Debian jessie", samba) == "cannot_tell"
    # The same package on the same release, and the row ends before the page: that is the one that hides a flaw.
    mq = [ROWS[0] | {"id": "ubuntu-20.04", "distro": "ubuntu", "release": "20.04", "package": "activemq", "binaries": None, "fixed": "5.15.11-1"}]
    assert against("5.15.11-1ubuntu0.1~esm1", "Ubuntu 20.04", mq) == against("5.15.11-1ubuntu0.1~esm1", "Ubuntu 20.04", mq, package="activemq") == "no"


@pytest.mark.parametrize(("version", "platform", "rows", "agrees"), [
    ("7.2", None, ROWS, "cannot_tell"),  # the rows are of the branches 5.7 and 6.13, and say nothing about the fix of 7.2
    ("7.2", None, [ROWS[0] | {"fixed": "7.2-1"}], "yes"),
    ("7.0.28", None, [ROWS[0] | {"fixed": "1:3.6.3-0ubuntu1.4+esm2"}, ROWS[0] | {"fixed": "7.0.28-1"}], "yes"),
    ("7.0.28", None, [ROWS[0] | {"fixed": "1:3.6.3-0ubuntu1.4+esm2"}], "cannot_tell"),
    ("6.0", None, ROWS, "cannot_tell"),
    ("5.7-2+deb12u4", "Debian 12", ROWS, "yes"),
    ("5.7-2+deb12u3", "Debian bookworm", ROWS, "cannot_tell"),  # the row ends later, which is the careful side
    ("5.7-2+deb12u9", "Debian bookworm", ROWS, "no"),
    ("5.7-2+deb12u9", "Debian", ROWS, "no"),  # the build names its release itself
    ("7.2", "Debian 11", ROWS, "cannot_tell"),
    ("1.20.1", None, [ROWS[0] | {"id": "nginx-upstream", "ecosystem": "product", "distro": None, "release": None, "fixed": "1.20.1"}], "yes"),
    ("1.20.2", None, [ROWS[0] | {"id": "nginx-upstream", "ecosystem": "product", "distro": None, "release": None, "fixed": "1.20.1"}], "no"),
])
def test_a_fixed_version_next_to_the_rows(version, platform, rows, agrees):
    given = [page("https://example.org/a", f"{CVE} is fixed in version {version} of it.")]
    pair = reading(claim("fixed_version", f"is fixed in version {version}", from_version=version, platform=platform), shape="package-only")
    claims = run(pair, pair, given, rows)
    assert [r["agrees"] for r in claims["rows_check"]] == [agrees]
    form = fill.fill(claims, rows, made_at=NOW)
    assert any("contradicts the rows" in line for line in form["needs_person"]) == (agrees == "no")
    assert any("ends later" in line for line in form["needs_person"]) == ("+deb12u3" in version)


def test_a_form_names_packages_that_a_machine_can_have():
    def deb(package):
        return {"ecosystem": "deb", "package": package, "package_kind": "source", "binaries": None, "fixed": "1.0-1", "introduced": None}

    hints = {"binaries": {"linux-aws": ["block-modules-5.4.0-96-generic-di", "linux-image-5.4.0-96-generic"], "samba": ["samba-vfs-modules", "samba", "samba-udeb"]}}
    found, lines = fill.carriers([deb("linux-aws"), deb("samba"), deb("linux-firmware")], None, hints)
    assert [c["package"] for c in found] == ["linux-aws", "samba", "samba-vfs-modules", "linux-firmware"] and lines == []
