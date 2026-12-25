"""The rule that decides whether a report proves the exploitation of a CVE (docs/INTEL.md section 1)."""

from __future__ import annotations

from datetime import date

import pytest
from ttisite import HEADS, head, real, report_id, text_of

from provaforge.intel.addresses import is_cited, is_proof, page_of, report_of
from provaforge.intel.head import MAX_LINE_CHARS, cves_in, parse_head
from provaforge.intel.rule import NEVER, PROVEN, WAITS, decide, read_activity, verified_in, without_tags

DAY = date(2026, 12, 25)
PROOF = "[VERIFIED: https://example.org/proof]"
GOOD = f"exploited in the wild; latest reported activity 2026-12-01; as of 2026-12-24 {PROOF}"


def answers(h):
    return {d.cve: d.answer for d in decide(h, DAY)}


# --- the real head lines of 2026-12-25 -----------------------------------------------------

REAL_PROVEN = {
    "TT-20260913-12": ["CVE-2026-84869"],
    "TT-20261020-120": ["CVE-2026-96652", "CVE-2026-96654", "CVE-2026-96655", "CVE-2026-96656"],
    "TT-20261021-129": ["CVE-2026-109618", "CVE-2026-109619", "CVE-2026-46300", "CVE-2026-123039"],
    "TT-20261026-146": ["CVE-2026-111497"],
    "TT-20261126-267": ["CVE-2025-45737"],
    "TT-20261210-359": ["CVE-2026-142748"],
}
REAL_WAITS = {
    "TT-20260927-38": ["CVE-2023-36036"],
    "TT-20261011-81": ["CVE-2024-51324"],
    "TT-20261113-199": ["CVE-2026-84869"],
    "TT-20261121-239": ["CVE-2026-54121", "CVE-2020-1337"],
    "TT-20261126-264": ["CVE-2026-36425"],
    "TT-20261219-382": ["CVE-2023-20598"],
    "TT-20261220-388": ["CVE-2025-60349"],
}


@pytest.mark.parametrize("name", [h["file"] for h in HEADS], ids=lambda n: report_id(n))
def test_every_real_report_gets_the_answer_that_a_person_gave(name):
    report = report_id(name)
    h = real(report)
    assert h.problems == ()
    expected = dict.fromkeys(REAL_PROVEN.get(report, []), PROVEN) | dict.fromkeys(REAL_WAITS.get(report, []), WAITS)
    got = answers(h)
    if expected:
        assert got == expected
    else:
        # The other 17 begin with "none", also where they name a CVE that failed, that does
        # not exist or that belongs to another attack.
        assert h.lines["CVEs"].startswith("none") and got and set(got.values()) == {NEVER}


def test_the_numbers_of_the_day():
    given = [d for h in HEADS for d in decide(real(report_id(h["file"])), DAY)]
    count = {answer: sum(d.answer == answer for d in given) for answer in (PROVEN, WAITS, NEVER)}
    assert (len(HEADS), len({d.cve for d in given}), count) == (30, 46, {PROVEN: 12, WAITS: 8, NEVER: 28})


def test_dates_and_proofs_of_real_reports():
    first = decide(real("TT-20261021-129"), DAY)[0]
    assert (first.activity.words, first.activity.last_reported, first.activity.as_of) == ("exploited in the wild", "2026-11-02", "2026-12-24")
    assert [p.split("/")[2] for p in first.proofs] == ["research.checkpoint.com", "raw.githubusercontent.com"]
    undated = decide(real("TT-20261126-267"), DAY)[0]
    assert undated.activity.last_reported is None and undated.answer == PROVEN
    # The only proof of this one is an http address. The report decides what it cites.
    assert decide(real("TT-20261020-120"), DAY)[0].proofs[0].startswith("http://")


def test_a_person_sees_the_whole_line():
    said = decide(real("TT-20261113-199"), DAY)[0].said
    assert "no source saw the attempt succeed" in said and "VERIFIED" not in said


# --- what must never be proven ---------------------------------------------------------------


@pytest.mark.parametrize(
    "cves, answer",
    [
        ("CVE-2099-0001", PROVEN),
        ("`CVE-2099-0001`", PROVEN),
        ("CVE-2099-0001 (Nickname), a flaw that the actor uses", WAITS),  # the same place holds "(Rejected)"
        (f"CVE-2099-0001, a flaw in X {PROOF}. Version 2.0 and later are not affected", PROVEN),
        ("none. CVE-2099-0001 was exploited by somebody else", NEVER),
        ("None as the way in. CVE-2099-0001 is used later", NEVER),
        ("**none**, CVE-2099-0001 is context", NEVER),
        ("CVE-2099-0001 was not used", NEVER),
        ("CVE-2099-0001 has never been exploited", NEVER),
        ("CVE-2099-0001 wasn't exploited", NEVER),
        ("CVE-2099-0001 does not exist", NEVER),
        ("CVE-2099-0001 doesn\u2019t exist", NEVER),
        ("There is no evidence that CVE-2099-0001 was used", NEVER),
        # Doubt of any kind.
        ("CVE-2099-0001. It was not exploited here", WAITS),
        ("CVE-2099-0001, a flaw that may have been used", WAITS),
        ("CVE-2099-0001, reportedly", WAITS),
        ("CVE-2099-0001, only in a lab", WAITS),
        ("CVE-2099-0001, an attempt that failed", WAITS),
        ("CVE-2099-0001, named as context", WAITS),
        ("CVE-2099-0001 [INFERENCE: the banner fits]", WAITS),
        ("CVE-2099-0001 [SPECULATION]", WAITS),
        ("The lure names CVE-2099-0001", WAITS),
        ("Nobody knows. CVE-2099-0001", WAITS),
        ("n\u043ene. CVE-2099-0001", WAITS),  # a Cyrillic letter in "none"
        ("CVE-2099-0001 and CVE-2099-1", WAITS),
        ("CVE-2099-0001, CVE\u20112099\u20110002", WAITS),  # dashes that only look like dashes
        ("CVE-2099-0001 [VERIFIED: https://example.org/", WAITS),
        ("CVE-2099-0001 VERIFIED: https://example.org/", WAITS),
        ("CVE-2099-0001\u200b", WAITS),
        ("CVE-2099-0001\u202e desu ton", WAITS),
    ],
)
def test_the_cves_line(cves, answer):
    # 2099 is far ahead of the reports, and such a year counts as unreadable. So the year is one of today here.
    got = answers(head(cves=cves.replace("2099", "2026"), activity=GOOD))
    assert got["CVE-2026-0001"] == answer


def test_a_line_about_several_cves():
    three = "CVE-2026-0001, CVE-2026-0002 and CVE-2026-0003"
    assert set(answers(head(cves=three, activity=GOOD)).values()) == {PROVEN}
    assert set(answers(head(cves=three + ", chained for remote code execution", activity=GOOD)).values()) == {PROVEN}
    # Whatever the line says about one of them can set it apart from the others.
    for line in (
        three + ", chained. The kit also holds CVE-2026-0004", three + ". CVE-2026-0002 was used",
        "CVE-2026-0001 (way in), CVE-2026-0002 (patched in the same release)", "CVE-2026-0001 and CVE-2026-0002 (used)", "CVE-2026-0001, CVE-2026-0002, a flaw fixed in October 2026", "CVE-2026-0001 and CVE-2026-0002 fixed in October 2026", "CVE-2026-0001 to CVE-2026-0009",
        "CVE-2026-0001, ~~CVE-2026-0002~~",
    ):
        assert set(answers(head(cves=line, activity=GOOD)).values()) == {WAITS}, line
    # What denies one of two is no answer about the other, and no proof for either.
    assert answers(head(cves="CVE-2026-0001 was used. CVE-2026-0002 was not used", activity=GOOD)) == {"CVE-2026-0001": WAITS, "CVE-2026-0002": NEVER}
    assert set(answers(head(cves="CVE-2026-0001 was used and CVE-2026-0002 was not used", activity=GOOD)).values()) == {WAITS}


# Ways to say that a CVE was not used, or not in an attack, without any word for "not". A
# rule that looks for words of doubt let 44 of 58 such copies of real reports through.
SAID_ANOTHER_WAY = [
    "ignored by the actor", "which the actor left alone", "skipped in favour of stolen passwords", "ruled out by the vendor", "excluded by the vendor",
    "the older flaw whose incomplete fix opened the door", "a candidate for the way in", "assumed to be the way in", "rumoured to be the way in", "said to be the way in",
    "according to the actor", "whose exploit is for sale", "carried by the toolkit", "scanned for by the botnet", "probed on honeypots", "zero victims are known",
    "evidence of use is lacking", "for reference", "see below", "pending", "to be confirmed", "n/a", "wurde nicht ausgenutzt", "n0t used", "\u043dever used",
    "exploited in 2019", "exploited by the red team", "exploited by ZDI", "exploited in Hack The Box", "exploited at Pwn2Own", "exploited in a Metasploit module",
    "used against the lab host", "used in the previous campaign", "the flaw of a second campaign", "with a fake exploit", "Skipped by the actor", "Ruled Out",
    "a flaw in the client. Ignored by the operator", "listed in the CISA KEV catalog. The way in is a user who runs a fake installer",
]


@pytest.mark.parametrize("words", SAID_ANOTHER_WAY)
@pytest.mark.parametrize("report", sorted(REAL_PROVEN))
def test_a_changed_copy_of_a_real_report_is_not_proven(report, words):
    """The six real reports, with a CVEs line or an Activity line that takes the use back."""
    h = real(report)
    ids = ", ".join(REAL_PROVEN[report])
    for lines in (h.lines | {"CVEs": f"{ids}, {words}"}, h.lines | {"CVEs": f"{ids}. {words}"}, h.lines | {"Activity": h.lines["Activity"] + ". " + words}):
        changed = head(title=h.title, cves=lines["CVEs"], activity=lines["Activity"], status=lines["Status"])
        assert PROVEN not in answers(changed).values(), lines


@pytest.mark.parametrize("line", ["CVE-2026-0001?", "CVE-2026-0001/0002", "CVE-2026-0001\uff19", "CVE-2026-0001 <!-- old -->", "~~CVE-2026-0001~~", "CVE-2026-0001 [used](https://example.org/)", "CVE-2026-0001 :"])
def test_other_characters_are_not_guessed(line):
    assert answers(head(cves=line, activity=GOOD))["CVE-2026-0001"] == WAITS


@pytest.mark.parametrize(
    "words",
    [
        "a heap overflow in the Example Server 4.2 decoder, exploited for remote code execution", "fixed in commit 0ed4268 on 2026-10-21 and added to the CISA KEV catalog on 2026-10-27",
        "a privilege escalation flaw in the example.sys driver of ACME that the actor uses to reach the kernel", "CVSS 3.1 base score 9.8 (CWE-94), fixed in May 2026",
        "chained for remote code execution; Example Media Server 1.43.3.10861 and later are not affected",
    ],
)
def test_a_plain_description_is_understood(words):
    assert answers(head(cves="CVE-2026-0001, " + words, activity=GOOD)) == {"CVE-2026-0001": PROVEN}


def test_not_affected_is_harmless_only_with_a_version():
    assert answers(head(cves="CVE-2026-0001; servers in the campaign are not affected", activity=GOOD)) == {"CVE-2026-0001": WAITS}


def test_an_address_names_no_cve():
    h = head(cves="CVE-2026-0001 [VERIFIED: https://example.org/CVE-2026-0002]", activity=GOOD)
    assert answers(h) == {"CVE-2026-0001": PROVEN}


@pytest.mark.parametrize(
    "activity, answer",
    [
        (GOOD, PROVEN),
        (GOOD + ", a second wave", PROVEN),
        (GOOD.replace("2026-12-01", "2026-12"), PROVEN),
        (GOOD.replace("2026-12-01", "undated"), PROVEN),
        (GOOD.replace("exploited in the wild", "Exploited in the wild"), PROVEN),
        (GOOD.replace("exploited", "observed"), WAITS),
        ("no in-the-wild use reported; as of 2026-12-24 [INFERENCE: not found]", NEVER),
        ("no in-the-wild use reported", NEVER),
        ("", WAITS),
        ("exploited in the wild", WAITS),
        ("exploited in the wildlife; latest reported activity 2026-12-01; as of 2026-12-24 " + PROOF, WAITS),
        ("not " + GOOD, WAITS),
        ("exploited in the lab; latest reported activity 2026-12-01; as of 2026-12-24 " + PROOF, WAITS),
        (GOOD.replace(" " + PROOF, ""), WAITS),
        (GOOD.replace("VERIFIED", "ASSUMPTION"), WAITS),
        (GOOD + " [INFERENCE: the same actor]", WAITS),
        (GOOD + ". No victim is known", WAITS),
        (GOOD + ", which one vendor disputes", WAITS),
        (GOOD + ", a zero-day in another product", WAITS),
        (GOOD + ". The exploited flaw awaits its number", WAITS),
        (GOOD + ", CVE-2026-0002", WAITS),
        (GOOD.replace("2026-12-24", "2026-13-24"), WAITS),
        (GOOD.replace("2026-12-01", "2026-02-30"), WAITS),
        (GOOD.replace("2026-12-24", "2027-12-24"), WAITS),  # from the future
        (GOOD.replace("2026-12-01", "2026-12-25"), WAITS),  # later than the statement
        (GOOD.replace("; latest reported activity 2026-12-01", ""), WAITS),
    ],
)
def test_the_activity_line(activity, answer):
    assert answers(head(cves="CVE-2026-0001", activity=activity)) == {"CVE-2026-0001": answer}


@pytest.mark.parametrize("address", [
    "javascript:alert(1)", "file:///etc/passwd", "data:text/html,x", "ftp://example.org/x", "//example.org/x", "example.org/x", "https:/example.org",
    "https://localhost/x", "https://10.0.0.1/x", "https://user:word@example.org/", "https://example.org:8443/x", "https://example.org/a b", "https://example.org/<b>",
    "https://tti.truv.is/reports/TT-20261201-1-a.html", "https://example.local/x", "http://abcdefghijklmnop.onion/", "https://example.org/\u202ex", "https://ex\u0430mple.org/", "HTTPS://example.org/", "https://", "", "https://example.org/" + "a" * 2000, "https://example.org/x https://example.com/",
])
def test_what_is_no_address_is_no_proof(address):
    assert not is_proof(address)
    assert answers(head(cves="CVE-2026-0001", activity=GOOD.replace("https://example.org/proof", address)))["CVE-2026-0001"] == WAITS


def test_a_vendor_that_is_not_named_is_no_proof():
    """SPEC section 1, clean room. The suffixes stand in config.py and nowhere else."""
    from provaforge.config import DENIED_HOST_SUFFIXES

    for suffix in DENIED_HOST_SUFFIXES:
        address = f"https://www.{suffix}/blog"
        assert is_proof(address) and not is_cited(address)
        alone = decide(head(cves="CVE-2026-0001", activity=GOOD.replace("https://example.org/proof", address)), DAY)[0]
        assert (alone.answer, alone.proofs, alone.not_cited) == (WAITS, (), 1)
        beside = decide(head(cves="CVE-2026-0001", activity=f"{GOOD} [VERIFIED: {address}]"), DAY)[0]
        assert (beside.answer, beside.proofs, beside.not_cited) == (PROVEN, ("https://example.org/proof",), 1)


@pytest.mark.parametrize("status", ["", "Retracted", "Superseded by TT-20261225-1", "active?", "Active, disputed"])
def test_another_status_makes_everything_wait(status):
    assert answers(head(cves="CVE-2026-0001", activity=GOOD, status=status)) == {"CVE-2026-0001": WAITS}


# --- the head as a whole ------------------------------------------------------------------------

LINE = "- **CVEs**: CVE-2026-0001\n"


@pytest.mark.parametrize(
    "change",
    [
        lambda t: t.replace(LINE, LINE + "- **CVEs**: none\n"),
        lambda t: t.replace(LINE, "- **CVEs**: CVE-2026-0001\nis not used here\n"),
        lambda t: t.replace("- **Status**: Active\n", ""),
        lambda t: t.replace("- **Activity**", "- **Activity**: observed in the wild; as of 2026-12-24\n- **Activity**"),
        lambda t: t.replace("## Summary", "Summary"),
        lambda t: t.replace("# A report\n", "A report\n", 1),
        lambda t: t.replace("# A report\n", "# " + "x" * 301 + "\n", 1),
        lambda t: t.replace("# A report\n", "# A re\u202eport\n", 1),
        lambda t: t.replace("CVE-2026-0001\n", "CVE-2026-0001 " + "x" * MAX_LINE_CHARS + "\n"),
        lambda t: t.replace("- **Products**", "- **Products**" + "x" * 70_000),
        lambda t: t.replace("# A report\n", "# RETRACTED: A report\n", 1),
        lambda t: t.replace(LINE, LINE + "\n> **This report was withdrawn.**\n\n"),
        lambda t: t.replace(LINE, LINE + "<!--\n- **Products**: x\n-->\n"),
        lambda t: t.replace(LINE, LINE + "* **CVEs**: none\n"),
        lambda t: t.replace(LINE, LINE + "  - **CVEs**: none\n"),
        lambda t: t.replace(LINE, LINE + "- **Cves**: none\n"),
        lambda t: t.replace(LINE, LINE + "- **Correction**: the claim was taken back\n"),
        lambda t: t.replace("**Confidence**: High", "**Confidence**: Low. No source shows that the flaw was exploited"),
        lambda t: t.replace("**Description**: Words", "**Description**: The flaw was never used"),
    ],
    ids=["two CVEs lines", "a line that goes on", "no status", "two activity lines", "no end", "no title", "long title", "hidden character", "long line", "long head",
         "retracted title", "notice", "comment", "another bullet", "indented line", "another spelling", "correction", "confidence", "description"],
)
def test_a_broken_head_proves_nothing(change):
    text = text_of(cves="CVE-2026-0001", activity=GOOD).decode()
    assert answers(parse_head(text.encode())) == {"CVE-2026-0001": PROVEN}
    broken = parse_head(change(text).encode())
    assert broken.problems and PROVEN not in answers(broken).values()


def test_a_new_line_of_the_site_is_no_problem():
    text = text_of(cves="CVE-2026-0001", activity=GOOD).decode()
    assert answers(parse_head(text.replace(LINE, LINE + "- **Language**: English\n").encode())) == {"CVE-2026-0001": PROVEN}


def test_bytes_that_are_no_text():
    assert parse_head(b"\xff\xfe\x00") .problems and parse_head(b"").problems
    assert decide(parse_head(b"\x00" * 1000), DAY) == []


def test_lines_below_the_head_do_not_count():
    body = "- **CVEs**: CVE-2026-0009\n- **Activity**: x\n\nThe actor used CVE-2026-0002 and CVE-2026-0001."
    h = head(cves="CVE-2026-0001", activity=GOOD, body=body)
    assert answers(h) == {"CVE-2026-0001": PROVEN}
    assert h.elsewhere == ("CVE-2026-0002", "CVE-2026-0009")
    assert type(h).from_dict(h.as_dict()) == h


def test_hostile_lines_end_quickly():
    import time

    start = time.monotonic()
    for line in ("not " * 2000, "[VERIFIED: " * 700, "CVE-2026-0001 (" * 500, "CVE-2026-0001, " * 500, "no evidence " * 600, "`*" * 4000, "Version " * 1000, "version " * 1000, "a Name " * 1100, "used in the " * 700, "1.0 and later " * 500, "a" * 8000, "a fake " * 1100):
        decide(head(cves="CVE-2026-0001 " + line, activity=GOOD + line), DAY)
    assert time.monotonic() - start < 5


def test_the_statement_is_what_was_said_and_not_when():
    def digest(**lines):
        return decide(head(**{"cves": "CVE-2026-0001, used later", "activity": GOOD.replace("exploited", "observed"), **lines}), DAY)[0].statement

    same = digest()
    assert digest(activity=GOOD.replace("exploited", "observed").replace("2026-12-01", "2026-12-20")) == same
    assert digest(title="Another title", body="Another text") == same
    # A doubt can also be added behind the dates of the Activity line, or in a conclusion there.
    observed = GOOD.replace("exploited", "observed")
    others = {digest(cves="CVE-2026-0001, used"), digest(activity=GOOD), digest(status="Monitoring"), digest(activity=observed + ". No victim is known"), digest(activity=observed + " [INFERENCE: not found: a victim]")}
    assert len({same, *others}) == 6
    assert digest(activity=observed + " [VERIFIED: https://example.org/more]") == same


def test_the_proof_of_a_waiting_link_is_about_the_cve():
    """What a person confirms is shown to customers as the proof. An address about the campaign is none."""
    # The one source of the use is a vendor that Provaset does not name.
    alone = decide(real("TT-20260927-38"), DAY)[0]
    assert (alone.answer, alone.proofs, alone.not_cited) == (WAITS, (), 1)
    # The source stands in the sentence behind the one with the CVE, and CISA's list "does not list it".
    assert decide(real("TT-20261011-81"), DAY)[0].proofs == ("https://blog.talosintelligence.com/byovd-loader-deadlock-ransomware/",)
    # Without any address in the line, the one of the Activity line stands in, and the person sees it.
    bare = decide(head(cves="CVE-2026-0001, used later", activity=GOOD.replace("exploited", "observed")), DAY)[0]
    assert bare.proofs == ("https://example.org/proof",)
    # With two CVEs, a sentence without a CVE could be about either.
    two = decide(head(cves="CVE-2026-0001 and CVE-2026-0002, used later. It ends the EDR " + PROOF, activity=GOOD.replace("exploited", "observed").replace("/proof", "/campaign")), DAY)
    assert {d.proofs for d in two} == {("https://example.org/campaign",)}


def test_a_person_sees_what_the_activity_line_adds():
    """In this report the doubt stands behind the dates of the Activity line, and the CVEs line has none."""
    waiting = decide(real("TT-20261220-388"), DAY)[0]
    assert waiting.answer == WAITS and "no source documents the encryptor on a victim network" in waiting.activity_said and "https://" not in waiting.activity_said
    assert decide(real("TT-20261011-81"), DAY)[0].activity_said == ""


# --- small parts --------------------------------------------------------------------------------


def test_ids_have_one_spelling():
    assert cves_in("CVE-2026-0001 CVE-2026-0001, CVE-2026-123456") == ["CVE-2026-0001", "CVE-2026-123456"]
    assert cves_in("CVE-2026-01234 cve-2026-0001 CVE-2026-123 XCVE-2026-0001 CVE-2026-0001x CVE-2026-0001-2 CVE-26-0001") == []


def test_tags():
    text = "a flaw [VERIFIED: https://example.org/a] [VERIFIED: https://example.org/b]. It runs .NET [INFERENCE: x], then stops"
    assert without_tags(text) == "a flaw. It runs .NET, then stops"
    assert verified_in(text)[0] == ["https://example.org/a", "https://example.org/b"]
    assert read_activity(None, DAY).problem


@pytest.mark.parametrize("address", [
    "http://tti.truv.is/reports/TT-20261225-1-a.html", "https://tti.truv.is.example.org/reports/TT-20261225-1-a.html", "https://example.org/reports/TT-20261225-1-a.html",
    "https://www.tti.truv.is/reports/TT-20261225-1-a.html", "https://TTI.truv.is/reports/TT-20261225-1-a.html", "https://tti.truv.is:443/reports/TT-20261225-1-a.html",
    "https://tti.truv.is@example.org/reports/TT-20261225-1-a.html", "https://user@tti.truv.is/reports/TT-20261225-1-a.html", "//tti.truv.is/reports/TT-20261225-1-a.html",
    "https://tti.truv.is/reports/../handoffs/TT-20261225-1-a.html", "https://tti.truv.is/reports/%2e%2e/TT-20261225-1-a.html", "https://tti.truv.is/reports/TT-20261225-1-a.html?x=1",
    "https://tti.truv.is/reports/TT-20261225-1-a.html#x", "https://tti.truv.is/reports/TT-20261225-1-A.html", "https://tti.truv.is/reports/TT-20261225-1-a.js", "https://tti.truv.is/reports/TT-2026-1-a.html",
    "https://tti.truv.is/handoffs/TT-20261225-1-a.html", "https://tti.truv.is/reports/TT-20261225-1-a.html\n", "javascript:https://tti.truv.is/reports/TT-20261225-1-a.html",
])
def test_an_address_of_a_report_has_one_form(address):
    assert report_of(address, "html") is None


def test_a_good_address():
    source = "https://tti.truv.is/reports/TT-20261225-1-a-b2.md"
    assert (report_of(source, "md"), report_of(source, "html"), report_of(page_of(source), "html")) == ("TT-20261225-1", None, "TT-20261225-1")
