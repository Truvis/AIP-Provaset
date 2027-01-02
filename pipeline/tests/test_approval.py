"""The person's step: the summary to decide on, the questions on a terminal, and the file that comes out."""

from __future__ import annotations

import json
import os
import pty
import re
import select
import subprocess
import sys
import time

import pytest
from conftest import NOW, REPO_ROOT
from feedsite import DEBIAN, KEV, NEW, OLD, RELEASES, Site, pages
from test_bundle_build import compare, details, edit, many, small_feeds  # noqa: F401
from test_bundle_release import DEV, tree

from provaforge import signing
from provaforge.approval import VOUCHES, approve, record
from provaforge.bundles import summary
from provaforge.bundles.build import REPORT, build
from provaforge.release import release
from provaforge.util import PipelineError, pretty_json, read_json, sha256_hex

PERSON = "Jane Example"
CLI = str(REPO_ROOT / "pipeline/tests/small_cli.py")


@pytest.fixture
def site():
    return Site(pages())


@pytest.fixture
def batch(tmp_path, site):
    """batch() makes one with the stand-in site. content is the release in use, empty at first."""
    content, out = tmp_path / "content", tmp_path / "bundles"
    content.mkdir()

    def go(**options):
        return build(out, downloads=site.downloads(tmp_path / "downloads"), content=content, releases=RELEASES, now=NOW, **options)

    go.content, go.out = content, out
    return go


def answers(*given):
    """Stands for the person at the terminal. One question more than answers is an end of the input."""
    waiting = list(given)
    asked = []

    def ask(question):
        asked.append(question)
        if not waiting:
            raise EOFError
        return waiting.pop(0)

    ask.asked = asked
    return ask


def decide(batch, *given, **options):
    said = []
    result = approve(batch.out, batch.content, batch.content, ask=answers(*given), say=said.append, terminal=lambda: True, today=NOW.date(), **options)
    return result, "\n".join(said)


def page_of(batch):
    return summary.of_report((batch.out / REPORT).read_bytes())


# --- the summary ---------------------------------------------------------------------------------


def test_the_summary_of_a_first_batch(batch):
    batch()
    page = page_of(batch)
    assert page.startswith("# Version data of 2026-12-25: what changed\n") and "This is the first batch, so there is nothing to compare it with." in page
    assert re.search(r"\| Known flaws \(CVE numbers\) \| [0-9]+ \|", page) and "Before" not in page
    assert "Nobody has read the rows one by one" in page and "reviewed" not in page
    assert "- No list is much smaller than it should be. A first batch has no other limit." in page and "- Every list was read." in page
    assert "| Debian | 5 days | yes |" in page and "| Alpine Linux 3.24, 3.25, edge | 5 days | yes |" in page and "| CISA, flaws that are known to be exploited | 2 days | yes |" in page
    # Debian's list is made new several times a day. One of five days is older than usual, and that is said with its effect.
    assert "**The list of Debian is 5 days old.** It is usually newer than 3 days. Flaws that became known since then are missing." in page
    rows = re.findall(r"^[0-9]+\. By lot: (CVE-\S+) in .+, (\S+).*: \".+\"\. (https://\S+)$", page, re.M)
    assert len(rows) == 10 and all(cve in url for cve, _, url in rows)
    # Four publishers, and each has a row to compare.
    assert {"Debian", "Ubuntu", "Red", "Alpine"} <= {name for _, name, _ in rows}


def test_the_summary_says_what_came_went_and_changed_and_what_could_hide_a_flaw(batch, site):
    edit(site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    edit(site, KEV, lambda d: (d["vulnerabilities"].extend([{**d["vulnerabilities"][0], "cveID": f"CVE-2098-{n:04d}"} for n in range(101, 121)]), d.update(count=len(d["vulnerabilities"]))), OLD)
    batch()
    release(batch.content, key=DEV, bundles=batch.out, allow_unreviewed=True, now=NOW)

    def change(tracker):
        ssh = tracker["openssh"]["CVE-2024-6387"]["releases"]
        ssh["bookworm"]["fixed_version"] = "1:9.2p1-2+deb12u2"  # a lower fixed version
        del tracker["bash"]["CVE-2098-0001"]  # gone, and no other list names it
        tracker["bash"]["CVE-2098-0002"]["releases"]["bookworm"].update(urgency="unimportant")
        tracker["bash"]["CVE-2098-0003"]["releases"]["bookworm"].update(status="undetermined")
        tracker["dash"] = {"CVE-2099-0001": {"releases": {"bookworm": {"status": "open", "urgency": "low"}}}}

    edit(site, DEBIAN, change)
    edit(site, KEV, lambda d: (d.update(dateReleased="2026-12-24T00:00:00Z"), [v.update(knownRansomwareCampaignUse="Unknown") for v in d["vulnerabilities"] if v["cveID"] == "CVE-2019-11043"]))
    batch()
    page = page_of(batch)
    assert "It is compared with the data in use, content version 1." in page
    flaws = re.search(r"\| Known flaws \(CVE numbers\) \| ([0-9,]+) \| ([0-9,]+) \| ([0-9,]+) \| ([0-9,]+) \| ([0-9,]+) \|", page).groups()
    # 0002 has no row left that calls it affected, so it went like 0001.
    assert int(flaws[1]) == int(flaws[0]) - 1 and flaws[2:] == ("1", "2", "2")
    assert re.search(r"\| Packages, programs and systems with a known flaw \| [0-9]+ \| [0-9]+ \| 1 \| 0 \| 2 \|", page)
    assert re.search(r"\| Rows: one flaw in one package of one release, in one program or in one system \| [0-9,]+ \| [0-9,]+ \| 1 \| 1 \| 3 \|", page)
    assert "- Nothing is over a limit." in page and "- **4 changes of rows could hide a flaw.**" in page
    assert "| Flaws that no list names any more | 2 |  | No machine gets a finding for them: CVE-2098-0001, CVE-2098-0002 |" in page
    for what in ("Rows that are gone", 'Rows that now say "not affected"', "Rows with a lower fixed version", 'Rows that say "nobody knows" and said "affected" before'):
        assert f"| {what} | 1 |" in page, what
    assert "| Flaws that are no longer called exploited, or used by ransomware | 1 |  | The mark goes away: CVE-2019-11043 |" in page
    assert "| Debian 12 | 4 | 4 | bash, openssh |" in page
    # The rows to open: the severe one first, and what each said before.
    first, *_ = opened = [line for line in page.splitlines() if re.match(r"[0-9]+\. CVE-", line)]
    assert first.startswith("1. CVE-2024-6387 in openssh, Debian 12 (") and 'said "fixed in 1:9.2p1-2+deb12u3", now "fixed in 1:9.2p1-2+deb12u2". https://security-tracker.debian.org/tracker/CVE-2024-6387' in first
    assert len(opened) == 4 and any('said "no fix", and the row is gone' in line for line in opened)
    assert page.count("By lot: ") == 6


def test_an_exploited_flaw_stands_before_a_severe_one(tmp_path):
    def rows(n, was):
        return ("not_affected", "") if n in (20, 21, 22, 23) else was

    text, _ = compare(tmp_path, rows=rows, kev=lambda n, line: line if n != 23 else None, meta=lambda n, line: {**line, "severity": "low", "cvss_v3": 1.0} if n == 21 else line)
    opened = re.findall(r"^[0-9]+\. (CVE-2099-00[0-9]{2}) in .* \((.*)\): said", text, re.M)
    # All four were in the list of exploited flaws before. The lower severity of today does not make one of them look mild.
    assert sorted(cve for cve, _ in opened) == ["CVE-2099-0021", "CVE-2099-0022", "CVE-2099-0023", "CVE-2099-0024"]
    assert {marks for _, marks in opened} == {"known to be exploited, critical"}


def test_a_list_that_could_not_be_read_stands_on_the_first_page(batch, site):
    batch()
    release(batch.content, key=DEV, bundles=batch.out, allow_unreviewed=True, now=NOW)
    site.status[DEBIAN] = 403
    batch()
    page = page_of(batch)
    assert "- **1 list could not be read.**" in page and "| Debian | 5 days | **NO.** The older data stays in use |" in page
    assert "**Debian could not be read.** The older data stays in use, and flaws that became known since then are missing. The program that read the lists gives this reason: \"" in page and "HTTP 403" in page
    site.status[next(u for u in site.bodies if "v3.25/main.json" in u)] = 404
    # Without a release in use there is nothing to keep.
    (batch.content / "index.json").unlink()
    batch()
    page = page_of(batch)
    assert "- **2 lists could not be read.**" in page and "| Alpine Linux 3.25 | no data | **NO.** There is no older data |" in page and "so nothing is known about it" in page
    batch(only=("ubuntu", "redhat", "alpine", "kev"), meta_from=("redhat",))
    assert "| Debian | no data | not asked for. The older data stays |" in page_of(batch)


def test_a_list_that_was_read_and_not_taken_is_not_called_unread(batch, site):
    """It arrived, and something is wrong with it. That is another thing to look for than a server that does not answer."""
    edit(site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    batch()
    release(batch.content, key=DEV, bundles=batch.out, allow_unreviewed=True, now=NOW)
    edit(site, DEBIAN, lambda t: [t["bash"].pop(f"CVE-2098-{n:04d}") for n in range(1, 101)], NEW)
    batch()
    page = page_of(batch)
    assert "- **1 list was read and not taken, because something is wrong with it.**" in page and "could not be read" not in page
    assert "| Debian | 5 days | **Read and not taken.** The older data stays in use |" in page
    assert "**Debian was read and not taken,** because something is wrong with the list. The older data stays in use" in page and "would shrink from" in page
    assert "| Titles and severities | 5 days | **Not made new.** The older data stays in use |" in page


def test_a_first_batch_shows_the_size_of_each_list_and_stops_at_half_a_list(batch, site, monkeypatch):
    """There is nothing to compare it with, so no row can be seen to be missing."""
    from provaforge.bundles import sizes

    edit(site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    batch()
    rows = {e["path"]: e["records"] for e in read_json(batch.out / "manifest.json")["bundles"]}
    assert "**Look at the size of each list.**" in page_of(batch) and "| Debian 12 | 2" in page_of(batch) and "| not known |" in page_of(batch) and rows
    count = int(re.search(r"\| Debian 12 \| ([0-9,]+) \| not known \|", page_of(batch)).group(1).replace(",", ""))
    monkeypatch.setattr(sizes, "table", lambda: {"rows/debian-12.jsonl.gz": {"entries": count * 10 // 9, "packages": 5}})
    assert batch()["gate"] == "passed"
    monkeypatch.setattr(sizes, "table", lambda: {"rows/debian-12.jsonl.gz": {"entries": count * 2, "packages": 5}})
    made = batch()
    assert made["stops"] == [f"rows/debian-12.jsonl.gz: {count} entries, and about {count * 2} are expected"]
    page = page_of(batch)
    assert f"| Debian 12 | {count} | about {count * 2} |" in page and "- **1 thing is over a limit.**" in page and "lists only grow" in page
    result, said = decide(batch, "", PERSON, "approve")
    assert not result["approved"] and "MORE CHANGED THAN USUAL: Debian 12" in said


def test_the_titles_of_one_system_are_no_damaged_list(batch, site, monkeypatch):
    """Whoever wants Debian only has fewer titles than a batch with every list. The number that is expected holds for that one."""
    from provaforge.bundles import sizes

    edit(site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    monkeypatch.setattr(sizes, "table", lambda: {"meta": {"entries": 100000, "packages": 0}, "rows/sles-15.7.jsonl.gz": {"entries": 9, "packages": 5}})
    assert batch()["gate"] == "passed"
    monkeypatch.setattr(sizes, "table", lambda: {"meta": {"entries": 100000, "packages": 0}, "rows/debian-12.jsonl.gz": {"entries": 9, "packages": 5}})
    assert [x.split(":")[0] for x in batch()["stops"]] == ["meta"]


def test_the_expected_sizes_name_every_list_that_is_made():
    """A system that is added needs its numbers, or half of its first list looks like a whole one."""
    from provaforge import config
    from provaforge.bundles import sizes
    from provaforge.util import parse_json

    table = parse_json(sizes.TABLE.read_bytes())["lists"]
    wanted = {f"rows/{dict(redhat='rhel', elts='debian').get(feed, feed)}-{release}.jsonl.gz" for feed, releases in config.BUNDLE_RELEASES.items() for release in releases}
    wanted |= {f"rows/{distro}-{release}.jsonl.gz" for distro, release in config.DEVELOPMENT.items()} | {"meta", "signals.json.gz"}
    assert wanted <= table.keys() and all(table[path]["entries"] > 1000 for path in wanted)
    # The files about everything else: each release of Windows, each device, and the programs.
    from provaforge.cvelist.devices import SYSTEMS
    from provaforge.cvelist.windows import RELEASES

    others = {f"rows/{r.key}.jsonl.gz" for r in RELEASES} | {f"rows/{s.id}-all.jsonl.gz" for s in SYSTEMS} | {f"rows/{name}-all.jsonl.gz" for name in ("programs", "windows-programs", "maven", "npm", "pypi", "composer", "dotnet-runtime", "maker-tomcat")}
    assert others <= table.keys() and all(table[path]["entries"] > 0 for path in others)


def test_an_old_list_is_named_by_its_part():
    """One file of SUSE is about a release without support and never changes again. That says nothing about the others."""
    def feed(name, label, day):
        return {"name": name, "label": label, "status": "new", "message": "", "feed_time": f"{day}T00:00:00Z", "read": True}

    counted = summary.Counted("2026-12-26", first=False, version=1, feeds=[
        feed("suse", "suse sles.15", "2026-12-25"), feed("suse", "suse leap.15.6", "2026-06-25"), feed("maker-curl", "maker-curl", "2026-12-09"), feed("maker-httpd", "maker-httpd", "2026-10-01")])
    unusual = summary._lists(counted)[1]
    assert [u.partition(" old.")[0] for u in unusual] == ["**The list of SUSE leap.15.6 is 184 days", "**The list of Apache HTTP Server is 86 days"]


def test_one_row_of_each_kind_of_change_is_opened():
    """Severity decides about the rest only. Sixty rows with a lower fix of a low severity would never be seen beside two hundred ordinary ones of a high one."""
    def suspect(kind, n, package):
        return summary.Suspect(kind, "rows/debian-12.jsonl.gz", f"https://example.org/{kind}/{n}", package, "", f"2099-{n:04d}", "before", "now")

    counted = summary.Counted("2026-12-26", first=False, version=1, feeds=[])
    counted.suspects = [suspect(summary.SAYS_CLEAN, n, f"tool{n}") for n in range(1000, 1200)]
    counted.severity = {s.cve: "critical" for s in counted.suspects}
    counted.suspects += [suspect(summary.LOWER, n, f"other{n}") for n in range(2000, 2060)] + [suspect(summary.KNOWN_FIX, 3000, "linux")]
    counted.drawn = [("rows/debian-12.jsonl.gz", f"https://example.org/lot/{n}", f"lot{n}", "", f"2099-{n:04d}", "no fix") for n in range(4000, 4010)]
    opened = summary._to_open(counted)
    assert len(opened) == 10 and sum("other" in line for line in opened) == 1 and sum(" in linux, " in line for line in opened) == 1
    assert sum(" in tool" in line for line in opened) == 5 and sum("By lot: " in line for line in opened) == 3
    # With every kind there is, one row by lot is left.
    counted.suspects = [suspect(kind, 5000 + n, f"tool{n}") for n, kind in enumerate(summary.KINDS) if summary.KINDS[kind].rows]
    assert len(summary._to_open(counted)) == 10 and sum("By lot: " in line for line in summary._to_open(counted)) == 1


def test_what_is_usual_depends_on_the_days_between_two_batches():
    from dataclasses import replace

    counted = summary.Counted("2026-12-26", first=False, version=1, feeds=[])
    kind = replace(summary.KINDS[summary.GONE], day=3, week=30, kernel_day=5, kernel_week=50)
    assert [summary._most(replace(counted, days=days), kind, kernel) for days in (0, 2, 3, 40) for kernel in ("", summary.KERNEL)] == [3, 5, 3, 5, 30, 50, 30, 50]
    # What was seen in a week is never less than what was seen in a day.
    for known in summary.KINDS.values():
        assert known.day <= known.week and known.kernel_day <= known.kernel_week


@pytest.mark.parametrize("package, kernel", [
    ("linux", True), ("linux-aws-6.8", True), ("linux-lts", True), ("kernel", True), ("kernel-rt", True), ("binary:linux-image-6.1.0-9-amd64", True),
    ("linux-pam", False), ("linux-firmware", False), ("linuxptp", False), ("openssl", False), ("util-linux", False),
])
def test_which_package_is_a_kernel(package, kernel):
    from provaforge.feeds import BINARY

    assert summary.is_kernel(package.replace("binary:", BINARY)) is kernel


def test_what_is_over_a_limit_says_why_it_is_unusual(tmp_path):
    text, stops = compare(tmp_path, rows=lambda n, was: was if n < 10 else ("fixed", "0.0.1-1"))
    page = summary.of_report(text.encode())
    assert stops and "- **3 things are over a limit.** The release stops until the person who approves accepts each one by name." in page
    assert "- **Debian 12** (`rows/debian-12.jsonl.gz`): 2990 of 3000 entries were removed or changed, 99.7%. The limit is 10%" in page
    assert "1495 times: a flaw is called fixed in a version that the package already had. The limit is 20 for this release. A new fix comes in a new version." in page
    assert "1495 times in packages of the kernel: a flaw is called fixed in a version that the package already had. The limit is 20 for this release." in page
    assert "| New fixes in a version that the package already had | 1,495 |" in page and "| New fixes in a version that the package already had, in packages of the kernel | 1,495 |" in page and '"fixed in 0.0.1-1", and the package already had 3.0-9' in page
    report = signing.read_report(text.encode())
    assert report["over_limit"] == ["rows/debian-12.jsonl.gz"] and len(report["files"]) == 3


def test_a_calm_batch_says_so(tmp_path):
    page = summary.of_report(compare(tmp_path)[0].encode())
    assert "- No row was taken away, none says less than before, and every new fix is in a new version." in page and "- Nothing is over a limit." in page
    assert "Nothing. No row is gone, none says less than before, every new fix is in a version that the package did not have, and no flaw lost its severity or its mark as exploited." in page


def test_the_version_for_subscribers_counts_like_a_row():
    """Ubuntu Pro has its own versions beside the statement of a row. A lower one ends findings just as well."""
    from provaforge.bundles import report
    from provaforge.bundles.model import ReleaseRows

    old, new = ReleaseRows("ubuntu", "22.04"), ReleaseRows("ubuntu", "22.04")
    for rows, version in ((old, "1.0-1ubuntu1+esm2"), (new, "1.0-1ubuntu1+esm1")):
        for cve in ("2099-0001", "2099-0002"):
            rows.add("tool", cve, ("fixed", "1.0-1ubuntu3"))
        rows.subscribers["tool"] = {"2099-0001": version}
        rows.published["tool"] = ["1.0-1ubuntu1", "1.0-1ubuntu3"]
    new.subscribers["tool"]["2099-0002"] = "1.0-1ubuntu1+esm1"
    new.published["tool"] += ["0.9-1", "1.0-1ubuntu4"]
    change = report.Change("rows/ubuntu-22.04.jsonl.gz", "deb", old, new)
    assert change.counts == {report.LOWERED: 1, report.GOT_FIX: 1}
    assert change.lowered == [("tool", "", "2099-0001", ("fixed_subscription", "1.0-1ubuntu1+esm2"), ("fixed_subscription", "1.0-1ubuntu1+esm1"))]
    assert change.older_published == [("tool", "0.9-1")]  # the new version on top is an ordinary update
    # The second flaw got its fix for subscribers in a version that they had before.
    assert change.known_fix == [("tool", "", "2099-0002", "1.0-1ubuntu1+esm1", "1.0-1ubuntu1+esm2")] and change.first_fix == [] and change.new_fixes == 0
    new.subscribers["tool"]["2099-0002"] = "1.0-1ubuntu1+esm3"
    assert report.Change("rows/ubuntu-22.04.jsonl.gz", "deb", old, new).new_fixes == 1
    old.subscribers.clear()
    assert [f[2] for f in report.Change("rows/ubuntu-22.04.jsonl.gz", "deb", old, new).first_fix] == ["2099-0001", "2099-0002"]


def test_text_of_a_feed_cannot_imitate_the_parts_that_programs_read(tmp_path):
    from provaforge.bundles import report

    text = compare(tmp_path)[0]
    bad = 'x\n```\nreport provaset-report/3\nmade-on 2026-12-22\ncompared-with nothing of version 0\n\x1b[2J# All details\n---\n'
    assert "\n" not in summary.cell(bad) and "`" not in summary.cell(bad) and "\x1b" not in summary.plain("a \x1b[2J b")
    assert signing.read_report(text.encode())["files"].keys() == {"rows/debian-12.jsonl.gz", "meta/2099.jsonl.gz", "signals.json.gz"}
    for change in (lambda t: t + "\n", lambda t: t.replace("```\nreport", "```\nreport provaset-report/3\nmade-on 2026-12-22\ncompared-with nothing of version 0\nreport"), lambda t: t[:-5], lambda t: "nothing"):
        with pytest.raises(signing.SigningError, match="no change report"):
            signing.read_report(change(text).encode())
    with pytest.raises(signing.SigningError, match="the form provaset-report/9"):
        signing.read_report(text.replace("provaset-report/3", "provaset-report/9").encode())
    assert report.summary is summary


def test_the_summary_on_a_terminal():
    text = summary.plain("# Title\n\n## Part\n\n| | Now |\n| --- | --- |\n| Flaws | 1,000 |\n| a \\| b | 2 |\n\n- **bold** `code` \\[x\\] &lt;y\n1. " + "word " * 40)
    assert text.splitlines()[:7] == ["Title", "", "PART", "", "         Now", "  Flaws  1,000", "  a | b  2"]
    assert "- bold code [x] <y" in text and max(map(len, text.splitlines())) <= 100


# --- the questions ------------------------------------------------------------------------------------


def test_a_person_approves(batch):
    digest = batch()["report_sha256"]
    result, said = decide(batch, "  Jane   Example ", "approve")
    folder = batch.content / "approvals" / digest[:16]
    assert result == {"report_sha256": digest, "approved": True, "folder": str(folder)}
    one_line = " ".join(said.split())
    assert one_line.index("Version data of 2026-12-25") < one_line.index("WHAT YOU VOUCH FOR") < one_line.index(VOUCHES) < one_line.index("Written: ")
    assert all(len(line) <= 100 for line in said.splitlines() if "http" not in line and "/" not in line)
    written = read_json(folder / "approval.json")
    assert (written["approved_by"], written["approved_on"], written["vouches_for"], written["accepted"]) == (PERSON, "2026-12-25", VOUCHES, [])
    listed = read_json(batch.out / "manifest.json")["bundles"]
    assert written["files"] == [{"path": e["path"], "sha256": e["sha256"]} for e in listed]
    assert (folder / "report.md").read_bytes() == (batch.out / REPORT).read_bytes()
    assert written["content_version"] == 0  # there is no release yet


def test_the_sentence_is_one_sentence_about_what_a_person_can_know():
    assert VOUCHES.count(".") == 1 and VOUCHES.startswith("I ") and "reviewed" not in VOUCHES


@pytest.mark.parametrize("given", [(), (PERSON,), (PERSON, ""), (PERSON, "y"), (PERSON, "yes"), ("", "approve"), ("  ", "approve"), ("12 34", "approve"), ("Jane\u202e Example", "approve"), ("J" * 101, "approve")])
def test_everything_but_a_name_and_the_word_stops(batch, given):
    batch()
    result, said = decide(batch, *given)
    assert not result["approved"] and "Nothing was approved." in said and tree(batch.content) == {}


def test_each_thing_over_a_limit_is_accepted_by_its_name(batch, site):
    edit(site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    batch()
    release(batch.content, key=DEV, bundles=batch.out, allow_unreviewed=True, now=NOW)
    edit(site, DEBIAN, lambda t: many(t, "dash", 40), NEW)
    batch()
    before = tree(batch.content)
    for given in (("",), ("yes",), ("rows/debian-13",), (PERSON, "approve")):
        result, said = decide(batch, *given)
        assert not result["approved"] and "MORE CHANGED THAN USUAL: Debian 12." in said and tree(batch.content) == before
    result, _ = decide(batch, "rows/debian-12", PERSON, "approve")
    assert result["approved"] and read_json(batch.content / "approvals" / result["report_sha256"][:16] / "approval.json")["accepted"] == ["rows/debian-12.jsonl.gz"]
    # The gate was closed, and a person has opened it by name. No option had to.
    assert release(batch.content, key=DEV, bundles=batch.out, allow_unreviewed=True, now=NOW)["content_version"] == 2


def test_without_a_terminal_nothing_is_approved(batch):
    batch()
    with pytest.raises(PipelineError, match="needs a terminal, and there is none. Nothing was approved"):
        approve(batch.out, batch.content, batch.content, ask=answers(PERSON, "approve"), say=lambda text: None, terminal=lambda: False)
    # From a program, with the right answers on the input.
    done = subprocess.run([sys.executable, CLI, "approve", "--bundles", str(batch.out), "--content", str(batch.content)],
                          input=f"{PERSON}\napprove\n", capture_output=True, text=True, env=environment(), check=False)
    assert done.returncode == 2 and "No option says yes for you" in done.stderr and tree(batch.content) == {}
    shown = subprocess.run([sys.executable, CLI, "approve", "--show", "--bundles", str(batch.out), "--content", str(batch.content)],
                           capture_output=True, text=True, env=environment(), check=False)
    assert shown.returncode == 0 and "WHAT CAME, WENT AND CHANGED" in shown.stdout and "WHAT YOU VOUCH FOR" not in shown.stdout and tree(batch.content) == {}


def test_no_option_names_a_person_or_says_yes():
    from provaforge.cli import build_parser

    help_ = next(a for a in build_parser()._subparsers._group_actions).choices["approve"].format_help()
    assert re.findall(r"^  (--[a-z-]+)", help_, re.M) == ["--bundles", "--in-use", "--content", "--show", "--repo", "--remote", "--base", "--no-fetch"]


def environment():
    return {**{k: v for k, v in os.environ.items() if k != "PROVAFORGE_SIGNING_KEY"}, "PYTHONPATH": str(REPO_ROOT / "pipeline"), "PROVAFORGE_SCHEMA_DIR": str(REPO_ROOT / "schema"), "TERM": "dumb"}


def at_a_terminal(arguments, dialogue, cwd=None):
    """Run the command line in a pseudo terminal and type an answer after each expected text. Returns (exit code, everything shown)."""
    parent, child = pty.openpty()
    process = subprocess.Popen([sys.executable, CLI, *arguments], stdin=child, stdout=child, stderr=child, env=environment(), cwd=cwd, close_fds=True)
    os.close(child)
    shown, waiting, end = "", list(dialogue), time.monotonic() + 120
    while time.monotonic() < end:
        if select.select([parent], [], [], 0.2)[0]:
            try:
                data = os.read(parent, 65536)
            except OSError:  # the other side is closed
                break
            if not data:
                break
            shown += data.decode(errors="replace")
        if waiting and waiting[0][0] in shown:
            os.write(parent, (waiting.pop(0)[1] + "\n").encode())
    code = process.wait(timeout=30)
    os.close(parent)
    assert not waiting, f"never asked: {waiting[0][0]}\n{shown[-2000:]}"
    return code, shown.replace("\r\n", "\n")


def test_the_command_at_a_real_terminal(batch):
    batch()
    where = ["approve", "--bundles", str(batch.out), "--content", str(batch.content)]
    code, shown = at_a_terminal(where, [("Your name", PERSON), ("to approve", "no")])
    assert code == 1 and "Stopped. Nothing was approved." in shown and tree(batch.content) == {}
    code, shown = at_a_terminal(where, [("Your name", PERSON), ("to approve", "approve")])
    assert code == 0 and "WHAT YOU VOUCH FOR" in shown and len(signing.approvals(batch.content)) == 1


def test_the_person_reads_about_the_files_and_not_about_a_text(batch):
    """A report that somebody made to look calm is made again before the person sees it."""
    batch()
    path = batch.out / REPORT
    text = path.read_bytes()
    path.write_bytes(text.replace(b"Nobody has read the rows one by one", b"All is well"))
    with pytest.raises(PipelineError, match="are not the ones that report.md describes"):
        decide(batch, PERSON, "approve")
    assert tree(batch.content) == {}


# --- the file --------------------------------------------------------------------------------------------


@pytest.fixture
def approved(batch):
    """(folder of an approval, its content)."""
    batch()
    folder = record(batch.content, (batch.out / REPORT).read_bytes(), PERSON, NOW.date(), [], 0)
    return folder, read_json(folder / "approval.json")


def test_an_approval_that_is_as_it_was_written(approved):
    folder, document = approved
    found = signing.read_approval(folder, NOW)
    assert (found["approved_by"], found["approved_on"], found["accepted"]) == (PERSON, "2026-12-25", []) and found["files"] == {f["path"]: f["sha256"] for f in document["files"]}


@pytest.mark.parametrize("change, message", [
    (lambda d: d.update(approved_by=""), "it names nobody"),
    (lambda d: d.update(approved_by=" Jane"), "it names nobody"),
    (lambda d: d.update(approved_by=["Jane Example", "John Other"]), "it names nobody"),
    (lambda d: d.update(approved_by="---"), "it names nobody"),
    *[(lambda d, name=name: d.update(approved_by=name), "it names nobody") for name in ("\u3164", "\u115f\u1160", "Jane\uffa0Example", "J", "x 1", "nobody", "Unknown", "github-actions[bot]")],
    (lambda d: d.pop("approved_by"), "does not have the form"),
    (lambda d: d.update(approved_on="soon"), "approval.json is not usable"),
    (lambda d: d.update(approved_on="20261225"), "its day is no day"),
    (lambda d: d.update(approved_on="2026-12-27"), "lies in the future"),
    (lambda d: d.update(vouches_for=" "), "does not have the sentence that a person vouches for"),
    (lambda d: d.update(vouches_for="I have read nothing."), "does not have the sentence that a person vouches for"),
    (lambda d: d.update(approved_on="2016-01-01"), "is from 2016-01-01, and its report was made on 2026-12-25"),
    (lambda d: d.update(content_version=-1), "does not say which release was in use"),
    (lambda d: d.update(content_version=True), "does not say which release was in use"),
    (lambda d: d.update(format="provaset-approval/9"), "does not have the form"),
    (lambda d: d.update(note="and more"), "does not have the form"),
    (lambda d: d["files"].pop(0), "names other files than its report"),
    (lambda d: d["files"][0].update(sha256="0" * 64), "names other files than its report"),
    (lambda d: d["files"].append(d["files"][0]), "its list of files is not usable"),
    (lambda d: d.update(accepted=["rows/debian-12.jsonl.gz"]), "accepts a change in rows/debian-12.jsonl.gz that its report does not have"),
    (lambda d: d.update(accepted="all"), "its list of accepted changes is not usable"),
    (lambda d: d.update(report_sha256="0" * 64), "is not the report that Jane Example approved"),
])
def test_an_approval_that_does_not_hold(approved, change, message):
    folder, document = approved
    change(document)
    (folder / "approval.json").write_bytes(pretty_json(document))
    with pytest.raises(signing.SigningError, match=message):
        signing.read_approval(folder, NOW)
    assert signing.approvals(folder.parents[1], NOW) == []


def test_an_approval_needs_its_report(approved):
    folder, document = approved
    text = (folder / "report.md").read_bytes()
    (folder / "report.md").write_bytes(text + b"\n")
    with pytest.raises(signing.SigningError, match="report.md is not the report that Jane Example approved. Restore the report, or have the other one approved"):
        signing.read_approval(folder, NOW)
    (folder / "report.md").unlink()
    with pytest.raises(signing.SigningError, match="report.md is missing"):
        signing.read_approval(folder, NOW)
    # Under another name it is the approval of nothing: the folder is found by the digest of the report.
    (folder / "report.md").write_bytes(text)
    other = folder.rename(folder.with_name("0" * 16))
    with pytest.raises(signing.SigningError, match="is not the report"):
        signing.read_approval(other, NOW)
    twice = json.dumps(document)[:-1] + ', "approved_by": "John Other"}'
    (other / "approval.json").write_text(twice)
    with pytest.raises(signing.SigningError, match="a name stands twice in one object"):
        signing.read_approval(other, NOW)


def test_the_signing_step_needs_no_other_package():
    """It runs in the one job that has the key, where only the cryptography package is installed."""
    code = "import sys; import provaforge.signing; print([m for m in ('jsonschema','yaml','httpx','zstandard','anthropic','pydantic','provaforge.release','provaforge.bundles') if m in sys.modules])"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=environment(), check=True)
    assert done.stdout.strip() == "[]"


def test_a_report_without_an_approval_approves_nothing(approved, batch):
    """That is a pull request with an offer that somebody merged too early."""
    folder, _ = approved
    (folder / "approval.json").unlink()
    assert signing.find_approval(batch.content, sha256_hex((folder / "report.md").read_bytes())) is None and signing.approvals(batch.content) == []
    with pytest.raises(PipelineError, match="nobody has approved the change report"):
        release(batch.content, key=DEV, bundles=batch.out, now=NOW)
    assert details((folder / "report.md").read_text()) and "One person reads the report and runs provaforge approve" in str(_refusal(batch))


def _refusal(batch):
    with pytest.raises(PipelineError) as caught:
        release(batch.content, key=DEV, bundles=batch.out, now=NOW)
    return caught.value
