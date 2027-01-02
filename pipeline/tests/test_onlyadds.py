"""The rule for the run that works without a person: which files it may change, and how. And the ledger that it keeps."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from datetime import date

import pytest
from conftest import REPO_ROOT, git
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from provaforge import ledger, onlyadds

ID = "CVE-2026-9256"
RAW = (REPO_ROOT / f"content/detections/{ID}.json").read_bytes()
PATH = f"content/added/detections/{ID}.json"


def entry(**more):
    line = {"id": ID, "day": "2027-01-02", "run": "daily", "from": "kev", "state": "built", "why": "New on the list of CISA, and a directive decides", "check": {"sha256": hashlib.sha256(RAW).hexdigest(), "says": "condition"}}
    return {**line, **more}


def lines(*entries):
    return b"".join((json.dumps(e) + "\n").encode() for e in entries)


def shown(raw: bytes = RAW, name: str = ID, **more) -> bytes:
    """The proof that "place" writes beside a check, as far as the rule looks at it."""
    return json.dumps({"id": name, "gate": {"lint": "yes", "states_proven": "yes"}, "belongs": {"published_sha256": hashlib.sha256(raw).hexdigest()}} | more).encode()


PROOF = f"content/added/proofs/{ID}.json"
OLD = lines(*({k: v for k, v in entry(id=name, state="put_off", again="2027-02-01").items() if k != "check"} for name in ("CVE-2026-0001", "CVE-2026-0002")))
GOOD = [(PATH, "added", None, RAW), (onlyadds.LEDGER, "modified", OLD, OLD + lines(entry())), (PROOF, "added", None, shown())]


def changed(**provenance):
    document = json.loads(RAW)
    document["provenance"].update(provenance)
    return json.dumps(document).encode()


def test_what_a_run_makes_is_let_through():
    assert onlyadds.judge(GOOD, branch="daily/2027-01-02", today=date(2027, 1, 2)) == []
    files = [GOOD[2], ("content/tests/ssh-terrapin.json", "added", None, DOOR), ("content/tests/ssh-terrapin.proof.json", "added", None, b"{}")]
    with_test = entry(check={**entry()["check"], "tests": ["ssh-terrapin"]})
    assert onlyadds.judge([GOOD[0], (onlyadds.LEDGER, "modified", OLD, OLD + lines(with_test)), *files]) == []
    assert "the ledger does not name this test" in onlyadds.judge([*GOOD, *files[1:]])[0]


def test_the_lane_for_older_flaws_has_the_rights_of_the_daily_run_and_no_more():
    line = entry(run="backlog", **{"from": "attacked"})
    of_lane = [(PATH, "added", None, RAW), (onlyadds.LEDGER, "modified", OLD, OLD + lines(line)), (PROOF, "added", None, shown())]
    day = date(2027, 1, 2)
    assert onlyadds.of_the_run("backlog/2027-01-02", "x") and onlyadds.judge(of_lane, branch="backlog/2027-01-02", today=day) == []
    for path in ("pipeline/provaforge/config.py", ANSWERS, ".github/workflows/ci.yml", "pipeline/provaforge/daily/backlog.jsonl"):
        assert "may not touch this file" in onlyadds.judge([*of_lane, (path, "added", None, b"{}")], branch="backlog/2027-01-02", today=day)[0]
    gone = [(PATH, "removed", RAW, None), (PROOF, "removed", shown(), None), (onlyadds.LEDGER, "modified", OLD + lines(entry()), OLD + lines(entry(), {k: v for k, v in entry(run="backlog", state="put_off", again="2027-02-01", **{"from": "wrong"}).items() if k != "check"}))]
    assert "only the weekly run changes a check" in " ".join(onlyadds.judge(gone, branch="backlog/2027-01-02", today=day))


def test_a_line_says_which_lane_has_written_it():
    """A lane that writes "daily" would make a daily run look alive that died."""
    assert "says that the run was daily, and this is the branch backlog/2027-01-02" in onlyadds.judge(GOOD, branch="backlog/2027-01-02", today=date(2027, 1, 2))[0]
    changes = [GOOD[0], (onlyadds.LEDGER, "modified", OLD, OLD + lines(entry(run="backlog"))), GOOD[2]]
    assert "says that the run was backlog, and this is the branch daily/2027-01-02" in onlyadds.judge(changes, branch="daily/2027-01-02", today=date(2027, 1, 2))[0]


def test_all_runs_together_bring_no_more_checks_in_a_day_than_a_scanner_takes():
    def some(run: str, first: int, count: int) -> list[tuple[str, bytes, dict]]:
        out = []
        for number in range(first, first + count):
            raw = json.dumps({**json.loads(RAW), "id": f"CVE-2026-{number}"}).encode()
            out.append((f"CVE-2026-{number}", raw, entry(id=f"CVE-2026-{number}", run=run, check={"sha256": hashlib.sha256(raw).hexdigest(), "says": "version"})))
        return out

    def changes(there: bytes, made):
        return [*((f"content/added/detections/{n}.json", "added", None, raw) for n, raw, _ in made), *((f"content/added/proofs/{n}.json", "added", None, shown(raw, n)) for n, raw, _ in made), (onlyadds.LEDGER, "modified", there, there + lines(*(line for *_, line in made)))]

    day, daily, lane = date(2027, 1, 2), some("daily", 5000, 6), some("backlog", 6000, 7)
    there = lines(*(line for *_, line in daily))
    assert onlyadds.judge(changes(there, lane[:6]), branch="backlog/2027-01-02", today=day) == []
    assert "7 new checks of lanes on 2027-01-02, and they bring at most 6 a day" in onlyadds.judge(changes(b"", lane), branch="backlog/2027-01-02", today=day)[0]
    both = there + lines(*(line for *_, line in lane[:6]))
    assert "13 new checks on 2027-01-02. All runs together bring at most 12 a day" in onlyadds.judge(changes(both, some("daily", 5006, 1)), branch="daily/2027-01-02", today=day)[0]
    assert onlyadds.judge(changes(both.replace(b"2027-01-02", b"2027-01-01"), some("daily", 5006, 1)), branch="daily/2027-01-02", today=day) == [], "another day has places of its own"


DOOR = json.dumps({"id": "ssh-terrapin", "class": "asks", "version": 1, "steps": [{"step": "ssh-hello"}], "open_when": {"all": [1]}, "flaws": [{"id": "CVE-2023-48795"}, {"id": "CVE-2023-46445"}], "provenance": {"reviewed_by": []}}).encode()


def alone(raw: bytes, **more):
    line = {k: v for k, v in entry(id="CVE-2023-48795", state="tested", **{"from": "test"}).items() if k != "check"}
    return line | {"test": {"name": "ssh-terrapin", "sha256": hashlib.sha256(raw).hexdigest()}} | more


def test_a_test_alone_has_its_line_too():
    files = [("content/tests/ssh-terrapin.json", "added", None, DOOR), ("content/tests/ssh-terrapin.proof.json", "added", None, b"{}")]
    assert onlyadds.judge([*files, (onlyadds.LEDGER, "modified", OLD, OLD + lines(alone(DOOR)))]) == []
    assert "the ledger does not name this test" in onlyadds.judge([*files, (onlyadds.LEDGER, "modified", OLD, OLD + lines(alone(b"another")))])[0]


def more_of(**how):
    return json.dumps({**json.loads(DOOR), "version": 2, **how}).encode()


@pytest.mark.parametrize("now, said", [
    (more_of(flaws=[*json.loads(DOOR)["flaws"], {"id": "CVE-2023-46446"}]), ""),
    (more_of(flaws=json.loads(DOOR)["flaws"][:1]), "takes flaws out of a test"),
    (more_of(open_when={"all": [2]}), "changes open_when of a test"),
    (more_of(shut_when={"any": [1]}), "changes shut_when of a test"),
    (more_of(steps=[]), "changes steps of a test"),
    (None, "only a person takes out a test"),
])  # fmt: skip
@pytest.mark.parametrize("branch", ["daily/2027-01-02", "weekly/2027-01-02"])
def test_a_test_that_is_there_only_gains_flaws(now, said, branch):
    """Thirteen tests in one merge, or one test cut from thirteen flaws to one: both take the same away."""
    book = (onlyadds.LEDGER, "modified", OLD, OLD + lines(alone(now or b"")))
    found = onlyadds.judge([("content/tests/ssh-terrapin.json", "modified" if now else "removed", DOOR, now), book], branch=branch)
    assert (found == []) if not said else any(said in text for text in found), found


def without(number: int, state: str = "out", **more):
    return {k: v for k, v in entry(id=f"CVE-2026-{number}", state=state, run="weekly", **{"from": "wrong"}).items() if k != "check"} | more


def other(number: int) -> bytes:
    return RAW.replace(ID.encode(), f"CVE-2026-{number}".encode())


def gone(*numbers: int):
    return [(f"content/added/{part}/CVE-2026-{n}.json", "removed", other(n) if part == "detections" else b"{}", None) for n in numbers for part in ("detections", "proofs")]


def test_runs_take_out_two_checks_in_two_weeks_and_no_more():
    there = lines(*(entry(id=f"CVE-2026-{n}", day="2026-12-01") for n in range(5001, 5006)))
    book = lambda before, *numbers: (onlyadds.LEDGER, "modified", before, before + lines(*(without(n) for n in numbers)))  # noqa: E731
    day = date(2027, 1, 2)
    assert onlyadds.judge([*gone(5001, 5002), book(there, 5001, 5002)], branch="weekly/2027-01-02", today=day) == []
    assert "Runs may take out 2" in onlyadds.judge([*gone(5001, 5002, 5003), book(there, 5001, 5002, 5003)], branch="weekly/2027-01-02", today=day)[0]
    # Three requests with two each are not a way around it. Two weeks later the count is a new one.
    after = there + lines(without(5001, day="2026-12-28"), without(5002, day="2026-12-28"))
    assert "and 2 were in the weeks before" in onlyadds.judge([*gone(5003), book(after, 5003)], branch="weekly/2027-01-02", today=day)[0]
    old = there + lines(without(5001, day="2026-12-10"), without(5002, day="2026-12-10"))
    assert onlyadds.judge([*gone(5003), book(old, 5003)], branch="weekly/2027-01-02", today=day) == []
    # And a line with an old day does not hide one.
    assert "at most 7 back" in onlyadds.judge([*gone(5003), (onlyadds.LEDGER, "modified", there, there + lines(without(5003, day="2026-12-20")))], branch="weekly/2027-01-02", today=day)[0]
    assert "only the weekly run" in onlyadds.judge([*gone(5001), book(there, 5001)], branch="daily/2027-01-02", today=day)[0]
    assert "a proof goes only together with its check" in onlyadds.judge([gone(5001)[1], book(there)], branch="weekly/2027-01-02", today=day)[0]


def test_a_check_that_is_made_again_finds_no_less():
    document = json.loads(RAW)
    fewer = json.loads(RAW)
    dropped = fewer["applicability"]["rows"].pop(0)
    clean = json.loads(RAW)
    clean["applicability"]["rows"][0] |= {"status": "not_affected"}
    document["title"] = "Another title"
    for now, said, branch in ((document, "", "weekly/x"), (document, "only the weekly run changes a check", "daily/x"), (fewer, f"no longer finds {dropped['distro']} {dropped['release']}", "weekly/x"), (clean, "no longer finds", "weekly/x")):
        raw = json.dumps(now).encode()
        found = onlyadds.judge(again(raw), branch=branch)
        assert (found == []) if not said else any(said in text for text in found), found


def again(raw: bytes, before: bytes = RAW, book: bytes = OLD, name: str = ID, day: str = "2027-01-02"):
    """One check that a weekly run has made once more, with its line and its proof."""
    line = entry(id=name, day=day, run="weekly", **{"from": "changed"}, check={"sha256": hashlib.sha256(raw).hexdigest(), "says": "condition"})
    return [(f"content/added/detections/{name}.json", "modified", before, raw), (onlyadds.LEDGER, "modified", book, book + lines(line)), (f"content/added/proofs/{name}.json", "modified", b"{}", shown(raw, name))]


def with_row(**how) -> bytes:
    document = json.loads(RAW)
    document["applicability"]["rows"][0] |= how
    return json.dumps(document).encode()


PRODUCT = {"ecosystem": "product", "package": "httpd", "distro": None, "release": None, "package_kind": None, "binaries": None}


@pytest.mark.parametrize("before, now, lost", [
    (RAW, with_row(fixed="0"), True), (RAW, with_row(fixed="1.18.0-6.1+deb11u6"), True), (RAW, with_row(fixed="1.18.0-6.1+deb11u8"), False),  # a repair that came later after all
    (RAW, with_row(introduced="999:1"), True), (RAW, with_row(introduced="1.10"), True), (with_row(introduced="1.10"), RAW, False), (with_row(introduced="1.10"), with_row(introduced="1.9"), False),
    (with_row(fixed=None, status="unfixed"), RAW, False), (with_row(fixed=None, status="unfixed"), with_row(fixed="0"), True),  # no repair before, and one now
    *((with_row(**PRODUCT, fixed="1.31.1"), with_row(**PRODUCT, fixed=later), less) for later, less in (("1.31.2", False), ("1.9.9", True), ("1.31.1", False))),  # of a program without a package
    (RAW, with_row(binaries=["nginx-doc"]), True), (RAW, with_row(binaries=None), False), (RAW, with_row(fixed="no version"), True), (RAW, with_row(status="not_affected", fixed=None), True),
])  # fmt: skip
def test_rows_that_stay_and_find_nothing_are_no_way_around_it(before, now, lost):
    """The names of the packages were compared and not their versions, so "fixed in 0" emptied a check and nobody counted it."""
    found = onlyadds.judge(again(now, before), branch="weekly/2027-01-02", today=date(2027, 1, 2))
    assert ("it no longer finds " in " ".join(found)) is lost and bool(found) is lost, found


def test_runs_make_twelve_checks_again_in_two_weeks_and_no_more():
    names = [f"CVE-2026-{n}" for n in range(5001, 5014)]
    there, day = lines(*(entry(id=name, day="2026-11-01") for name in names)), date(2027, 1, 2)

    def some(book, *chosen, day="2027-01-02"):
        out, new = [], book
        for name in chosen:
            check, line, proof = again(RAW.replace(ID.encode(), name.encode()), RAW.replace(ID.encode(), name.encode()), new, name, day)
            out, new = [*out, check, proof], line[3]
        return [*out, (onlyadds.LEDGER, "modified", book, new)]

    assert onlyadds.judge(some(there, *names[:12]), branch="weekly/2027-01-02", today=day) == []
    assert "Runs may make 12 again in 14 days" in onlyadds.judge(some(there, *names), branch="weekly/2027-01-02", today=day)[0]
    half = some(there, *names[:7], day="2026-12-26")[-1][3]
    assert onlyadds.judge(some(half, *names[7:12]), branch="weekly/2027-01-02", today=day) == []
    assert "and 7 were in the weeks before" in onlyadds.judge(some(half, *names[7:]), branch="weekly/2027-01-02", today=day)[0]
    # A check that stays, and whose page was gone at one look, is not made again by its line.
    stays = there + lines(*(entry(id=name, day="2026-12-26", run="weekly", again="2026-12-31", **{"from": "changed"}) for name in names[:12]))
    assert onlyadds.judge(some(stays, names[12]), branch="weekly/2027-01-02", today=day) == []


def test_a_line_with_a_day_of_last_week_does_not_make_the_two_weeks_shorter():
    there = lines(*(entry(id=f"CVE-2026-{n}", day="2026-11-01") for n in range(5001, 5004)))
    after = there + lines(without(5001, day="2026-12-19"), without(5002, day="2026-12-19"))  # merged on 26 December, and written with a day a week before
    book = (onlyadds.LEDGER, "modified", after, after + lines(without(5003, day="2027-01-03")))
    assert "and 2 were in the weeks before" in onlyadds.judge([*gone(5003), book], branch="weekly/2027-01-03", today=date(2027, 1, 3))[0]


@pytest.mark.parametrize("proof, said", [
    (None, "it comes without its proof"), (shown(RAW + b" "), "its proof is about another check"), (shown(name="CVE-2026-0001"), "its proof is about another check"), (b"{", "it is not JSON"), (shown(belongs=None), "its proof does not have its form"),
    (shown(gate={"lint": "yes", "attacks_run": "not_run"}), "its proof says that attacks_run did not pass"), (shown(gate={}), "no line of the gate"),
])  # fmt: skip
def test_a_check_comes_with_the_proof_of_these_bytes(proof, said):
    """Somebody can write a check and its line by hand. Every other check on GitHub is green then, and nothing has gone through the last gate."""
    found = onlyadds.judge([*GOOD[:2], *([(PROOF, "added", None, proof)] if proof else [])], branch="daily/2027-01-02", today=date(2027, 1, 2))
    assert len(found) == 1 and said in found[0], found


def test_a_proof_is_not_written_over_alone():
    for branch in ("daily/2027-01-02", "weekly/2027-01-02"):
        assert onlyadds.judge([(PROOF, "modified", b"{}", shown())], branch=branch, today=date(2027, 1, 2)) == [f"{PROOF}: a proof goes only together with its check"]


@pytest.mark.parametrize("path", [
    ".github/workflows/only-adds.yml", ".github/workflows/ci.yml", ".github/CODEOWNERS", "internal/content/added.go", "cmd/provaset/main.go", "schema/index.schema.json", "pipeline/provaforge/onlyadds.py",
    "content/keys/release-2027.json", "content/keys/only-add/add-2028.json", "content/approvals/0123456789abcdef/approval.json", "content/detections/CVE-2026-9256.json", "content/index.json", "content/index.json.sig",
    "content/withdrawn.yaml", "content/platforms.json", "content/taxonomy.yaml", "CLAUDE.md", "docs/RUN-PROMPTS.md", ".claude/skills/build-checks/SKILL.md", "Makefile", "scripts/install.sh", "go.mod", "pipeline/requirements.lock",
    "content/added/index.json", "content/added/detections/CVE-2026-9256.json.sh", "content/added/detections/../../keys/x.json", "content/added/detections/x/CVE-2026-9256.json", "content/added/detections/CVE-2026-9256.JSON", "content/ledger.jsonl/x", "content/tests/none.yaml", "content/tests/A.json",
])  # fmt: skip
@pytest.mark.parametrize("status", ["added", "modified", "removed"])
def test_nothing_else_may_be_touched(path, status):
    """Whoever talks the run into something gets no further than this."""
    found = onlyadds.judge([*GOOD, (path, status, b"{}", b"{}")])
    assert found and found[0].startswith(path) and "may not touch this file" in found[0], found


@pytest.mark.parametrize("changes, said", [
    ([(PATH, "added", None, changed(reviewed_by=["Jane Example"])), GOOD[1]], "names a person who has read it"),
    ([(PATH, "added", None, changed(reviewed_by=["\u200b"])), GOOD[1]], "names a person who has read it"),
    ([(PATH, "added", None, changed(authored_by="human")), GOOD[1]], "does not say that a program made it"),
    ([(PATH, "added", None, RAW.replace(b'"tier": "T', b'"tier": "T1", "x": "', 1)), GOOD[1]], "tier T1"),
    ([(PATH, "added", None, RAW.replace(ID.encode(), b"CVE-2026-9257", 1)), GOOD[1]], "about another flaw"),
    ([(PATH, "added", None, json.dumps({**json.loads(RAW), "references": [{"url": "http://example.org/fix.sh", "kind": "patch"}]}).encode()), GOOD[1]], "a page without https"),
    ([(PATH, "added", None, b'{"id": "x", "id": "y"}'), GOOD[1]], "stands twice"),
    ([(PATH, "added", None, b"../../keys/release.json"), GOOD[1]], "is not JSON"),
    ([(PATH, "renamed", RAW, RAW), GOOD[1]], "it was renamed"),
    ([(PATH, "modified", changed(reviewed_by=["Jane Example"]), RAW), GOOD[1]], "a person has read what is there"),
    ([(PATH, "added", None, b" " * (onlyadds.MAX_BYTES + 1)), GOOD[1]], "bytes"),
    ([GOOD[0]], "the ledger says nothing about it"),
    ([(PATH, "added", None, RAW + b"\n"), GOOD[1]], "the ledger names another check"),
    ([GOOD[0], (onlyadds.LEDGER, "modified", OLD, lines(entry()))], "changed or taken out"),
    ([GOOD[0], (onlyadds.LEDGER, "modified", OLD, OLD.replace(b"2027-02-01", b"2027-03-01") + lines(entry()))], "changed or taken out"),
    ([GOOD[0], (onlyadds.LEDGER, "modified", OLD, OLD + lines(entry(state="done")))], "line 3: state does not have its form"),
    ([(PATH, "removed", RAW, None), GOOD[1]], "was taken out, and the ledger says that it was built"),
    ([(PATH, "modified", None, RAW), GOOD[1]], "what was there before cannot be read"),
    ([GOOD[0], (onlyadds.LEDGER, "removed", OLD, None)], "it was removed"),
    ([("content/tests/web-trace.json", "added", None, b'{"class": "touches"}')], "only a test of the class asks"),
    ([("content/tests/web-trace.json", "added", None, b'{"class": "asks", "provenance": {"reviewed_by": ["Jane"]}}')], "names a person"),
    ([("content/tests/web-trace.json", "modified", b'{"class": "asks", "provenance": {"reviewed_by": ["Jane"]}}', b'{"class": "asks"}')], "a person has read what is there"),
    ([], "nothing was changed"),
    ([(f"content/added/proofs/CVE-2026-{n}.json", "added", None, b"{}") for n in range(1000, 1061)], "one run makes at most"),
])  # fmt: skip
def test_what_does_not_get_through(changes, said):
    assert any(said in text for text in onlyadds.judge(changes)), onlyadds.judge(changes)


def test_which_pull_requests_are_meant():
    assert onlyadds.of_the_run("daily/2027-01-02", "x") and onlyadds.of_the_run("weekly/2027-01-03", "x") and onlyadds.of_the_run("work-1", "Checks of 2 January 2027")
    assert onlyadds.of_the_run("Daily/2027-01-02", "x") and onlyadds.of_the_run("work-1", " checks of 2 January 2027")
    assert not onlyadds.of_the_run("console-pages", "Show what runs on a machine")


# --- GitHub ---------------------------------------------------------------------------------------

WORKFLOW = ".github/workflows/x.yml"


class Hub:
    """What GitHub would say about pull request 1 of o/r. Reached as gh, and nothing but 404 means "not there"."""

    def __init__(self, files, blobs, branch="tidy/words", title="Correct two words", author="o", fork=False, reviews=(), fail=(), owner="User", may=()):
        repo = {"full_name": "o/r", "owner": {"login": "o", "type": owner}}
        self.answers = {
            "pulls/1": {"title": title, "user": {"login": author}, "head": {"ref": branch, "sha": "HEAD", "repo": {"full_name": "x/r"} if fork else repo}, "base": {"ref": "main", "sha": "BASE", "repo": repo}},
            "pulls/1/files": [[{"filename": path, "status": status} for path, status in files]],
            "pulls/1/reviews": [[{"user": {"login": login}, "state": state, "commit_id": commit} for login, state, commit in reviews]],
            "compare/BASE...HEAD": {"merge_base_commit": {"sha": "START"}},
            **{f"collaborators/{login}/permission": {"permission": right} for login, right in may},
        }
        self.blobs, self.fail, self.repo = blobs, fail, repo

    def run(self, argv, **_):
        path = next(a for a in argv if a.startswith("repos/")).split("repos/o/r/", 1)[1]
        name, _, ref = path.removeprefix("contents/").partition("?ref=")
        if (name, ref) in self.fail or path.partition("?")[0] in self.fail:
            return subprocess.CompletedProcess(argv, 1, b"", b"gh: Server Error (HTTP 502)")
        answer = self.answers.get(path.partition("?")[0])
        if path.startswith("contents/") and (raw := self.blobs.get((name, ref))) is not None:
            answer = {"type": "file", "encoding": "base64", "content": base64.b64encode(raw).decode()}
        if answer is None:
            return subprocess.CompletedProcess(argv, 1, b'{"message":"Not Found"}', b"gh: Not Found (HTTP 404)")
        return subprocess.CompletedProcess(argv, 0, json.dumps(answer).encode(), b"")


def asked(monkeypatch, capsys, by="o", **case):
    monkeypatch.setattr(onlyadds, "_today", lambda: date(2027, 1, 2))
    monkeypatch.setattr(onlyadds.subprocess, "run", Hub(**case).run)
    try:
        code = onlyadds.main(["--pull", "1", "--repo", "o/r", "--by", by])
    except SystemExit as exc:
        return 1, str(exc)
    text = capsys.readouterr()
    return code, text.out + text.err


OUTSIDE = {"files": [(WORKFLOW, "added")], "blobs": {(WORKFLOW, "HEAD"): b"on: push"}}
CHECKS = {"files": [(PATH, "added"), (PROOF, "added"), (onlyadds.LEDGER, "modified")], "blobs": {(PATH, "HEAD"): RAW, (PROOF, "HEAD"): shown(), (onlyadds.LEDGER, "START"): OLD, (onlyadds.LEDGER, "main"): OLD, (onlyadds.LEDGER, "HEAD"): OLD + lines(entry())}}


@pytest.mark.parametrize("case, good, said", [
    ({}, True, "o owns the repository and has opened it"),
    ({"branch": "daily/2027-01-02"}, False, WORKFLOW), ({"branch": "Daily/2027-01-02"}, False, WORKFLOW), ({"title": "checks of today"}, False, WORKFLOW),
    ({"author": "a-run"}, False, "needs a person who owns the repository"), ({"author": "a-run", "by": "a-run"}, False, WORKFLOW),
    ({"by": "a-run"}, False, WORKFLOW),  # the run has pushed to a branch of the owner
    ({"by": ""}, False, WORKFLOW),
    ({"author": "github-actions[bot]", "reviews": [("o", "APPROVED", "HEAD")]}, True, "o owns the repository and has approved it"),
    ({"author": "github-actions[bot]", "reviews": [("o", "APPROVED", "BEFORE")]}, False, WORKFLOW),  # something came after the approval
    ({"author": "github-actions[bot]", "reviews": [("o", "APPROVED", "HEAD"), ("o", "DISMISSED", "HEAD")]}, False, WORKFLOW),
    ({"author": "a-run", "reviews": [("a-run", "APPROVED", "HEAD"), ("somebody", "APPROVED", "HEAD")]}, False, WORKFLOW),
    ({"author": "a-run", "branch": "daily/2027-01-02", "reviews": [("o", "APPROVED", "HEAD")]}, False, WORKFLOW),
    ({"author": "a-stranger", "fork": True}, False, "it comes from a fork"), ({"author": "a-stranger", "fork": True, "reviews": [("o", "APPROVED", "HEAD")]}, True, "has approved it"),
    ({"owner": "Organization", "may": [("o", "admin")]}, True, "owns the repository"), ({"owner": "Organization", "author": "a-run", "by": "a-run", "may": [("a-run", "write")]}, False, WORKFLOW),
    ({"owner": "Organization"}, False, WORKFLOW),
])  # fmt: skip
def test_who_may_bring_something_else(monkeypatch, capsys, case, good, said):
    code, text = asked(monkeypatch, capsys, **{**OUTSIDE, **case})
    assert (code == 0) is good and said in text, text


ANSWERS = "pipeline/provaforge/data/applies/debian-13.jsonl"


@pytest.mark.parametrize("case, good", [
    ({}, False),  # the run may work with the account of the owner
    ({"author": "a-run", "by": "a-run"}, False), ({"author": "a-run", "by": "o"}, False), ({"branch": "Readings/6.12.125-1"}, False),
    ({"author": "a-run", "by": "a-run", "reviews": [("o", "APPROVED", "HEAD")]}, True), ({"author": "a-run", "reviews": [("o", "APPROVED", "BEFORE")]}, False),
    ({"branch": "kernel-6.12.125-1"}, True),  # the owner has looked at it and brings it in
    ({"author": "a-run", "by": "a-run", "branch": "kernel-6.12.125-1"}, False),
])  # fmt: skip
def test_what_readers_of_a_run_say_about_a_kernel_is_for_the_owner(monkeypatch, capsys, case, good):
    """An answer "Protected" puts a flaw behind the others. The check is red until the owner stands behind it, whoever has opened the request."""
    given = {"branch": "readings/6.12.125-1", "title": "Readings for the kernel 6.12.125-1", "files": [(ANSWERS, "modified")], "blobs": {(ANSWERS, ref): b"{}" for ref in ("START", "main", "HEAD")}}
    code, text = asked(monkeypatch, capsys, **{**given, **case})
    assert (code == 0) is good, text
    if not good:
        assert f"{ANSWERS}: a run without a person may not touch this file" in text and ("that is right" in text) is (str({**given, **case}["branch"]).lower().startswith("readings/")), text


@pytest.mark.parametrize("branch, files, beside", [
    ("rows/ubuntu-20.04", ["pipeline/provaforge/config.py", "pipeline/provaforge/bundles/readers.py", "content/platforms.json", "internal/rows/data.go"], ""),
    ("rows/ubuntu-20.04", ["pipeline/provaforge/config.py", "pipeline/provaforge/onlyadds.py"], "1 files are not what this lane is for: pipeline/provaforge/onlyadds.py"),
    ("rows/x", ["pipeline/provaforge/daily/place.py", ".github/workflows/ci.yml", "content/keys/a.json", ANSWERS, "docs/RUN-PROMPTS.md", "pipeline/provaforge/daily/claims.py"], "6 files are not"),
    ("readings/openssh", ["pipeline/provaforge/data/applies/openssh.jsonl", "pipeline/provaforge/config.py"], "1 files are not what this lane is for: pipeline/provaforge/config.py"),
    ("Rows/x", ["content/added/detections/CVE-2026-0001.json"], "1 files are not"),
])  # fmt: skip
def test_a_lane_for_a_person_is_red_until_the_owner_has_looked(monkeypatch, capsys, branch, files, beside):
    """A wrong line in a list says "not affected". The account of the owner has opened it, and that counts for nothing, because a run may work with it."""
    given = {"branch": branch, "title": "Ubuntu 20.04", "files": [(name, "modified") for name in files], "blobs": {(name, ref): b"{}" for name in files for ref in ("START", "main", "HEAD")}}
    code, text = asked(monkeypatch, capsys, **given)
    assert code == 1 and "that is right" in text and (beside in text and "LOOK AT THIS FIRST" in text if beside else "LOOK AT THIS FIRST" not in text), text
    code, text = asked(monkeypatch, capsys, **given, author="a-run", by="a-run", reviews=[("o", "APPROVED", "HEAD")])
    assert code == 0, "the owner may bring in everything"


def test_a_lane_for_a_person_is_red_also_with_nothing_but_checks_in_it(monkeypatch, capsys):
    for branch in ("rows/x", "readings/x"):
        code, text = asked(monkeypatch, capsys, branch=branch, title="x", **CHECKS)
        assert code == 1 and f"a branch {branch.split('/')[0]}/ is for a person, whatever stands in it" in text, text


def test_a_run_with_an_account_of_its_own_brings_its_checks(monkeypatch, capsys):
    for case in ({}, {"branch": "daily/2027-01-02"}):
        assert asked(monkeypatch, capsys, author="a-run", by="a-run", **CHECKS, **case) == (0, "onlyadds: 3 files, and all of them only add\n")
    code, text = asked(monkeypatch, capsys, author="a-stranger", by="a-stranger", branch="daily/2027-01-02", fork=True, **CHECKS)
    assert code == 1 and "fork" in text


TEST = "content/tests/ssh-x.json"
READ, MINE = (json.dumps({"id": "ssh-x", "class": "asks", "provenance": {"reviewed_by": names}}).encode() for names in (["A Person"], []))


@pytest.mark.parametrize("files, blobs, fail, said", [
    ([(TEST, "modified")], {(TEST, "START"): READ, (TEST, "main"): READ, (TEST, "HEAD"): MINE}, [], "a person has read what is there"),
    ([(TEST, "modified")], {(TEST, "START"): READ, (TEST, "main"): READ, (TEST, "HEAD"): MINE}, [(TEST, "START")], "GitHub did not answer"),
    ([(TEST, "modified")], {(TEST, "HEAD"): MINE}, [], "what was there before cannot be read"),
    ([(TEST, "removed")], {}, [], "what was there before cannot be read"),
    ([(TEST, "modified")], {(TEST, "START"): MINE, (TEST, "main"): READ, (TEST, "HEAD"): MINE + b" "}, [], "a person has read it meanwhile"),
    ([(onlyadds.LEDGER, "modified")], {(onlyadds.LEDGER, "START"): OLD, (onlyadds.LEDGER, "HEAD"): lines(entry())}, [], "changed or taken out"),
    ([(onlyadds.LEDGER, "modified")], {(onlyadds.LEDGER, "START"): OLD, (onlyadds.LEDGER, "HEAD"): lines(entry())}, [(onlyadds.LEDGER, "START")], "GitHub did not answer"),
    (CHECKS["files"], CHECKS["blobs"], ["pulls/1/files"], "GitHub did not answer"),
])  # fmt: skip
def test_an_answer_that_is_none_opens_nothing(monkeypatch, capsys, files, blobs, fail, said):
    code, text = asked(monkeypatch, capsys, author="a-run", by="a-run", files=files, blobs=blobs, fail=fail)
    assert code == 1 and said in text, text


def test_the_run_asks_itself_before_it_pushes(tmp_path, monkeypatch):
    """From the commits of a checkout, without GitHub and without any package."""
    for args in (["init", "--quiet", "--initial-branch=main"], ["config", "user.name", "Jane Example"], ["config", "user.email", "jane@example.org"]):
        git(tmp_path, *args)
    for part in ("detections", "proofs"):
        (tmp_path / "content/added" / part).mkdir(parents=True)
    (tmp_path / "content/ledger.jsonl").write_bytes(OLD)
    (tmp_path / "Makefile").write_text("all:\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "--quiet", "-m", "first")
    git(tmp_path, "switch", "--quiet", "-c", "daily/2027-01-02")
    (tmp_path / PATH).write_bytes(RAW)
    (tmp_path / PROOF).write_bytes(shown())
    (tmp_path / "content/ledger.jsonl").write_bytes(OLD + lines(entry(day=date.today().isoformat())))
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "--quiet", "-m", "checks")
    command = [sys.executable, "-I", "-S", "-c", f"import sys; sys.path.insert(0, {str(REPO_ROOT / 'pipeline')!r}); from provaforge.onlyadds import main; sys.exit(main(['--base', 'main']))"]
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert (done.returncode, done.stdout) == (0, "onlyadds: 3 files, and all of them only add\n"), done.stderr
    # The procedure starts it in pipeline/. Seen from there every file of content/ was missing, and every run was refused.
    (tmp_path / "pipeline").mkdir()
    assert subprocess.run(command, cwd=tmp_path / "pipeline", capture_output=True, text=True, check=False).returncode == 0
    # A person reads a test on main meanwhile, and the run has changed it. Git would merge both.
    git(tmp_path, "switch", "--quiet", "main")
    (tmp_path / "content/tests").mkdir()
    (tmp_path / TEST).write_bytes(MINE)
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "--quiet", "-m", "a test")
    git(tmp_path, "switch", "--quiet", "-c", "daily/2027-01-03")
    (tmp_path / TEST).write_bytes(MINE + b" ")
    line = alone(MINE + b" ", day=date.today().isoformat())
    line["test"]["name"] = "ssh-x"
    (tmp_path / "content/ledger.jsonl").write_bytes(OLD + lines(line))
    git(tmp_path, "commit", "--quiet", "-am", "another step")
    assert subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False).returncode == 0
    git(tmp_path, "switch", "--quiet", "main")
    (tmp_path / TEST).write_bytes(READ)
    git(tmp_path, "commit", "--quiet", "-am", "A person has read it")
    git(tmp_path, "switch", "--quiet", "daily/2027-01-03")
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert done.returncode == 1 and f"{TEST}: a person has read it meanwhile" in done.stderr, done.stderr
    git(tmp_path, "switch", "--quiet", "daily/2027-01-02")
    (tmp_path / "Makefile").write_text("all:\n\ttrue\n")
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert done.returncode == 1 and "1 files were changed and are in no commit: Makefile" in done.stderr, "an agent that repairs the gate in the clone is seen before the push"
    (tmp_path / "content/added/detections/link").symlink_to("/etc/passwd")
    (tmp_path / "content/tests").mkdir(exist_ok=True)
    (tmp_path / "content/tests/ssh-link.json").symlink_to('{"id":"ssh-link","class":"asks"}')
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "--quiet", "-m", "more")
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert done.returncode == 1 and "Makefile: a run without a person may not touch" in done.stderr and "detections/link" in done.stderr and "content/tests/ssh-link.json: it cannot be read" in done.stderr


# --- the ledger -------------------------------------------------------------------------------------


def schema():
    documents = [json.loads((REPO_ROOT / f"schema/{name}.schema.json").read_text()) for name in ("ledger", "index", "facts")]
    return Draft202012Validator(documents[0], registry=Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in documents))


LATER = {k: v for k, v in entry(state="put_off", again="2027-02-01").items() if k != "check"}


@pytest.mark.parametrize("line, good", [
    (entry(), True), (LATER, True), ({**LATER, "needs": ["recipe-exim"]}, True), ({k: v for k, v in LATER.items() if k != "again"} | {"needs": ["recipe-exim"]}, False),
    (alone(DOOR), True), (alone(DOOR, test={"name": "x"}), False), ({k: v for k, v in alone(DOOR).items() if k != "test"}, False), ({**entry(), "test": alone(DOOR)["test"]}, False),
    ({k: v for k, v in LATER.items() if k != "again"} | {"state": "out"}, True), (entry(check={**entry()["check"], "tests": ["ssh-terrapin"]}), True),
    ({k: v for k, v in LATER.items() if k != "again"}, False), ({k: v for k, v in entry().items() if k != "check"}, False), ({**LATER, "check": entry()["check"]}, False), (entry(id="2026-9256"), False),
    (entry(day="2 January"), False), (entry(run="hourly"), False), (entry(why="short"), False), (entry(why="x" * 501), False), (entry(by="Jane"), False), (entry(check={"sha256": "x", "says": "condition"}), False),
    (entry(check={**entry()["check"], "says": "nothing"}), False), (entry(needs=["A B"]), False), ({**LATER, "again": "soon"}, False), ([], False),
])  # fmt: skip
def test_the_schema_and_the_program_agree(line, good):
    assert (not ledger.problems(line)) is good is schema().is_valid(line), ledger.problems(line)


def test_the_last_line_counts_and_checks_and_ledger_agree(tmp_path):
    content = tmp_path / "content"
    ledger.add(LATER, content / "ledger.jsonl")
    ledger.add(entry(), content / "ledger.jsonl")
    assert ledger.last(ledger.read(content / "ledger.jsonl"))[ID]["state"] == "built"
    assert ledger.against_checks(content) == [f"the ledger says that {ID} was built, and there is no check"]
    (content / "added/detections").mkdir(parents=True)
    (content / "added/detections" / f"{ID}.json").write_bytes(RAW)
    assert ledger.against_checks(content) == []
    (content / "added/detections/CVE-2026-9999.json").write_bytes(RAW)
    assert "the ledger does not say that it was built" in ledger.against_checks(content)[0]
    with pytest.raises(ledger.LedgerError):
        ledger.add({**entry(), "day": "x"}, content / "ledger.jsonl")
    assert ledger.main(["--content", str(content), "check"]) == 1


def test_the_ledger_of_this_repository():
    assert ledger.against_checks(REPO_ROOT / "content") == []


def test_two_branches_that_wrote_at_the_same_time_are_joined_with_main_first():
    """Both write at the end of one file, so git cannot join them, and the order that it leaves is refused."""
    start, mine, main = OLD, OLD + lines(entry()), OLD + lines({**LATER, "id": "CVE-2026-0007"})
    both = ledger.joined(start, main, mine)
    assert both == main + lines(entry()) and len(ledger.appended(main, both)) == 1
    assert ledger.joined(start, both, mine) == both, "a branch that is in main already adds nothing"
    with pytest.raises(ledger.LedgerError, match="the lines of main come first"):
        ledger.appended(main, mine + lines({**LATER, "id": "CVE-2026-0007"}))
    with pytest.raises(ledger.LedgerError, match="changed or taken out"):
        ledger.joined(start, main, lines(entry()))


def test_a_broken_line_names_the_file_and_who_may_repair_it():
    with pytest.raises(ledger.LedgerError, match=rf"content/ledger.jsonl, line {len(OLD.splitlines()) + 1} is not JSON.*repaired by a person"):
        ledger.parse(OLD + b"{broken\n")


def test_how_long_nothing_was_built_and_whether_a_run_came_at_all(tmp_path):
    book = [entry(day="2026-12-01"), *({**LATER, "day": f"2026-12-{d:02}"} for d in range(2, 12))]
    assert ledger.since_built(book) == (10, "2026-12-01")
    assert ledger.since_built([*book, entry(day="2026-12-11", **{"from": "changed"})]) == (10, "2026-12-01"), "an old check that was made again is no new one"
    assert ledger.since_built(book[1:]) == (10, "") and ledger.since_built([]) == (0, "")
    assert ledger.alive(book, date(2026, 12, 14), 3) == "" and "since 2026-12-11" in ledger.alive(book, date(2026, 12, 15), 3) and "since the beginning" in ledger.alive([], date(2026, 12, 15), 3)
    assert ledger.main(["--content", str(tmp_path), "alive"]) == 1
    # Only the daily run says that the daily run is alive, and what one lane builds says nothing about another one.
    beside = [*book, entry(day="2026-12-20", run="backlog"), entry(day="2026-12-20", run="weekly"), {**LATER, "day": "2026-12-21", "run": "backlog"}]
    assert "no daily run has written a line" in ledger.alive(beside, date(2026, 12, 21), 3) and ledger.since_built(beside[:-1]) == (0, "2026-12-20")
    assert ledger.since_built(beside, "backlog") == (1, "2026-12-20") and ledger.since_built([*book, beside[-1]]) == (10, "2026-12-01")


def test_what_is_put_off_gets_a_day_by_itself(tmp_path):
    assert ledger.main(["--content", str(tmp_path), "add", "--id", ID, "--day", "2027-01-02", "--run", "daily", "--from", "kev", "--state", "put_off", "--needs", "a-recipe-for-exim", "--why", "The lab has no recipe for it."]) == 0
    assert ledger.read(tmp_path / "ledger.jsonl")[0]["again"] == "2027-04-02"
