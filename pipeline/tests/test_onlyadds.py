"""The rule for the run that works without a person: which files it may change, and how. And the ledger that it keeps."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys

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


OLD = lines(entry(id="CVE-2026-0001", state="put_off", check=None, again="2027-02-01"))
OLD = lines({k: v for k, v in entry(id="CVE-2026-0001", state="put_off", again="2027-02-01").items() if k != "check"})
GOOD = [(PATH, "added", None, RAW), (onlyadds.LEDGER, "modified", OLD, OLD + lines(entry()))]


def changed(**provenance):
    document = json.loads(RAW)
    document["provenance"].update(provenance)
    return json.dumps(document).encode()


def test_what_a_run_makes_is_let_through():
    assert onlyadds.judge(GOOD) == []
    test = json.dumps({"id": "ssh-terrapin", "class": "asks", "provenance": {"reviewed_by": []}}).encode()
    assert onlyadds.judge([*GOOD, (f"content/added/proofs/{ID}.json", "added", None, b"{}"), ("content/tests/ssh-terrapin.json", "added", None, test), ("content/tests/ssh-terrapin.proof.json", "added", None, b"{}")]) == []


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
    assert found and found[0].startswith(path) and "may not touch this file" in found[0]


@pytest.mark.parametrize("changes, said", [
    ([(PATH, "added", None, changed(reviewed_by=["Jane Example"])), GOOD[1]], "names a person who has read it"),
    ([(PATH, "added", None, changed(reviewed_by=["\u200b"])), GOOD[1]], "names a person who has read it"),
    ([(PATH, "added", None, changed(authored_by="human")), GOOD[1]], "does not say that a program made it"),
    ([(PATH, "added", None, RAW.replace(b'"tier": "T', b'"tier": "T1", "x": "', 1)), GOOD[1]], "tier T1"),
    ([(PATH, "added", None, RAW.replace(ID.encode(), b"CVE-2026-9257", 1)), GOOD[1]], "about another flaw"),
    ([(PATH, "added", None, b'{"id": "x", "id": "y"}'), GOOD[1]], "stands twice"),
    ([(PATH, "added", None, b"../../keys/release.json"), GOOD[1]], "is not JSON"),
    ([(PATH, "renamed", RAW, RAW), GOOD[1]], "it was renamed"),
    ([(PATH, "modified", changed(reviewed_by=["Jane Example"]), RAW), GOOD[1]], "a person has read what is there"),
    ([(PATH, "added", None, b" " * (onlyadds.MAX_BYTES + 1)), GOOD[1]], "bytes"),
    ([GOOD[0]], "the ledger says nothing about it"),
    ([(PATH, "added", None, RAW + b"\n"), GOOD[1]], "the ledger names another check"),
    ([GOOD[0], (onlyadds.LEDGER, "modified", OLD, lines(entry()))], "changed or taken out"),
    ([GOOD[0], (onlyadds.LEDGER, "modified", OLD, OLD.replace(b"2027-02-01", b"2027-03-01") + lines(entry()))], "changed or taken out"),
    ([GOOD[0], (onlyadds.LEDGER, "modified", OLD, OLD + lines(entry(state="done")))], "line 2: state does not have its form"),
    ([(PATH, "removed", RAW, None), GOOD[1]], "was taken out, and the ledger says that it was built"),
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
    assert not onlyadds.of_the_run("console-pages", "Show what runs on a machine")


def test_the_run_asks_itself_before_it_pushes(tmp_path, monkeypatch):
    """From the commits of a checkout, without GitHub and without any package."""
    for args in (["init", "--quiet", "--initial-branch=main"], ["config", "user.name", "Jane Example"], ["config", "user.email", "jane@example.org"]):
        git(tmp_path, *args)
    (tmp_path / "content/added/detections").mkdir(parents=True)
    (tmp_path / "content/ledger.jsonl").write_bytes(OLD)
    (tmp_path / "Makefile").write_text("all:\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "--quiet", "-m", "first")
    git(tmp_path, "switch", "--quiet", "-c", "daily/2027-01-02")
    (tmp_path / PATH).write_bytes(RAW)
    (tmp_path / "content/ledger.jsonl").write_bytes(OLD + lines(entry()))
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "--quiet", "-m", "checks")
    command = [sys.executable, "-I", "-S", "-c", f"import sys; sys.path.insert(0, {str(REPO_ROOT / 'pipeline')!r}); from provaforge.onlyadds import main; sys.exit(main(['--base', 'main']))"]
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert (done.returncode, done.stdout) == (0, "onlyadds: 2 files, and all of them only add\n"), done.stderr
    (tmp_path / "Makefile").write_text("all:\n\ttrue\n")
    (tmp_path / "content/added/detections/link").symlink_to("/etc/passwd")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "--quiet", "-m", "more")
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert done.returncode == 1 and "Makefile: a run without a person may not touch" in done.stderr and "detections/link" in done.stderr


# --- the ledger -------------------------------------------------------------------------------------


def schema():
    documents = [json.loads((REPO_ROOT / f"schema/{name}.schema.json").read_text()) for name in ("ledger", "index", "facts")]
    return Draft202012Validator(documents[0], registry=Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in documents))


LATER = {k: v for k, v in entry(state="put_off", again="2027-02-01").items() if k != "check"}


@pytest.mark.parametrize("line, good", [
    (entry(), True), (LATER, True), ({**LATER, "needs": ["recipe-exim"]}, True), ({k: v for k, v in LATER.items() if k != "again"} | {"needs": ["recipe-exim"]}, True),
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
