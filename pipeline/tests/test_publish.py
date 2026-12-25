"""The publish stage against a local bare git repository. No GitHub, no network."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from conftest import NOW, fake_provaset, git, run_stages

from provaforge.publish import default_branch, publish, pull_request_body, require_proposal_branch
from provaforge.util import PipelineError, read_json, sha256_hex, write_json

CVE = "CVE-2021-23017"
BRANCH = "proposals/CVE-2021-23017-20261225T120000Z"
FILE = "content/detections/CVE-2021-23017.json"


@pytest.fixture
def scanner(tmp_path):
    return fake_provaset(tmp_path / "scanner")


@pytest.fixture
def assembled(work, scope, scanner):
    run_stages(work, scope, CVE, upto="assemble", provaset_bin=scanner)
    return work


def reassemble(work, change):
    """Change the detection the way a new assemble run would: the report names the new bytes."""
    detection = work / CVE / "detection" / f"{CVE}.json"
    detection.write_text(change(detection.read_text()))
    report = work / CVE / "detection" / "assemble.json"
    write_json(report, {**read_json(report), "sha256": sha256_hex(detection.read_bytes())})


@pytest.fixture
def fake_gh(tmp_path, monkeypatch):
    """A stand-in for the GitHub CLI on PATH. It logs its arguments and the body, and prints a URL."""
    import os

    directory = tmp_path / "gh-bin"
    directory.mkdir()
    script = directory / "gh"
    script.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{directory}/calls.log"\n'
        'while [ $# -gt 0 ]; do [ "$1" = "--body-file" ] && cp "$2" "' + str(directory) + '/body.md"; shift; done\n'
        "echo https://github.com/acme/content/pull/7\n"
    )
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    return directory


def refs(repo):
    return dict(reversed(line.split(" ")) for line in git(repo, "for-each-ref", "--format=%(objectname) %(refname)").splitlines())


def test_a_proposal_branch_is_created_and_pushed(assembled, content_repo):
    clone, bare = content_repo
    main = git(bare, "rev-parse", "main")
    result = publish(assembled, CVE, repo=clone, now=NOW)
    assert result["branch"] == BRANCH and result["base"] == "main" and result["base_commit"] == main
    assert result["pushed"] is True and result["remote"] == "origin"
    assert result["pull_request"] is None and len(result["notes"]) == 1  # why: see the test below
    assert read_json(assembled / CVE / "publish.json") == result

    # The remote has the branch, with one commit on top of main that holds the assembled bytes.
    assert refs(bare) == {"refs/heads/main": main, f"refs/heads/{BRANCH}": result["commit"]}
    assert git(bare, "rev-parse", f"{BRANCH}^") == main
    assert git(bare, "show", f"{BRANCH}:{FILE}") == (assembled / CVE / "detection" / f"{CVE}.json").read_text().strip()
    message = git(bare, "log", "-1", "--format=%B", BRANCH)
    assert message.startswith("Add detection CVE-2021-23017 (T3)") and "for review" in message


def test_the_default_branch_and_the_checkout_are_untouched(assembled, content_repo):
    clone, bare = content_repo
    (clone / "notes.txt").write_text("work in progress\n")
    (clone / "content" / "index.json").write_text("edited by the operator\n")
    before = refs(bare)["refs/heads/main"], git(clone, "rev-parse", "main"), git(clone, "status", "--porcelain")
    publish(assembled, CVE, repo=clone / "content", now=NOW)  # a directory inside the working copy is fine
    assert (refs(bare)["refs/heads/main"], git(clone, "rev-parse", "main"), git(clone, "status", "--porcelain")) == before
    assert git(clone, "symbolic-ref", "--short", "HEAD") == "main"
    assert not (clone / FILE).exists()
    assert len(git(clone, "worktree", "list").splitlines()) == 1  # the temporary worktree is gone


def test_publish_never_signs(assembled, content_repo, monkeypatch):
    """One detection file changes and nothing else, also when a signing key is within reach."""
    clone, bare = content_repo
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", "a value that would fail to parse if anything read it")
    publish(assembled, CVE, repo=clone, now=NOW)
    assert git(bare, "diff", "--name-status", "main", BRANCH) == f"A\t{FILE}"
    for name in ("content/index.json", "content/index.json.sig", "content/keys/k.json"):
        assert git(bare, "rev-parse", f"{BRANCH}:{name}") == git(bare, "rev-parse", f"main:{name}")
    document = json.loads(git(bare, "show", f"{BRANCH}:{FILE}"))
    assert document["provenance"]["reviewed_by"] == []  # publishing is not a review


def test_the_default_branch_is_refused_as_a_target(assembled, content_repo):
    clone, bare = content_repo
    for branch in ("main", "master", "proposals", "refs/heads/main", ""):
        with pytest.raises(PipelineError, match="never on the default branch"):
            require_proposal_branch(branch, {"main"})
    with pytest.raises(PipelineError, match="never on the default branch"):
        require_proposal_branch(BRANCH, {"main", BRANCH})
    require_proposal_branch(BRANCH, {"main"})

    # A repository whose default branch has the very name the proposal would get: named by --base or found by itself.
    git(bare, "branch", BRANCH, "main")
    git(bare, "symbolic-ref", "HEAD", f"refs/heads/{BRANCH}")
    git(clone, "fetch", "--quiet", "origin")
    git(clone, "remote", "set-head", "origin", BRANCH)
    before = refs(bare)
    assert default_branch(clone, "origin") == BRANCH
    for base in (None, "main", BRANCH):
        with pytest.raises(PipelineError, match="never on the default branch"):
            publish(assembled, CVE, repo=clone, base=base, now=NOW)
    assert refs(bare) == before and "refs/heads/" + BRANCH not in refs(clone)


def test_a_commit_is_refused_when_git_is_on_another_branch(assembled, content_repo, monkeypatch):
    """The second check: what git reports as the branch of the worktree, just before the commit."""
    import provaforge.publish as module

    clone, bare = content_repo
    real, before = module._git, refs(bare)

    def confused(repo, *args, **kwargs):
        done = real(repo, *args, **kwargs)
        if args[:2] == ("symbolic-ref", "--short"):
            done.stdout = "main\n"
        return done

    monkeypatch.setattr(module, "_git", confused)
    with pytest.raises(PipelineError, match="refusing to write to branch 'main'"):
        publish(assembled, CVE, repo=clone, now=NOW)
    assert refs(bare) == before and f"refs/heads/{BRANCH}" not in refs(clone)


def test_proposals_are_made_against_the_remote_state(assembled, content_repo):
    """A local main that is behind or ahead does not matter: the base is the remote's branch."""
    clone, bare = content_repo
    (clone / "local.txt").write_text("not pushed\n")
    git(clone, "add", "local.txt")
    git(clone, "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "--quiet", "-m", "local only")
    publish(assembled, CVE, repo=clone, now=NOW)
    assert git(bare, "diff", "--name-only", "main", BRANCH) == FILE


def test_no_push_keeps_the_branch_local(assembled, content_repo):
    clone, bare = content_repo
    before = refs(bare)
    result = publish(assembled, CVE, repo=clone, push=False, now=NOW)
    assert result["pushed"] is False and refs(bare) == before
    assert git(clone, "rev-parse", BRANCH) == result["commit"]


def test_a_repository_without_a_remote(assembled, content_repo):
    clone, _ = content_repo
    git(clone, "remote", "remove", "origin")
    result = publish(assembled, CVE, repo=clone, now=NOW)
    assert result["remote"] is None and result["pushed"] is False and result["base"] == "main"
    assert "no remote" in result["notes"][0] and git(clone, "rev-parse", BRANCH) == result["commit"]


def test_a_failed_push_is_reported_and_keeps_the_commit(assembled, content_repo, tmp_path):
    clone, _ = content_repo
    git(clone, "remote", "set-url", "origin", str(tmp_path / "gone.git"))
    result = publish(assembled, CVE, repo=clone, now=NOW)
    assert result["pushed"] is False and result["pull_request"] is None
    assert result["notes"][0].startswith("push failed") and git(clone, "rev-parse", BRANCH) == result["commit"]


def test_an_update_and_an_identical_detection(assembled, content_repo):
    clone, bare = content_repo
    publish(assembled, CVE, repo=clone, now=NOW)
    git(bare, "update-ref", "refs/heads/main", git(bare, "rev-parse", BRANCH))  # a person merged it
    git(clone, "fetch", "--quiet", "origin")
    later = NOW + timedelta(hours=1)
    with pytest.raises(PipelineError, match="nothing to propose"):
        publish(assembled, CVE, repo=clone, now=later)
    assert not any("T130000Z" in ref for ref in {**refs(clone), **refs(bare)})  # no empty branch is left behind

    reassemble(assembled, lambda text: text.replace('"title": "', '"title": "Revised: ', 1))
    result = publish(assembled, CVE, repo=clone, now=later)
    assert git(bare, "log", "-1", "--format=%s", result["branch"]).startswith("Update detection")
    with pytest.raises(PipelineError, match="already exists"):
        publish(assembled, CVE, repo=clone, now=later)


def test_only_an_accepted_assembly_is_published(work, scope, scanner, content_repo, tmp_path):
    clone, bare = content_repo
    before = refs(bare)
    with pytest.raises(PipelineError, match="run provaforge assemble first"):
        publish(work, CVE, repo=clone)
    run_stages(work, scope, CVE, upto="assemble", provaset_bin=scanner)
    report = work / CVE / "detection" / "assemble.json"
    write_json(report, {**read_json(report), "status": "failed"})
    with pytest.raises(PipelineError, match="refusing to publish"):
        publish(work, CVE, repo=clone)
    write_json(report, {**read_json(report), "status": "ok"})
    (tmp_path / "plain").mkdir()
    with pytest.raises(PipelineError, match="not a git working copy"):
        publish(work, CVE, repo=tmp_path / "plain")
    assert refs(bare) == before


def test_the_report_says_why_there_is_no_pull_request(assembled, content_repo, fake_gh, monkeypatch):
    clone, _ = content_repo
    result = publish(assembled, CVE, repo=clone, now=NOW)
    assert result["pushed"] and result["notes"] == ["the remote is not on github.com, no pull request was opened"]
    monkeypatch.setattr("provaforge.publish.shutil.which", lambda name: None)
    result = publish(assembled, CVE, repo=clone, now=NOW + timedelta(minutes=1))
    assert result["pushed"] and result["notes"] == ["gh is not installed, no pull request was opened"]
    assert not (fake_gh / "calls.log").exists()


def test_a_pull_request_is_opened_on_github(assembled, content_repo, fake_gh, tmp_path):
    """The remote is a local repository whose path contains github.com, and gh is a stand-in."""
    clone, bare = content_repo
    hosted = tmp_path / "github.com" / "acme" / "content.git"
    hosted.parent.mkdir(parents=True)
    bare.rename(hosted)
    git(clone, "remote", "set-url", "origin", str(hosted))
    result = publish(assembled, CVE, repo=clone, now=NOW)
    assert result["pushed"] and result["pull_request"] == "https://github.com/acme/content/pull/7"
    call = (fake_gh / "calls.log").read_text()
    assert call.startswith(f"pr create --base main --head {BRANCH} --title Detection proposal: {CVE} --body-file ")
    body = (fake_gh / "body.md").read_text()
    assert "nothing is released until a person reviews" in body and "Tier: T3" in body
    assert 'nginx_has("resolver")' in body and "provenance.reviewed_by" in body
    (fake_gh / "calls.log").unlink()
    publish(assembled, CVE, repo=clone, now=NOW + timedelta(minutes=1), pull_request=False)
    assert not (fake_gh / "calls.log").exists()


def test_only_the_checked_bytes_are_published(assembled, content_repo):
    """A detection edited after assemble has passed no check and no scanner."""
    clone, bare = content_repo
    before = refs(bare)
    detection = assembled / CVE / "detection" / f"{CVE}.json"
    checked = detection.read_bytes()
    detection.write_bytes(checked.replace(b'nginx_has(\\"resolver\\")', b'nginx_has(\\"resolvers\\")', 1))
    assert detection.read_bytes() != checked
    with pytest.raises(PipelineError, match="is not the file that was assembled and checked"):
        publish(assembled, CVE, repo=clone, now=NOW)
    assert refs(bare) == before and f"refs/heads/{BRANCH}" not in refs(clone)
    detection.write_bytes(checked)
    publish(assembled, CVE, repo=clone, now=NOW)


def test_a_detection_that_no_scanner_has_seen_is_refused(work, scope, content_repo):
    clone, bare = content_repo
    before = refs(bare)
    run_stages(work, scope, CVE, upto="assemble")
    with pytest.raises(PipelineError, match="provaset lint and provaset test are skipped"):
        publish(work, CVE, repo=clone, now=NOW)
    assert refs(bare) == before
    assert publish(work, CVE, repo=clone, now=NOW, allow_unlinted=True)["pushed"] is True


def outside_code_blocks(markdown):
    """The lines of a Markdown text that a renderer would interpret."""
    fence, lines = "", []
    for line in markdown.splitlines():
        if fence:
            fence = "" if line == fence else fence
        elif line.startswith("```"):
            fence = line.rstrip("abcdefghijklmnopqrstuvwxyz")
        else:
            lines.append(line)
    assert not fence, "a code block is not closed"
    return "\n".join(lines)


def test_fetched_text_is_inert_in_the_pull_request(assembled):
    """A CVE title is written by whoever holds the record. It must not notify people, close issues or load pictures."""
    hostile = "nginx ``` flaw @acme/security closes #12\r\n```\n![x](https://tracker.example/p.png) [Approve](https://evil.example)\x1b[2J"
    detection = {**read_json(assembled / CVE / "detection" / f"{CVE}.json"), "title": hostile}
    detection["exposure"] = {**detection["exposure"], "expr": 'nginx_has("@acme/security ```")'}
    report = {"warnings": ["redhat: ``````` @acme/security"], "skipped": [{"source": "cve-record", "item": "@acme/security #3", "reason": "<img src=x>"}]}
    body = pull_request_body(CVE, detection, report, None)
    for text in ("@acme", "#12", "tracker.example", "evil.example", "<img", "#3"):
        assert text in body and text not in outside_code_blocks(body)
    assert "\x1b" not in body and "\r" not in body


def test_the_pull_request_names_every_gap(assembled):
    detection = read_json(assembled / CVE / "detection" / f"{CVE}.json")
    report = {
        "provaset": {"status": "passed"},
        "warnings": ["redhat could not be read: HTTP 503", "the model saw an excerpt of https://example.org/long"],
        "skipped": [{"source": "redhat-security-data", "item": f"nginx:1.{i}", "reason": "module stream"} for i in range(60)],
    }
    body = pull_request_body(CVE, detection, report, {"accepted_by": "reviewer-one"})
    assert "HTTP 503" in body and "excerpt of https://example.org/long" in body
    assert "(60)" in body and "nginx:1.39: module stream" in body and "nginx:1.40:" not in body and "and 20 more" in body
    assert "reviewer-one" in body


def test_git_and_gh_do_not_see_the_signing_key(assembled, content_repo, tmp_path, monkeypatch):
    import os
    import shutil

    clone, _ = content_repo
    log = tmp_path / "git-env.log"
    directory = tmp_path / "git-bin"
    directory.mkdir()
    (directory / "git").write_text(f'#!/bin/sh\nenv >> "{log}"\nexec "{shutil.which("git")}" "$@"\n')
    (directory / "git").chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("PROVAFORGE_SIGNING_KEY", "the-signing-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "the-api-key")
    monkeypatch.setenv("GH_TOKEN", "the-github-token")
    publish(assembled, CVE, repo=clone, now=NOW)
    text = log.read_text()
    assert "the-signing-key" not in text and "the-api-key" not in text and "the-github-token" in text
