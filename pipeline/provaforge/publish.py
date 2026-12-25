"""Stage 6, publish: propose an assembled detection as a branch and a pull request.

The detection is committed on a new branch named proposals/<id>-<UTC time>
in a git working copy. The branch is made in a temporary worktree, so the
checkout the operator is working in is never touched. When the repository
has a remote the branch is pushed, and when the GitHub CLI is available a
pull request is opened.

This stage never commits to or pushes the default branch, and it never
writes the content index or its signature. Signing is the release stage's
job and happens after a person has reviewed and merged the proposal.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from .util import (
    PipelineError,
    child_env,
    parse_json,
    read_json,
    require_cve_id,
    rfc3339,
    sha256_hex,
    utc_now,
    write_bytes_atomic,
    write_json,
)
from .workdir import WorkDir

DETECTIONS_DIR = "content/detections"
BRANCH_PREFIX = "proposals/"
MAX_LISTED_SKIPS = 40


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False, env=child_env())
    if check and done.returncode != 0:
        raise PipelineError(f"git {' '.join(args)} failed: {(done.stderr or done.stdout).strip()}")
    return done


def default_branch(repo: Path, remote: str | None) -> str:
    """The branch proposals are made against: the remote's HEAD, else main, else master."""
    if remote:
        head = _git(repo, "symbolic-ref", "--quiet", "--short", f"refs/remotes/{remote}/HEAD", check=False)
        if head.returncode == 0 and head.stdout.strip():
            return head.stdout.strip().split("/", 1)[1]
    for name in ("main", "master"):
        if _git(repo, "show-ref", "--verify", "--quiet", f"refs/heads/{name}", check=False).returncode == 0:
            return name
    current = _git(repo, "symbolic-ref", "--quiet", "--short", "HEAD", check=False)
    if current.returncode == 0 and current.stdout.strip():
        return current.stdout.strip()
    raise PipelineError("cannot tell which branch is the default branch; pass --base")


def pick_remote(repo: Path) -> str | None:
    remotes = _git(repo, "remote").stdout.split()
    if not remotes:
        return None
    return "origin" if "origin" in remotes else remotes[0]


def require_proposal_branch(branch: str, protected: set[str]) -> None:
    """Raise unless branch is a proposal branch. protected holds the base branch and the default branch."""
    if branch in protected or not branch.startswith(BRANCH_PREFIX):
        raise PipelineError(
            f"refusing to write to branch {branch!r}: a proposal goes on a new branch under {BRANCH_PREFIX}, "
            "never on the default branch"
        )


def code_block(text: str) -> list[str]:
    """Text from outside as a fenced code block.

    Whoever writes a CVE record controls its title, and a fetched page or a
    model wrote the rest. As Markdown such text could notify people, close
    issues or load an image from another server. Nothing inside a code block
    does. The fence is longer than any run of backticks in the text.
    """
    text = re.sub(r"[^\S\n]+", " ", re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", text)).strip()
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence + "text", *text.split("\n"), fence]


def pull_request_body(cve_id: str, detection: dict[str, Any], report: dict[str, Any], extract_status: dict[str, Any] | None) -> str:
    rows = detection["applicability"]["rows"]
    lines = [
        f"Proposed detection for {cve_id}, built by the provaforge pipeline. It is a proposal: nothing is released until a person reviews and merges it and the release step signs a new index.",
        "",
        f"- Tier: {detection['validation']['tier']}",
        f"- Severity: {detection['severity']['label']}",
        f"- Version rows: {len(rows)} ({', '.join(sorted({r['source']['name'] for r in rows}))})",
        f"- Embedded tests: {len(detection['tests'])}",
        f"- Scanner lint and tests: {report.get('provaset', {}).get('status', 'unknown')}",
        "",
        "Title, from the CVE record:",
        "",
        *code_block(detection["title"]),
    ]
    if detection["exposure"]:
        lines += [
            "",
            "Exposure condition (origin: " + detection["exposure"]["origin"] + "):",
            "",
            *code_block(detection["exposure"]["expr"]),
        ]
    for mitigation in detection["mitigations"]:
        lines += ["", f"Mitigation {mitigation['id']} (origin: {mitigation['origin']}):", "", *code_block(mitigation["expr"])]
    warnings = [str(w) for w in report.get("warnings") or []]
    if warnings:
        lines += ["", "What the pipeline could not read or check:", "", *code_block("\n".join(warnings))]
    skipped = [f"{s.get('source')}: {s.get('item')}: {s.get('reason')}" for s in report.get("skipped") or []]
    if skipped:
        shown = skipped[:MAX_LISTED_SKIPS]
        if len(skipped) > len(shown):
            shown.append(f"... and {len(skipped) - len(shown)} more in assemble.json")
        lines += ["", f"What the feeds say that is not in the version rows ({len(skipped)}):", "", *code_block("\n".join(shown))]
    if extract_status:
        lines += ["", f"Model drafts: {extract_status.get('status')} (prompt {extract_status.get('prompt_version')}, backend {extract_status.get('backend')})."]
        if extract_status.get("accepted_by"):
            lines += ["", "A disagreement between the two drafts was resolved by:", "", *code_block(str(extract_status["accepted_by"]))]
    lines += [
        "",
        "Review checklist",
        "",
        "- [ ] Each quote supports the expression it is attached to (quotes were checked to be verbatim, not to be relevant).",
        "- [ ] Expressions marked origin model use the right unit, path or process name on every listed distribution.",
        "- [ ] The version rows match the vendor trackers named in their source fields.",
        "- [ ] The embedded tests describe real configurations.",
        "- [ ] The reviewer's name is in `provenance.reviewed_by` of this file, committed to this branch. "
        "`provaforge release` refuses a detection without one.",
    ]
    return "\n".join(lines) + "\n"


def publish(
    work: Path,
    cve_id: str,
    *,
    repo: Path,
    base: str | None = None,
    push: bool = True,
    pull_request: bool = True,
    allow_unlinted: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Commit the detection on a new proposal branch. Returns and writes the publish report.

    Only the bytes that assemble checked are published. A detection that no
    scanner has linted is refused unless allow_unlinted is set.
    """
    require_cve_id(cve_id)
    layout = WorkDir(Path(work)).cve(cve_id)
    if not layout.detection.is_file() or not layout.assemble_report.is_file():
        raise PipelineError(f"{cve_id}: no assembled detection; run provaforge assemble first")
    report = read_json(layout.assemble_report)
    if report.get("status") != "ok":
        raise PipelineError(f"{cve_id}: the assemble report is not ok, refusing to publish")
    lint = (report.get("provaset") or {}).get("status")
    if lint != "passed" and not allow_unlinted:
        raise PipelineError(
            f"{cve_id}: provaset lint and provaset test are {lint or 'not recorded'} in the assemble report, refusing to publish. "
            "Run provaforge assemble with --provaset-bin, or pass --allow-unlinted."
        )
    detection_bytes = layout.detection.read_bytes()
    digest = sha256_hex(detection_bytes)
    if digest != report.get("sha256"):
        raise PipelineError(f"{cve_id}: {layout.detection} is not the file that was assembled and checked; run provaforge assemble again")
    detection = parse_json(detection_bytes)
    extract_status = read_json(layout.extract_status) if layout.extract_status.is_file() else None

    repo = Path(repo).resolve()
    top = _git(repo, "rev-parse", "--show-toplevel", check=False)
    if top.returncode != 0:
        raise PipelineError(f"{repo} is not a git working copy")
    repo = Path(top.stdout.strip())

    remote = pick_remote(repo)
    base_branch = base or default_branch(repo, remote)
    moment = now or utc_now()
    branch = f"{BRANCH_PREFIX}{cve_id}-{moment.strftime('%Y%m%dT%H%M%SZ')}"
    protected = {base_branch}
    if base:
        # --base may name another branch. The repository's default branch stays off limits.
        try:
            protected.add(default_branch(repo, remote))
        except PipelineError:
            pass
    require_proposal_branch(branch, protected)
    if _git(repo, "show-ref", "--verify", "--quiet", f"refs/heads/{branch}", check=False).returncode == 0:
        raise PipelineError(f"branch {branch} already exists")

    base_ref = base_branch
    if remote and _git(repo, "show-ref", "--verify", "--quiet", f"refs/remotes/{remote}/{base_branch}", check=False).returncode == 0:
        base_ref = f"{remote}/{base_branch}"
    base_commit = _git(repo, "rev-parse", "--verify", f"{base_ref}^{{commit}}").stdout.strip()

    result: dict[str, Any] = {
        "cve": cve_id,
        "branch": branch,
        "base": base_branch,
        "base_commit": base_commit,
        "remote": remote,
        "pushed": False,
        "pull_request": None,
        "notes": [],
        "published_at": rfc3339(moment),
    }

    scratch = Path(tempfile.mkdtemp(prefix="provaforge-publish-"))
    worktree = scratch / "tree"
    branch_created = False
    committed = False
    try:
        _git(repo, "worktree", "add", "--quiet", "-b", branch, str(worktree), base_commit)
        branch_created = True
        # What git will commit to, asked of git itself.
        require_proposal_branch(_git(worktree, "symbolic-ref", "--short", "HEAD").stdout.strip(), protected)
        target = worktree / DETECTIONS_DIR / f"{cve_id}.json"
        existed = target.exists()
        write_bytes_atomic(target, detection_bytes)
        _git(worktree, "add", "--", f"{DETECTIONS_DIR}/{cve_id}.json")
        if _git(worktree, "diff", "--cached", "--quiet", check=False).returncode == 0:
            raise PipelineError(f"{cve_id}: the detection is identical to the one on {base_branch}, nothing to propose")
        identity: list[str] = []
        if _git(worktree, "config", "user.email", check=False).returncode != 0:
            identity = ["-c", "user.name=provaforge", "-c", "user.email=provaforge@localhost"]
        verb = "Update" if existed else "Add"
        message = (
            f"{verb} detection {cve_id} ({detection['validation']['tier']})\n\n"
            f"Proposed by the provaforge pipeline for review.\n"
            f"Detection sha256: {digest}\n"
        )
        _git(worktree, *identity, "commit", "--quiet", "-m", message)
        committed = True
        result["commit"] = _git(worktree, "rev-parse", "HEAD").stdout.strip()

        if remote and push:
            # An explicit refspec: only the proposal branch can be pushed.
            pushed = _git(worktree, "push", "--quiet", remote, f"refs/heads/{branch}:refs/heads/{branch}", check=False)
            if pushed.returncode == 0:
                result["pushed"] = True
            else:
                result["notes"].append("push failed: " + (pushed.stderr or pushed.stdout).strip()[-300:])
        elif not remote:
            result["notes"].append("the repository has no remote, the branch was created locally only")

        if result["pushed"] and pull_request:
            remote_url = _git(repo, "remote", "get-url", remote, check=False).stdout.strip()
            gh = shutil.which("gh")
            if gh is None:
                result["notes"].append("gh is not installed, no pull request was opened")
            elif "github.com" not in remote_url:
                result["notes"].append("the remote is not on github.com, no pull request was opened")
            else:
                body_file = scratch / "body.md"
                body_file.write_text(pull_request_body(cve_id, detection, report, extract_status), encoding="utf-8")
                created = subprocess.run(
                    [gh, "pr", "create", "--base", base_branch, "--head", branch,
                     "--title", f"Detection proposal: {cve_id}", "--body-file", str(body_file)],
                    cwd=str(worktree), capture_output=True, text=True, check=False, env=child_env(),
                )
                if created.returncode == 0:
                    result["pull_request"] = created.stdout.strip().splitlines()[-1] if created.stdout.strip() else "created"
                else:
                    result["notes"].append("gh pr create failed: " + (created.stderr or created.stdout).strip()[-300:])
    finally:
        _git(repo, "worktree", "remove", "--force", str(worktree), check=False)
        shutil.rmtree(scratch, ignore_errors=True)
        _git(repo, "worktree", "prune", check=False)
        if branch_created and not committed:
            # Nothing was committed, so the branch this call created holds no work.
            _git(repo, "branch", "-D", branch, check=False)

    write_json(layout.publish_report, result)
    return result
