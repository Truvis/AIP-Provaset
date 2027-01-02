"""GitHub over its REST way, with "gh api" and nothing else of gh.

In a session in the cloud everything of gh that uses GraphQL is refused: gh pr, gh
issue, and with them the commands that one knows by heart. The REST way answers
there and on any computer. Who is logged in, and through which proxy, gh knows.

What comes back is data of others: names and numbers are taken from it, and no order.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import quote

from ..onlyadds import BRANCHES, of_the_run
from ..util import PipelineError

# The checks that have to be green at the very commit that is merged, by the names that GitHub shows.
# A test compares them with .github/workflows: whoever renames one there changes it here.
WANTED = (
    "A run without a person only adds",
    "Go build, vet, test",
    "Python tests (3.11)", "Python tests (3.12)", "Python tests (3.13)",
    "Lint content and packaging",
    "Docker build",
    "Windows set-up on a played machine",
)  # fmt: skip
BY = "github-actions"  # a check with the right name that another program wrote does not count
APP = 15368  # the number of GitHub Actions, for the rule of the branch
GREEN, HARMLESS = ("success",), ("success", "skipped", "neutral")


class Unanswered(PipelineError):
    """GitHub said no, or nothing. status is 0 when nothing came."""

    def __init__(self, text: str, status: int = 0) -> None:
        super().__init__(text)
        self.status = status


@dataclass
class Checks:
    """What GitHub knows about one commit."""

    missing: list[str]  # wanted and not registered
    open: list[str]  # registered and not finished
    red: list[str]

    @property
    def green(self) -> bool:
        return not (self.missing or self.open or self.red)

    def text(self) -> str:
        parts = [f"{title}: {', '.join(names)}" for title, names in (("red", self.red), ("still running", self.open), ("not there yet", self.missing)) if names]
        return "; ".join(parts) or "every wanted check is green"


def start(*argv: str, stdin: str | None = None) -> tuple[int, str, str]:
    try:
        done = subprocess.run(argv, input=stdin, capture_output=True, text=True, errors="replace", check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)
    return done.returncode, done.stdout, done.stderr


def name_of(address: str) -> str:
    """OWNER/REPO of the address of a remote, also when a proxy stands before it."""
    found = re.search(r"[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$", address.strip())
    if not found:
        raise PipelineError("origin has no address from which the name of the repository can be read")
    return f"{found[1]}/{found[2]}"


class GitHub:
    def __init__(self, repo: str, run: Callable[..., tuple[int, str, str]] = start) -> None:
        self.repo, self._run = repo, run

    def ask(self, path: str, method: str = "GET", body: dict[str, Any] | None = None) -> Any:
        """path behind repos/OWNER/REPO/. The body goes in as JSON, so nothing of it is read as an option."""
        argv = ["gh", "api", "--method", method, f"repos/{self.repo}/{path}".rstrip("/"), *(["--input", "-"] if body is not None else [])]
        code, out, err = self._run(*argv, stdin=json.dumps(body) if body is not None else None)
        if code:
            said = re.search(r"HTTP (\d{3})", err)
            try:
                text = str(json.loads(out).get("message", ""))
            except (ValueError, AttributeError):
                text = ""
            raise Unanswered(f"{method} {path.split('?')[0]}: {' '.join((text or err or 'no answer').split())[:300]}", int(said[1]) if said else 0)
        try:
            return json.loads(out) if out.strip() else None
        except ValueError:
            raise Unanswered(f"{method} {path.split('?')[0]}: the answer is no JSON") from None

    def _pages(self, path: str, most: int = 10) -> list[Any]:
        out: list[Any] = []
        for page in range(1, most + 1):
            some = self.ask(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
            out += some
            if len(some) < 100:
                break
        return out

    # --- pull requests -----------------------------------------------------------------

    def own(self, pull: dict[str, Any], base: str = "main") -> bool:
        """Whether a pull request is one of a run: from a branch daily/ or weekly/ of this very repository. Anybody can open one
        from a copy with the same name of a branch, and only somebody with the right to write has a branch here."""
        head, there = pull.get("head") or {}, ((pull.get("head") or {}).get("repo") or {}).get("full_name", "")
        return there.lower() == self.repo.lower() and str(head.get("ref", "")).startswith(BRANCHES) and (pull.get("base") or {}).get("ref") == base

    def open_pulls(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """(the open pull requests of runs, those that only look like one)"""
        found = self._pages("pulls?state=open")
        mine = [pull for pull in found if self.own(pull)]
        return mine, [pull for pull in found if pull not in mine and of_the_run(str((pull.get("head") or {}).get("ref", "")), str(pull.get("title", "")))]

    def pull_of(self, branch: str) -> dict[str, Any] | None:
        owner = self.repo.split("/")[0]
        found = [p for p in self.ask(f"pulls?state=open&head={quote(owner)}:{quote(branch)}&per_page=100") if self.own(p) and p["head"]["ref"] == branch]
        return found[0] if found else None

    def open_pull(self, branch: str, title: str, body: str, base: str = "main") -> dict[str, Any]:
        return self.pull_of(branch) or self.ask("pulls", "POST", {"title": title, "head": branch, "base": base, "body": body})

    def checks(self, sha: str, wanted: tuple[str, ...] = WANTED) -> Checks:
        """The newest answer of each check at this commit. A list that is empty or short is no pass: seconds after a push nothing is registered yet."""
        newest: dict[str, dict[str, Any]] = {}
        seen = 0
        for page in range(1, 11):
            got = self.ask(f"commits/{sha}/check-runs?per_page=100&page={page}")
            runs = got.get("check_runs") or []
            seen += len(runs)
            for run in runs:
                if run.get("head_sha") == sha and (run.get("app") or {}).get("slug") == BY and run["id"] > newest.get(run["name"], {"id": -1})["id"]:
                    newest[run["name"]] = run
            if not runs or seen >= int(got.get("total_count") or 0):
                break
        running = [name for name, run in newest.items() if run.get("status") != "completed"]
        return Checks(
            [name for name in wanted if name not in newest], sorted(running),
            sorted(name for name, run in newest.items() if name not in running and run.get("conclusion") not in (GREEN if name in wanted else HARMLESS)),
        )  # fmt: skip

    def merge(self, number: int, sha: str) -> str:
        """Merges this commit and no other: GitHub refuses when the branch has moved since. Returns the commit in main."""
        for method in ("merge", "squash"):
            try:
                return str(self.ask(f"pulls/{number}/merge", "PUT", {"sha": sha, "merge_method": method}).get("sha", ""))
            except Unanswered as exc:
                if method == "squash" or exc.status != 405 or "not allowed" not in str(exc).lower():
                    raise
        raise AssertionError

    # --- the rule of the branch ---------------------------------------------------------

    def rule_problems(self, branch: str = "main", wanted: tuple[str, ...] = WANTED) -> list[str]:
        """What the rule for main lacks. It is the one thing that holds a run which does not use this program."""
        rules = self.ask(f"rules/branches/{quote(branch)}")
        by = {rule["type"]: rule.get("parameters") or {} for rule in rules}
        needed = {c.get("context") for rule in rules if rule["type"] == "required_status_checks" for c in (rule.get("parameters") or {}).get("required_status_checks", [])}
        out = []
        if "pull_request" not in by:
            out.append("main can be written without a pull request")
        elif max((rule.get("parameters") or {}).get("required_approving_review_count") or 0 for rule in rules if rule["type"] == "pull_request"):
            out.append("it wants the approval of a second person, and the run works as the owner, whom GitHub does not let approve")
        if absent := [name for name in wanted if name not in needed]:
            out.append(f"these checks are not needed for a merge: {', '.join(absent)}")
        if needed and not any((rule.get("parameters") or {}).get("strict_required_status_checks_policy") for rule in rules if rule["type"] == "required_status_checks"):
            out.append("a branch may be merged that lacks something of main, so a test could change that a person has read meanwhile")
        if "non_fast_forward" not in by:
            out.append("main can be overwritten by force")
        return out

    def make_rule(self, wanted: tuple[str, ...] = WANTED) -> str:
        """One rule for the default branch, for both ways: for the run and for a person. Nobody passes it, the owner neither."""
        made = self.ask("rulesets", "POST", {
            "name": "main through a pull request with green checks", "target": "branch", "enforcement": "active", "bypass_actors": [],
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "rules": [
                {"type": "deletion"}, {"type": "non_fast_forward"},
                {"type": "pull_request", "parameters": {"required_approving_review_count": 0, "dismiss_stale_reviews_on_push": False, "require_code_owner_review": False, "require_last_push_approval": False, "required_review_thread_resolution": False}},
                {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": True, "required_status_checks": [{"context": name, "integration_id": APP} for name in wanted]}},
            ]})  # fmt: skip
        return str(made.get("name", ""))

    # --- what somebody found wrong ------------------------------------------------------

    def issues(self, label: str = "wrong-check") -> list[dict[str, Any]]:
        return [one for one in self._pages(f"issues?state=open&labels={quote(label)}") if "pull_request" not in one]


__all__ = ["GitHub", "Unanswered", "Checks", "WANTED", "name_of"]
