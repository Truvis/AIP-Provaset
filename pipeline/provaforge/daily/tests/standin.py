#!/usr/bin/env python3
"""A stand-in for "gh" over a bare repository on this computer, for the tests. It answers like GitHub over the REST way, and refuses
everything that uses GraphQL, as it is refused in a session in the cloud. Nothing leaves the computer.

As a program: GH_STATE names a file with what GitHub knows, GH_BARE the repository.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

NAMES = ("A run without a person only adds", "Go build, vet, test", "Python tests (3.11)", "Python tests (3.12)", "Python tests (3.13)", "Lint content and packaging", "Docker build", "Windows set-up on a played machine")
RULES = [{"type": "pull_request", "parameters": {"required_approving_review_count": 0}}, {"type": "non_fast_forward"}, {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": True, "required_status_checks": [{"context": n} for n in NAMES]}}]


class StandIn:
    def __init__(self, bare: Path, repo: str = "o/r", state: dict[str, Any] | None = None) -> None:
        self.bare, self.repo = Path(bare), repo
        # checks: what GitHub says about each commit, one entry for each question: a word for all checks, or a list of check runs.
        self.state = state if state is not None else {"pulls": [], "issues": [], "rules": RULES, "checks": ["success"], "asked": [], "fail": {}}

    def git(self, *argv: str) -> str:
        done = subprocess.run(["git", *argv], cwd=self.bare, capture_output=True, text=True, check=False)
        return done.stdout.strip() if done.returncode == 0 else ""

    def __call__(self, *argv: str, stdin: str | None = None) -> tuple[int, str, str]:
        if argv[:2] != ("gh", "api"):
            return 1, "", "HTTP 403: GitHub GraphQL is not available from Claude Code sessions; use the REST API"
        method = argv[argv.index("--method") + 1]
        path = next(a for a in argv if a.startswith("repos/")).removeprefix(f"repos/{self.repo}").lstrip("/")
        self.state["asked"].append(f"{method} {path}")
        for start, status in self.state["fail"].items():
            if f"{method} {path}".startswith(start):
                return 1, json.dumps({"message": "no"}), f"gh: no (HTTP {status})"
        status, body = self.answer(method, path, json.loads(stdin) if stdin else {})
        return (0, json.dumps(body), "") if status < 300 else (1, json.dumps({"message": body}), f"gh: {body} (HTTP {status})")

    def _pull(self, one: dict[str, Any]) -> dict[str, Any]:
        sha = one.get("sha") or self.git("rev-parse", f"refs/heads/{one['branch']}")
        return {"number": one["number"], "title": one["title"], "state": one["state"], "head": {"ref": one["branch"], "sha": sha, "repo": {"full_name": one.get("from", self.repo)}}, "base": {"ref": "main", "repo": {"full_name": self.repo}}}

    def answer(self, method: str, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        path, _, query = path.partition("?")
        wanted = {k: unquote(v) for k, v in (pair.split("=", 1) for pair in query.split("&") if "=" in pair)}
        pulls = self.state["pulls"]
        if (method, path) == ("GET", "pulls"):
            some = [self._pull(p) for p in pulls if p["state"] == "open"]
            if "head" in wanted:
                owner, branch = wanted["head"].split(":", 1)
                some = [p for p in some if p["head"]["ref"] == branch and p["head"]["repo"]["full_name"].split("/")[0] == owner]
            return 200, some if int(wanted.get("page", 1)) == 1 else []
        if (method, path) == ("POST", "pulls"):
            if not self.git("rev-parse", f"refs/heads/{body['head']}"):
                return 422, "Validation Failed"
            pulls.append({"number": len(pulls) + 1, "title": body["title"], "body": body["body"], "branch": body["head"], "state": "open"})
            return 201, self._pull(pulls[-1])
        if found := re.fullmatch(r"commits/([0-9a-f]{40})/check-runs", path):
            said = self.state["checks"].pop(0) if len(self.state["checks"]) > 1 else self.state["checks"][0]
            runs = said if isinstance(said, list) else [] if said == "none" else [{"id": n, "name": name, "status": "completed" if said != "running" else "in_progress", "conclusion": said if said != "running" else None} for n, name in enumerate(NAMES)]
            return 200, {"total_count": len(runs), "check_runs": [{"head_sha": found[1], "app": {"slug": "github-actions"}, **run} for run in runs]}
        if found := re.fullmatch(r"pulls/([0-9]+)/merge", path):
            one = next(p for p in pulls if p["number"] == int(found[1]))
            head, base = self._pull(one)["head"]["sha"], self.git("rev-parse", "refs/heads/main")
            if body.get("sha") != head:
                return 409, "Head branch was modified. Review and try the merge again."
            if self.state.get("only_squash") and body["merge_method"] != "squash":
                return 405, "Merge commits are not allowed on this repository."
            if self.git("merge-base", base, head) != base:
                return 405, "Head branch is out of date"
            tree = self.git("merge-tree", "--write-tree", base, head)
            if not tree:
                return 405, "Pull Request is not mergeable"
            parents = ["-p", base, *(["-p", head] if body["merge_method"] == "merge" else [])]
            commit = self.git("-c", "user.name=x", "-c", "user.email=x@example.org", "commit-tree", tree.split()[0], *parents, "-m", one["title"])
            self.git("update-ref", "refs/heads/main", commit)
            one["state"] = "closed"
            return 200, {"sha": commit, "merged": True}
        if path == "rules/branches/main":
            return 200, self.state["rules"]
        if (method, path) == ("POST", "rulesets"):
            self.state["rules"] = body["rules"]
            return 201, {"name": body["name"]}
        if (method, path) == ("GET", "issues"):
            return 200, self.state["issues"] if int(wanted.get("page", 1)) == 1 else []
        if path == "labels":
            return 201, {"name": body.get("name")}
        return 404, "Not Found"


if __name__ == "__main__":
    where = Path(os.environ["GH_STATE"])
    hub = StandIn(Path(os.environ["GH_BARE"]), os.environ.get("GH_NAME", "o/r"), json.loads(where.read_text()) if where.is_file() else None)
    if os.environ.get("GH_CHECKS"):
        hub.state["checks"] = [os.environ["GH_CHECKS"]]
    code, out, err = hub("gh", *sys.argv[1:], stdin=sys.stdin.read() if "--input" in sys.argv else None)
    where.write_text(json.dumps(hub.state))
    print(out)
    print(err, file=sys.stderr)
    raise SystemExit(code)
