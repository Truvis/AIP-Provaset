#!/usr/bin/env python3
"""A stand-in for "gh" over a bare repository on this computer, for the tests. It answers like GitHub over the REST way, and refuses
everything that uses GraphQL, as it is refused in a session in the cloud. Nothing leaves the computer.

As a program: GH_STATE names a file with what GitHub knows, GH_BARE the repository.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

NAMES = ("A run without a person only adds", "Go build, vet, test", "Python tests (3.11)", "Python tests (3.12)", "Python tests (3.13)", "Lint content and packaging", "Docker build", "Windows set-up on a played machine")
CHECK, FILE, EVENT, VERSION = NAMES[0], ".github/workflows/only-adds.yml", "pull_request_target", "X-GitHub-Api-Version: 2026-03-10"
CI = ".github/workflows/ci.yml"
POLICY = {"id": 1, "name": "only-adds.yml may start for a pull request", "target": "actions", "source_type": "Repository", "source": "o/r", "enforcement": "active", "updated_at": "2027-01-02T12:00:00.000+01:00",
          "conditions": {"workflow_path": {"include": [FILE], "exclude": []}}, "rules": [{"type": "restrict_action_events", "parameters": {"allowed_events": [EVENT]}}]}  # fmt: skip
RULES = [{"type": "pull_request", "parameters": {"required_approving_review_count": 0}}, {"type": "non_fast_forward"}, {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": True, "required_status_checks": [{"context": n} for n in NAMES]}}]


class StandIn:
    def __init__(self, bare: Path, repo: str = "o/r", state: dict[str, Any] | None = None) -> None:
        self.bare, self.repo = Path(bare), repo
        # checks: what GitHub says about each commit, one entry for each question: a word for all checks, or a list of check runs.
        # tries: the runs of only-adds.yml, as GitHub lists them. ci: those of ci.yml for pull requests. disabled: the rules for branches that are not active.
        self.state = state if state is not None else {"pulls": [], "issues": [], "rules": RULES, "checks": ["success"], "asked": [], "fail": {}, "policies": [copy.deepcopy(POLICY)], "tries": [], "ci": [], "rulesets": [], "private": False}
        self.keeps_files = True  # GitHub says that a policy can be for some files only "when workflow path targeting is available"

    def _goes(self, file: str, event: str) -> bool:
        """Every active policy about the file allows the event. In a public repository one has to be there for the event that GitHub blocks. A "*" stands
        for a "/" too here, which the program does not believe: nobody knows how GitHub reads it."""
        about = []
        for one in self.state["policies"]:
            files = one.get("conditions", {}).get("workflow_path", {})
            if one["enforcement"] == "active" and any(path == "~ALL" or fnmatch.fnmatchcase(file, path) for path in files.get("include") or ["~ALL"]) and file not in files.get("exclude", []):
                about += [rule["parameters"]["allowed_events"] for rule in one["rules"] if rule["type"] == "restrict_action_events"]
        return all(event in some for some in about) and (bool(about) or event != EVENT or self.state["private"])

    def reopen(self, sha: str) -> None:
        """A pull request of the owner is opened again. What a policy stops has a run without a job, as at the first pull request on GitHub after the event was blocked."""
        number = len(self.state["tries"])
        for runs, file, event, names in (("tries", FILE, EVENT, NAMES[:1]), ("ci", CI, "pull_request", NAMES[1:])):
            goes = self._goes(file, event)
            self.state[runs].append({"id": (500 if runs == "tries" else 700) + number, "head_sha": sha, "event": event, "status": "completed", "conclusion": "success" if goes else "startup_failure", "created_at": f"2027-01-06T12:{number:02}:00Z",
                                     "jobs": [{"name": name, "status": "completed", "conclusion": "success"} for name in names] if goes else []})  # fmt: skip

    def _wrong(self, body: dict[str, Any]) -> bool:
        """What GitHub answers with 422, after the page of its REST way about these policies."""
        files, rules = body.get("conditions", {}), body.get("rules", [])
        path = files.get("workflow_path", {"include": ["~ALL"], "exclude": []})
        return not (
            set(body) <= {"name", "enforcement", "conditions", "rules"} and isinstance(body.get("name"), str) and body.get("enforcement") in ("disabled", "active")
            and set(files) <= {"workflow_path"} and set(path) == {"include", "exclude"} and (path["include"] or path["exclude"])
            and all(set(rule) == {"type", "parameters"} and rule["type"] == "restrict_action_events" and set(rule["parameters"]) == {"allowed_events"} and set(rule["parameters"]["allowed_events"]) <= {EVENT, "pull_request", "push"} for rule in rules)
        )  # fmt: skip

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
        if path.startswith("actions/policies") and VERSION not in argv:
            return 1, json.dumps({"message": "Not Found"}), "gh: Not Found (HTTP 404)"
        status, body = self.answer(method, path, json.loads(stdin) if stdin else {})
        return (0, json.dumps(body), "") if status < 300 else (1, json.dumps({"message": body}), f"gh: {body} (HTTP {status})")

    def _pull(self, one: dict[str, Any]) -> dict[str, Any]:
        sha = one.get("sha") or self.git("rev-parse", f"refs/heads/{one['branch']}")
        return {"number": one["number"], "title": one["title"], "state": one["state"], "body": one.get("body"), "head": {"ref": one["branch"], "sha": sha, "repo": {"full_name": one.get("from", self.repo)}}, "base": {"ref": "main", "repo": {"full_name": self.repo}}}

    def answer(self, method: str, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        path, _, query = path.partition("?")
        wanted = {k: unquote(v) for k, v in (pair.split("=", 1) for pair in query.split("&") if "=" in pair)}
        pulls = self.state["pulls"]
        if (method, path) == ("GET", "pulls"):
            some = [self._pull(p) for p in pulls if p["state"] == "open" or wanted.get("state") == "all"]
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
        if method == "PATCH" and (found := re.fullmatch(r"pulls/([0-9]+)", path)):
            one = next(p for p in pulls if p["number"] == int(found[1]))
            one |= body
            return 200, self._pull(one)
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
        if (method, path) == ("GET", ""):
            return 200, {"full_name": self.repo, "private": self.state["private"]}
        if (method, path) == ("GET", "rulesets"):
            return 200, self.state["rulesets"] if int(wanted.get("page", 1)) == 1 else []
        if path == "rules/branches/main":
            return 200, self.state["rules"]
        if (method, path) == ("POST", "rulesets"):
            self.state["rules"] = body["rules"]
            self.state["rulesets"].append({"id": len(self.state["rulesets"]) + 1, "name": body["name"], "enforcement": body["enforcement"]})
            return 201, {"name": body["name"]}
        if (method, path) == ("GET", "issues"):
            return 200, self.state["issues"] if int(wanted.get("page", 1)) == 1 else []
        if path == "actions/policies" and method == "GET":
            short = [{k: v for k, v in p.items() if k not in ("conditions", "rules")} for p in self.state["policies"]]  # as in the example of GitHub
            return 200, {"total_count": len(short), "policies": short if int(wanted.get("page", 1)) == 1 else []}
        if path.startswith("actions/policies"):
            number = int(path.removeprefix("actions/policies").strip("/") or 0)
            one = next((p for p in self.state["policies"] if p["id"] == number), None)
            if method == "GET" and one:
                return 200, one
            if method in ("POST", "PUT") and self._wrong(body):
                return 422, "Validation Failed"
            if method == "POST":
                one = {"id": 1 + max([p["id"] for p in self.state["policies"]], default=0), "target": "actions", "source_type": "Repository", "source": self.repo}
                self.state["policies"].append(one)
            if method in ("POST", "PUT") and one:
                one |= body | {"updated_at": f"2027-01-06T13:{max(len(self.state['tries']) - 1, 0):02}:30.000+01:00"}  # after the newest try
                if not self.keeps_files:
                    one["conditions"] = {}
                return 201 if method == "POST" else 200, one
        if found := re.fullmatch(r"actions/workflows/(only-adds|ci)\.yml/runs", path):
            runs = self.state["tries" if found[1] == "only-adds" else "ci"]
            some = [{k: v for k, v in run.items() if k != "jobs"} for run in reversed(runs) if run["event"] == wanted["event"] and wanted.get("head_sha", run["head_sha"]) == run["head_sha"]]
            return 200, {"total_count": len(some), "workflow_runs": some}
        if found := re.fullmatch(r"actions/runs/([0-9]+)/jobs", path):
            jobs = next(run["jobs"] for run in [*self.state["tries"], *self.state["ci"]] if run["id"] == int(found[1]))
            return 200, {"total_count": len(jobs), "jobs": jobs}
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
