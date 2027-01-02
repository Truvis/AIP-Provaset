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
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any, Callable
from urllib.parse import quote

from ..onlyadds import BRANCHES, LANES, READINGS, of_the_run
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

# The first of these checks takes its rule from the default branch, so that no pull request changes the rule by which it is judged. Its event does
# that, and since 2 December 2026 GitHub starts this event in a public repository only where a policy for Actions allows it. Without one the run ends
# as "startup_failure", without a job and without a log, and the check is never there. The policy has the names that stand in
# https://docs.github.com/en/rest/actions/policies (read on 2 January 2027). That page does not say how the path of a file has to look. This is the
# form that GitHub uses itself when it says that a workflow was not allowed (https://docs.github.com/en/actions/concepts/about-actions-policies).
FROM_MAIN, FILE, EVENT = WANTED[0], ".github/workflows/only-adds.yml", "pull_request_target"
CI = ".github/workflows/ci.yml"  # all the other checks come from here
NEEDED = ((FILE, EVENT), (CI, "pull_request"))  # what has to start at a pull request, and by which event
OF_CI = WANTED[1:]
POLICY, VERSION = "only-adds.yml may start for a pull request", "2026-03-10"
RULE = "main through a pull request with green checks"
ONE_FILE: dict[str, Any] = {"include": [FILE], "exclude": []}
ONE_EVENT: dict[str, Any] = {"type": "restrict_action_events", "parameters": {"allowed_events": [EVENT]}}
ACTORS = "restrict_actions_actors"
LONG_AGO = datetime.min.replace(tzinfo=timezone.utc)
BLOCKED = datetime(2026, 12, 2, tzinfo=timezone.utc)  # since then GitHub blocks the event. What came before says nothing about today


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
    jobs: dict[str, int] = field(default_factory=dict)  # the job behind each red one: a check of Actions has the number of its job

    @property
    def green(self) -> bool:
        return not (self.missing or self.open or self.red)

    def text(self) -> str:
        parts = [f"{title}: {', '.join(names)}" for title, names in (("red", self.red), ("still running", self.open), ("not there yet", self.missing)) if names]
        return "; ".join(parts) or "every wanted check is green"

    def logs(self) -> list[str]:
        """The command for the log of each red one. Without a number gh asks back, and a session has no terminal."""
        return [f"{name}: gh run view --job {number} --log-failed" for name, number in self.jobs.items()]


@dataclass
class Try:
    """The newest time that a pull request should have started a workflow."""

    sha: str  # of the pull request
    at: datetime
    state: str  # ran (the check from main was there, green or red), blocked (it ended before it began, without a job), or unclear
    jobs: list[str]  # their names, which are the names of the checks
    page: str


@dataclass
class Gate:
    """Whether GitHub starts what the rule for main demands: what the policies say, and what has come to the newest pull request. What came after
    the newest change of a policy counts more than what this program reads in a policy."""

    main: list[str] = field(default_factory=list)  # what keeps the check from main away
    ci: list[str] = field(default_factory=list)  # what keeps the other checks away
    some: list[str] = field(default_factory=list)  # what keeps a check away for other accounts. A pull request of the owner cannot show that
    notes: list[str] = field(default_factory=list)  # odd, and no harm is known
    none: bool = False  # no policy allows the event of the check from main, and one is needed
    perhaps: bool = False  # something is there that may allow it, in a way that this program does not know
    refused: str = ""  # why the policies cannot be read
    since: datetime = BLOCKED  # the newest change of a policy
    last: Try | None = None  # of the check from main
    came: bool = False  # it has come since then
    absent: list[str] = field(default_factory=list)  # of ci, and not at that pull request
    unseen: str = ""  # why it is not proven that the checks come

    @property
    def stops(self) -> list[str]:
        return self.main + self.ci

    @property
    def sure(self) -> bool:
        """Whether a pull request has shown what "stops" says."""
        return self.last is None or self.last.state == "blocked" if self.main else self.came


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


def _time(text: Any) -> datetime:
    try:
        out = datetime.fromisoformat(str(text))
    except ValueError:
        return LONG_AGO
    return out if out.tzinfo else out.replace(tzinfo=timezone.utc)


def _hits(pattern: str, file: str) -> bool:
    """Whether a path or a pattern of a policy is about this file."""
    return pattern == "~ALL" or bool(re.fullmatch(re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\?", "[^/]"), file))


def _files(policy: dict[str, Any]) -> dict[str, Any]:
    return (policy.get("conditions") or {}).get("workflow_path") or {}


def _covers(policy: dict[str, Any], file: str) -> bool:
    """A policy that names no file is about all of them."""
    files = _files(policy)
    return (not files.get("include") or any(_hits(one, file) for one in files["include"])) and not any(_hits(one, file) for one in files.get("exclude") or [])


def _perhaps(policy: dict[str, Any]) -> bool:
    """Whether it may be about FILE for GitHub: the last part of a path fits."""
    files, name = _files(policy), PurePosixPath(FILE).name
    return any(_hits(PurePosixPath(one).name, name) for one in files.get("include") or ["~ALL"]) and not any(_hits(one, FILE) for one in files.get("exclude") or [])


def _events(policy: dict[str, Any]) -> list[list[str]]:
    return [(rule.get("parameters") or {}).get("allowed_events") or [] for rule in policy.get("rules") or [] if rule.get("type") == ONE_EVENT["type"]]


def _narrow(policy: dict[str, Any]) -> bool:
    """This one file, this one event, and nothing else."""
    return _files(policy) == ONE_FILE and len(policy.get("rules") or []) == 1 and _events(policy) == [[EVENT]]


def _own(policy: dict[str, Any]) -> bool:
    return policy.get("name") == POLICY and policy.get("source_type") == "Repository"


def _demanded(rules: list[dict[str, Any]]) -> set[str]:
    return {c.get("context") for rule in rules if rule["type"] == "required_status_checks" for c in (rule.get("parameters") or {}).get("required_status_checks", [])}


class GitHub:
    def __init__(self, repo: str, run: Callable[..., tuple[int, str, str]] = start) -> None:
        self.repo, self._run = repo, run

    def ask(self, path: str, method: str = "GET", body: dict[str, Any] | None = None, version: str = "") -> Any:
        """path behind repos/OWNER/REPO/. The body goes in as JSON, so nothing of it is read as an option."""
        argv = ["gh", "api", "--method", method, *(["--header", f"X-GitHub-Api-Version: {version}"] if version else []), f"repos/{self.repo}/{path}".rstrip("/"), *(["--input", "-"] if body is not None else [])]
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

    def own(self, pull: dict[str, Any], base: str = "main", of: tuple[str, ...] = (*BRANCHES, *LANES)) -> bool:
        """Whether a pull request is one of a run: from a branch daily/, weekly/ or backlog/ of this very repository. Anybody can open one
        from a copy with the same name of a branch, and only somebody with the right to write has a branch here."""
        head, there = pull.get("head") or {}, ((pull.get("head") or {}).get("repo") or {}).get("full_name", "")
        return there.lower() == self.repo.lower() and str(head.get("ref", "")).startswith(of) and (pull.get("base") or {}).get("ref") == base

    def open_pulls(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """(the open pull requests of runs, those that only look like one)"""
        found = self._pages("pulls?state=open")
        mine = [pull for pull in found if self.own(pull)]
        return mine, [pull for pull in found if pull not in mine and of_the_run(str((pull.get("head") or {}).get("ref", "")), str(pull.get("title", "")))]

    def pull_of(self, branch: str) -> dict[str, Any] | None:
        owner = self.repo.split("/")[0]
        found = [p for p in self.ask(f"pulls?state=open&head={quote(owner)}:{quote(branch)}&per_page=100") if self.own(p, of=(*BRANCHES, *LANES, READINGS)) and p["head"]["ref"] == branch]
        return found[0] if found else None

    def last_pull(self, branch: str) -> dict[str, Any] | None:
        """The newest pull request of a branch, also one that the owner has closed."""
        found = [p for p in self.ask(f"pulls?state=all&head={quote(self.repo.split('/')[0])}:{quote(branch)}&per_page=100") if self.own(p, of=(READINGS,)) and p["head"]["ref"] == branch]
        return max(found, key=lambda pull: pull["number"], default=None)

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
        red = sorted(name for name, run in newest.items() if name not in running and run.get("conclusion") not in (GREEN if name in wanted else HARMLESS))
        return Checks([name for name in wanted if name not in newest], sorted(running), red, {name: int(newest[name]["id"]) for name in red})

    def merge(self, number: int, sha: str) -> str:
        """Merges this commit and no other: GitHub refuses when the branch has moved since. Returns the commit in main."""
        for method in ("merge", "squash"):
            try:
                return str(self.ask(f"pulls/{number}/merge", "PUT", {"sha": sha, "merge_method": method}).get("sha", ""))
            except Unanswered as exc:
                if method == "squash" or exc.status != 405 or "not allowed" not in str(exc).lower():
                    raise
        raise AssertionError

    # --- the event of the check from the default branch -----------------------------------

    def _policies(self) -> list[dict[str, Any]]:
        """Every policy with what it says. The list gives names only, so each is asked for. One of an organization may be closed to this account:
        then its name is all there is, and what it does shows when the check comes or not."""
        out: list[dict[str, Any]] = []
        for page in range(1, 11):
            some = self.ask(f"actions/policies?per_page=100&page={page}", version=VERSION).get("policies") or []
            for one in some:
                try:
                    out.append(self.ask(f"actions/policies/{one['id']}", version=VERSION))
                except Unanswered:
                    if one.get("source_type") == "Repository":
                        raise
                    out.append(one)
            if len(some) < 100:
                break
        return out

    def _read(self) -> Gate:
        """What the policies say. A run has to pass each policy that is about its file."""
        out, asleep, mine, allowed = Gate(), None, False, False
        for one in self._policies():
            if one.get("enforcement") != "active":
                asleep = one if _own(one) else asleep
                continue
            # Of every policy, also of one that seems to be about something else: nobody has tried how GitHub reads a pattern of a path.
            out.since = max(out.since, _time(one.get("updated_at") or one.get("created_at")))
            if "rules" not in one:
                out.perhaps = True
                continue
            name, events, about = f'the policy "{" ".join(str(one.get("name")).split())[:80]}"', _events(one), [file for file, _ in NEEDED if _covers(one, file)]
            lacks = {file: event for file, event in NEEDED if file in about and not all(event in some for some in events)}
            allows = bool(events) and all(EVENT in some for some in events)
            out.perhaps = out.perhaps or allows and _perhaps(one)
            if allows and FILE in about:
                allowed = True
                if CI in lacks:
                    out.ci.append(f"{name} is about {CI} too and allows no {lacks[CI]}, so GitHub does not start that workflow. Give the policy the one file {FILE} as target")
                elif [PurePosixPath(path).name for path in _files(one).get("include") or []] != [PurePosixPath(FILE).name]:
                    out.notes.append(f"{name} allows {EVENT} for other workflows too. Give it the one file {FILE} as target")
            else:
                for file, event in lacks.items():
                    (out.main if file == FILE else out.ci).append(f"{name} is about {file} and does not allow {event}. A run has to pass each policy: take this file out of its target, or allow the event there")
                if _own(one):
                    mine = True
                    if FILE not in about:
                        out.main.append(f"{name} is there and is not for {FILE}. Put it right by hand, or delete it")
            kinds = {str(rule.get("type")) for rule in one.get("rules") or []} if about else set()
            if ACTORS in kinds:
                out.some.append(f"{name} lets only some accounts start {' and '.join(about)}. For every other account the check never comes, and a rule that demands it shuts main for them. Take \"Restrict actors\" out of the policy")
            if other := sorted(kinds - {ACTORS, ONE_EVENT["type"]}):
                out.notes.append(f"{name} is about {' and '.join(about)} and holds something that this program does not judge: {', '.join(other)[:80]}")
        if allowed:
            out.notes += [f'a second policy "{POLICY}" is there and is not active. It does nothing, and you can delete it'] if asleep else []
        elif self._private():
            out.perhaps = True
            out.notes.append(f"the repository is private, and there GitHub does not block {EVENT}. Make the policy before you make it public")
        else:
            out.none = True
            if asleep:
                out.main.append(f'the policy "{POLICY}" is there and ' + ("is not active" if _narrow(asleep) else f"is not for {FILE} alone and {EVENT} alone. Put it right by hand, or delete it"))
            elif not mine:
                out.main.insert(0, f"no policy for Actions allows {EVENT} for {FILE}, and without one GitHub does not start it in a public repository")
        return out

    def _private(self) -> bool:
        try:
            return (self.ask("") or {}).get("private") is True
        except Unanswered:
            return False

    def gate(self, every: bool = True) -> Gate:
        """every: whether the checks of ci have to be seen too. A rule that is there is looked at for the check from main alone, because a pull
        request with a conflict has no checks of ci."""
        try:
            out = self._read()
        except Unanswered as exc:
            out = Gate(refused=str(exc))
        try:
            last = out.last = self.newest_try()
            out.came = last is not None and last.at > out.since and last.state == "ran"
            if last and out.came:
                ci = self.newest_try(last.sha, CI, "pull_request")
                out.absent = [name for name in OF_CI if not ci or ci.at <= out.since or name not in ci.jobs]
        except Unanswered as exc:
            out.came, out.unseen = False, f"the runs of the check cannot be read ({exc})"
            return out
        absent = f"these did not come to the newest pull request since the policies are as they are: {', '.join(out.absent)}" if out.absent else ""
        if last is None or last.at <= out.since:
            out.unseen = "no pull request has started it since the policies are as they are"
        elif not out.came:
            out.unseen = f"GitHub ended the newest run of it before it began ({last.page}). Settings, Actions, Policy insights says why" if last.state == "blocked" else "the newest run of it is not finished"
        elif every:
            out.unseen = absent
        elif absent and not out.ci:
            out.notes.append(f"{absent}. A pull request with a conflict has none of them. Without one, Settings, Actions, Policy insights says why")
        if out.came and out.perhaps:
            out.notes, out.main, out.none = out.notes + out.main, [], False
        if out.came and not absent:
            out.notes, out.ci = out.notes + out.ci, []
        return out

    def make_policy(self) -> None:
        """Our one policy. It is made asleep, read again, and woken only when GitHub has kept the one file: a policy for all files would stop every
        other workflow, because it allows one event alone. Nothing else that is there is touched, and nothing is deleted."""
        mine = next((one for one in self._policies() if _own(one)), None)
        whole = {"name": POLICY, "conditions": {"workflow_path": ONE_FILE}, "rules": [ONE_EVENT]}
        if mine is None:
            made = self.ask("actions/policies", "POST", {**whole, "enforcement": "disabled"}, VERSION)
            mine = self.ask(f"actions/policies/{made['id']}", version=VERSION)
        if _narrow(mine) and mine.get("enforcement") != "active":
            self.ask(f"actions/policies/{mine['id']}", "PUT", {**whole, "enforcement": "active"}, VERSION)

    def newest_try(self, sha: str = "", file: str = FILE, event: str = EVENT) -> Try | None:
        """What became of a workflow at the newest pull request, or at this commit. Everybody may read it, also a session that may not see the policies.
        The event counts: ci can be started by hand at the same commit, and its checks have the same names then."""
        found = self.ask(f"actions/workflows/{PurePosixPath(file).name}/runs?event={event}&per_page=20{f'&head_sha={sha}' if sha else ''}").get("workflow_runs") or []
        if not found:
            return None
        run = max(found, key=lambda one: (_time(one.get("created_at")), one["id"]))
        jobs = self.ask(f"actions/runs/{run['id']}/jobs?per_page=100").get("jobs") or []
        state = "unclear"
        if any(job.get("name") == FROM_MAIN and job.get("conclusion") in ("success", "failure") for job in jobs):
            state = "ran"
        elif not jobs and run.get("status") == "completed" and run.get("conclusion") in ("startup_failure", "failure"):
            state = "blocked"
        return Try(str(run.get("head_sha")), _time(run.get("created_at")), state, [str(job.get("name")) for job in jobs], f"https://github.com/{self.repo}/actions/runs/{int(run['id'])}")

    def starts(self) -> tuple[bool | None, str]:
        """Whether GitHub starts the checks. None: nobody knows. A session in the cloud may be refused when it asks for the policies. Then the newest
        run of the check says it, and one that was blocked says nothing about a policy that was made since."""
        gate = self.gate(False)
        blocked = gate.last is not None and gate.last.state == "blocked"
        if gate.stops:
            return False, "; ".join(gate.stops)
        if gate.came:
            return True, "; but ".join(["it came to the newest pull request", *gate.some])
        if gate.refused:
            return None, f"this session may not read the policies for Actions ({gate.refused}), and {gate.unseen}" + (". A policy that was made since is not seen here" if blocked else "")
        return False if blocked and gate.last and gate.last.at > gate.since else None, gate.unseen

    # --- the rule of the branch ---------------------------------------------------------

    def demanded(self, branch: str = "main") -> set[str]:
        """The checks without which nothing gets into main."""
        return _demanded(self.ask(f"rules/branches/{quote(branch)}"))

    def rule_problems(self, branch: str = "main", wanted: tuple[str, ...] = WANTED) -> list[str]:
        """What the rule for main lacks. It is the one thing that holds a run which does not use this program."""
        rules = self.ask(f"rules/branches/{quote(branch)}")
        by = {rule["type"]: rule.get("parameters") or {} for rule in rules}
        needed = _demanded(rules)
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

    def rule_there(self) -> str:
        """How our rule stands, "" when it is not there. Among the rules of the branch GitHub shows none that is put to Disabled."""
        return next((str(one.get("enforcement")) for one in self._pages("rulesets") if one.get("name") == RULE), "")

    def make_rule(self, wanted: tuple[str, ...] = WANTED) -> str:
        """One rule for the default branch, for both ways: for the run and for a person. Nobody passes it, the owner neither. So every check in it
        has to be one that comes: publish.rule looks for that before."""
        made = self.ask("rulesets", "POST", {
            "name": RULE, "target": "branch", "enforcement": "active", "bypass_actors": [],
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


__all__ = ["GitHub", "Unanswered", "Checks", "WANTED", "FROM_MAIN", "FILE", "EVENT", "POLICY", "RULE", "name_of"]
