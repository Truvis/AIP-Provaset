"""The way of version data through git: collected, offered, taken by a release, delivered to scanners.

A batch has about 10 MB and there can be a new one each day, so its files never
enter the history of the default branch. Three branches carry what does not
belong there:

    version-data/next     the files of the batch that is offered. One commit without a parent
    version-data/offer    the default branch plus content/approvals/<id>/report.md: the pull request
    content-live          what scanners pull, complete: index, signature, detections, bundles.
                          One commit without a parent

A branch without a history has a new only commit each time, so a clone gets one
batch and never the sum of all. A scanner reads content-live as the folder that
it always read, from any https address that shows files of a branch.

What comes from these branches is never believed. A bundle file is taken when it
has the sha256 that a signed index or an approval names. A push changes a branch
from one complete state to the next: git moves the name of a branch only after
all files have arrived, and only when nobody else has moved it in between.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from . import schemas, signing
from .approval import in_use as bundles_of
from .assemble import find_provaset
from .bundles import summary
from .bundles.build import MANIFEST
from .publish import pick_remote
from .release import check_index, read_batch
from .util import PipelineError, child_env, info, loud_warning, parse_json, parse_rfc3339, sha256_hex, utc_now, write_bytes_atomic

NEXT, OFFER, LIVE = "version-data/next", "version-data/offer", "content-live"
ROOT = "content"  # the folder inside each branch
MAX_BODY = 60_000  # characters. GitHub takes 65,536 in a pull request


class Repo:
    """A git working copy and one remote of it."""

    def __init__(self, path: Path, remote: str | None = None, *, fetch: bool = True) -> None:
        top = subprocess.run(["git", "-C", str(path), "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False, env=child_env())
        if top.returncode != 0:
            raise PipelineError(f"{path} is not a git working copy")
        self.path = Path(top.stdout.strip())
        self.remote = remote or pick_remote(self.path) or ""
        if not self.remote:
            raise PipelineError(f"{self.path} has no remote. Version data is offered and delivered through one")
        self.fetching = fetch

    def git(self, *args: str, data: bytes | None = None, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[bytes]:
        done = subprocess.run(["git", "-C", str(self.path), *args], input=data, capture_output=True, check=False, env={**child_env(), "GIT_TERMINAL_PROMPT": "0", **(env or {})})
        if check and done.returncode != 0:
            raise PipelineError(f"git {args[0]} failed: {(done.stderr or done.stdout).decode(errors='replace').strip()[-600:]}")
        return done

    def _out(self, *args: str, **options: Any) -> str:
        return self.git(*args, **options).stdout.decode().strip()

    # -- reading ---------------------------------------------------------------------------

    def tip(self, branch: str) -> str:
        """The commit of a branch, "" when there is none. Asked from the remote, or from the last fetch when fetch is off."""
        if not self.fetching:
            found = self.git("rev-parse", "--verify", "--quiet", f"refs/remotes/{self.remote}/{branch}^{{commit}}", check=False)
            return found.stdout.decode().strip()
        listed = self._out("ls-remote", "--heads", self.remote, f"refs/heads/{branch}")
        return listed.split()[0] if listed else ""

    def get(self, branch: str, *, alone: bool = True) -> str:
        """The commit of a branch, with its files here. alone is for the branches without a history."""
        commit = self.tip(branch)
        if commit and self.fetching:
            self.git("fetch", "--quiet", "--no-tags", *(["--depth", "1"] if alone else []), self.remote, f"refs/heads/{branch}")
            commit = self._out("rev-parse", "FETCH_HEAD^{commit}")
        return commit

    def read(self, commit: str, path: str) -> bytes | None:
        """A file of a commit, None when it is not there. Nothing is written to the working copy."""
        found = self.git("cat-file", "blob", f"{commit}:{path}", check=False) if commit else None
        return found.stdout if found is not None and found.returncode == 0 else None

    def names(self, commit: str, folder: str) -> list[str]:
        listed = self.git("ls-tree", "-r", "-z", "--name-only", commit, "--", folder).stdout if commit else b""
        return [name.decode(errors="replace") for name in listed.split(b"\0") if name]

    # -- writing ---------------------------------------------------------------------------

    def commit(self, files: dict[str, bytes], message: str, parent: str = "") -> str:
        """A commit with these files. Without a parent it holds nothing else and has no history. The working copy is not touched."""
        identity = {}
        if self.git("config", "user.email", check=False).returncode != 0:
            for who in ("AUTHOR", "COMMITTER"):
                identity |= {f"GIT_{who}_NAME": "provaforge", f"GIT_{who}_EMAIL": "provaforge@localhost"}
        with tempfile.TemporaryDirectory(prefix="provaforge-index-") as scratch:
            env = {"GIT_INDEX_FILE": str(Path(scratch) / "index")}
            if parent:
                self.git("read-tree", parent, env=env)
            listed = b""
            for path, data in sorted(files.items()):
                blob = self._out("hash-object", "-w", "--no-filters", "--stdin", data=data)
                listed += f"100644 {blob}\t{path}".encode() + b"\0"
            self.git("update-index", "-z", "--index-info", data=listed, env=env)
            tree = self._out("write-tree", env=env)
        return self._out("commit-tree", tree, *(["-p", parent] if parent else []), "-m", message, env=identity)

    def push(self, commits: dict[str, str], before: dict[str, str]) -> None:
        """Move branches to new commits: all of them or none, and only from where they were when this run looked."""
        done = self.git(
            "push", "--quiet", "--atomic", *(f"--force-with-lease=refs/heads/{branch}:{before[branch]}" for branch in commits), self.remote,
            *(f"{commit}:refs/heads/{branch}" for branch, commit in commits.items()), check=False,
        )
        if done.returncode != 0:
            said = done.stderr.decode(errors="replace").strip()[-600:]
            raise PipelineError(f"nothing was pushed, and {', '.join(commits)} stays as it was: {said}. Run it again. When it says \"stale info\", another run was faster")


# --- the files in use, and the batch that is offered ----------------------------------------------


def _is(path: Path, entry: dict[str, Any]) -> bool:
    return path.is_file() and sha256_hex(path.read_bytes()) == entry["sha256"]


def take_in_use(repo: Repo, content: Path, into: Path | None = None) -> int:
    """Put the bundles that the index in content names into a folder. Returns how many were missing.

    The default branch does not hold them. content-live does, and version-data/next
    as long as the release that took them is not delivered.
    """
    into = Path(into) if into is not None else Path(content)
    missing = [entry for entry in bundles_of(content) if not _is(into / entry["path"], entry)]
    live, offered = (repo.get(LIVE), repo.get(NEXT)) if missing else ("", "")
    lost = []
    for entry in missing:
        for raw in (repo.read(live, f"{ROOT}/{entry['path']}"), repo.read(offered, entry["path"])):
            if raw is not None and sha256_hex(raw) == entry["sha256"]:
                write_bytes_atomic(into / entry["path"], raw)
                break
        else:
            lost.append(entry["path"])
    if lost:
        raise PipelineError(
            f"{len(lost)} files of the version data in use are neither on the branch {LIVE} nor on {NEXT}, for example {lost[0]}. "
            "Restore the branch from a scanner or a clone that still has them, or take the files out with --drop-bundle"
        )
    return len(missing)


def _batch_of(repo: Repo, commit: str, text: bytes, out: Path) -> None:
    """Write the offered batch to a folder. Only the files that its report names, each with the sha256 that the report gives."""
    try:
        listed = signing.read_report(text)["files"]
    except signing.SigningError as exc:
        raise PipelineError(f"{NEXT}: {exc}") from None
    manifest = repo.read(commit, MANIFEST)
    if manifest is None:
        raise PipelineError(f"{NEXT} has no {MANIFEST}. Start the workflow version-data again")
    if out.exists() and any(out.iterdir()):
        raise PipelineError(f"{out} is not empty")
    for path, numbers in listed.items():
        raw = repo.read(commit, path)
        if raw is None or sha256_hex(raw) != numbers[0]:
            raise PipelineError(f"{path} on the branch {NEXT} is not the file that its report names. Start the workflow version-data again, and have the new report approved")
        write_bytes_atomic(out / path, raw)
    write_bytes_atomic(out / MANIFEST, manifest)
    write_bytes_atomic(out / signing.REPORT_FILE, text)


def collect(repo: Repo, content: Path, out: Path, now: datetime | None = None) -> dict[str, Any]:
    """What a release needs beside the reviewed files: the bundles in use, and the batch that a person approved and no release has taken yet.

    out gets the batch, and stays empty when there is none. An approved batch
    whose files are gone is an error: a release would go on with old data, and
    whoever approved would not notice.
    """
    content, out = Path(content), Path(out)
    fetched = take_in_use(repo, content)
    in_use = bundles_of(content)
    commit = repo.get(NEXT)
    text = repo.read(commit, signing.REPORT_FILE)
    approval = None
    try:
        approval = signing.find_approval(content, sha256_hex(text), now) if text else None
    except signing.SigningError as exc:
        raise PipelineError(str(exc)) from None
    left = signing.waiting(content, in_use, now)
    result: dict[str, Any] = {"files_in_use_fetched": fetched, "batch": None, "approved_by": None}
    if approval and text and any(a["report_sha256"] == approval["report_sha256"] for a in left):
        _batch_of(repo, commit, text, out)
        return {**result, "batch": str(out), "approved_by": approval["approved_by"], "approved_on": approval["approved_on"]}
    if left:
        raise PipelineError(
            f"{left[-1]['approved_by']} approved version data on {left[-1]['approved_on']}, and its files are not on the branch {NEXT} any more. "
            "Start the workflow version-data, and have the new report approved. A release without new version data is possible: start content-release by hand with skip_version_data"
        )
    if approval and approval["files"] != {entry["path"]: entry["sha256"] for entry in in_use}:
        loud_warning(f"the approval of {approval['approved_by']} from {approval['approved_on']} compares with other version data than the one in use. It is not taken")
    return result


def offer_state(repo: Repo, content: Path, now: datetime | None = None) -> str:
    """"" when a new batch may be offered, else the reason why not. A person's work is never overwritten."""
    left = signing.waiting(content, bundles_of(content), now)
    if left:
        return f"{left[-1]['approved_by']} approved version data on {left[-1]['approved_on']}, and its release is not merged yet. Nothing new is offered until then"
    index = Path(content) / signing.INDEX_FILE
    if index.is_file() and bundles_of(content) and repo.read(repo.get(LIVE), f"{ROOT}/{signing.INDEX_FILE}") != index.read_bytes():
        # The files of that release may be on version-data/next only, which an offer replaces.
        return f"the last release is merged and not on {LIVE} yet. Start the workflow content-deliver, or run provaforge deliver. Nothing new is offered until then"
    commit = repo.get(OFFER, alone=False)
    here = Path(content) / signing.APPROVALS_DIR
    for name in repo.names(commit, f"{ROOT}/{signing.APPROVALS_DIR}"):
        folder, _, file = name.rpartition("/")
        if file == signing.APPROVAL_FILE and not (here / folder.rpartition("/")[2] / file).is_file():
            return f"the offer on the branch {OFFER} has an approval that is not merged yet. Merge the pull request, or close it and delete the branch. Nothing new is offered until then"
    return ""


APPROVE = """
## How to approve

One person is enough. Approve only what you would defend to a customer.

1. Read this page, and open the rows that it names.
2. Get the branch `{offer}`, for example with `git fetch origin` and `git switch {offer}`.
3. Run `make approve-version-data` in a terminal. It checks that this page belongs to the files, shows it again and asks for your name.
4. Commit and push the file that it writes. The command shows how.
5. Merge this pull request. That starts the release.

To refuse, close this pull request. The data in use stays, and the next run offers newer data.
Merged without an approval, this pull request releases nothing.
"""


def offer(
    repo: Repo, bundles: Path, content: Path, *, base: str, pull_request: bool = True, now: datetime | None = None,
) -> dict[str, Any]:
    """Offer a batch: its files on version-data/next, its report on version-data/offer, the summary as the text of a pull request.

    The report is made again from the files here, so the text of the pull
    request is what this program says about these files, whoever made them.
    """
    content, bundles = Path(content), Path(bundles)
    # Looked at first: an approval that is pushed from now on moves the branch, and then nothing is pushed over it.
    before = {branch: repo.tip(branch) for branch in (NEXT, OFFER)}
    if why := offer_state(repo, content, now):
        return {"offered": False, "why": why}
    take_in_use(repo, content)
    in_use = bundles_of(content)
    manifest, text, _ = read_batch(bundles, content, in_use)
    if {e["path"]: e["sha256"] for e in manifest["bundles"]} == {e["path"]: e["sha256"] for e in in_use}:
        return {"offered": False, "why": "the files are the ones in use. There is nothing new"}
    digest = sha256_hex(text)
    parent = repo.get(base, alone=False)
    if not parent:
        raise PipelineError(f"{repo.remote} has no branch {base}")
    day = manifest["made_on"]
    files = {e["path"]: (bundles / e["path"]).read_bytes() for e in manifest["bundles"]}
    files |= {MANIFEST: (bundles / MANIFEST).read_bytes(), signing.REPORT_FILE: text}
    report = f"{ROOT}/{signing.APPROVALS_DIR}/{digest[:16]}/{signing.REPORT_FILE}"
    commits = {
        NEXT: repo.commit(files, f"Version data of {day}, offered\n\nReport sha256: {digest}\nThis branch has no history. The next offer replaces it.\n"),
        OFFER: repo.commit({report: text}, f"content: offer the version data of {day}\n\nReport sha256: {digest}\n", parent),
    }
    repo.push(commits, before)
    body = summary.of_report(text)
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY] + f"\n\nThis text was cut. The whole of it is in {report}.\n"
    body += APPROVE.format(offer=OFFER)
    result: dict[str, Any] = {"offered": True, "report_sha256": digest, "report": report, "body": body, "pull_request": None, "notes": []}
    if pull_request:
        _pull_request(repo, base, f"Version data of {day}: approve or refuse", body, result)
    return result


def _pull_request(repo: Repo, base: str, title: str, body: str, result: dict[str, Any]) -> None:
    gh = shutil.which("gh")
    url = repo.git("remote", "get-url", repo.remote, check=False).stdout.decode()
    if gh is None or "github.com" not in url:
        result["notes"].append("no pull request was opened: " + ("gh is not installed" if gh is None else "the remote is not on github.com"))
        return

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(gh), "pr", *args], cwd=str(repo.path), capture_output=True, text=True, check=False, env=child_env())

    with tempfile.TemporaryDirectory(prefix="provaforge-offer-") as scratch:
        text = Path(scratch) / "body.md"
        text.write_text(body, encoding="utf-8")
        found = run("list", "--head", OFFER, "--base", base, "--state", "open", "--json", "number", "--jq", ".[0].number")
        number = found.stdout.strip()
        done = run("edit", number, "--title", title, "--body-file", str(text)) if number.isdigit() else run("create", "--base", base, "--head", OFFER, "--title", title, "--body-file", str(text))
    if done.returncode != 0:
        raise PipelineError(f"the batch is offered on {OFFER}, and the pull request could not be made: {(done.stderr or done.stdout).strip()[-300:]}")
    result["pull_request"] = (done.stdout.strip().splitlines() or ["made"])[-1]


# --- the person's step, with what is offered on the remote --------------------------------------------


def fetch_offer(repo: Repo, content: Path, base: str, into: Path) -> tuple[Path, Path]:
    """(folder of the offered batch, folder of the data in use), after checking that this checkout is the one of the offer."""
    commit = repo.get(NEXT)
    text = repo.read(commit, signing.REPORT_FILE)
    if text is None:
        raise PipelineError(f"no batch is offered: {repo.remote} has no branch {NEXT}. The workflow version-data makes one")
    folder = signing.approval_dir(content, sha256_hex(text))
    report = folder / signing.REPORT_FILE
    if not report.is_file() or report.read_bytes() != text:
        raise PipelineError(
            f"this checkout does not hold the report of the offered batch, {report}. Get the branch of the pull request first: "
            f"git fetch {repo.remote} {OFFER}, then git switch {OFFER}, then git reset --hard {repo.remote}/{OFFER} when you had an older offer"
        )
    now_released = repo.read(repo.get(base, alone=False), f"{ROOT}/{signing.INDEX_FILE}")
    index = parse_json(now_released) if now_released else {}
    if signing.set_digest(index.get("bundles", [])) != signing.set_digest(bundles_of(content)):
        raise PipelineError(f"{base} has another release by now than the one that this offer was compared with. Start the workflow version-data again")
    batch, in_use = Path(into) / "batch", Path(into) / "in-use"
    _batch_of(repo, commit, text, batch)
    for name in (signing.INDEX_FILE, signing.SIGNATURE_FILE):
        if (Path(content) / name).is_file():
            write_bytes_atomic(in_use / name, (Path(content) / name).read_bytes())
    in_use.mkdir(parents=True, exist_ok=True)
    take_in_use(repo, content, in_use)
    return batch, in_use


# --- delivery -------------------------------------------------------------------------------------------


def _keys(content: Path) -> list[dict[str, Any]]:
    out = []
    for path in sorted((Path(content) / "keys").glob("*.json")):
        try:
            document = parse_json(path.read_bytes())
        except ValueError:
            continue
        if not schemas.schema_errors(schemas.PUBLIC_KEY_REF, document):
            out.append(document)
    return out


def _signed_index(raw: bytes | None, signature: bytes | None, keys: list[dict[str, Any]]) -> dict[str, Any] | None:
    return parse_json(raw) if raw and signature and check_index(raw, signature, keys) == "ok" else None


def deliver(repo: Repo, content: Path, *, provaset_bin: str | None = None, now: datetime | None = None) -> dict[str, Any]:
    """Put the released index with every file that it names on the branch that scanners pull.

    Everything is collected and checked first, by digest and then by the scanner
    itself, which pulls it from a folder like any scanner would. Only a complete
    state is pushed, as one commit, so there is no moment with a new index and
    old files in git. An older release than the one there, and one that has
    expired, are refused.
    """
    content = Path(content)
    keys = _keys(content)
    raw, signature = ((content / name).read_bytes() if (content / name).is_file() else None for name in (signing.INDEX_FILE, signing.SIGNATURE_FILE))
    index = _signed_index(raw, signature, keys)
    if index is None or raw is None or signature is None:
        raise PipelineError(f"{content / signing.INDEX_FILE} has no signature that verifies against a key in {content / 'keys'}. Only a released index is delivered")
    if parse_rfc3339(index["expires_at"]) <= (now or utc_now()):
        raise PipelineError(f"the release has expired on {index['expires_at']}. Scanners would mark all reports as stale. Start content-release first and merge its pull request")
    binary = find_provaset(provaset_bin)
    if binary is None:
        raise PipelineError("no scanner binary is named (PROVASET_BIN or --provaset-bin). Nothing is delivered that no scanner has pulled")

    before = repo.tip(LIVE)
    live = repo.get(LIVE) if before else ""
    there_raw = repo.read(live, f"{ROOT}/{signing.INDEX_FILE}")
    there = _signed_index(there_raw, repo.read(live, f"{ROOT}/{signing.SIGNATURE_FILE}"), keys)
    if there and there["content_version"] > index["content_version"]:
        raise PipelineError(
            f"{LIVE} has content version {there['content_version']}, and this is {index['content_version']}. Scanners refuse to go back. "
            "To undo a release, make a new one: docs/RUNBOOK.md section 3.7"
        )
    if there and there["content_version"] == index["content_version"] and there_raw != raw:
        raise PipelineError(f"{LIVE} has another index with the same content version {index['content_version']}. Scanners refuse the second one. Start content-release again")
    if live and there is None:
        loud_warning(f"the index on {LIVE} does not verify against a key in {content / 'keys'}. It is replaced")

    files: dict[str, bytes] = {signing.INDEX_FILE: raw, signing.SIGNATURE_FILE: signature}
    offered = repo.get(NEXT) if index.get("bundles") else ""
    lost = []
    for entry in [*index["entries"], *index.get("bundles", [])]:
        path = entry["path"]
        candidates = ((content / path).read_bytes() if (content / path).is_file() else None, repo.read(live, f"{ROOT}/{path}"), repo.read(offered, path))
        found = next((data for data in candidates if data is not None and sha256_hex(data) == entry["sha256"]), None)
        if found is None:
            lost.append(path)
        else:
            files[path] = found
    if lost:
        raise PipelineError(f"nothing was delivered. {len(lost)} files that the index names are not here, not on {LIVE} and not on {NEXT}, for example {lost[0]}. Scanners keep what they have")
    for path in sorted((content / "keys").glob("*.json")):
        files[f"keys/{path.name}"] = path.read_bytes()

    with tempfile.TemporaryDirectory(prefix="provaforge-live-") as scratch:
        base = Path(scratch) / ROOT
        for path, data in files.items():
            write_bytes_atomic(base / path, data)
        _pull_once(binary, base, content / "keys", Path(scratch) / "state")

    summary_ = {"content_version": index["content_version"], "files": len(files), "bytes": sum(map(len, files.values())), "branch": LIVE, "expires_at": index["expires_at"]}
    if all(repo.read(live, f"{ROOT}/{path}") == data for path, data in files.items()) and len(repo.names(live, ROOT)) == len(files):
        return {**summary_, "delivered": False, "why": "the branch holds exactly this already"}
    note = (
        "# What scanners pull\n\nA program makes this branch from the default branch. It has no history, and each release replaces it.\n"
        "Do not change anything here. The signature covers the index, and the index names the digest of each file.\n"
    )
    commit = repo.commit({**{f"{ROOT}/{path}": data for path, data in files.items()}, "README.md": note.encode()}, f"content version {index['content_version']}\n")
    repo.push({LIVE: commit}, {LIVE: before})
    info(f"deliver: {LIVE} has content version {index['content_version']}, {len(files)} files")
    return {**summary_, "delivered": True, "commit": commit}


def _pull_once(binary: str, base: Path, trust: Path, state: Path) -> None:
    """Let the scanner pull a folder with an empty state. Every file has to be taken as the index lists it."""
    env = {**os.environ}
    env.pop(signing.ENV_SIGNING_KEY, None)
    pulled = subprocess.run([binary, "content", "pull", "--source", str(base), "--trust", str(trust), "--state", str(state)], capture_output=True, text=True, check=False, env=env)
    if pulled.returncode != 0:
        raise PipelineError(f"nothing was delivered. The scanner refuses this release: {(pulled.stderr or pulled.stdout).strip()[-600:]}")
    status = subprocess.run([binary, "content", "status", "--state", str(state)], capture_output=True, text=True, check=False, env=env)
    try:
        active = parse_json(status.stdout)["active"]
        wrong = [f"{s['id']}: {s['reason']}" for s in active.get("skipped") or []]
        wrong += [f"{b['path']}: {b.get('reason') or b['status']}" for b in active.get("bundles") or [] if b["status"] != "current"]
    except (ValueError, KeyError, TypeError) as exc:
        raise PipelineError(f"nothing was delivered. The scanner did not say what it has loaded: {type(exc).__name__}") from None
    if wrong:
        raise PipelineError("nothing was delivered. The scanner does not take every file of this release:\n  " + "\n  ".join(wrong[:20]))
