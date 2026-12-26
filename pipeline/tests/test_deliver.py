"""The way of version data through a plain git repository: offered, approved, released, delivered, and pulled by the real scanner."""

from __future__ import annotations

import functools
import http.server
import json
import os
import shutil
import ssl
import subprocess
import threading
from datetime import timedelta

import pytest
from conftest import REPO_ROOT
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from feedsite import DEBIAN, NEW, OLD, RELEASES, Site, pages
from test_approval import PERSON, at_a_terminal
from test_bundle_build import edit, many, small_feeds  # noqa: F401

from provaforge import cli, deliver, signing
from provaforge.bundles.build import build
from provaforge.release import SigningKey, release
from provaforge.util import PipelineError, pretty_json, read_json, sha256_hex, utc_now

# The scanner looks at its own clock, so these tests use the real one.
KEY = SigningKey("release-2026", Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))


def git(where, *args, check=True):
    who = ["-c", "user.name=Jane Example", "-c", "user.email=jane@example.org", "-c", "commit.gpgsign=false"]
    done = subprocess.run(["git", "-C", str(where), *who, *args], capture_output=True, text=True, check=False)
    assert not check or done.returncode == 0, done.stderr
    return done.stdout.strip()


class Way:
    """A bare repository as the remote, and the clones of the people and the workflows that work with it."""

    def __init__(self, root, scanner):
        self.root, self.scanner = root, scanner
        self.remote = root / "remote.git"
        self.site = Site(pages())
        subprocess.run(["git", "init", "--quiet", "--bare", "--initial-branch=main", str(self.remote)], check=True)
        first = root / "first"
        subprocess.run(["git", "init", "--quiet", "--initial-branch=main", str(first)], check=True)
        content = first / "content"
        (content / "keys").mkdir(parents=True)
        (content / "keys" / f"{KEY.key_id}.json").write_bytes(pretty_json(KEY.public_document()))
        (content / "detections").mkdir()
        document = read_json(REPO_ROOT / "content/detections/CVE-2021-3156.json")
        document["provenance"]["reviewed_by"] = [PERSON]
        (content / "detections" / "CVE-2021-3156.json").write_bytes(pretty_json(document))
        shutil.copy(REPO_ROOT / "content/platforms.json", content)
        shutil.copy(REPO_ROOT / ".gitignore", first)
        git(first, "add", "-A")
        git(first, "commit", "--quiet", "-m", "content")
        git(first, "remote", "add", "origin", str(self.remote))
        git(first, "push", "--quiet", "origin", "main")

    def clone(self, name, branch="main"):
        where = self.root / name
        shutil.rmtree(where, ignore_errors=True)
        subprocess.run(["git", "clone", "--quiet", "--branch", branch, str(self.remote), str(where)], check=True)
        return where

    def tip(self, branch):
        return git(self.remote, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}", check=False)

    def show(self, branch, path):
        done = subprocess.run(["git", "-C", str(self.remote), "show", f"{branch}:{path}"], capture_output=True, check=False)
        return done.stdout if done.returncode == 0 else None

    def make(self, where, **options):
        """What the job does that reads the lists."""
        deliver.take_in_use(deliver.Repo(where), where / "content")
        out = self.root / "batch"
        shutil.rmtree(out, ignore_errors=True)
        build(out, downloads=self.site.downloads(self.root / "downloads"), content=where / "content", releases=RELEASES, now=utc_now(), **options)
        return out

    def offer(self, **options):
        where = self.clone("offer")
        return deliver.offer(deliver.Repo(where), self.make(where, **options), where / "content", base="main", pull_request=False)

    def approve(self, *accepted):
        """The person: gets the branch, answers at a terminal, commits the file and merges."""
        where = self.clone("person", deliver.OFFER)
        questions = [("To accept this change", group) for group in accepted]
        code, shown = at_a_terminal(["approve"], [*questions, ("Your name", PERSON), ("to approve", "approve")], cwd=where)
        assert code == 0, shown
        git(where, "add", "content/approvals")
        git(where, "commit", "--quiet", "-m", "content: approve version data")
        git(where, "push", "--quiet", "origin", f"HEAD:{deliver.OFFER}", "HEAD:main")
        return shown

    def sign(self, names=(), merge=True, pending=None, **options):
        """The three jobs of the release workflow and the merge of its pull request. names are the rows that the person who starts it wants to take back."""
        where = self.clone("index-job")
        batch = self.root / "approved-batch"
        shutil.rmtree(batch, ignore_errors=True)
        found = deliver.collect(deliver.Repo(where), where / "content", batch)
        out = self.root / "unsigned"
        shutil.rmtree(out, ignore_errors=True)
        release(where / "content", key=None, bundles=batch if found["batch"] else None, index_out=out / "index.json", provaset_bin=self.scanner, pending=pending, **options)
        signer = self.clone("sign-job")
        result = signing.sign_index(out / "index.json", signer / "content", KEY, bundles=out, revoke_rows=list(names), pending=pending)
        if not merge:
            return result
        git(signer, "add", "content/index.json", "content/index.json.sig")
        git(signer, "commit", "--quiet", "-m", "content: release")
        git(signer, "push", "--quiet", "origin", "HEAD:main")
        return result

    def deliver(self, now=None):
        where = self.clone("deliver-job")
        return deliver.deliver(deliver.Repo(where), where / "content", provaset_bin=self.scanner, now=now)

    def live(self):
        """The folder that a web server shows of the branch."""
        return self.clone("live", deliver.LIVE) / "content"


@pytest.fixture
def way(tmp_path, real_provaset, monkeypatch):
    monkeypatch.setenv("PROVASET_BIN", real_provaset)
    made = Way(tmp_path, real_provaset)
    edit(made.site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    return made


def pull(way, source, state="state", **env):
    """(exit code, what the scanner said, {path: (status, reason)} of the bundles in use, their content version)."""
    trust = way.root / "trust"
    trust.mkdir(exist_ok=True)
    (trust / "k.json").write_bytes(pretty_json(KEY.public_document()))
    done = subprocess.run([way.scanner, "content", "pull", "--source", str(source), "--trust", str(trust), "--state", str(way.root / state)],
                          capture_output=True, text=True, check=False, env={**os.environ, **env})
    status = subprocess.run([way.scanner, "content", "status", "--state", str(way.root / state)], capture_output=True, text=True, check=False)
    active = json.loads(status.stdout)["active"] if status.returncode == 0 else {}
    odd = {b["path"]: (b["status"], b.get("reason", "")) for b in active.get("bundles", []) if b["status"] != "current"}
    return done.returncode, done.stdout + done.stderr, odd, active.get("content_version")


# --- the whole way ---------------------------------------------------------------------------------


def test_two_batches_go_the_whole_way(way):
    size = {}
    # The first batch: offered, approved, signed, delivered.
    result = way.offer()
    assert result["offered"] and result["body"].startswith("# Version data of ") and "make approve-version-data" in result["body"] and "# All details" not in result["body"]
    assert git(way.remote, "rev-list", "--count", deliver.NEXT) == "1"
    assert git(way.remote, "diff", "--name-only", "main", deliver.OFFER) == result["report"]
    assert way.sign.__doc__ and way.tip(deliver.LIVE) == ""
    shown = way.approve()
    assert "WHAT YOU VOUCH FOR" in shown and "git add" in shown
    assert way.sign()["batches_approved_by"] == [PERSON]
    first = way.deliver()
    assert first["delivered"] and first["content_version"] == 1
    size[1] = first["bytes"]
    assert pull(way, way.live())[0::2] == (0, {}) and pull(way, way.live())[3] == 1

    # The second one: a row is gone and a fixed version went down.
    def change(tracker):
        tracker["openssh"]["CVE-2024-6387"]["releases"]["bookworm"]["fixed_version"] = "1:9.2p1-2+deb12u2"
        del tracker["bash"]["CVE-2098-0001"]

    edit(way.site, DEBIAN, change, NEW)
    body = way.offer()["body"]
    assert "| Rows that are gone | 1 |" in body and "| Rows with a lower fixed version | 1 |" in body and "content version 1." in body
    way.approve()
    assert way.sign()["content_version"] == 2
    old = way.tip(deliver.LIVE)
    second = way.deliver()
    assert second["delivered"] and way.tip(deliver.LIVE) != old
    assert pull(way, way.live())[0::2] == (0, {}) and pull(way, way.live())[3] == 2

    # No branch has grown a history, and the default branch has none of the data.
    assert git(way.remote, "rev-list", "--count", deliver.LIVE) == "1" == git(way.remote, "rev-list", "--count", deliver.NEXT)
    in_history = git(way.remote, "log", "--all", "--format=", "--name-only", "main")
    assert ".jsonl.gz" not in git(way.remote, "log", "--format=", "--name-only", "main") and "content/approvals/" in in_history
    # Both approvals stand in the repository, because files of both are in use.
    approvals = [n for n in git(way.remote, "ls-tree", "-r", "--name-only", "main").splitlines() if n.endswith("approval.json")]
    assert len(approvals) == 2
    # Doing it again changes nothing.
    assert way.deliver()["why"] == "the branch holds exactly this already"


# --- offers --------------------------------------------------------------------------------------------


def test_nothing_overwrites_what_a_person_has_approved(way):
    way.offer()
    where = way.clone("person", deliver.OFFER)
    code, _ = at_a_terminal(["approve"], [("Your name", PERSON), ("to approve", "approve")], cwd=where)
    assert code == 0
    git(where, "add", "content/approvals")
    git(where, "commit", "--quiet", "-m", "content: approve")
    git(where, "push", "--quiet", "origin", f"HEAD:{deliver.OFFER}")
    edit(way.site, DEBIAN, lambda t: many(t, "dash", 5), NEW)
    before = way.tip(deliver.OFFER), way.tip(deliver.NEXT)
    # Approved and not merged.
    result = way.offer()
    assert not result["offered"] and "has an approval that is not merged yet" in result["why"]
    # Merged and not released.
    git(where, "push", "--quiet", "origin", "HEAD:main")
    result = way.offer()
    assert not result["offered"] and f"{PERSON} approved version data on " in result["why"] and "its release is not merged yet" in result["why"]
    # Released and not delivered: the files in use are on version-data/next only, and an offer would replace them.
    way.sign()
    result = way.offer()
    assert not result["offered"] and "is merged and not on content-live yet. Start the workflow content-deliver" in result["why"]
    assert (way.tip(deliver.OFFER), way.tip(deliver.NEXT)) == before
    # A release that cannot wait, for example with a revocation, goes on meanwhile.
    assert way.sign(revoke_rows=["CVE-2024-6387/debian/12/openssh"], names=["CVE-2024-6387/debian/12/openssh"])["content_version"] == 2
    way.deliver()
    assert way.offer()["offered"]


def test_the_pull_request_has_the_summary_as_its_text(way, monkeypatch):
    """One pull request, renewed by each offer. gh is a stand-in that keeps what it gets."""
    tools = way.root / "tools"
    tools.mkdir()
    (tools / "gh").write_text(f'''#!/bin/sh
echo "$2" >> {way.root}/asked
for last; do :; done
case "$2" in list) cat {way.root}/number 2>/dev/null ;; *) cp "$last" {way.root}/text; echo https://example.org/pull/7 ;; esac
exit "$(cat {way.root}/code 2>/dev/null || echo 0)"
''')
    (tools / "gh").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    (way.root / "github.com").mkdir()
    way.remote = way.remote.rename(way.root / "github.com" / "remote.git")
    where = way.clone("offer")
    result = deliver.offer(deliver.Repo(where), way.make(where), where / "content", base="main")
    text = (way.root / "text").read_text()
    assert result["pull_request"] == "https://example.org/pull/7" and text == result["body"]
    for part in ("## In one look", "## What came, went and changed", "## What is unusual, and why", "## What could hide a flaw", "## How old each list is", "## Open these rows", "## How to approve"):
        assert part in text, part
    assert len(text) < 8000 and "Merged without an approval, this pull request releases nothing." in text
    (way.root / "number").write_text("7\n")
    edit(way.site, DEBIAN, lambda t: many(t, "dash", 5), NEW)
    deliver.offer(deliver.Repo(where), way.make(where), where / "content", base="main")
    assert (way.root / "asked").read_text().split() == ["list", "create", "list", "edit"]
    (way.root / "code").write_text("1")
    edit(way.site, DEBIAN, lambda t: many(t, "dash", 6), NEW)
    with pytest.raises(PipelineError, match="the batch is offered on version-data/offer, and the pull request could not be made"):
        deliver.offer(deliver.Repo(where), way.make(where), where / "content", base="main")


def test_an_offer_is_replaced_by_a_newer_one(way):
    first = way.offer()
    where = way.clone("late", deliver.OFFER)
    edit(way.site, DEBIAN, lambda t: many(t, "dash", 5), NEW)
    second = way.offer()
    assert first["report_sha256"] != second["report_sha256"]
    assert [n for n in git(way.remote, "ls-tree", "-r", "--name-only", deliver.OFFER).splitlines() if "approvals" in n] == [second["report"]]
    # Whoever still has the older one cannot approve it by accident.
    code, shown = at_a_terminal(["approve"], [], cwd=where)
    assert code == 2 and "this checkout does not hold the report of the offered batch" in shown


def test_an_interrupted_push_changes_nothing(way):
    """The name of a branch moves when everything has arrived, and both branches of an offer move together."""
    way.offer()
    before = way.tip(deliver.OFFER), way.tip(deliver.NEXT)
    edit(way.site, DEBIAN, lambda t: many(t, "dash", 5), NEW)
    hook = way.remote / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\nkill -9 $PPID\n")
    hook.chmod(0o755)
    with pytest.raises(PipelineError, match="nothing was pushed, and version-data/next, version-data/offer stays as it was"):
        way.offer()
    assert (way.tip(deliver.OFFER), way.tip(deliver.NEXT)) == before
    # One branch that is refused holds the other one back.
    hook.unlink()
    update = way.remote / "hooks" / "update"
    update.write_text(f'#!/bin/sh\n[ "$1" != refs/heads/{deliver.OFFER} ]\n')
    update.chmod(0o755)
    with pytest.raises(PipelineError, match="nothing was pushed"):
        way.offer()
    assert (way.tip(deliver.OFFER), way.tip(deliver.NEXT)) == before
    update.unlink()
    assert way.offer()["offered"]


def test_a_branch_that_somebody_else_moved_is_not_overwritten(way, monkeypatch):
    way.offer()
    where = way.clone("offer")
    batch = way.make(where)
    repo = deliver.Repo(where)
    edit(way.site, DEBIAN, lambda t: many(t, "dash", 5), NEW)
    asked = repo.tip

    def tip(branch):  # what this run saw before somebody pushed
        return "1" * 40 if branch == deliver.NEXT else asked(branch)

    monkeypatch.setattr(repo, "tip", tip)
    before = way.tip(deliver.OFFER), way.tip(deliver.NEXT)
    with pytest.raises(PipelineError, match="nothing was pushed"):
        deliver.offer(repo, batch, where / "content", base="main", pull_request=False)
    assert (way.tip(deliver.OFFER), way.tip(deliver.NEXT)) == before


def test_the_files_in_use_are_not_offered_again(way):
    way.offer()
    way.approve()
    way.sign()
    way.deliver()
    assert way.offer()["why"] == "the files are the ones in use. There is nothing new"


# --- the release ----------------------------------------------------------------------------------------


def test_an_offer_that_nobody_approved_releases_nothing(way):
    way.offer()
    # Somebody merges the pull request too early.
    where = way.clone("person", deliver.OFFER)
    git(where, "push", "--quiet", "origin", "HEAD:main")
    assert way.sign()["bundles"] == 0 and b"bundles" not in way.show("main", "content/index.json")


def test_a_pending_release_does_not_lose_its_batch(way):
    """The release with the batch is signed and not merged, and a second run comes. It takes the same approved batch again, one version higher."""
    way.offer()
    way.approve()
    assert way.sign(merge=False)["content_version"] == 1
    pending = way.root / "pending"
    pending.mkdir()
    for name in ("index.json", "index.json.sig"):
        shutil.copy(way.root / "sign-job" / "content" / name, pending)
    result = way.sign(pending=pending)
    assert result["content_version"] == 2 and result["batches_approved_by"] == [PERSON] and way.deliver()["delivered"]


def test_an_approved_batch_whose_files_are_gone_stops_the_release(way):
    way.offer()
    way.approve()
    where = way.clone("other")
    git(where, "push", "--quiet", "origin", "--delete", deliver.NEXT)
    with pytest.raises(PipelineError, match=f"{PERSON} approved version data on .*, and its files are not on the branch version-data/next any more"):
        way.sign()


@pytest.mark.parametrize("path", ["rows/debian-12.jsonl.gz", "report.md", "manifest.json"])
def test_a_changed_file_on_the_data_branch_is_not_taken(way, path):
    """The branches without a history are open to everybody who can push. What is on them counts only by its digest."""
    way.offer()
    way.approve()
    where = way.clone("other", deliver.NEXT)
    data = (where / path).read_bytes()
    (where / path).write_bytes(data[:-1] if path != "manifest.json" else data.replace(b'"debian-security-tracker"', b'"another-list"', 1))
    git(where, "commit", "--quiet", "-am", "x")
    git(where, "push", "--quiet", "--force", "origin", f"HEAD:{deliver.NEXT}")
    with pytest.raises((PipelineError, signing.SigningError)) as caught:
        way.sign()
    assert {"rows/debian-12.jsonl.gz": "is not the file that its report names", "report.md": "are not on the branch", "manifest.json": "Something changed after the report was made"}[path] in str(caught.value)
    assert way.show("main", "content/index.json") is None


def test_the_approval_is_read_from_the_reviewed_checkout_only(way):
    """An approval on a branch that nobody merged is no approval."""
    way.offer()
    where = way.clone("person", deliver.OFFER)
    at_a_terminal(["approve"], [("Your name", PERSON), ("to approve", "approve")], cwd=where)
    git(where, "add", "content/approvals")
    git(where, "commit", "--quiet", "-m", "x")
    git(where, "push", "--quiet", "origin", f"HEAD:{deliver.OFFER}")
    assert way.sign()["bundles"] == 0


# --- delivery ---------------------------------------------------------------------------------------------


@pytest.fixture
def released(way):
    way.offer()
    way.approve()
    way.sign()
    return way


def test_an_incomplete_release_is_not_delivered(released):
    way = released
    where = way.clone("other")
    git(where, "push", "--quiet", "origin", "--delete", deliver.NEXT)
    with pytest.raises(PipelineError, match="nothing was delivered. [0-9]+ files that the index names are not here"):
        way.deliver()
    assert way.tip(deliver.LIVE) == ""


def test_an_expired_or_unsigned_release_is_not_delivered(released):
    way = released
    with pytest.raises(PipelineError, match="the release has expired on"):
        way.deliver(now=utc_now() + timedelta(days=15))
    where = way.clone("other")
    path = where / "content/index.json"
    path.write_bytes(path.read_bytes().replace(b'"complete": true', b'"complete": false', 1))
    with pytest.raises(PipelineError, match="has no signature that verifies"):
        deliver.deliver(deliver.Repo(where), where / "content", provaset_bin=way.scanner)
    assert way.tip(deliver.LIVE) == ""


def test_a_delivery_never_goes_back(released):
    way = released
    old = way.clone("old")
    way.deliver()
    way.sign()
    assert way.deliver()["content_version"] == 2
    before = way.tip(deliver.LIVE)
    # Somebody starts the workflow for an older state of the default branch.
    with pytest.raises(PipelineError, match="content-live has content version 2, and this is 1. Scanners refuse to go back"):
        deliver.deliver(deliver.Repo(old), old / "content", provaset_bin=way.scanner)
    # Two releases with one version have no order.
    other = way.clone("other")
    (other / "content/index.json").write_bytes(way.show("main~1", "content/index.json"))
    (other / "content/index.json.sig").write_bytes(way.show("main~1", "content/index.json.sig"))
    deliver.take_in_use(deliver.Repo(other), other / "content")
    unsigned = way.root / "again" / "index.json"
    release(other / "content", key=None, index_out=unsigned, expires_days=20, provaset_bin=way.scanner)
    signing.sign_index(unsigned, other / "content", KEY, bundles=unsigned.parent)
    with pytest.raises(PipelineError, match="another index with the same content version 2"):
        deliver.deliver(deliver.Repo(other), other / "content", provaset_bin=way.scanner)
    assert way.tip(deliver.LIVE) == before


def test_an_interrupted_delivery_leaves_the_old_state(released):
    way = released
    way.deliver()
    way.sign()
    before = way.tip(deliver.LIVE)
    hook = way.remote / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\nkill -9 $PPID\n")
    hook.chmod(0o755)
    with pytest.raises(PipelineError, match="nothing was pushed, and content-live stays as it was"):
        way.deliver()
    assert way.tip(deliver.LIVE) == before and pull(way, way.live())[0] == 0
    hook.unlink()
    assert way.deliver()["delivered"]


def test_what_the_scanner_does_not_take_is_not_delivered(released, tmp_path):
    """The last check is the scanner itself, with an empty state."""
    way = released
    fake = tmp_path / "scanner.py"
    fake.write_text(f'#!/bin/sh\ncase "$2" in pull) exit 0 ;; esac\n"{way.scanner}" "$@" >/dev/null 2>&1\n'
                    'echo \'{"active": {"skipped": [], "bundles": [{"path": "rows/debian-12.jsonl.gz", "status": "missing", "reason": "no line is usable"}]}}\'\n')
    fake.chmod(0o755)
    where = way.clone("deliver-job")
    with pytest.raises(PipelineError, match="does not take every file of this release:\n  rows/debian-12.jsonl.gz: no line is usable"):
        deliver.deliver(deliver.Repo(where), where / "content", provaset_bin=str(fake))
    assert way.tip(deliver.LIVE) == ""


# --- a web server in front of the branch ---------------------------------------------------------------------


class Server:
    """Shows a folder over https, like the raw addresses of a repository. stale names files that it still has in an older form."""

    def __init__(self, folder, tmp_path, token=""):
        self.stale, self.asked = {}, []
        outer = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                outer.asked.append(self.path)
                if token and self.headers.get("Authorization") != f"Bearer {token}":
                    self.send_error(404)
                elif (data := outer.stale.get(self.path.removeprefix("/content/"))) is not None:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    super().do_GET()

            def log_message(self, *args):
                pass

        certificate = tmp_path / "server.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", str(certificate), "-out", str(tmp_path / "ca.pem")], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tmp_path / "ca.pem", certificate)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=str(folder.parent)))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.address = f"https://localhost:{self.server.server_address[1]}/content"
        self.env = {"SSL_CERT_FILE": str(tmp_path / "ca.pem"), "NO_PROXY": "localhost", "no_proxy": "localhost"}


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl for a certificate")
def test_a_scanner_with_a_half_new_state_keeps_the_old_rows_until_the_next_pull(released, tmp_path):
    """Raw addresses are cached file by file for some minutes, so a scanner can see the new index and an old file."""
    way = released
    way.deliver()
    first, served = tmp_path / "first-state", tmp_path / "served" / "content"
    for copy in (first, served):
        shutil.copytree(way.live(), copy)
    old = {name: (served / name).read_bytes() for name in ("rows/debian-12.jsonl.gz", "index.json", "index.json.sig")}
    edit(way.site, DEBIAN, lambda t: t["bash"].pop("CVE-2098-0001"), NEW)
    server = Server(served, tmp_path, token="invented-token")
    env = {**server.env, "PROVASET_CONTENT_TOKEN": "invented-token"}
    assert pull(way, server.address, **server.env)[0] != 0  # without the token of a private repository
    code, _, odd, version = pull(way, server.address, **env)
    assert (code, odd, version) == (0, {}, 1)

    way.offer()
    way.approve()
    way.sign()
    way.deliver()
    shutil.rmtree(served)
    shutil.copytree(way.live(), served)
    # New index, old signature: refused as a whole, and the old content stays.
    server.stale = {"index.json.sig": old["index.json.sig"]}
    code, _, odd, version = pull(way, server.address, **env)
    assert (code, odd, version) == (3, {}, 1)
    # New index, old rows: the copy in use stays for this one system, and that is said.
    server.stale = {"rows/debian-12.jsonl.gz": old["rows/debian-12.jsonl.gz"]}
    code, _, odd, version = pull(way, server.address, **env)
    assert (code, version, list(odd)) == (0, 2, ["rows/debian-12.jsonl.gz"]) and odd["rows/debian-12.jsonl.gz"][0] == "last_good" and "mismatch" in odd["rows/debian-12.jsonl.gz"][1]
    # A machine that never pulled has no old copy. It says that there is no data, and never that a host is clean.
    code, _, odd, version = pull(way, server.address, state="fresh", **env)
    assert (code, version, list(odd)) == (0, 2, ["rows/debian-12.jsonl.gz"]) and odd["rows/debian-12.jsonl.gz"][0] == "missing"
    # The next pull repairs both, and asks only for what is missing.
    server.stale, server.asked[:] = {}, []
    for state in ("state", "fresh"):
        assert pull(way, server.address, state=state, **env)[0::2] == (0, {})
    assert [a for a in server.asked if "/rows/" in a] == ["/content/rows/debian-12.jsonl.gz"] * 2
    # An older state, put back by somebody who can push: refused.
    shutil.rmtree(served)
    shutil.copytree(first, served)
    code, said, _, version = pull(way, server.address, **env)
    assert (code, version) == (3, 2) and "lower than the last accepted version" in said
    server.server.shutdown()


# --- the command line --------------------------------------------------------------------------------------------


def test_the_commands_of_the_workflows(released, capsys, monkeypatch):
    way = released
    way.deliver()
    where = way.clone("job")
    monkeypatch.chdir(where)

    def run(*args):
        capsys.readouterr()
        assert cli.main(list(args)) == 0
        return json.loads(capsys.readouterr().out)

    # Without a login: the branches as the checkout has fetched them.
    git(where, "remote", "set-url", "origin", "/nowhere")
    assert run("offer", "--check", "--no-fetch") == {"may_offer": True, "why": ""}
    assert run("collect", "--no-fetch")["files_in_use_fetched"] > 10
    index = read_json(where / "content/index.json")
    assert all(sha256_hex((where / "content" / b["path"]).read_bytes()) == b["sha256"] for b in index["bundles"])
    assert git(where, "status", "--porcelain", "--untracked-files=all") == ""  # git ignores them
    assert run("collect", "--no-fetch", "--out", str(way.root / "none"))["batch"] is None and not (way.root / "none").exists()
    git(where, "remote", "set-url", "origin", str(way.remote))
    assert run("deliver", "--provaset-bin", way.scanner)["delivered"] is False
