"""Shared fixtures. Every test runs without network access and without an API key."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from provaforge.config import HostPolicy
from provaforge.fetch import FetchError, FetchResult, check_url, normalise_url
from provaforge.scope import load_scope
from provaforge.util import sha256_hex, write_bytes_atomic, write_json

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[2]
CVES = ["CVE-2024-6387", "CVE-2024-47176", "CVE-2021-23017"]
NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)

_ENV_TO_CLEAR = (
    "PROVAFORGE_MODEL", "PROVAFORGE_EFFORT", "PROVAFORGE_MAX_TOKENS", "PROVAFORGE_REFUSAL_FALLBACK", "PROVAFORGE_BACKEND",
    "PROVAFORGE_REPLAY_DIR", "PROVAFORGE_SIGNING_KEY", "PROVASET_BIN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
)

# A scanner binary named by the caller, read before isolated() clears the variables.
_SCANNER_FROM_ENV = os.environ.get("PROVAFORGE_TEST_PROVASET_BIN", "").strip() or os.environ.get("PROVASET_BIN", "").strip()


@pytest.fixture(autouse=True)
def small_lists(monkeypatch):
    """The lists of the tests have a few rows. How large the real ones are would close the gate of each first batch."""
    from provaforge.bundles import sizes

    monkeypatch.setattr(sizes, "table", dict)


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    """No network, no credentials, default settings, schemas from this repository."""

    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to open a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    for name in _ENV_TO_CLEAR:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PROVAFORGE_SCHEMA_DIR", str(REPO_ROOT / "schema"))


class FixtureFetcher:
    """Serves the captured files under tests/fixtures/http. Applies the real host policy first."""

    def __init__(self, policy: HostPolicy | None = None, extra: dict[str, dict] | None = None) -> None:
        self.policy = policy or HostPolicy()
        self.index = json.loads((FIXTURES / "http" / "index.json").read_text(encoding="utf-8"))
        self.extra = extra or {}
        self.requested: list[str] = []

    def get(self, url: str, *, max_bytes: int, purpose: str) -> FetchResult:
        url = normalise_url(url)
        check_url(url, self.policy, purpose)
        self.requested.append(url)
        final_url = url
        if url in self.extra:
            entry = self.extra[url]
            body = entry["body"]
            content_type = entry.get("content_type", "application/json")
            fetched_at = entry.get("fetched_at", "2026-12-25T00:00:00Z")
        else:
            entry = self.index.get(url)
            if entry is None:
                raise FetchError("http_status", f"{url}: HTTP 404", status=404)
            if "error" in entry:
                raise FetchError(entry["error"]["kind"], f"{url}: recorded failure", status=entry["error"].get("status"))
            final_url = entry["final_url"]
            body = (FIXTURES / "http" / entry["file"]).read_bytes()
            content_type = entry["content_type"]
            fetched_at = entry["fetched_at"]
        if len(body) > max_bytes:
            raise FetchError("too_large", f"{url}: body is over the cap of {max_bytes} bytes")
        return FetchResult(
            url=url, final_url=final_url, status=200, content_type=content_type, body=body,
            fetched_at=fetched_at, sha256=sha256_hex(body),
        )


def fixture_json(url: str):
    index = json.loads((FIXTURES / "http" / "index.json").read_text(encoding="utf-8"))
    return json.loads((FIXTURES / "http" / index[url]["file"]).read_text(encoding="utf-8"))


@pytest.fixture
def scope():
    return load_scope(FIXTURES / "scope.yaml")


@pytest.fixture
def fetcher(scope):
    return FixtureFetcher(HostPolicy(extra_advisory_hosts=scope.advisory_hosts))


@pytest.fixture
def work(tmp_path):
    return tmp_path / "work"


@pytest.fixture
def replay_dir():
    return FIXTURES / "replay"


def run_stages(work, scope, cve_id, upto="rows", fetcher=None, backend=None, provaset_bin=None):
    """Run the pipeline for one fixture CVE up to and including the named stage."""
    from provaforge.assemble import assemble
    from provaforge.extract import extract
    from provaforge.model.replay import ReplayBackend
    from provaforge.research import research
    from provaforge.rows import rows

    order = ["research", "rows", "extract", "assemble"]
    last = order.index(upto)
    out = {}
    fetcher = fetcher or FixtureFetcher(HostPolicy(extra_advisory_hosts=scope.advisory_hosts))
    out["research"] = research(work, cve_id, fetcher=fetcher, scope=scope, now=NOW)
    if last >= 1:
        out["rows"] = rows(work, cve_id, scope=scope)
    if last >= 2:
        backend = backend or ReplayBackend(FIXTURES / "replay")
        out["extract"] = extract(
            work, cve_id, backend=backend, model="claude-opus-5-6", effort="medium", max_tokens=16000
        )
    if last >= 3:
        out["assemble"] = assemble(work, cve_id, scope=scope, provaset_bin=str(provaset_bin) if provaset_bin else None)
    return out


def seed_http_cache(cache_dir: Path) -> int:
    """Fill an HTTP cache directory with the captured feeds and pages, as "provaforge research" would have left it.

    Together with --offline this lets the command line run on the fixture
    evidence without a network. Returns the number of entries written.
    """
    count = 0
    for url, entry in json.loads((FIXTURES / "http" / "index.json").read_text(encoding="utf-8")).items():
        if "file" not in entry:
            continue  # a recorded failure: offline mode reports the URL as missing
        body = (FIXTURES / "http" / entry["file"]).read_bytes()
        key = sha256_hex(url.encode("utf-8"))
        write_bytes_atomic(cache_dir / f"{key}.body", body)
        write_json(
            cache_dir / f"{key}.meta.json",
            {"url": url, "final_url": entry["final_url"], "status": 200, "content_type": entry["content_type"],
             "fetched_at": entry["fetched_at"], "sha256": sha256_hex(body), "bytes": len(body)},
        )
        count += 1
    return count


def _build(directory: Path, package: str) -> str:
    go = shutil.which("go")
    if go is None:
        pytest.skip("needs a scanner: set PROVAFORGE_TEST_PROVASET_BIN, or install Go")
    binary = directory / package.rpartition("/")[2]
    built = subprocess.run(
        [go, "build", "-o", str(binary), package],
        cwd=REPO_ROOT, env={**os.environ, "GOPROXY": "off", "CGO_ENABLED": "0"}, capture_output=True, text=True, check=False,
    )
    if built.returncode != 0 and "GOPROXY=off" in built.stderr:
        pytest.skip("needs a scanner: set PROVAFORGE_TEST_PROVASET_BIN, or run go mod download")
    assert built.returncode == 0, built.stderr
    return str(binary)


@pytest.fixture(scope="session")
def engine_tool(tmp_path_factory) -> str:
    """The program in testdata/enginecheck, built from this checkout: the engine packages behind a small command line."""
    return _build(tmp_path_factory.mktemp("engine-tool"), "./pipeline/tests/testdata/enginecheck")


@pytest.fixture(scope="session")
def scanner(tmp_path_factory) -> str:
    """The scanner of this checkout, for the tests that let it judge a machine."""
    return _build(tmp_path_factory.mktemp("scanner"), "./cmd/provaset")


@pytest.fixture(scope="session")
def real_provaset(request) -> str:
    """A program that runs the scanner's own lint and embedded tests.

    PROVAFORGE_TEST_PROVASET_BIN or PROVASET_BIN names a provaset binary. Without one the
    small program in testdata/enginecheck is built from this checkout. It
    calls the same engine packages. The build uses downloaded Go modules only.
    """
    if _SCANNER_FROM_ENV:
        path = Path(_SCANNER_FROM_ENV).resolve()
        assert os.access(path, os.X_OK), f"{path} is not an executable file"
        return str(path)
    return request.getfixturevalue("engine_tool")


def git(directory: Path, *args: str) -> str:
    """Run git in a test repository and return its output."""
    done = subprocess.run(["git", "-C", str(directory), *args], capture_output=True, text=True, check=False)
    assert done.returncode == 0, f"git {args}: {done.stderr}"
    return done.stdout.strip()


@pytest.fixture
def content_repo(tmp_path, monkeypatch):
    """(working copy, bare remote): a content repository with one signed-looking index on main."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    bare, clone = tmp_path / "remote.git", tmp_path / "clone"
    subprocess.run(["git", "init", "--quiet", "--bare", "--initial-branch=main", str(bare)], check=True)
    seed = tmp_path / "seed"
    subprocess.run(["git", "init", "--quiet", "--initial-branch=main", str(seed)], check=True)
    (seed / "content" / "detections").mkdir(parents=True)
    (seed / "content" / "keys").mkdir()
    (seed / "content" / "detections" / ".gitkeep").write_text("")
    (seed / "content" / "keys" / "k.json").write_text("{}\n")
    (seed / "content" / "index.json").write_text('{"content_version": 1}\n')
    (seed / "content" / "index.json.sig").write_text('{"signature": "unchanged"}\n')
    git(seed, "add", "-A")
    git(seed, "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "--quiet", "-m", "seed")
    git(seed, "push", "--quiet", str(bare), "main:main")
    subprocess.run(["git", "clone", "--quiet", str(bare), str(clone)], check=True)
    return clone, bare


def fake_provaset(directory: Path, lint_exit: int = 0, test_exit: int = 0) -> Path:
    """A stand-in for the provaset binary: answers "lint" and "test" with fixed exit codes and logs its calls."""
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "provaset"
    log = directory / "calls.log"
    script.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{log}"\n'
        'case "$1" in\n'
        f'  lint) echo "fake lint of $2"; exit {lint_exit} ;;\n'
        f'  test) echo "fake test of $2"; exit {test_exit} ;;\n'
        "  *) exit 2 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script
