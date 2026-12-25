"""Shared fixtures. Every test runs without network access and without an API key."""

from __future__ import annotations

import json
import socket
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vforge.config import HostPolicy
from vforge.fetch import FetchError, FetchResult, check_url, normalise_url
from vforge.scope import load_scope
from vforge.util import sha256_hex

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[2]
CVES = ["CVE-2024-6387", "CVE-2024-47176", "CVE-2021-23017"]
NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)

_ENV_TO_CLEAR = (
    "VFORGE_MODEL", "VFORGE_EFFORT", "VFORGE_MAX_TOKENS", "VFORGE_REFUSAL_FALLBACK", "VFORGE_BACKEND",
    "VFORGE_REPLAY_DIR", "VFORGE_SIGNING_KEY", "VSCAN_BIN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
)


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    """No network, no credentials, default settings, schemas from this repository."""

    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to open a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    for name in _ENV_TO_CLEAR:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VFORGE_SCHEMA_DIR", str(REPO_ROOT / "schema"))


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
            body = (FIXTURES / "http" / entry["file"]).read_bytes()
            content_type = entry["content_type"]
            fetched_at = entry["fetched_at"]
        if len(body) > max_bytes:
            raise FetchError("too_large", f"{url}: body is over the cap of {max_bytes} bytes")
        return FetchResult(
            url=url, final_url=url, status=200, content_type=content_type, body=body,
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


def run_stages(work, scope, cve_id, upto="rows", fetcher=None, backend=None):
    """Run the pipeline for one fixture CVE up to and including the named stage."""
    from vforge.assemble import assemble
    from vforge.extract import extract
    from vforge.model.replay import ReplayBackend
    from vforge.research import research
    from vforge.rows import rows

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
        out["assemble"] = assemble(work, cve_id, scope=scope)
    return out


def fake_vscan(directory: Path, lint_exit: int = 0, test_exit: int = 0) -> Path:
    """A stand-in for the vscan binary: answers "lint" and "test" with fixed exit codes and logs its calls."""
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "vscan"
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
