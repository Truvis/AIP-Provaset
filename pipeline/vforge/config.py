"""Settings, limits and the host policy of the pipeline.

Everything that can be changed from outside is an environment variable read
in one place (Settings.from_env) or a field of the scope file (scope.py).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

# --- environment variable names -------------------------------------------

ENV_MODEL = "VFORGE_MODEL"
ENV_EFFORT = "VFORGE_EFFORT"
ENV_MAX_TOKENS = "VFORGE_MAX_TOKENS"
ENV_REFUSAL_FALLBACK = "VFORGE_REFUSAL_FALLBACK"
ENV_BACKEND = "VFORGE_BACKEND"
ENV_REPLAY_DIR = "VFORGE_REPLAY_DIR"
ENV_SCHEMA_DIR = "VFORGE_SCHEMA_DIR"
ENV_SIGNING_KEY = "VFORGE_SIGNING_KEY"
ENV_VSCAN_BIN = "VSCAN_BIN"

# --- model defaults --------------------------------------------------------

DEFAULT_MODEL = "claude-opus-5-6"
DEFAULT_EFFORT = "medium"
EFFORT_LEVELS = ("low", "medium", "high", "xhigh", "max")
# The SDK refuses a request that does not stream when max_tokens is above
# about 21,000, because it could run longer than ten minutes.
DEFAULT_MAX_TOKENS = 16000
MAX_NONSTREAMING_TOKENS = 21000
REFUSAL_FALLBACK_BETA = "server-side-fallback-2026-07-01"

# --- feed endpoints --------------------------------------------------------

CVE_RECORD_URL = "https://cveawg.mitre.org/api/cve/{id}"
CVE_ORG_URL = "https://www.cve.org/CVERecord?id={id}"
DELTA_LOG_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEBIAN_TRACKER_DATA_URL = "https://security-tracker.debian.org/tracker/data/json"
DEBIAN_TRACKER_CVE_URL = "https://security-tracker.debian.org/tracker/{id}"
REDHAT_CVE_URL = "https://access.redhat.com/hydra/rest/securitydata/cve/{id}.json"
ALPINE_SECDB_URL = "https://secdb.alpinelinux.org/v{release}/{repo}.json"
OSV_UBUNTU_URL = "https://api.osv.dev/v1/vulns/UBUNTU-{id}"

ALPINE_REPOS = ("main", "community")
DEFAULT_ALPINE_RELEASES = ("3.22", "3.23", "3.24", "3.25")

# --- size caps (bytes unless stated) --------------------------------------

MAX_CVE_RECORD_BYTES = 2 * 1024 * 1024
MAX_SMALL_FEED_BYTES = 8 * 1024 * 1024
MAX_DELTA_LOG_BYTES = 32 * 1024 * 1024
# The Debian tracker dump is one file for every package, about 105 MB in late 2026.
MAX_DEBIAN_TRACKER_BYTES = 400 * 1024 * 1024
MAX_ADVISORY_BYTES = 2 * 1024 * 1024
MAX_ITEM_TEXT_CHARS = 30_000
MAX_PROMPT_EVIDENCE_CHARS = 150_000
MAX_ADVISORY_PAGES = 10
MAX_ADVISORY_PAGES_PER_HOST = 4
MAX_DETECTION_BYTES = 256 * 1024
MAX_INDEX_BYTES = 5 * 1024 * 1024

MIN_QUOTE_CHARS = 12
MAX_QUOTE_CHARS = 2000

HTTP_TIMEOUT_SECONDS = 60.0
HTTP_MAX_REDIRECTS = 5
HTTP_CACHE_TTL_SECONDS = 6 * 3600
USER_AGENT = "vforge/0.1 (content pipeline)"

# --- host policy ------------------------------------------------------------

# Structured feeds. A feed request may only go to its own host.
FEED_HOSTS = (
    "cveawg.mitre.org",
    "raw.githubusercontent.com",
    "www.cisa.gov",
    "security-tracker.debian.org",
    "access.redhat.com",
    "secdb.alpinelinux.org",
    "api.osv.dev",
)

# Advisory pages: (host, regular expression the path must match). The order is
# the fetch priority: upstream vendors first, then distribution bulletins.
DEFAULT_ADVISORY_RULES: tuple[tuple[str, str], ...] = (
    ("www.openssh.com", r"^/txt/"),
    ("www.openssh.org", r"^/txt/"),
    ("nginx.org", r"^/en/security_advisories"),
    ("mailman.nginx.org", r"^/pipermail/nginx-announce/"),
    ("httpd.apache.org", r"^/security/"),
    ("github.com", r"^/[^/]+/[^/]+/security/advisories/"),
    ("access.redhat.com", r"^/security/vulnerabilities/"),
    ("ubuntu.com", r"^/(security/CVE-|security/notices/|blog/)"),
    ("www.debian.org", r"^/security/"),
    ("lists.debian.org", r"^/debian-(security|lts)-announce/"),
    ("security.alpinelinux.org", r"^/vuln/"),
)

# Clean-room rule (SPEC section 1): content from these vendors is never
# fetched, stored or referenced, whatever an allowlist says. A host matches
# when it equals an entry or ends with "." plus the entry.
DENIED_HOST_SUFFIXES = (
    "tenable.com",
    "nessus.org",
    "qualys.com",
    "rapid7.com",
    "attackerkb.com",
    "greenbone.net",
    "openvas.org",
)


def host_is_denied(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == suffix or host.endswith("." + suffix) for suffix in DENIED_HOST_SUFFIXES)


_FALSE_WORDS = {"0", "false", "off", "no"}


def _env_flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() not in _FALSE_WORDS


@dataclass(frozen=True)
class Settings:
    """Run settings taken from the environment. Command line flags override them."""

    model: str = DEFAULT_MODEL
    effort: str = DEFAULT_EFFORT
    max_tokens: int = DEFAULT_MAX_TOKENS
    refusal_fallback: bool = True
    backend: str = "anthropic"
    replay_dir: Path | None = None
    vscan_bin: str | None = None

    @classmethod
    def from_env(cls) -> "Settings":
        model = os.environ.get(ENV_MODEL, "").strip() or DEFAULT_MODEL
        effort = os.environ.get(ENV_EFFORT, "").strip() or DEFAULT_EFFORT
        if effort not in EFFORT_LEVELS:
            raise ValueError(f"{ENV_EFFORT}={effort!r} is not one of {', '.join(EFFORT_LEVELS)}")
        raw_tokens = os.environ.get(ENV_MAX_TOKENS, "").strip()
        max_tokens = DEFAULT_MAX_TOKENS
        if raw_tokens:
            if not re.fullmatch(r"[0-9]{1,6}", raw_tokens):
                raise ValueError(f"{ENV_MAX_TOKENS}={raw_tokens!r} is not a positive integer")
            max_tokens = int(raw_tokens)
        if not 1024 <= max_tokens <= MAX_NONSTREAMING_TOKENS:
            raise ValueError(f"{ENV_MAX_TOKENS} must be between 1024 and {MAX_NONSTREAMING_TOKENS}")
        backend = os.environ.get(ENV_BACKEND, "").strip() or "anthropic"
        replay = os.environ.get(ENV_REPLAY_DIR, "").strip()
        return cls(
            model=model,
            effort=effort,
            max_tokens=max_tokens,
            refusal_fallback=_env_flag(ENV_REFUSAL_FALLBACK, True),
            backend=backend,
            replay_dir=Path(replay) if replay else None,
            vscan_bin=os.environ.get(ENV_VSCAN_BIN, "").strip() or None,
        )


@dataclass(frozen=True)
class HostPolicy:
    """Which hosts the pipeline may fetch from, and for what."""

    advisory_rules: tuple[tuple[str, str], ...] = DEFAULT_ADVISORY_RULES
    extra_advisory_hosts: tuple[str, ...] = ()
    feed_hosts: tuple[str, ...] = FEED_HOSTS

    def advisory_rank(self, host: str, path: str) -> int | None:
        """Priority of an advisory URL, lower first, or None when it is not allowed."""
        host = host.lower().rstrip(".")
        if host_is_denied(host):
            return None
        for index, (rule_host, pattern) in enumerate(self.advisory_rules):
            if host == rule_host and re.search(pattern, path or "/"):
                return index
        if host in self.extra_advisory_hosts:
            return len(self.advisory_rules) + self.extra_advisory_hosts.index(host)
        return None

    def allows_feed(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return not host_is_denied(host) and host in self.feed_hosts

    def allows_redirect_target(self, host: str, purpose: str) -> bool:
        """A redirect may only land on a host that the same purpose could have named."""
        host = host.lower().rstrip(".")
        if host_is_denied(host):
            return False
        if purpose == "feed":
            return host in self.feed_hosts
        known = {rule_host for rule_host, _ in self.advisory_rules} | set(self.extra_advisory_hosts)
        return host in known
