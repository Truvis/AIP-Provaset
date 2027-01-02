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

ENV_MODEL = "PROVAFORGE_MODEL"
ENV_EFFORT = "PROVAFORGE_EFFORT"
ENV_MAX_TOKENS = "PROVAFORGE_MAX_TOKENS"
ENV_REFUSAL_FALLBACK = "PROVAFORGE_REFUSAL_FALLBACK"
ENV_BACKEND = "PROVAFORGE_BACKEND"
ENV_REPLAY_DIR = "PROVAFORGE_REPLAY_DIR"
ENV_SCHEMA_DIR = "PROVAFORGE_SCHEMA_DIR"
ENV_REGISTER = "PROVAFORGE_REGISTER"
ENV_SIGNING_KEY = "PROVAFORGE_SIGNING_KEY"
ENV_PROVASET_BIN = "PROVASET_BIN"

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
# The packages that a release holds now. The rows need them to tell its builds from others.
ALPINE_INDEX_URL = "https://dl-cdn.alpinelinux.org/alpine/v{release}/{repo}/x86_64/APKINDEX.tar.gz"
OSV_UBUNTU_URL = "https://api.osv.dev/v1/vulns/UBUNTU-{id}"

# Bulk files, one per feed, read by "provaforge bundle".
UBUNTU_OSV_ARCHIVE_URL = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"
# One VEX document per CVE. The archive of all of them has 92 MB and needs a quarter of an hour to read, and the rows
# need a few dozen.
UBUNTU_VEX_URL = "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/cve/{year}/{id}.json"
REDHAT_VEX_BASE_URL = "https://security.access.redhat.com/data/csaf/v2/vex/"
REDHAT_VEX_URL = REDHAT_VEX_BASE_URL + "{year}/{name}.json"

# Lists about attacks, read by "provaforge bundle" too (bundles/attacks.py).
VULNRICHMENT_URL = "https://codeload.github.com/cisagov/vulnrichment/zip/refs/heads/develop"
ATTACK_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
# The newest version of the mapping in December 2026. A new one has another address.
KEV_MAPPING_URL = "https://ctid.mitre.org/mappings/data/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.csv"

# The errata of one release of AlmaLinux with the source and the module of every package. The OSV records of
# AlmaLinux (MIT) are made from this file and leave both out.
ALMALINUX_ERRATA_URL = "https://errata.almalinux.org/{release}/errata.full.json"
ROCKY_REPO_URL = "https://dl.rockylinux.org/pub/rocky/{repo}/os/"
# The repositories that have advisories. The two architectures differ in a few packages, such as kernel-64k.
ROCKY_REPOS = {
    "8": ("8/BaseOS/x86_64", "8/AppStream/x86_64", "8/PowerTools/x86_64", "8/HighAvailability/x86_64", "8/ResilientStorage/x86_64", "8/NFV/x86_64", "8/RT/x86_64",
          "8/BaseOS/aarch64", "8/AppStream/aarch64", "8/PowerTools/aarch64"),
    "9": ("9/BaseOS/x86_64", "9/AppStream/x86_64", "9/CRB/x86_64", "9/HighAvailability/x86_64", "9/ResilientStorage/x86_64", "9/NFV/x86_64", "9/RT/x86_64",
          "9/SAP/x86_64", "9/SAPHANA/x86_64", "9/BaseOS/aarch64", "9/AppStream/aarch64", "9/CRB/aarch64"),
    "10": ("10/BaseOS/x86_64", "10/AppStream/x86_64", "10/CRB/x86_64", "10/NFV/x86_64", "10/RT/x86_64", "10/BaseOS/aarch64", "10/AppStream/aarch64", "10/CRB/aarch64"),
}
AZURELINUX_OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/Azure%20Linux/all.zip"
# The tracker of Extended LTS, in the form of the one of Debian. It is made anew every hour and has 162 MB.
ELTS_TRACKER_DATA_URL = "https://deb.freexian.com/extended-lts/tracker/data/json"
# Amazon Linux 2023: the address of the newest edition of the repository, one line of text.
AMAZON_MIRRORS_URL = "https://cdn.amazonlinux.com/al{release}/core/mirrors/latest/x86_64/mirror.list"
# SUSE's OVAL files, the ones that also name flaws without an update. SUSE makes them anew once a day.
# This table says which file has which releases. SLES for SAP and SLED stand in the file of the server.
SUSE_OVAL_URL = "https://ftp.suse.com/pub/projects/security/oval/{file}-affected.xml.bz2"
SUSE_OVAL_FILES: dict[str, tuple[tuple[str, str], ...]] = {
    "suse.linux.enterprise.server.12": (("sles", "12"), ("sles_sap", "12")),
    "suse.linux.enterprise.server.15": (("sles", "15"), ("sles_sap", "15"), ("sled", "15")),
    "suse.linux.enterprise.server.16": (("sles", "16"), ("sles_sap", "16")),
    "suse.linux.micro.6": (("sl-micro", "6"),),
    "suse.linux.enterprise.micro.5": (("sle-micro", "5"),),
    "opensuse.leap.15.6": (("opensuse-leap", "15.6"),),
    "opensuse.leap.16.0": (("opensuse-leap", "16.0"),),
    "opensuse.leap.16.1": (("opensuse-leap", "16.1"),),
    "opensuse.tumbleweed": (("opensuse-tumbleweed", "all"),),
}
# The records of SUSE's updates, the second source. An archive holds every record that names one of its products.
SUSE_OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{archive}/all.zip"
SUSE_OSV_ARCHIVES: dict[str, tuple[str, ...]] = {
    "SUSE": ("sles", "sles_sap", "sled", "sl-micro", "sle-micro"),
    "openSUSE": ("opensuse-leap", "opensuse-tumbleweed"),
}

ALPINE_REPOS = ("main", "community")
DEFAULT_ALPINE_RELEASES = ("3.22", "3.23", "3.24", "3.25")
# Long-term support releases in their standard support period. A release that
# the feed does not mention is reported to the reviewer as a gap.
DEFAULT_UBUNTU_RELEASES = ("22.04", "24.04", "26.04")

# Releases that get a rows file. Red Hat's minor releases follow from the data.
# A release that is added or taken out needs an entry in content/platforms.json.
BUNDLE_RELEASES: dict[str, tuple[str, ...]] = {
    "debian": ("12", "13"),
    "ubuntu": ("22.04", "24.04", "26.04", "26.10"),
    "redhat": ("8", "9", "10"),
    "alpine": DEFAULT_ALPINE_RELEASES,
    "almalinux": ("8", "9", "10"),
    "rocky": ("8", "9", "10"),
    # Azure Linux 2 calls itself "mariner" on the host.
    "azurelinux": ("3",),
    "mariner": ("2",),
    "sles": ("12.5", "15.5", "15.6", "15.7", "16.0", "16.1"),
    "sles_sap": ("12.5", "15.5", "15.6", "15.7", "16.0", "16.1"),
    "sled": ("15.7",),
    "sl-micro": ("6.0", "6.1", "6.2"),
    "sle-micro": ("5.5",),
    "opensuse-leap": ("15.6", "16.0", "16.1"),
    # A distribution without releases. Its file is for every one of its snapshots.
    "opensuse-tumbleweed": ("all",),
    "amzn": ("2023",),
    # Debian after its end of support, from the tracker of Freexian. The two files above are from Debian itself.
    "elts": ("9", "10", "11"),
}
# Releases that get rows although the support for everybody has ended. SUSE goes on for customers with a contract
# and says in the same feed what these get. The feeds of the two others still hold what was fixed until the end.
ROWS_AFTER_THE_END = {
    ("sles", "12.5"), ("sles", "15.5"), ("sles", "15.6"), ("sles_sap", "12.5"), ("sles_sap", "15.5"), ("sles_sap", "15.6"),
    ("mariner", "2"), ("opensuse-leap", "15.6"), ("debian", "9"), ("debian", "10"), ("debian", "11"),
}
# No page of the maker was found that names a last day (looked at on 2026-12-25). A guess would be worse than a gap.
NO_END_STATED = {("azurelinux", "3")}

# The line that a distribution develops on. It gets a rows file too, under its
# own name, which is no number. No host is of it. The scanner asks it about builds
# that are from no release it knows: a fix that was made on this line is in every
# later build of the distribution. Ubuntu's feed has no such line.
DEVELOPMENT = {"debian": "sid", "alpine": "edge"}

# TRUV.IS Threat Tracking Intel, read by "provaforge intel" (docs/INTEL.md). The site
# belongs to the product owner. Its terms ask to cite and link and not to reproduce.
TTI_HOST = "tti.truv.is"
TTI_URL = f"https://{TTI_HOST}/"
TTI_FEED = "tti"
TTI_PUBLISHER = "TRUV.IS"
TTI_LICENCE = "Copyright 2026 TRUV.IS. Cite and link, do not reproduce (https://tti.truv.is/llms.txt)"
TTI_PAUSE_SECONDS = 1.0  # between two requests, also when the answer is "not changed"

# --- size caps (bytes unless stated) --------------------------------------

MAX_CVE_RECORD_BYTES = 2 * 1024 * 1024
MAX_SMALL_FEED_BYTES = 8 * 1024 * 1024
MAX_ALPINE_INDEX_BYTES = 64 * 1024 * 1024  # unpacked, 12 MB for the larger repository in December 2026
MAX_DELTA_LOG_BYTES = 32 * 1024 * 1024
# The Debian tracker dump is one file for every package, about 105 MB in late 2026.
MAX_DEBIAN_TRACKER_BYTES = 400 * 1024 * 1024
# The Ubuntu archive has 76 MB and unpacks to 16 GB, the one of Red Hat has
# 493 MB and unpacks to 28 GB (both in December 2026).
MAX_UBUNTU_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_UBUNTU_UNPACKED_BYTES = 64 * 1024 * 1024 * 1024
MAX_REDHAT_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
MAX_REDHAT_UNPACKED_BYTES = 128 * 1024 * 1024 * 1024
MAX_VULNRICHMENT_BYTES = 2 * 1024 * 1024 * 1024  # 445 MB
MAX_VULNRICHMENT_UNPACKED_BYTES = 16 * 1024 * 1024 * 1024  # 1.6 GB
MAX_VULNRICHMENT_RECORD_BYTES = 64 * 1024 * 1024  # 10 MB for one record of Cisco
MAX_ATTACK_STIX_BYTES = 256 * 1024 * 1024
# The errata of one release of AlmaLinux, about 50 MB in December 2026.
MAX_ALMALINUX_ERRATA_BYTES = 256 * 1024 * 1024
# The advisories of one repository, about 3 MB packed and 30 MB unpacked.
MAX_UPDATEINFO_BYTES = 64 * 1024 * 1024
MAX_UPDATEINFO_UNPACKED_BYTES = 1024 * 1024 * 1024
MAX_OSV_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_OSV_UNPACKED_BYTES = 4 * 1024 * 1024 * 1024
# The OVAL files of SUSE: 30 MB packed and 1.2 GB unpacked for SLES 15.
MAX_SUSE_OVAL_BYTES = 256 * 1024 * 1024
MAX_SUSE_OVAL_UNPACKED_BYTES = 8 * 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBER_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 2_000_000
MAX_VEX_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_ADVISORY_BYTES = 2 * 1024 * 1024
MAX_ITEM_TEXT_CHARS = 30_000
MAX_PROMPT_EVIDENCE_CHARS = 150_000
MAX_ADVISORY_PAGES = 10
MAX_ADVISORY_PAGES_PER_HOST = 4
MAX_DETECTION_BYTES = 256 * 1024
MAX_INDEX_BYTES = 5 * 1024 * 1024
# Bundle files of the content index (SPEC section 7).
MAX_BUNDLE_BYTES = 32 * 1024 * 1024
MAX_BUNDLE_RAW_BYTES = 64 * 1024 * 1024
MAX_BUNDLES_RAW_BYTES = 512 * 1024 * 1024
MAX_BUNDLE_LINE_BYTES = 4 * 1024 * 1024

# Pages of Threat Tracking Intel. In December 2026 the largest report had 0.8 MB, the
# index 0.2 MB and all 351 reports together 69 MB.
MAX_TTI_REPORT_BYTES = 8 * 1024 * 1024
MAX_TTI_PAGE_BYTES = 16 * 1024 * 1024
MAX_TTI_RUN_BYTES = 1024 * 1024 * 1024
MAX_TTI_REPORTS = 20_000
MAX_INTEL_BYTES = 4 * 1024 * 1024

# The lists of "provaforge lists" (sizes of December 2026 in brackets).
MAX_ENDOFLIFE_BYTES = 32 * 1024 * 1024  # 3 MB
MAX_OSV_ZIP_BYTES = 1024 * 1024 * 1024  # 226 MB for npm
MAX_OSV_ZIP_UNPACKED_BYTES = 16 * 1024 * 1024 * 1024
MAX_OSV_RECORD_BYTES = 16 * 1024 * 1024
MAX_REPOSITORY_BYTES = 512 * 1024 * 1024  # 70 MB for Azure/AKS
MAX_REPOSITORY_UNPACKED_BYTES = 4 * 1024 * 1024 * 1024
MAX_REPOSITORY_FILE_BYTES = 16 * 1024 * 1024
MAX_NUMBERS_BYTES = 32 * 1024 * 1024  # 5 MB for the enterprise numbers
MAX_EXPLOIT_DB_BYTES = 64 * 1024 * 1024  # 11 MB
MAX_BADKEYS_BYTES = 256 * 1024 * 1024  # 57 MB
MAX_BADKEYS_UNPACKED_BYTES = 1024 * 1024 * 1024  # 200 MB
MAX_EPSS_UNPACKED_BYTES = 64 * 1024 * 1024  # 11 MB
MAX_EUVD_PAGES = 60  # 20 pages of 100 flaws

MIN_QUOTE_CHARS = 12
MAX_QUOTE_CHARS = 2000

HTTP_TIMEOUT_SECONDS = 60.0
HTTP_MAX_REDIRECTS = 5
HTTP_CACHE_TTL_SECONDS = 6 * 3600
USER_AGENT = "provaforge/0.1 (content pipeline)"

# --- host policy ------------------------------------------------------------

# Structured feeds. A feed request may only go to its own host.
FEED_HOSTS = (
    "cveawg.mitre.org",
    "raw.githubusercontent.com",
    "www.cisa.gov",
    "security-tracker.debian.org",
    "access.redhat.com",
    "secdb.alpinelinux.org",
    "dl-cdn.alpinelinux.org",
    "api.osv.dev",
    "security-metadata.canonical.com",
    "security.access.redhat.com",
    "ctid.mitre.org",
    "errata.almalinux.org",
    "dl.rockylinux.org",
    "osv-vulnerabilities.storage.googleapis.com",
    "ftp.suse.com",
    "cdn.amazonlinux.com",
    "deb.freexian.com",
    "update.badkeys.info",
    "standards-oui.ieee.org",
    "www.oracle.com",
    "endoflife.date",
    "codeload.github.com",
    "www.iana.org",
    "api.msrc.microsoft.com",
    "learn.microsoft.com",
    "support.microsoft.com",
    # Notices of makers and authorities (advisories/publishers.py)
    "www.cisco.com",
    "sec.cloudapps.cisco.com",
    "security.paloaltonetworks.com",
    "fortiguard.fortinet.com",
    "filestore.fortinet.com",
    "psirtapi.global.sonicwall.com",
    "techdocs.f5.com",
    "www.virten.net",
    "services.nvd.nist.gov",
    "cert-portal.siemens.com",
    "www.se.com",
    "psirt.abb.com",
    "www.sick.com",
    *(f"{maker}.csaf-tp.certvde.com" for maker in (
        "auma", "balluff", "beckhoff", "bender", "certvde", "codesys", "festo", "frauscher", "helmholz", "hima", "ifm", "janitza", "jumo", "kuka", "lenze", "mbconnectline",
        "metz-connect", "miele", "murrelektronik", "pepperl-fuchs", "phoenixcontact", "pilz", "sauter", "sma", "swarco", "trumpf", "turck", "vega", "wago", "weidmueller", "welotec",
    )),
    "euvdservices.enisa.europa.eu",
    "vulnerability.circl.lu",
    "gitlab.com",
    "epss.empiricalsecurity.com",
    "api.atlassian.com",
    "tomcat.apache.org",
    "httpd.apache.org",
    "www.postgresql.org",
    "curl.se",
    "wiki.zimbra.com",
    "updates.jenkins.io",
    "mirrors.updates.jenkins.io",
    "eastamerica.cloudflare.jenkins.io",
    "westeurope.cloudflare.jenkins.io",
    "sofafeed.macadmins.io",
    # The kernel: its flaws, its sources, and what the distributions build of them (kernelparts)
    "git.kernel.org",
    "kernel.googlesource.com",  # the mirror that git.kernel.org names for single pages
    "cdn.kernel.org",
    "deb.debian.org",
    "snapshot.debian.org",  # every package that Debian has ever had, for a build of the kernel that the archive no longer keeps
    "archive.ubuntu.com",
    "api.launchpad.net",  # every build of a package that Ubuntu has ever published, and the digests of its files
    "launchpad.net",
    "launchpadlibrarian.net",  # where launchpad.net sends for the files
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
    provaset_bin: str | None = None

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
            provaset_bin=os.environ.get(ENV_PROVASET_BIN, "").strip() or None,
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
