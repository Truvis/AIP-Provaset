"""A web site that serves the bulk feeds, made from the excerpts in fixtures/feeds. For the bundle tests."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
import zstandard

from provaforge import config
from provaforge.bundles.download import Downloads
from provaforge.feeds import alpine

FEEDS = Path(__file__).resolve().parent / "fixtures" / "feeds"
RELEASES = {"debian": ("12", "13"), "ubuntu": ("22.04", "24.04"), "redhat": ("8", "9", "10"), "alpine": ("3.24", "3.25")}
ARCHIVE = "csaf_vex_2026-12-20.tar.zst"
DEBIAN = config.DEBIAN_TRACKER_DATA_URL
UBUNTU = config.UBUNTU_OSV_ARCHIVE_URL
REDHAT = config.REDHAT_VEX_BASE_URL + ARCHIVE
LATEST = config.REDHAT_VEX_BASE_URL + "archive_latest.txt"
KEV = config.KEV_URL
ATTACK, MAPPING, VULNRICHMENT = config.ATTACK_STIX_URL, config.KEV_MAPPING_URL, config.VULNRICHMENT_URL
OLD, NEW = "Sun, 20 Dec 2026 10:00:00 GMT", "Mon, 21 Dec 2026 10:00:00 GMT"


def load(name: str):
    return json.loads((FEEDS / name).read_text(encoding="utf-8"))


def tar(files: dict[str, bytes], packing: str) -> bytes:
    """A tar archive with the given members, packed as xz or zst."""
    raw = _tar(files, "w:xz" if packing == "xz" else "w")
    return raw if packing == "xz" else zstandard.ZstdCompressor().compress(raw)


def _tar(files: dict[str, bytes], mode: str = "w") -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as archive:  # type: ignore[call-overload]
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return out.getvalue()


def ubuntu_files() -> dict[str, bytes]:
    files = {f"osv/cve/2024/{p.name}": p.read_bytes() for p in sorted((FEEDS / "ubuntu").glob("*.json"))}
    files["osv/usn/USN-1-1.json"] = b'{"id": "USN-1-1", "affected": "not read"}'
    files["osv/cve/2011/UBUNTU-CVE-2011-3712.json"] = b'{"id": "UBUNTU-CVE-2011-3712", "withdrawn": "2025-01-01T00:00:00Z", "affected": []}'
    return files


def redhat_files() -> dict[str, bytes]:
    files = {f"{p.name[4:8]}/{p.name}": p.read_bytes() for p in sorted((FEEDS / "redhat").glob("*.json"))}
    files["1999/cve-1999-0001.json"] = b'{"document": {"tracking": {"id": "CVE-1999-0001"}, "title": "no flaw entry"}}'
    return files


def cve_record(cve: str, exploitation: str = "", *, published: str = "2024-07-01", issuer: tuple[str, ...] = (), cisa: tuple[str, ...] = (), state: str = "PUBLISHED") -> dict:
    """A CVE record as the archive of Vulnrichment holds it. issuer and cisa are addresses with the tag "exploit"."""
    tagged = lambda urls: [{"url": u, "tags": ["exploit", "third-party-advisory"]} for u in urls] + [{"url": "https://example.org/advisory", "tags": ["vendor-advisory"]}]
    options = [{"Exploitation": exploitation}, {"Automatable": "no"}, {"Technical Impact": "total"}]
    metrics = [{"other": {"type": "ssvc", "content": {"id": cve, "options": options, "role": "CISA Coordinator", "version": "2.0.3", "timestamp": "2024-07-02T13:18:34.695298Z"}}}] if exploitation else []
    return {
        "dataType": "CVE_RECORD", "cveMetadata": {"cveId": cve, "state": state, "datePublished": published + "T12:37:25.431Z"},
        "containers": {"cna": {"references": tagged(issuer)}, "adp": [{"title": "CISA ADP Vulnrichment", "metrics": metrics, "references": tagged(cisa)}, {"title": "CVE Program Container", "references": tagged(())}]},
    }


def vulnrichment_files() -> dict[str, dict]:
    return {
        "CVE-2024-6387": cve_record("CVE-2024-6387", "poc", issuer=("https://www.exploit-db.com/exploits/52269", "https://www.tenable.com/plugins/1"), cisa=("https://github.com/example/poc",)),
        "CVE-2026-111497": cve_record("CVE-2026-111497", "active", published="2026-11-01"),
        "CVE-2022-30123": cve_record("CVE-2022-30123", "none", published="2022-12-05"),
        "CVE-2021-0001": cve_record("CVE-2021-0001", "poc"),  # no row and no detection names it
    }


def zipped(records: dict[str, dict]) -> bytes:
    """The archive as GitHub makes it: vulnrichment-develop/2024/6xxx/CVE-2024-6387.json."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("vulnrichment-develop/README.md", "not read")
        for cve, record in records.items():
            _, year, number = cve.split("-")
            archive.writestr(f"vulnrichment-develop/{year}/{number[:-3] or 0}xxx/{cve}.json", json.dumps(record))
    return out.getvalue()


def alpine_secdb(release: str, repo: str) -> bytes:
    """The secdb file of a release. Edge has the entries of 3.25 under its own name."""
    if release != "edge":
        return (FEEDS / "alpine" / f"v{release}-{repo}.json").read_bytes()
    return json.dumps({**load(f"alpine/v3.25-{repo}.json"), "distroversion": "edge"}).encode()


def alpine_index(packages: dict[str, tuple[str, str]]) -> bytes:
    """An APKINDEX.tar.gz: binary package -> (version, source package). A real one has a signature as its first member."""
    text = "".join(f"C:Q1{'a' * 26}=\nP:{name}\nV:{version}\nA:x86_64\no:{source}\n\n" for name, (version, source) in packages.items())
    return gzip.compress(_tar({".SIGN.RSA.example.rsa.pub": b"x", "DESCRIPTION": b"example", "APKINDEX": text.encode()}), mtime=0)


# What is in the archive in the stand-in site: openssh as it was in the two releases and in edge on 2026-12-25.
ALPINE_PACKAGES = {
    "3.24": {"openssh-server": ("10.3_p1-r3", "openssh"), "openssh": ("10.3_p1-r3", "openssh"), "zlib": ("1.3.1-r2", "zlib")},
    "3.25": {"openssh-server": ("10.6_p2-r1", "openssh"), "bad": ("no version", "bad")},
    "edge": {"openssh-server": ("10.6_p2-r1", "openssh")},
}


def pages() -> dict[str, bytes]:
    """Every address "provaforge bundle" asks for, with its body."""
    redhat = tar(redhat_files(), "zst")
    out = {
        DEBIAN: (FEEDS / "debian-tracker.json").read_bytes(),
        UBUNTU: tar(ubuntu_files(), "xz"),
        REDHAT: redhat,
        LATEST: (ARCHIVE + "\n").encode(),
        REDHAT + ".sha256": f"{hashlib.sha256(redhat).hexdigest()}  {ARCHIVE}\n".encode(),
        KEV: (FEEDS / "kev.json").read_bytes(),
        ATTACK: (FEEDS / "attack" / "enterprise-attack.json").read_bytes(),
        MAPPING: (FEEDS / "attack" / "kev-mapping.csv").read_bytes(),
        VULNRICHMENT: zipped(vulnrichment_files()),
    }
    for release in (*RELEASES["alpine"], "edge"):
        for repo in config.ALPINE_REPOS:
            out[alpine.address(config.ALPINE_SECDB_URL, release, repo)] = alpine_secdb(release, repo)
            out[alpine.address(config.ALPINE_INDEX_URL, release, repo)] = alpine_index(ALPINE_PACKAGES[release] if repo == "main" else {"cacti": ("1.2.31-r0", "cacti")})
    return out


def few_are_enough(monkeypatch) -> None:
    """The stand-in feeds are excerpts, so the limits for a feed that was cut off are lifted."""
    from provaforge.bundles import attacks, readers

    for name in ("LEAST_DEBIAN", "LEAST_UBUNTU", "LEAST_REDHAT", "LEAST_ALPINE", "LEAST_KEV"):
        monkeypatch.setattr(readers, name, 1)
    monkeypatch.setattr(attacks, "LEAST", dict.fromkeys(attacks.LEAST, 1))


def stream(status: int, headers: dict[str, str], body: bytes) -> httpx.Response:
    """A response whose body is still to be read, as from a network."""
    return httpx.Response(status, headers={**headers, "Content-Length": str(len(body))}, stream=httpx.ByteStream(body))


class Site:
    """Answers like a file server: validators, conditional requests, ranges. log holds every request."""

    def __init__(self, bodies: dict[str, bytes], modified: str = OLD) -> None:
        self.bodies = dict(bodies)
        self.modified = {url: modified for url in bodies}
        self.status: dict[str, int] = {}
        self.log: list[httpx.Request] = []

    def put(self, url: str, body: bytes, modified: str = NEW) -> None:
        self.bodies[url], self.modified[url] = body, modified

    def answer(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.log.append(request)
        if url in self.status:
            return httpx.Response(self.status[url])
        if url not in self.bodies:
            return httpx.Response(404)
        body = self.bodies[url]
        headers = {"ETag": f'"{hashlib.sha256(body).hexdigest()[:16]}"', "Last-Modified": self.modified[url]}
        if request.headers.get("if-none-match") == headers["ETag"]:
            return httpx.Response(304, headers=headers)
        asked = request.headers.get("range")
        if asked and request.headers.get("if-range") == headers["ETag"]:
            start = int(asked.removeprefix("bytes=").rstrip("-"))
            if start >= len(body):
                return httpx.Response(416)
            headers["Content-Range"] = f"bytes {start}-{len(body) - 1}/{len(body)}"
            return stream(206, headers, body[start:])
        return stream(200, headers, body)

    def downloads(self, directory: Path, **options) -> Downloads:
        # The day of the tests, not of the machine: "from the future" stopped the lists from the afternoon of that day on.
        options.setdefault("clock", lambda: datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc))
        return Downloads(directory, transport=httpx.MockTransport(self.answer), sleep=lambda seconds: None, **options)
