"""A web site that serves the bulk feeds, made from the excerpts in fixtures/feeds. For the bundle tests."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import httpx
import zstandard

from provaforge import config
from provaforge.bundles.download import Downloads

FEEDS = Path(__file__).resolve().parent / "fixtures" / "feeds"
RELEASES = {"debian": ("12", "13"), "ubuntu": ("22.04", "24.04"), "redhat": ("8", "9", "10"), "alpine": ("3.24", "3.25")}
ARCHIVE = "csaf_vex_2026-12-20.tar.zst"
DEBIAN = config.DEBIAN_TRACKER_DATA_URL
UBUNTU = config.UBUNTU_OSV_ARCHIVE_URL
REDHAT = config.REDHAT_VEX_BASE_URL + ARCHIVE
LATEST = config.REDHAT_VEX_BASE_URL + "archive_latest.txt"
KEV = config.KEV_URL
OLD, NEW = "Sun, 20 Dec 2026 10:00:00 GMT", "Mon, 21 Dec 2026 10:00:00 GMT"


def load(name: str):
    return json.loads((FEEDS / name).read_text(encoding="utf-8"))


def tar(files: dict[str, bytes], packing: str) -> bytes:
    """A tar archive with the given members, packed as xz or zst."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:xz" if packing == "xz" else "w") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return out.getvalue() if packing == "xz" else zstandard.ZstdCompressor().compress(out.getvalue())


def ubuntu_files() -> dict[str, bytes]:
    files = {f"osv/cve/2024/{p.name}": p.read_bytes() for p in sorted((FEEDS / "ubuntu").glob("*.json"))}
    files["osv/usn/USN-1-1.json"] = b'{"id": "USN-1-1", "affected": "not read"}'
    files["osv/cve/2011/UBUNTU-CVE-2011-3712.json"] = b'{"id": "UBUNTU-CVE-2011-3712", "withdrawn": "2025-01-01T00:00:00Z", "affected": []}'
    return files


def redhat_files() -> dict[str, bytes]:
    files = {f"{p.name[4:8]}/{p.name}": p.read_bytes() for p in sorted((FEEDS / "redhat").glob("*.json"))}
    files["1999/cve-1999-0001.json"] = b'{"document": {"tracking": {"id": "CVE-1999-0001"}, "title": "no flaw entry"}}'
    return files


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
    }
    for release in RELEASES["alpine"]:
        for repo in config.ALPINE_REPOS:
            out[config.ALPINE_SECDB_URL.format(release=release, repo=repo)] = (FEEDS / "alpine" / f"v{release}-{repo}.json").read_bytes()
    return out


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
        return Downloads(directory, transport=httpx.MockTransport(self.answer), sleep=lambda seconds: None, **options)
