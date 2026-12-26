"""Every version that Debian and Ubuntu ever published of a source package, with the release it was made for.

Two public lists: snapshot.debian.org and the archive of Ubuntu at Launchpad.
Red Hat has none. The change logs of CentOS Stream take their place (../stream.py).
Alpine has none either, so nothing is said about its builds here.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Protocol

from ...util import PipelineError, parse_json, sha256_hex
from .. import stream

HOSTS = ("snapshot.debian.org", "api.launchpad.net", stream.HOST)
MAX_BYTES = 64 * 1024 * 1024
MAX_PAGES = 40
# Series of Ubuntu that can still be met on a machine, and those between them.
SERIES = {
    "precise": "12.04", "trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "groovy": "20.10", "hirsute": "21.04", "impish": "21.10",
    "jammy": "22.04", "kinetic": "22.10", "lunar": "23.04", "mantic": "23.10", "noble": "24.04", "oracular": "24.10", "plucky": "25.04", "questing": "25.10",
    "resolute": "26.04",
}


class PublishedError(PipelineError):
    """A list of published versions cannot be read."""


Builds = list[tuple[str, str]]  # (release or "" for a build that no release was made for, version)


class Lists(Protocol):
    sources: list[dict[str, str]]

    def builds(self, distro: str, package: str) -> Builds: ...


def from_snapshot(document: Any) -> Builds:
    """A build with a mark like +deb12u3 was made for that release. The others come from unstable, testing or experimental."""
    out = []
    for entry in document["result"]:
        mark = re.search(r"[+~]deb([0-9]+)u", entry["version"])
        out.append((mark.group(1) if mark else "", entry["version"]))
    return sorted(set(out))


def from_launchpad(document: Any) -> Builds:
    out = []
    for entry in document["entries"]:
        series = entry["distro_series_link"].rsplit("/", 1)[1]
        out.append((SERIES.get(series, series), entry["source_package_version"]))
    return sorted(set(out))


def snapshot_url(package: str) -> str:
    return f"https://snapshot.debian.org/mr/package/{package}/"


def launchpad_url(package: str) -> str:
    return ("https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources"
            f"&source_name={package}&exact_match=true&ws.size=300")


class Online:
    """The lists from their servers, kept in the HTTP cache of the work directory."""

    def __init__(self, cache: Path, *, offline: bool = False, fetcher: Any = None) -> None:
        if fetcher is None:
            from ...config import FEED_HOSTS, HostPolicy  # not needed by the tools of the lab, which read files
            from ...fetch import HttpFetcher

            fetcher = HttpFetcher(policy=HostPolicy(feed_hosts=(*FEED_HOSTS, *HOSTS)), cache_dir=cache, offline=offline)
        self._fetcher = fetcher
        self.sources: list[dict[str, str]] = []

    def _get(self, url: str) -> Any:
        try:
            got = self._fetcher.get(url, max_bytes=MAX_BYTES, purpose="feed")
        except Exception as exc:
            if getattr(exc, "status", None) == 404:
                return {"result": [], "entries": []}  # the distribution never had a source package of this name
            raise PublishedError(f"{url}: {exc}") from exc
        self.sources.append({"url": url, "sha256": got.sha256, "fetched_at": got.fetched_at})
        try:
            return parse_json(got.body)
        except ValueError as exc:
            raise PublishedError(f"{url}: not JSON: {exc}") from exc

    def stream(self, package: str, major: str) -> list[stream.Build]:
        """The change log of a package of CentOS Stream. Empty when the branch has no such package."""
        url = stream.address(package, major)
        try:
            got = self._fetcher.get(url, max_bytes=MAX_BYTES, purpose="feed")
        except Exception as exc:
            if getattr(exc, "status", None) in (403, 404):
                return []
            raise PublishedError(f"{url}: {exc}") from exc
        self.sources.append({"url": url, "sha256": got.sha256, "fetched_at": got.fetched_at})
        return stream.parse(got.body.decode("utf-8", "replace"))

    def builds(self, distro: str, package: str) -> Builds:
        try:
            if distro == "debian":
                return from_snapshot(self._get(snapshot_url(package)))
            out: Builds = []
            url: str | None = launchpad_url(package)
            for _ in range(MAX_PAGES):
                document = self._get(url)  # type: ignore[arg-type]
                out += from_launchpad(document)
                url = document.get("next_collection_link")
                if not url:
                    return sorted(set(out))
            raise PublishedError(f"{package}: more than {MAX_PAGES} pages of versions")
        except (KeyError, TypeError, AttributeError) as exc:
            raise PublishedError(f"{package}: the list of versions has another form: {type(exc).__name__}") from exc


class Files:
    """The same lists from a directory with files snapshot-NAME.json, launchpad-NAME-0.json and stream-NAME-9.txt, as lab/tools keeps them."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self.sources: list[dict[str, str]] = []

    def _read(self, name: str, url: str) -> Any:
        body = (self.directory / name).read_bytes()
        self.sources.append({"url": url, "sha256": sha256_hex(body), "fetched_at": "1970-01-01T00:00:00Z"})
        return parse_json(body)

    def stream(self, package: str, major: str) -> list[stream.Build]:
        path = self.directory / stream.file_name(package, major)
        if not path.is_file():
            return []
        body = path.read_bytes()
        self.sources.append({"url": stream.address(package, major), "sha256": sha256_hex(body), "fetched_at": "1970-01-01T00:00:00Z"})
        return stream.parse(body.decode("utf-8", "replace"))

    def builds(self, distro: str, package: str) -> Builds:
        if distro == "debian":
            path = f"snapshot-{package}.json"
            return from_snapshot(self._read(path, snapshot_url(package))) if (self.directory / path).is_file() else []
        out: Builds = []
        for page in range(MAX_PAGES):
            path = f"launchpad-{package}-{page}.json"
            if not (self.directory / path).is_file():
                break
            out += from_launchpad(self._read(path, launchpad_url(package)))
        return sorted(set(out))
