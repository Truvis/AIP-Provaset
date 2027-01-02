"""The builds of the kernel of Debian that came before those of today.

Debian's lists name the builds that the archive still keeps. snapshot.debian.org has every list of every day, and a build is
looked up in the one of the day when it came. So an older build is believed for the same reason as a new one: a list of
Debian has its digest. Launchpad says the same about Ubuntu without this way round (ubuntu.py).
"""

from __future__ import annotations

import re
from datetime import timedelta

from ..bundles.download import Downloads
from ..bundles.model import FeedError
from ..feeds.debian import CODENAMES
from ..util import info, parse_json
from . import debian

NEVER_CHANGES = timedelta(days=3650)
_TIME = re.compile(r"[0-9]{8}T[0-9]{6}Z")
# What a build is called that Debian made for another release: 6.12.122-1~deb12u1.
_ANOTHER = re.compile(r"[~+]")


def _json(downloads: Downloads, url: str, every: timedelta | None = None) -> dict:
    try:
        return parse_json(downloads.path(downloads.get(url, debian.MAX_ANSWER, every=every)).read_bytes())
    except ValueError:
        raise FeedError(f"{url} is no JSON") from None


def builds(downloads: Downloads, release: str, kernel: str, *, since: str, until: str) -> dict[str, debian.Build]:
    """Every build of a series that machines with a release have got, from one version on and up to another one."""
    suite = next((name for name, number in CODENAMES.items() if number == release), None)
    if suite is None:
        raise FeedError(f"nobody here knows the name of Debian {release}")
    package = f"linux-source-{kernel}"
    listed = _json(downloads, f"{debian.SNAPSHOT}/mr/binary/{package}/")
    try:
        versions = {entry["version"] for entry in listed["result"]}
    except (KeyError, TypeError):
        raise FeedError(f"{debian.SNAPSHOT} has another form of its list about {package}") from None
    out = {}
    for version in sorted(versions, key=debian.order):
        if _ANOTHER.search(version) or not debian.order(since) <= debian.order(version) <= debian.order(until):
            continue
        found = _build(downloads, suite, kernel, version)
        if found is None:
            info(f"{debian.PACKAGE} {version}: no list of Debian {release} had it")
        else:
            out[version] = found
    return out


def _build(downloads: Downloads, suite: str, kernel: str, version: str) -> debian.Build | None:
    """A build, as the list of the day said on which it came to the updates for security, or to the proposed ones."""
    name = debian._name("source", version, "all")
    known = _json(downloads, f"{debian.SNAPSHOT}/mr/binary/linux-source-{kernel}/{version}/binfiles?fileinfo=1", NEVER_CHANGES)
    places = [place for some in (known.get("fileinfo") or {}).values() for place in some if place.get("name") == name and _TIME.fullmatch(place.get("first_seen", ""))]
    for archive, base, part in (("debian-security", debian.SECURITY, f"{suite}-security"), ("debian", debian.MAIN, f"{suite}-proposed-updates")):
        for place in places:
            if place.get("archive_name") != archive:
                continue
            address = f"{debian.SNAPSHOT}/archive/{archive}/{place['first_seen']}/dists/{part}/main/binary-{debian.ARCHITECTURE}/Packages.xz"
            try:
                text = debian.lzma.decompress(downloads.path(downloads.get(address, debian.MAX_LIST, every=NEVER_CHANGES)).read_bytes()).decode("utf-8", "replace")
            except (FeedError, debian.lzma.LZMAError) as exc:
                info(f"{debian.PACKAGE} {version}: {exc}")
                continue
            digests = {}
            for what, arch in (("source", "all"), ("config", debian.ARCHITECTURE)):
                for entry in debian._entries(text, f"linux-{what}-{kernel}"):
                    if entry.get("Version") == version and entry.get("Filename", "").endswith("/" + debian._name(what, version, arch)) and debian._SHA256.fullmatch(entry.get("SHA256", "")):
                        digests[what] = entry
            if "source" in digests:
                return debian.Build(version, f"{base}/{digests['source']['Filename']}", digests["source"]["SHA256"], digests["config"]["SHA256"] if "config" in digests else None)
    return None
