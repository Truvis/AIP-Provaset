#!/usr/bin/env python3
"""The versions that a release has published and that its security feed does not name.

"provaforge bundle" adds them to what the rows say about the versions of a release
(pipeline/provaforge/bundles/published.py says why). This tool makes the table
that it reads, pipeline/provaforge/data/published_versions.json.

    lab/tools/release_versions.py --bundles DIR --cache DIR
    lab/tools/release_versions.py --bundles DIR --cache DIR --release ubuntu-24.04

DIR of --bundles is the output of "provaforge bundle" for the same releases. Run
it when a release is added to BUNDLE_RELEASES: a test fails until then. For Debian
that is enough, because the first version of a package never changes. For Ubuntu
run it now and then, with an empty --cache, to get the updates since.

Debian: the first version of every package with rows.

  1. The ChangeLog of the release names every version that a point release brought
     in. A package whose version has no mark of the release and is not in it was
     never updated.
  2. For all others Debian's package tracker is asked: the last version that
     migrated to testing until the day of the release, or that was accepted for it
     directly. 1.2-3+deb13u2 does not always tell that the first one was 1.2-3:
     a maintainer can take a later one from unstable and update that.

Ubuntu: when the archive has a package with rows in a version that no record names,
in the release as it came out or among its updates, Launchpad is asked for every
version that the release has published.

Reads deb.debian.org, tracker.debian.org, archive.ubuntu.com and api.launchpad.net,
one request at a time, and keeps every answer in the cache. Debian takes half an
hour for a release, Ubuntu some minutes. A package that came into the release of
Debian later has no first version, and is named. Exit status: 0 done, 2 usage or
an error.
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import html
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlencode

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pipeline"))
from provaforge import versions  # noqa: E402
from provaforge.bundles import published  # noqa: E402
from provaforge.bundles.files import read_rows  # noqa: E402

# The day a release of Debian came out (https://www.debian.org/releases/), and the names of those of Ubuntu.
DEBIAN = {"12": ("bookworm", "2023-06-10"), "13": ("trixie", "2025-08-09")}
UBUNTU = {"20.04": "focal", "22.04": "jammy", "24.04": "noble", "26.04": "resolute", "26.10": "stonking"}
COMPONENTS = ("main", "restricted", "universe", "multiverse")
AGENT = "provaset-build/1.0"
MAX_PAGES = 60

_HEAD = re.compile(r"^(\S+) \((\S+)\) [^;]*;", re.M)
_NEWS = re.compile(r'<span class="news-date">\s*([0-9-]{10})\s*</span>.*?<span class="news-title">(.*?)</span>', re.S)
_MIGRATED = re.compile(r"(\S+) (\S+) MIGRATED to testing")
_ACCEPTED = re.compile(r"Accepted (\S+) (\S+) \([^)]*\) into testing(?:-proposed-updates)?\b")
_MARK = re.compile(r"[+~]deb[0-9]+u")

Published = dict[str, list[str]]


class Web:
    def __init__(self, cache: Path) -> None:
        self.cache = cache
        cache.mkdir(parents=True, exist_ok=True)

    def get(self, url: str, name: str) -> bytes:
        kept = self.cache / name
        if not kept.exists():
            for attempt in range(6):
                try:
                    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": AGENT}), timeout=120) as r:
                        raw = r.read()
                    break
                except urllib.error.HTTPError as err:
                    if err.code not in (429, 502, 503, 504) or attempt == 5:
                        raise
                    time.sleep(20 * (attempt + 1))
            kept.write_bytes(raw)
            time.sleep(0.7)
        return kept.read_bytes()

    def text(self, url: str, name: str) -> str:
        return self.get(url, name).decode("utf-8", errors="replace")


# --- Debian ---------------------------------------------------------------------------------


def updated(changelog: str) -> set[tuple[str, str]]:
    """(package, version) of every entry in the ChangeLog of a release."""
    return set(_HEAD.findall(changelog))


def never_updated(package: str, listed: list[str], changed: set[tuple[str, str]]) -> str | None:
    """The version that the release has in its main archive, when it has been there from the start."""
    main = versions.lowest(versions.DEB, listed)  # the security archive has a later one, or one with the mark
    return None if (package, main) in changed or _MARK.search(main) else main


def from_news(package: str, pages: list[str], day: str) -> list[str]:
    """What was in testing at the end of the day, from the news of the package tracker, the newest first.

    An update for the release itself, such as 1.48.2-1+deb12u1, can be accepted some days before it is out and come with
    the first point release. Then the one before it counts as well.
    """
    out: list[str] = []
    for page in pages:
        for date, title in _NEWS.findall(page):
            title = " ".join(html.unescape(title).split())
            match = _MIGRATED.fullmatch(title) or _ACCEPTED.match(title)
            if match and match[1] == package and date <= day and versions.usable(versions.DEB, match[2]):
                out.append(match[2])
                if not _MARK.search(match[2]):
                    return out
    return out


def news(web: Web, package: str, day: str) -> list[str]:
    """The pages of news of a package, back to the day."""
    pages: list[str] = []
    for number in range(1, MAX_PAGES + 1):
        try:
            page = web.text(f"https://tracker.debian.org/pkg/{quote(package)}/news/?page={number}", f"news-{package}-{number}.html")
        except urllib.error.HTTPError as err:
            if err.code == 404:
                break
            raise
        pages.append(page)
        found = from_news(package, pages, day)
        if not _NEWS.search(page) or found and not _MARK.search(found[-1]) or f"?page={number + 1}" not in page:
            break
    return pages


def debian(release: str, have: Published, web: Web) -> tuple[str, dict[str, str]]:
    code, day = DEBIAN[release]
    changed = updated(web.text(f"https://deb.debian.org/debian/dists/{code}/ChangeLog", f"ChangeLog-{code}"))
    out: dict[str, str] = {}
    for package, listed in sorted(have.items()):
        first = never_updated(package, listed, changed)
        found = [first] if first else from_news(package, news(web, package, day), day)
        if found:
            out[package] = " ".join(sorted(set(found)))
    print(f"Debian {release}: {len(out)} packages. Came later: {' '.join(sorted(set(have) - set(out)))}")
    return day, out


# --- Ubuntu ---------------------------------------------------------------------------------


def sources(raw: bytes) -> dict[str, set[str]]:
    """Source package -> versions, from a Sources.gz of the archive."""
    out: dict[str, set[str]] = {}
    for stanza in gzip.decompress(raw).decode("utf-8", errors="replace").split("\n\n"):
        fields = dict(re.findall(r"^(Package|Version): (\S+)$", stanza, re.M))
        if len(fields) == 2:
            out.setdefault(fields["Package"], set()).add(fields["Version"])
    return out


def with_a_gap(have: Published, archive: list[dict[str, set[str]]]) -> list[str]:
    """The packages of which the archive has a version that the records do not name."""
    return sorted(p for p, listed in have.items() if any(part.get(p, set()) - set(listed) for part in archive))


def every_version(pages: list[dict]) -> list[str]:
    """What a release has published, from Launchpad. A version that was only proposed was never part of it."""
    found = {e["source_package_version"] for page in pages for e in page["entries"] if e["date_published"] and e["pocket"] in ("Release", "Updates", "Security")}
    return sorted(v for v in found if versions.usable(versions.DEB, v))


def ubuntu(release: str, have: Published, web: Web) -> tuple[str, dict[str, str]]:
    code = UBUNTU[release]
    archive = [
        sources(web.get(f"https://archive.ubuntu.com/ubuntu/dists/{suite}/{part}/source/Sources.gz", f"Sources-{suite}-{part}.gz"))
        for suite in (code, f"{code}-updates", f"{code}-security") for part in COMPONENTS
    ]
    out: dict[str, str] = {}
    for package in with_a_gap(have, archive):
        pages, url = [], "https://api.launchpad.net/1.0/ubuntu/+archive/primary?" + urlencode({
            "ws.op": "getPublishedSources", "source_name": package, "exact_match": "true",
            "distro_series": f"https://api.launchpad.net/1.0/ubuntu/{code}", "ws.size": 300})
        while url:
            pages.append(json.loads(web.get(url, f"launchpad-{code}-{package}-{len(pages)}.json")))
            url = pages[-1].get("next_collection_link")
        if missing := [v for v in every_version(pages) if v not in have[package]]:
            out[package] = " ".join(missing)
    print(f"Ubuntu {release}: {len(out)} packages, {sum(len(v.split()) for v in out.values())} versions")
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat(), out


# --------------------------------------------------------------------------------------------


def main() -> int:
    names = [f"debian-{r}" for r in DEBIAN] + [f"ubuntu-{r}" for r in UBUNTU]
    parser = argparse.ArgumentParser(description="Find the versions of a release that its feed does not name.")
    parser.add_argument("--bundles", type=Path, required=True, help='output directory of "provaforge bundle"')
    parser.add_argument("--cache", type=Path, required=True, help="directory that keeps what was downloaded")
    parser.add_argument("--release", action="append", choices=names, help="repeatable (default: every one with rows)")
    args = parser.parse_args()
    table = json.loads(published.TABLE.read_text()) if published.TABLE.exists() else {}
    try:
        entries = {e["path"]: e for e in json.loads((args.bundles / "manifest.json").read_text())["bundles"]}
        for name in args.release or [n for n in names if f"rows/{n}.jsonl.gz" in entries]:
            distro, release = name.split("-")
            have = read_rows(args.bundles, entries[f"rows/{name}.jsonl.gz"]).published
            if distro == "ubuntu":  # what an earlier table brought into the rows is no statement of a record
                old = table.get(distro, {}).get(release, {}).get("versions", {})
                have = {package: [v for v in listed if v not in old.get(package, "").split()] for package, listed in have.items()}
            day, found = (debian if distro == "debian" else ubuntu)(release, have, Web(args.cache))
            table.setdefault(distro, {})[release] = {"until": day, "versions": found}
            published.TABLE.write_text(published.dump(table), encoding="utf-8")
    except (OSError, ValueError, KeyError) as err:
        print(f"release_versions: {type(err).__name__}: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
