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
version that the release has published. An update for another reason can lose the
fix that a security update brought before it: gupnp 1.2.4-0ubuntu1 for 20.04 has
nothing of 1.2.3-0ubuntu0.20.04.2. The scanner would call it "not affected", because
its number is higher. So a version is taken only when its changelog has every fix
below it, by the version or by the CVE, or when somebody has looked and says so in
CARRIES. The others are named.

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
import io
import json
import re
import sys
import tarfile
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
from provaforge.bundles.model import FIXED, SUBSCRIPTION, ReleaseRows  # noqa: E402

# The day a release of Debian came out (https://www.debian.org/releases/), and the names of those of Ubuntu.
DEBIAN = {"12": ("bookworm", "2023-06-10"), "13": ("trixie", "2025-08-09")}
UBUNTU = {"20.04": "focal", "22.04": "jammy", "24.04": "noble", "26.04": "resolute", "26.10": "stonking"}
COMPONENTS = ("main", "restricted", "universe", "multiverse")
# Versions that have a fix which their changelog does not name, by package and fixed version, with what shows it.
CARRIES = {
    ("barbican", "2:14.0.0-0ubuntu1.1"): "14.0.2 no longer puts the query into what the policy decides on (_do_enforce_rbac), as the patch did",
    ("ca-certificates", "20211016ubuntu0.20.04.1"): "the certificates of TrustCor, which the CVE is about, are out since 20230311",
    ("ca-certificates", "20211016ubuntu0.22.04.1"): "the same",
    ("gce-compute-image-packages", "20190801-0ubuntu4.1"): "Google fixed its three CVEs in 20200507",
    ("libclamunrar", "0.103.11-0ubuntu0.22.04.1"): "ClamAV had both fixes before 1.3.1, in 1.0.0 and 1.2.0",
    ("python-xmltodict", "0.13.0-1ubuntu1"): "fixed by its makers in 0.15.1",
    ("rust-coreutils", "0.10.0-1ubuntu1"): "fixed by its makers in 0.10.0",
}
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


def stanzas(raw: bytes) -> dict[str, list[str]]:
    """Source package -> its entries in a Sources.gz of the archive."""
    out: dict[str, list[str]] = {}
    for stanza in gzip.decompress(raw).decode("utf-8", errors="replace").split("\n\n"):
        if match := re.search(r"^Package: (\S+)$", stanza, re.M):
            out.setdefault(match[1], []).append(stanza)
    return out


def sources(raw: bytes) -> dict[str, set[str]]:
    """Source package -> versions, from a Sources.gz of the archive."""
    return {package: {m[1] for stanza in entries if (m := re.search(r"^Version: (\S+)$", stanza, re.M))} for package, entries in stanzas(raw).items()}


def packaging(stanza: str) -> str | None:
    """The path of the file with the changelog, from an entry of a Sources.gz."""
    where = re.search(r"^Directory: (\S+)$", stanza, re.M)
    files = re.findall(r"^ [0-9a-f]{32} \d+ (\S+)$", stanza, re.M)
    for end in (".debian.tar.xz", ".debian.tar.gz", ".diff.gz", ".tar.xz", ".tar.gz"):  # the last two are of a package without a tar file of the software
        for name in files:
            if where and name.endswith(end) and ".orig" not in name:
                return f"{where[1]}/{name}"
    return None


def changelog(raw: bytes, name: str) -> str:
    """debian/changelog from the file that packaging names."""
    if name.endswith(".diff.gz"):
        return "\n".join(line[1:] for line in gzip.decompress(raw).decode("utf-8", errors="replace").splitlines() if line.startswith("+"))
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for member in tar:
            if member.isfile() and (member.name == "debian/changelog" or member.name.count("/") == 2 and member.name.endswith("/debian/changelog")):
                return tar.extractfile(member).read().decode("utf-8", errors="replace")
    return ""


def lost(package: str, version: str, fixes: dict[str, list[str]], logs: list[str]) -> list[str]:
    """The fixed versions below a version of which nothing shows that it has them.

    logs are changelogs of this version or of later ones. What stands below the entry of the version is in it. An update of
    the same version of the software is made of the one before it. Only a new version of the software can come without. A fix
    for subscribers (+esm1) is never in a build for everybody, which the scanner knows.
    """
    below = [
        fixed for fixed in fixes
        if versions.compare(versions.DEB, fixed, version) <= 0 and _software(fixed) != _software(version) and "esm" not in fixed
    ]
    made_of = re.sub(r"build[0-9.]+$", "", version)  # 12.1.0-1build1 is 12.1.0-1, built again
    for text in logs:
        if entry := re.search(rf"^\S+ \((?:{re.escape(version)}|{re.escape(made_of)})\) ", text, re.M):
            text = text[entry.start():]
            below = [fixed for fixed in below if f"({fixed})" not in text and not all(f"CVE-{cve}" in text for cve in fixes[fixed])]
            break
    return [fixed for fixed in below if (package, fixed) not in CARRIES]


def _software(version: str) -> str:
    return version.rpartition("-")[0] or version


def with_a_gap(have: Published, archive: list[dict[str, set[str]]]) -> list[str]:
    """The packages of which the archive has a version that the records do not name."""
    return sorted(p for p, listed in have.items() if any(part.get(p, set()) - set(listed) for part in archive))


def every_version(pages: list[dict]) -> list[str]:
    """What a release has published, from Launchpad. A version that was only proposed was never part of it."""
    found = {e["source_package_version"] for page in pages for e in page["entries"] if e["date_published"] and e["pocket"] in ("Release", "Updates", "Security")}
    return sorted(v for v in found if versions.usable(versions.DEB, v))


def fixes(rows: ReleaseRows, package: str) -> dict[str, list[str]]:
    """Fixed version -> CVEs, from the rows of a package."""
    out: dict[str, list[str]] = {}
    for cve, (status, version) in rows.packages.get((package, ""), {}).items():
        if status in (FIXED, SUBSCRIPTION):
            out.setdefault(version, []).append(cve)
    return out


def ubuntu(release: str, have: Published, web: Web, rows: ReleaseRows) -> tuple[str, dict[str, str]]:
    code = UBUNTU[release]
    lists = [
        web.get(f"https://archive.ubuntu.com/ubuntu/dists/{suite}/{part}/source/Sources.gz", f"Sources-{suite}-{part}.gz")
        for suite in (code, f"{code}-updates", f"{code}-security") for part in COMPONENTS
    ]
    entries = [stanzas(raw) for raw in lists]
    out: dict[str, str] = {}
    refused: list[str] = []
    for package in with_a_gap(have, [sources(raw) for raw in lists]):
        pages, url = [], "https://api.launchpad.net/1.0/ubuntu/+archive/primary?" + urlencode({
            "ws.op": "getPublishedSources", "source_name": package, "exact_match": "true",
            "distro_series": f"https://api.launchpad.net/1.0/ubuntu/{code}", "ws.size": 300})
        while url:
            pages.append(json.loads(web.get(url, f"launchpad-{code}-{package}-{len(pages)}.json")))
            url = pages[-1].get("next_collection_link")
        logs = []
        for path in {p for part in entries for stanza in part.get(package, ()) if (p := packaging(stanza))}:
            logs.append(changelog(web.get(f"https://archive.ubuntu.com/ubuntu/{path}", path.rsplit("/", 1)[1]), path))
        missing = [v for v in every_version(pages) if v not in have[package]]
        without = {v: gone for v in missing if (gone := lost(package, v, fixes(rows, package), logs))}
        refused += [f"{package} {v} (nothing shows {', '.join(gone)} in it)" for v, gone in without.items()]
        if taken := [v for v in missing if v not in without]:
            out[package] = " ".join(taken)
    print(f"Ubuntu {release}: {len(out)} packages, {sum(len(v.split()) for v in out.values())} versions")
    for line in refused:
        print(f"  not taken: {line}")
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
            rows = read_rows(args.bundles, entries[f"rows/{name}.jsonl.gz"])
            have = rows.published
            if distro == "ubuntu":  # what an earlier table brought into the rows is no statement of a record
                old = table.get(distro, {}).get(release, {}).get("versions", {})
                have = {package: [v for v in listed if v not in old.get(package, "").split()] for package, listed in have.items()}
            day, found = debian(release, have, Web(args.cache)) if distro == "debian" else ubuntu(release, have, Web(args.cache), rows)
            table.setdefault(distro, {})[release] = {"until": day, "versions": found}
            published.TABLE.write_text(published.dump(table), encoding="utf-8")
    except (OSError, ValueError, KeyError) as err:
        print(f"release_versions: {type(err).__name__}: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
