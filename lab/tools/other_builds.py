#!/usr/bin/env python3
"""Second ranges for builds of other releases, made for the detections in content/.

The rule is a part of the pipeline (pipeline/provaforge/forge/front/other_builds.py),
which makes these rows for every new check. This tool shows what it makes of the
detections that exist, as if nobody had written such rows by hand: which
published builds without the fix a release would call clean, and the range that
closes it.

    lab/tools/other_builds.py --cache DIR
    lab/tools/other_builds.py --cache DIR CVE-2023-4911

usage: other_builds.py [--cache DIR] [CVE...]

It changes no file. The rows in content/ rest on change logs in some places and
are the better ones there. Whether the rows of a detection are right is asked by
published_versions.py, with a table of the truth that was written by hand.

Reads two public servers and nothing else. Exit status: 0 when it ran, 2 usage
or a broken scanner.
"""

from __future__ import annotations

import argparse
import functools
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pipeline"))
from provaforge.forge.back.scanner import Scanner  # noqa: E402
from provaforge.forge.front import other_builds, published  # noqa: E402

# Rows that say which binary package has the flaw name no source package.
SOURCE_OF = {
    "openssh-server": "openssh", "openssh-client": "openssh", "inetutils-telnetd": "inetutils", "systemd-coredump": "systemd", "libc6": "glibc", "nginx-common": "nginx",
    "cups-browsed": "cups-filters", "samba-ad-dc": "samba", "squid-openssl": "squid",
}
BY_HAND = re.compile(r"-(other-build|experimental|newer-series|systemd|squid3|binary)\b")


@functools.lru_cache(None)
def below(a: str, b: str) -> bool:
    return subprocess.run(["dpkg", "--compare-versions", a, "lt", b], check=False).returncode == 0


class Lists:
    """Downloads the lists of published versions into a directory, once."""

    def __init__(self, cache: Path | None):
        self.cache = cache

    def get(self, url: str, name: str):
        f = self.cache / name if self.cache else None
        if f and f.exists():
            return json.loads(f.read_text())
        try:
            with urllib.request.urlopen(url, timeout=90) as r:
                data = json.load(r)
        except urllib.error.HTTPError as err:
            if err.code != 404:
                raise
            data = {"result": [], "entries": []}  # the distribution never had a source package of this name
        time.sleep(0.5)
        if f:
            f.write_text(json.dumps(data))
        return data

    def debian(self, source: str) -> list[tuple[str, str]]:
        """(release the build was made for or "", version)"""
        return published.from_snapshot(self.get(published.snapshot_url(source), f"snapshot-{source}.json"))

    def ubuntu(self, source: str) -> list[tuple[str, str]]:
        out, url, page = [], published.launchpad_url(source), 0
        while url:
            data = self.get(url, f"launchpad-{source}-{page}.json")
            out += published.from_launchpad(data)
            url, page = data.get("next_collection_link"), page + 1
        return sorted(set(out))

    # The pipeline asks with these names.
    sources: list = []

    def builds(self, distro: str, package: str) -> list[tuple[str, str]]:
        return self.debian(package) if distro == "debian" else self.ubuntu(package)


def main() -> int:
    parser = argparse.ArgumentParser(description="What the rule of the pipeline makes of the rows in content/.")
    parser.add_argument("--cache", type=Path, help="directory that keeps the lists between two runs")
    parser.add_argument("cve", nargs="*")
    args = parser.parse_args()
    if args.cache:
        args.cache.mkdir(parents=True, exist_ok=True)
    lists = Lists(args.cache)
    try:
        with tempfile.TemporaryDirectory(prefix="provaset-builds-") as tmp:
            for name, package in (("provaset", "./cmd/provaset"), ("evalmany", "./lab/tools/evalmany")):
                subprocess.run(["go", "build", "-o", f"{tmp}/{name}", package], cwd=ROOT, check=True)
            scanner = Scanner(f"{tmp}/provaset", f"{tmp}/evalmany")
            for path in sorted((ROOT / "content" / "detections").glob("*.json")):
                rows = json.loads(path.read_text())["applicability"]["rows"]
                if args.cve and path.stem not in args.cve or not any(r["ecosystem"] == "deb" for r in rows):
                    continue
                rows = [r for r in rows if not BY_HAND.search(r["id"])]
                found = other_builds.second_ranges(rows, lists, source_of=SOURCE_OF, scanner=scanner)
                print(f"{path.stem}: {found.asked} pairs of a release and a build without the fix, {found.called_clean} called clean")
                for note in found.notes:
                    print(f"  {note}")
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        print(f"other_builds: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
