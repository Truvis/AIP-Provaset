#!/usr/bin/env python3
"""Fetch the real evidence for the fixture CVEs and store it, trimmed, under tests/fixtures/http/.

This tool is the only thing in the test tree that uses the network. The tests
never run it. Run it by hand to refresh the fixtures:

    python tests/fixtures/tools/capture.py [--raw-dir DIR]

It runs the real research stage for each fixture CVE through a fetcher that
records every request, then trims what was fetched:

- the Debian tracker dump, the Alpine secdb files and the KEV catalogue are
  cut down to the entries for the fixture CVEs (and, for KEV, its first three
  entries);
- the delta log is cut down to its two newest runs;
- reference URLs on hosts excluded by the clean-room rule are removed from the
  CVE records, the Red Hat documents and the OSV records, and the fields that
  only credit the reporter are removed (CVE record "credits", Red Hat
  "acknowledgement");
- advisory pages are reduced to text with provaforge.htmltext and cut to the
  section between two marker lines listed in TRIMS below.

Because of the trimming, the sha256 values in a test bundle are hashes of the
trimmed files, not of the original downloads.

After a refresh, review the diff, check that the quotes in
tests/fixtures/authored/ still occur in the evidence, and rebuild the replay
files with tests/fixtures/tools/make_replay.py.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parent
sys.path.insert(0, str(FIXTURES.parent.parent))

from provaforge import config  # noqa: E402
from provaforge.config import HostPolicy, host_is_denied  # noqa: E402
from provaforge.feeds import alpine, debian, deltalog, kev  # noqa: E402
from provaforge.fetch import FetchError, HttpFetcher  # noqa: E402
from provaforge.htmltext import body_to_text  # noqa: E402
from provaforge.research import research  # noqa: E402
from provaforge.scope import load_scope  # noqa: E402
from provaforge.util import pretty_json, sha256_hex  # noqa: E402

CVES = ["CVE-2024-6387", "CVE-2024-47176", "CVE-2021-23017"]

# (URL prefix, first line to keep, first line to drop). Lines are matched by
# prefix after the page has been reduced to text. The first matching entry
# applies. A page with no entry is kept whole.
TRIMS: tuple[tuple[str, str, str], ...] = (
    ("https://www.openssh.com/txt/release-9.8", "OpenSSH 9.8 was released", "2) Logic error in ssh(1)"),
    ("https://ubuntu.com/security/CVE-", "Publication date", "How can I get the fixes?"),
    ("https://ubuntu.com/security/notices/", "Publication date", "Reduce your security exposure"),
    ("https://ubuntu.com/blog/ubuntu-regresshion-security-fix", "How to address CVE-2024-6387", "References"),
    ("https://ubuntu.com/blog/cups-remote-code-execution-vulnerability-fix-available", "Share the article", "The importance of coordinated disclosure"),
    ("https://access.redhat.com/security/vulnerabilities/RHSB-2024-002", "Executive summary", "Acknowledgements"),
    ("https://lists.debian.org/debian-lts-announce/", "Debian LTS Advisory", "-----BEGIN PGP SIGNATURE-----"),
    ("https://mailman.nginx.org/pipermail/nginx-announce/", "Hello!", "Previous message"),
)

# Paragraphs removed from advisory text, matched by their first words. These
# are acknowledgement lines that name a vendor under the clean-room rule.
DROP_PARAGRAPHS: tuple[str, ...] = ("We thank the",)


class Recorder:
    """Wraps a fetcher and remembers every answer and every failure."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.ok: dict[str, object] = {}
        self.failed: dict[str, dict] = {}

    def get(self, url: str, *, max_bytes: int, purpose: str):
        try:
            result = self.inner.get(url, max_bytes=max_bytes, purpose=purpose)
        except FetchError as exc:
            self.failed[url] = {"kind": exc.kind, "status": exc.status, "message": str(exc)}
            raise
        self.ok[result.url] = (result, purpose)
        return result


def _clean_reference_list(items):
    return [r for r in items if not (isinstance(r, dict) and host_is_denied(urlsplit(str(r.get("url", ""))).hostname or ""))]


def trim_json(url: str, document):
    if url == config.DEBIAN_TRACKER_DATA_URL:
        return debian.trim(document, CVES)
    if url == config.KEV_URL:
        return kev.trim(document, 3, CVES)
    if url == config.DELTA_LOG_URL:
        return deltalog.trim(document, 2)
    if url.startswith("https://secdb.alpinelinux.org/"):
        return alpine.trim(document, CVES)
    if url.startswith("https://cveawg.mitre.org/"):
        for container in [document["containers"].get("cna", {})] + document["containers"].get("adp", []):
            if "references" in container:
                container["references"] = _clean_reference_list(container["references"])
            container.pop("credits", None)
        return document
    if url.startswith("https://access.redhat.com/hydra/"):
        document.pop("acknowledgement", None)
        cleaned = []
        for block in document.get("references", []):
            lines = [line for line in block.splitlines() if not host_is_denied(urlsplit(line.strip()).hostname or "")]
            cleaned.append("\n".join(lines))
        document["references"] = cleaned
        return document
    if url.startswith("https://api.osv.dev/"):
        document["references"] = _clean_reference_list(document.get("references", []))
        return document
    return document


def trim_text(url: str, text: str) -> str:
    start, end = next(((a, b) for prefix, a, b in TRIMS if url.startswith(prefix)), (None, None))
    lines = text.split("\n")
    if start is not None:
        index = next((i for i, line in enumerate(lines) if line.startswith(start)), None)
        if index is None:
            raise SystemExit(f"{url}: start marker {start!r} not found")
        lines = lines[index:]
    if end is not None:
        index = next((i for i, line in enumerate(lines) if i > 0 and line.startswith(end)), None)
        if index is None:
            raise SystemExit(f"{url}: end marker {end!r} not found")
        lines = lines[:index]
    paragraphs = "\n".join(lines).split("\n\n")
    kept = [p for p in paragraphs if not any(p.lstrip().startswith(prefix) for prefix in DROP_PARAGRAPHS)]
    return "\n\n".join(kept).strip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--raw-dir", type=Path, default=None, help="also keep untrimmed page text here, for choosing markers")
    parser.add_argument("--out", type=Path, default=FIXTURES / "http")
    args = parser.parse_args()

    scope = load_scope(FIXTURES / "scope.yaml")
    policy = HostPolicy(extra_advisory_hosts=scope.advisory_hosts)
    work = Path(tempfile.mkdtemp(prefix="provaforge-capture-"))
    recorder = Recorder(HttpFetcher(policy, work / "cache"))

    for url, cap in ((config.KEV_URL, config.MAX_SMALL_FEED_BYTES), (config.DELTA_LOG_URL, config.MAX_DELTA_LOG_BYTES)):
        recorder.get(url, max_bytes=cap, purpose="feed")
    for cve_id in CVES:
        research(work, cve_id, fetcher=recorder, scope=scope, policy=policy)
        print(f"researched {cve_id}", file=sys.stderr)

    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    index: dict[str, dict] = {}
    for url in sorted(recorder.ok):
        result, purpose = recorder.ok[url]
        name = sha256_hex(url.encode("utf-8"))[:16]
        if purpose == "feed":
            data = pretty_json(trim_json(url, json.loads(result.body.decode("utf-8"))))
            file_name, content_type = f"{name}.json", "application/json"
        else:
            text = body_to_text(result.body, result.content_type)
            if args.raw_dir:
                args.raw_dir.mkdir(parents=True, exist_ok=True)
                (args.raw_dir / f"{name}.txt").write_text(f"{url}\n\n{text}", encoding="utf-8")
            data = trim_text(url, text).encode("utf-8")
            file_name, content_type = f"{name}.txt", "text/plain; charset=utf-8"
        (out / file_name).write_bytes(data)
        index[url] = {
            "file": file_name,
            "content_type": content_type,
            "fetched_at": result.fetched_at,
            "final_url": result.final_url,
            "original_sha256": result.sha256,
            "original_bytes": len(result.body),
        }
    for url in sorted(recorder.failed):
        failure = recorder.failed[url]
        if failure["status"] == 404:
            continue  # the fixture fetcher answers 404 for anything it does not know
        index[url] = {"error": {"kind": failure["kind"], "status": failure["status"]}}
    (out / "index.json").write_bytes(pretty_json(index))
    print(f"wrote {len(index)} entries to {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
