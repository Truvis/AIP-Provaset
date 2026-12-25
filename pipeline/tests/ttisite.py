"""A small copy of the site with the threat reports, for the tests of "provaforge intel".

The head lines in fixtures/intel/heads.json are those of the 30 reports that named a CVE
in their CVEs line on 2026-12-25, taken with the permission of the owner of the site. One
address was replaced by https://not-cited.example/, because it belongs to a vendor whose
name does not get into Provaset (SPEC section 1). The rest of each report is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from feedsite import Site as FileServer

from provaforge import config
from provaforge.intel.head import parse_head
from provaforge.intel.site import Site

import httpx

# In the tests the stand-in is an address of such a vendor again, so that the rule meets
# what the site has. The names stand in config.py and nowhere else.
HEADS = json.loads(
    (Path(__file__).resolve().parent / "fixtures" / "intel" / "heads.json").read_text(encoding="utf-8")
    .replace("https://not-cited.example/", f"https://www.{config.DENIED_HOST_SUFFIXES[0]}/")
)
URL = config.TTI_URL
BUILT = "Fri, 25 Dec 2026 00:00:00 +0000"
NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
ROBOTS = b"User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=no\nAllow: /\nDisallow: /handoffs/\n"


def text_of(title: str = "A report", cves: str = "CVE-2099-0001", activity: str = "exploited in the wild; latest reported activity 2026-12-01; as of 2026-12-24 [VERIFIED: https://example.org/proof]", status: str = "Active", body: str = "Text.") -> bytes:
    return (
        f"# {title}\n\n- **Description**: Words.\n- **CVEs**: {cves}\n- **Products**: Linux\n- **Last updated**: 2026-12-24\n"
        f"- **Status**: {status}\n- **Activity**: {activity}\n- **Confidence**: High\n\n## Summary\n\n{body}\n"
    ).encode()


def head(**lines: str):
    return parse_head(text_of(**lines))


def real(report: str):
    """The head of a real report, by the beginning of its id."""
    found = [h for h in HEADS if h["file"].startswith(report + "-")]
    assert len(found) == 1, report
    return parse_head(text_of(found[0]["title"], found[0]["CVEs"], found[0]["Activity"], found[0]["Status"]))


def all_reports() -> dict[str, bytes]:
    return {h["file"]: text_of(h["title"], h["CVEs"], h["Activity"], h["Status"]) for h in HEADS}


def report_id(name: str) -> str:
    return "-".join(name.split("-")[:3])


class Tti(FileServer):
    """The site as a whole. reports maps the file name of a report without its ending to its text."""

    def __init__(self, reports: dict[str, bytes], *, built: str = BUILT, changed: str = "2026-12-24") -> None:
        super().__init__({})
        self.built, self.changed = built, dict.fromkeys(reports, changed)
        self.reports = dict(reports)
        self.lay_out()

    def lay_out(self) -> None:
        """Write the pages that follow from the list of reports."""
        index = ["# Threat Tracking Intel", "", "## Tracked attacks", ""]
        items, places = [], []
        for name in self.reports:
            page = f"{URL}reports/{name}"
            index += [f"- [{report_id(name)} \u2014 A title [with] marks]({page}.html): Words about it.", f"  - [{report_id(name)} markdown source]({page}.md): the page above as authored."]
            items.append(f"<item><title>x</title><link>{page}.html</link></item>")
            places.append(f"<url><loc>{page}.html</loc><lastmod>{self.changed.get(name, '2026-12-25')}</lastmod></url>")
        pages = {
            "robots.txt": ROBOTS,
            "llms.txt": "\n".join(index).encode(),
            "feed.xml": f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><lastBuildDate>{self.built}</lastBuildDate>{"".join(items)}</channel></rss>'.encode(),
            "sitemap.xml": f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{"".join(places)}</urlset>'.encode(),
        }
        wanted = {URL + name: body for name, body in pages.items()} | {f"{URL}reports/{name}.md": text for name, text in self.reports.items()}
        for url in set(self.bodies) - set(wanted):
            del self.bodies[url]
        for url, body in wanted.items():
            if self.bodies.get(url) != body:
                self.put(url, body)

    def asked(self) -> list[str]:
        """The paths of all requests so far."""
        return [request.url.path for request in self.log]

    def reader(self, cache: Path, *, now: datetime = NOW, naps: list[float] | None = None, **options) -> Site:
        nap = naps.append if naps is not None else (lambda seconds: None)
        return Site(cache, transport=httpx.MockTransport(self.answer), sleep=nap, clock=lambda: now, **options)
