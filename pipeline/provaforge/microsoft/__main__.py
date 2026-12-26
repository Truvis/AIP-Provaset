"""python -m provaforge.microsoft: rows about Windows and the products of Microsoft, for work and research.

    python -m provaforge.microsoft rows cvelist.tar.gz /tmp/work/rows --downloads /tmp/work/feeds
    python -m provaforge.microsoft attacked /tmp/work/rows --downloads /tmp/work/feeds

"rows" fetches what changed at Microsoft, reads the CVE List from an archive
(python -m provaforge.cvelist says where it is) and writes one file for each
release and product, and summary.json. "attacked" counts what the files say
about the flaws on CISA's list. "provaforge bundle --prepared" takes the directory.
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from .. import config, register
from ..bundles import readers
from ..bundles.download import Downloads
from ..bundles.model import FeedError, Notes
from ..cvelist import windows as cve_list
from ..cvelist.record import Read, records
from ..cvelist.write import check_directory
from ..lists.build import HEALTH, HOTPATCHES, MSRC, Sources
from ..util import PipelineError, parse_json, rfc3339, utc_now, write_json
from . import builds, health, products, rows
from .steps import step

SUMMARY = "summary.json"


def make(sources: Sources, archive: Path, out: Path) -> dict[str, Any]:
    """Write every file and return the summary."""
    out = check_directory(out)
    flaws = sources.microsoft()
    notes, reader, seen = Notes(), cve_list.Reader(), Read()
    kept = []
    for record in records(archive, seen):
        reader.take(record)
        if record.cna == cve_list.CNA:
            kept.append(record)
    if not kept:
        raise FeedError(f"{archive} holds no record of Microsoft")

    hotpatches = health.read_notes(sources.text(HOTPATCHES, health.NOTES_URL))
    pages = health.read_all({page: sources.text(HEALTH, health.BASE + page + health.QUERY) for page in health.PAGES}, hotpatches)
    windows = rows.join(reader, flaws, builds.histories(pages, hotpatches.beside), notes)

    channels = {c: parse_json(sources.get("dotnet-core", products.DOTNET_URL.format(c), config.MAX_NUMBERS_BYTES).read_bytes()) for c in products.CHANNELS}
    servers = [
        *products.exchange(sources.text("exch", products.EXCHANGE_URL)), *products.sql_server(sources.text("exch", products.SQL_URL)),
        *products.sharepoint(sources.text("m365", products.SHAREPOINT_URL)),
    ]  # fmt: skip
    products.take({p.id: p for p in servers}, flaws, notes)
    found = [
        *servers, *products.office(sources.text("m365", products.OFFICE_FIXES_URL), sources.text("m365", products.OFFICE_BUILDS_URL), flaws, notes),
        *products.office_2016(flaws), *products.by_version(flaws, notes), *products.dotnet(channels, flaws, notes), products.framework(flaws, notes),
    ]  # fmt: skip
    products.take_records({p.id: p for p in found}, kept, notes)

    time = sources.times[MSRC]
    summary = {"feed_times": sources.times, "windows": rows.write(out, windows, time), "products": products.write(out, found, time, {f.id for f in flaws if step(f)}), "notes": notes.as_list()}
    write_json(out / SUMMARY, summary)
    return summary


def speaks(directory: Path) -> dict[str, set[str]]:
    """CVE -> what the files of a directory can say: "found" (a machine without the repair gets a finding) and "unknown"."""
    out: dict[str, set[str]] = {}
    for path in sorted(Path(directory).glob("rows/*.jsonl.gz")):
        _, *lines = map(json.loads, gzip.decompress(path.read_bytes()).splitlines())
        for line in lines:
            for status, answer in (("fixed", "found"), ("unfixed", "found"), ("since", "unknown"), ("undetermined", "unknown")):
                said = line.get(status, [])
                for cves in said.values() if isinstance(said, dict) else (said,):
                    for cve in cves:
                        out.setdefault(cve, set()).add(answer)
    return out


def attacked(directory: Path, listed: set[str]) -> dict[str, Any]:
    said = speaks(directory)
    answers = {cve: "found" if "found" in said.get(cve, ()) else "unknown" if cve in said else "nothing" for cve in listed}
    return {"listed": len(listed), **Counter(answers.values()), "nothing_about": sorted(cve for cve, a in answers.items() if a == "nothing"), "unknown_about": sorted(cve for cve, a in answers.items() if a == "unknown")}


def main(argv: list[str] | None = None, *, downloads: Downloads | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.microsoft", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("rows", help="write the rows files and a summary")
    one.add_argument("archive", type=Path, help="the CVE List, or an extract with one record per line")
    two = commands.add_parser("attacked", help="count what the files say about CISA's list")
    for command in (one, two):
        command.add_argument("directory", type=Path)
        command.add_argument("--downloads", type=Path, required=True, help="directory for the files of Microsoft, kept between runs")
        command.add_argument("--offline", action="store_true", help="open no connection")
    three = commands.add_parser("ended", help="print which attacked flaws name a release or a program without repairs")
    three.add_argument("kev", type=Path, help="CISA's list as a file")
    three.add_argument("archive", type=Path, help="the CVE List, or an extract with one record per line")
    args = parser.parse_args(argv)
    if args.command == "ended":
        from ..cvelist.record import Read, records
        from . import ended

        listed = {str(e["cveID"]).removeprefix("CVE-") for e in json.loads(args.kev.read_bytes())["vulnerabilities"]}
        print(json.dumps(ended.attacked(listed, records(args.archive, Read())), indent=1))
        return 0
    own = downloads is None
    downloads = downloads or Downloads(args.downloads, offline=args.offline, pause_seconds=2)
    sources = Sources(register.load(), downloads, utc_now())
    try:
        if args.command == "rows":
            summary = make(sources, args.archive, args.directory)
            print(json.dumps({**summary, "windows": {k: {**v, "contradictions": len(v["contradictions"])} for k, v in summary["windows"].items()}}, indent=1))
            return 0
        listed = {str(e["id"]) for e in readers.read_kev(sources.get("kev", config.KEV_URL, config.MAX_SMALL_FEED_BYTES))[0]}
        print(json.dumps({**attacked(args.directory, listed), "asked": rfc3339(utc_now())}, indent=1))
        return 0
    except (PipelineError, FeedError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        if own:
            downloads.close()


if __name__ == "__main__":
    raise SystemExit(main())
