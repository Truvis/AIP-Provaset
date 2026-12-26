"""python -m provaforge.advisories fetch SHELF PUBLISHER...: fetch what is new. A run can be repeated and goes on where the last one stopped."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..bundles.model import FeedError
from ..cvelist import vmware
from ..util import PipelineError, utc_now
from . import fortinet
from .publishers import PUBLISHERS
from .shelf import Listed, Shelf, name_of


def _fetch(args: argparse.Namespace) -> int:
    first = {line.strip().lower() for line in args.first.read_text(encoding="utf-8").splitlines() if line.strip()} if args.first else set()
    shelf, failed = Shelf(args.shelf), False
    for identifier in args.publisher:
        publisher = PUBLISHERS[identifier]
        try:
            if publisher.archive:
                done = shelf.fill_from_archive(publisher)
            else:
                if identifier == "fortinet":
                    wanted = fortinet.wanted(first)
                elif identifier == "virten":
                    wanted = [Listed(url, utc_now().date().isoformat()) for url in (vmware.VCENTER_URL, vmware.ESXI_URL)]  # asked once a day
                else:
                    wanted = shelf.listed(publisher)
                # The ones that matter most first, for example those about attacked flaws. The rest from new to old.
                wanted.sort(key=lambda one: name_of(one.url).partition("--")[2].removesuffix(".json").lower() not in first)
                if args.only_first:
                    wanted = [one for one in wanted if name_of(one.url).partition("--")[2].removesuffix(".json").lower() in first]
                done = shelf.fill(publisher, wanted, limit=args.limit)
                if identifier == "fortinet" and not done.stopped:
                    print(json.dumps({"publisher": "fortinet, CVRF", **vars(done), "missing": len(done.missing)}))
                    done = shelf.fill(publisher, fortinet.csaf_wanted(shelf.documents("fortinet")), limit=args.limit)
        except FeedError as exc:
            print(json.dumps({"publisher": identifier, "error": str(exc)}))
            failed = True
            continue
        print(json.dumps({"publisher": identifier, **vars(done), "missing": len(done.missing)}))
        failed |= bool(done.stopped)
    shelf.close()
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.advisories", description=__doc__)
    commands = parser.add_subparsers(required=True)
    fetch = commands.add_parser("fetch", help="fetch the documents that are new")
    fetch.add_argument("shelf", type=Path, help="directory that keeps the documents")
    fetch.add_argument("publisher", nargs="+", choices=sorted(PUBLISHERS))
    fetch.add_argument("--limit", type=int, help="at most so many documents per publisher in this run")
    fetch.add_argument("--first", type=Path, help="file with one name of a document per line, without .json: these come first. For Fortinet it is the whole list")
    fetch.add_argument("--only-first", action="store_true", help="and nothing else")
    fetch.set_defaults(run=_fetch)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except PipelineError as exc:
        print(f"provaforge: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
