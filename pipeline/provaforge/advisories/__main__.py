"""python -m provaforge.advisories fetch SHELF PUBLISHER...: fetch what is new. A run can be repeated and goes on where the last one stopped."""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from pathlib import Path

from ..bundles.model import FeedError
from ..cvelist import vmware
from ..cvelist.devices import SYSTEMS
from ..util import PipelineError, utc_now
from . import cisco, f5, fortinet, nvd, paloalto, sonicwall
from .publishers import PUBLISHERS
from .shelf import Listed, Shelf, name_of


# Files that hold everything at once. They are asked for once a day.
_FILES = {"virten": (vmware.VCENTER_URL, vmware.ESXI_URL), "sonicwall": (sonicwall.URL,), "f5": f5.URLS}


def _name(one: Listed) -> str:
    """The name of a document without its year and its ending."""
    return re.sub(r"(?:_cvrf\.xml|\.json)$", "", name_of(one.url).partition("--")[2]).lower()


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
                elif identifier == "nvd":
                    wanted = nvd.wanted(first, utc_now().strftime("%Y-%m"))
                elif identifier in _FILES:
                    wanted = [Listed(url, utc_now().date().isoformat()) for url in _FILES[identifier]]
                else:
                    wanted = shelf.listed(publisher)
                    if identifier == "panw":
                        wanted += paloalto.wanted(first, {_name(one) for one in wanted})
                    if identifier == "cisco":
                        there = {_name(one) for one in wanted}
                        wanted += [Listed(cisco.CVRF_URL.format(name=name), "once") for name in sorted(first - there) if re.fullmatch(r"cisco-sa-[a-z0-9-]+", name)]
                # The ones that matter most first, for example those about attacked flaws. The rest from new to old.
                wanted.sort(key=lambda one: _name(one) not in first)
                if args.only_first:
                    wanted = [one for one in wanted if _name(one) in first]
                done = shelf.fill(publisher, wanted, limit=args.limit)
                if identifier == "fortinet" and not done.stopped:
                    print(json.dumps({"publisher": "fortinet, CVRF", **vars(done), "missing": len(done.missing)}))
                    done = shelf.fill(publisher, fortinet.csaf_wanted(shelf.documents("fortinet")), limit=args.limit)
                    if args.pages and not done.stopped:
                        print(json.dumps({"publisher": "fortinet, CSAF", **vars(done), "missing": len(done.missing)}))
                        numbers = fortinet.numbers(args.pages.read_text(encoding="utf-8").splitlines())
                        done = shelf.fill(publisher, [Listed(fortinet.PAGE_URL.format(number=number), utc_now().strftime("%Y-%m")) for number in numbers], limit=args.limit)
        except FeedError as exc:
            print(json.dumps({"publisher": identifier, "error": str(exc)}))
            failed = True
            continue
        print(json.dumps({"publisher": identifier, **vars(done), "missing": len(done.missing)}))
        failed |= bool(done.stopped)
    shelf.close()
    return 1 if failed else 0


def silent(shelf: Shelf, attacked: set[str], rows: Path) -> list[dict[str, object]]:
    """Attacked flaws that a notice of a maker is about, while no file about a system of that maker names them.

    A library inside of a system is the reason nearly always: Log4j in a manager, Struts in a server. The count of attacked
    flaws does not notice that, because a package of Linux has a row for the same flaw."""
    out = []
    for identifier, cna in (("cisco", "cisco"), ("fortinet", "fortinet"), ("panw", "palo_alto"), ("sonicwall", "sonicwall")):
        said: set[str] = set()
        for system in SYSTEMS:
            path = rows / f"{system.id}-all.jsonl.gz"
            if cna in system.cnas and path.is_file():
                said.update(re.findall(r'"([0-9]{4}-[0-9]{4,})"', gzip.decompress(path.read_bytes()).decode()))
        found: dict[str, set[str]] = {}
        for url, raw in shelf.documents(identifier):
            for cve in set(re.findall(r"CVE-([0-9]{4}-[0-9]{4,})", raw.decode("utf-8", "replace"))) & attacked - said:
                found.setdefault(cve, set()).add(url)
        out += [{"maker": identifier, "cve": f"CVE-{cve}", "notices": sorted(urls)[:3]} for cve, urls in sorted(found.items())]
    return out


def _silent(args: argparse.Namespace) -> int:
    kev = {str(flaw["cveID"]).removeprefix("CVE-") for flaw in json.loads(args.kev.read_text(encoding="utf-8"))["vulnerabilities"]}
    for one in silent(Shelf(args.shelf, offline=True), kev, args.rows):
        print(json.dumps(one))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.advisories", description=__doc__)
    commands = parser.add_subparsers(required=True)
    fetch = commands.add_parser("fetch", help="fetch the documents that are new")
    fetch.add_argument("shelf", type=Path, help="directory that keeps the documents")
    fetch.add_argument("publisher", nargs="+", choices=sorted(PUBLISHERS))
    fetch.add_argument("--limit", type=int, help="at most so many documents per publisher in this run")
    fetch.add_argument("--first", type=Path, help="file with one name of a document per line, without .json: these come first. For Fortinet and the NVD it is the whole list, numbers of notices or CVE ids. For Palo Alto Networks and Cisco names that the list of the maker lacks are asked for too")
    fetch.add_argument("--pages", type=Path, help="for Fortinet: file with numbers of notices whose page for people is read too, for example those about attacked flaws. Its table has a line for each branch")
    fetch.add_argument("--only-first", action="store_true", help="and nothing else")
    fetch.set_defaults(run=_fetch)
    look = commands.add_parser("silent", help="attacked flaws that a notice names and no file about a system of the same maker. A person looks at each one")
    look.add_argument("shelf", type=Path)
    look.add_argument("kev", type=Path, help="CISA's list, known_exploited_vulnerabilities.json")
    look.add_argument("rows", type=Path, help="directory with the rows files of the systems")
    look.set_defaults(run=_silent)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except PipelineError as exc:
        print(f"provaforge: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
