"""The commands of the front half: python -m provaforge.forge read | build | decide | review | queue | reopen | widen | orders

    read     the two readings, the questions and the form of one flaw. Exit status 3: it waits for an answer
    build    states, the check and its version-only fallback from the form, tried with the scanner
    decide   a person settles a difference that no reading could settle
    review   write the page for a person again
    queue    every flaw of a work directory with its state and a reason
    reopen   what changed behind the checks of a work directory
    widen    rows for builds between two minor releases of Red Hat, for checks that exist
    orders   what the scanner would have to read, counted over all forms

"read" expects what "provaforge research" and "provaforge rows" wrote.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from ...config import ENV_PROVASET_BIN
from ...util import PipelineError, read_json, require_cve_id, rfc3339, utc_now, write_json, write_text
from ...workdir import WorkDir
from . import chain, manuals, orders, pages, published, queue, readers, reopen, review

WAITING = 3


def _scanner(named: str | None):
    """The scanner that judges the rows, when there is one: the named one, or what "make build" left in the tree."""
    from ..back.scanner import Scanner, find_binary

    path = named or find_binary()
    if not path:
        return None
    scanner = Scanner(path)
    scanner.build_evaluator()
    return scanner


def _version(named: str | None) -> str | None:
    """The scanner as inputs.json names it, to see whether a check was tried with another one."""
    from ..back.scanner import Scanner, find_binary

    path = named or find_binary()
    return Scanner(path).version()[:128] if path else None


def _read(args: argparse.Namespace) -> int:
    cve = require_cve_id(args.id)
    work = Path(args.work)
    folder, cache = chain.forge_dir(work, cve), WorkDir(work).http_cache
    directory = Path(args.dir) if args.dir else (folder.packets if args.way == "handoff" else folder.root if args.way == "batch" else None)
    if args.apart and (args.way != "handoff" or not args.dir):
        raise PipelineError("--apart is for --way handoff with a directory of its own (--dir)")
    reader = readers.make(args.way, directory, refusal_fallback=not args.no_refusal_fallback, apart=args.apart, older=args.older_rules)
    lists = published.Files(Path(args.lists)) if args.lists else (published.Online(cache, offline=args.offline) if args.other_builds else None)
    for page in pages.missed(pages.unread(pages.load(work, cve)[0]))[0]:
        print(f"not read: {page['why'][:200]}. Start \"provaforge research\" and \"provaforge rows\" for this flaw once more before anybody reads. \"place\" keeps a check back when a page did not answer")
    try:
        form = chain.run(work, cve, reader, published=lists, scanner=_scanner(args.provaset_bin) if lists else None,
                       manual=manuals.fetcher(cache, offline=args.offline) if args.manuals else None,
                       names_from=manuals.fetcher(cache, offline=args.offline) if args.check_names else None, record=Path(args.record) if args.record else None)
    except chain.Waiting as waiting:
        print(waiting)
        return WAITING
    document = read_json(form)
    print(f"{form}\n  shape: {document['shape']['id']}")
    for slot in document["open"]:
        print(f"  open: {slot['slot']}: {slot['why']}" + (f" ({slot['work_order']})" if slot["work_order"] else ""))
    for line in document["needs_person"]:
        print(f"  for a person: {line}")
    print(f"  page: {folder.page}")
    return 0


def _build(args: argparse.Namespace) -> int:
    from . import build

    scanner = _scanner(args.provaset_bin)
    if scanner is None:
        raise PipelineError(f"a check is tried with the scanner: name it with --provaset-bin or {ENV_PROVASET_BIN}")
    print(build.build(Path(args.work), require_cve_id(args.id), scanner))
    return 0


def _decide(args: argparse.Namespace) -> int:
    chain.decide(Path(args.work), require_cve_id(args.id), args.difference, None if args.result == "none" else args.result)
    print("Written down. Run \"read\" again with the same way, and the form is filled with it.")
    return 0


def _review(args: argparse.Namespace) -> int:
    print(review.write(Path(args.work), require_cve_id(args.id)))
    return 0


def _ids(path: str | None) -> set[str]:
    """CVE ids from a file, one in each line. Text behind the id is a note."""
    if not path:
        return set()
    lines = [line.split() for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
    return {require_cve_id(words[0]) for words in lines}


def _weights(path: str | None) -> dict[str, int]:
    if not path:
        return {}
    import yaml

    document = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(document, dict) or not all(isinstance(v, int) for v in document.values()):
        raise PipelineError(f"{path} has to be a list of \"package: number\"")
    return document


def _queue(args: argparse.Namespace) -> int:
    document = queue.build(Path(args.work), args.id or None, exploited=_ids(args.exploited), weights=_weights(args.weights),
                           detections=Path(args.detections) if args.detections else None, scanner=_version(args.provaset_bin))
    write_json(Path(args.work) / "queue.json", document)
    print(json.dumps(document, indent=2, ensure_ascii=False) if args.json else queue.text(document), end="")
    return 0


def _reopen(args: argparse.Namespace) -> int:
    count, scanner = 0, _version(args.provaset_bin)
    for cve in args.id or queue.flaws_in(Path(args.work)):
        for reason in reopen.look(Path(args.work), require_cve_id(cve), scanner=scanner):
            print(f"{cve} {reason['weight']}: {reason['why']}")
            count += 1
    print("nothing has changed" if not count else f"{count} reasons", file=sys.stderr)
    return 1 if count else 0


def _widen(args: argparse.Namespace) -> int:
    """Rows for builds between two minor releases of Red Hat, for checks that exist. Without --write it only says what is missing."""
    from . import other_builds

    scanner, missing = _scanner(args.provaset_bin), 0
    for path in map(Path, args.detection):
        old = read_json(path)
        new, notes = other_builds.widen(old, published.Files(Path(args.lists)))
        for note in notes:
            print(f"{path.stem}: {note}")
        if new["applicability"] == old["applicability"]:
            continue
        missing += 1
        if args.write:
            raw = path.read_text(encoding="utf-8")
            write_text(path, other_builds.inserted(raw, old, new))
            bad = [line for line in scanner.lint(path) if not line.startswith("warning")] if scanner else []
            if bad:
                write_text(path, raw)
                raise PipelineError(f"{path.stem} stays as it was, the scanner refuses the new one: {bad[0]}")
            print(f"{path.stem}: {len(new['applicability']['rows']) - len(old['applicability']['rows'])} rows added")
    return 1 if missing and not args.write else 0


def _orders(args: argparse.Namespace) -> int:
    work, forms, exploited = Path(args.work), [], _ids(args.exploited)
    for cve in queue.flaws_in(work):
        folder, bundle = chain.forge_dir(work, cve), WorkDir(work).cve(cve).bundle
        if folder.form.is_file():
            forms.append(read_json(folder.form))
            if bundle.is_file() and read_json(bundle).get("summary", {}).get("kev"):
                exploited.add(cve)
    document = orders.orders(forms, made_at=rfc3339(utc_now()), exploited=exploited)
    write_json(work / "workorders.json", document)
    for order in document["orders"]:
        opens = order["opens"]
        print(f"{order['id']}: {order['title']}. Opens {opens['checks']} checks, {opens['not_exposed']} \"not exposed\", {opens['known_exploited']} known exploited")
    if not document["orders"]:
        print("No form needs anything that the scanner lacks.")
    return 0


class _Once(argparse.Action):
    """An option that stands once. argparse would take the last one and say nothing."""

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, option_string: str | None = None) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} stands twice, and this command works on one flaw")
        setattr(namespace, self.dest, values)


def register(commands: argparse._SubParsersAction) -> None:
    def add(name: str, func, help_: str, *, one: bool = False, many: bool = False) -> argparse.ArgumentParser:
        parser = commands.add_parser(name, help=help_)
        parser.add_argument("--work", default="work", help="the work directory (default: work)")
        if one:
            parser.add_argument("--id", required=True, metavar="CVE", action=_Once, help="one flaw. A second one is an error, and not silently the only one")
        if many:
            parser.add_argument("--id", action="append", metavar="CVE", help="only these. Can be repeated")
        parser.set_defaults(func=func)
        return parser

    read = add("read", _read, "read the pages twice, ask what is open, fill the form", one=True)
    read.add_argument("--way", choices=readers.WAYS, default="handoff", help="who reads: the API, a batch, files for somebody else, or stored answers (default: handoff)")
    read.add_argument("--dir", help="directory of the folders or of the stored answers")
    read.add_argument("--apart", action="store_true", help="with handoff and --dir: one directory for each reader (a, b, third), so that none finds the answer of another. All flaws can share the --dir")
    read.add_argument("--older-rules", action="store_true", help="with handoff: take answers that were given to the same documents under older rules. For judging the engine with readings that exist, not for a check that is released")
    read.add_argument("--record", help="keep every answer in this directory, for --way replay")
    read.add_argument("--no-refusal-fallback", action="store_true", help="do not let another model answer what the first one declines")
    read.add_argument("--other-builds", action="store_true", help="fetch the versions that Debian and Ubuntu published and the change logs of CentOS Stream, and add ranges for builds of other releases")
    read.add_argument("--lists", help="read these versions from files snapshot-NAME.json and launchpad-NAME-0.json instead")
    read.add_argument("--manuals", action="store_true", help="fetch the manual of the program when no page states a default or names a directive, and read once more")
    read.add_argument("--check-names", action="store_true", help="look up in the manual whether the program knows the settings that the pages name. Part of --manuals, and alone it asks no reader again")
    read.add_argument("--offline", action="store_true", help="answer every address from the cache of the work directory")
    read.add_argument("--provaset-bin", help=f"the scanner that judges the rows ({ENV_PROVASET_BIN})")
    make = add("build", _build, "make states, the check and its fallback from the form, and try them with the scanner", one=True)
    make.add_argument("--provaset-bin", help=f"the scanner ({ENV_PROVASET_BIN})")
    decide = add("decide", _decide, "a person settles a difference", one=True)
    decide.add_argument("--difference", required=True, metavar="dNN")
    decide.add_argument("--result", required=True, metavar="cNN", help="the claim that holds, or none")
    add("review", _review, "write the page for the person who reviews", one=True)
    listing = add("queue", _queue, "every flaw with its state and a reason", many=True)
    listing.add_argument("--exploited", help="a file with one CVE id in each line, from own reports about attacks")
    listing.add_argument("--weights", help="a YAML file with \"package: number\", how common the software is")
    listing.add_argument("--detections", help="the detections that exist, such as content/detections")
    listing.add_argument("--json", action="store_true")
    again = add("reopen", _reopen, "what changed behind the checks", many=True)
    for parser in (listing, again):
        parser.add_argument("--provaset-bin", help=f"the scanner of today. A check that was tried with another one is named ({ENV_PROVASET_BIN})")
    wide = add("widen", _widen, "rows for builds between two minor releases of Red Hat, for checks that exist")
    wide.add_argument("detection", nargs="+", help="files of content/detections")
    wide.add_argument("--lists", required=True, help='directory with the change logs of CentOS Stream ("dates" fetches them)')
    wide.add_argument("--write", action="store_true", help="add the rows and a test for each. Without it exit status 1 means that some are missing")
    wide.add_argument("--provaset-bin", help=f"the scanner that reads the result ({ENV_PROVASET_BIN})")
    order = add("orders", _orders, "what the scanner would have to read")
    order.add_argument("--exploited", help="a file with one CVE id in each line, from own reports about attacks")
