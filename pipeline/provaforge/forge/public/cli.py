"""python -m provaforge.forge public --id CVE

    public --find     find and fetch what others have written. Prints what was refused and why
    public            the readings, then public.json. Exit status 3: it waits for an answer
    public --void p03 a person looked at a claim, and it does not count
    public --forget   delete the texts without reading them
"""

from __future__ import annotations

import argparse
from pathlib import Path

from ...util import read_json, require_cve_id
from ..front import readers
from ..front.chain import Waiting, forge_dir
from . import chain, take


def _public(args: argparse.Namespace) -> int:
    work, cve = Path(args.work), require_cve_id(args.id)
    folder = forge_dir(work, cve)
    if args.forget:
        chain.forget(work, cve)
        print("The texts are deleted.")
        return 0
    if args.void:
        print(f"{args.void} does not count any more: {chain.settle(work, cve, args.void)['statement']}")
        return 0
    if args.find:
        kept = chain.collect(work, cve, take.fetcher(), urls=args.url or [], lists=not args.no_lists)
        for source in kept["sources"]:
            print(f"  {source['rank']:<9} {source['what']:<9} {source['bytes']:>7}  {source['url']}" + (f"  [{'; '.join(source['signs'])}]" if source["signs"] else ""))
        for entry in kept["refused"]:
            print(f"  refused   {entry['url']}: {entry['why']}")
        print(f"{len(kept['sources'])} texts, {len(kept['refused'])} refused, {kept['more']} more addresses not asked, {kept['found']} public repositories name the flaw. Next: the same command without --find")
        return 0
    try:
        path = chain.run(work, cve, readers.make(args.way, Path(args.dir) if args.dir else (folder.public_texts if args.way in ("handoff", "batch") else None)))
    except Waiting as waiting:
        print(waiting)
        return 3
    document = read_json(path)
    print(path)
    for claim in document["claims"]:
        print(f"  {claim['id']} {claim['kind']} ({claim['rank']}, {claim['state']}, {claim['does']}): {claim['statement']}")
    for way in document["ways"]:
        print(f"  {way['id']} {way['shows']} ({way['rank']}, {way['weight']}, {way['state']}): {'usable' if way['usable'] else way['why_not']}: {'; '.join(way['statements'])}")
    for entry in document["rejected"]:
        print(f"  thrown away (reader {entry['reader']}): {entry['statement']} Why: {entry['why']}")
    if document["rejected"]:
        print("  A sign that was thrown away takes the whole way with it. When a text is missing, find it with --find and one more --url, and let both read again.")
    print("  The texts are deleted. Run read, so that the form takes the warnings, then safe-test make.")
    return 0


def register(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("public", help="what others have found out about a flaw, as claims with quotes")
    parser.add_argument("--work", default="work", help="the work directory (default: work)")
    parser.add_argument("--id", required=True, metavar="CVE")
    parser.add_argument("--find", action="store_true", help="find and fetch the texts")
    parser.add_argument("--url", action="append", metavar="ADDRESS", help="with --find: one more address, such as the commit of the repair or a write-up. #find=WORD behind it reads a long file around that word. Can be repeated")
    parser.add_argument("--no-lists", action="store_true", help="with --find: do not look for public repositories")
    parser.add_argument("--way", choices=readers.WAYS, default="handoff", help="who reads (default: handoff)")
    parser.add_argument("--dir", help="directory of the folders or of the stored answers")
    parser.add_argument("--void", metavar="pNN", help="a person looked at this claim, and it does not count")
    parser.add_argument("--forget", action="store_true", help="delete the texts of others")
    parser.set_defaults(func=_public)
