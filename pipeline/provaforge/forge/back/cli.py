"""python -m provaforge.forge back: one flaw from its form to its score."""

from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import quote
from typing import Any

from ...util import PipelineError, read_json
from . import engine
from .attacks.rows import Published
from .scanner import Scanner, find_binary


def scanner_of(args: argparse.Namespace) -> Scanner:
    path = Path(args.scanner) if args.scanner else find_binary()
    if path is None:
        raise PipelineError("no scanner: run make build, or name one with --scanner or PROVASET_BIN")
    out = Scanner(path, args.evaluator)
    out.build_evaluator()
    return out


def lab_of(args: argparse.Namespace, scanner: Scanner, *, always: bool = False) -> Any:
    if not (args.lab or always):
        return None
    from .container import Lab

    return Lab(scanner, image_prefix=args.image_prefix, jobs=args.jobs, patience=args.patience * 60)


def _dress(check: dict[str, Any], evidence: Any, claims: dict[str, Any], form: dict[str, Any]) -> dict[str, Any]:
    """What only the evidence knows, and a test for each bound of the rows, both made by the front half."""
    from ..front import build

    out = build.dress(check, evidence, claims, form)
    out["tests"] = out["tests"] + [t | {"_allowed": [t["expect"]["verdict"]]} for t in build.row_tests(out, build.MAX_TESTS - len(out["tests"]))]
    return out


def _run(args: argparse.Namespace) -> int:
    from ..front import review

    scanner = scanner_of(args)
    for cve in args.cve:
        where = engine.forge_dir(Path(args.work), cve)
        form = read_json(where.form)
        options = engine.options_of(form, read_json(where.claims) if where.claims.is_file() else None, Published(Path(args.lists) if args.lists else None), lab_of(args, scanner))
        options.dress, options.review = _dress, review.write
        if options.lab is not None:
            options.lab.kept = where.root / "lab"
        path = engine.run(Path(args.work), cve, scanner, options=options)
        score = read_json(path)
        print(f"{cve}: {score['decision'].replace('_', ' ')}, {score['tier'] or 'no tier'}. {score['tier_why']}")
        print(f"  {where.page}")
    return 0


def _images(args: argparse.Namespace) -> int:
    from .container import Lab
    from .kits import recipes

    lab = Lab(None, image_prefix=args.image_prefix)  # type: ignore[arg-type] - nothing is scanned here
    names = dict.fromkeys(n for kit, entry in recipes().items() if not args.kit or kit in args.kit for n in [entry["image"], *entry.get("fixed", [])])
    missing = [n for n in names if not lab.there(n)]
    for name in names:
        print(f"{name}: {'missing' if name in missing else 'there'}")
    if args.build and missing:
        lab.build(missing)
        missing = [n for n in missing if not lab.there(n)]
        print(f"built, {len(missing)} are still missing")
    return 1 if missing else 0


def _dates(args: argparse.Namespace) -> int:
    """One small request for each fixed version of Debian, and the change log of CentOS Stream for each row of a whole release
    of Red Hat. The answers stay in the directory of the lists."""
    from .. import stream
    from ..front.published import HOSTS
    from ...config import FEED_HOSTS, HostPolicy
    from ...fetch import FetchError, HttpFetcher
    from .attacks.rows import day_file
    from .machine import own_rows

    lists = Path(args.lists)
    fetcher = HttpFetcher(policy=HostPolicy(feed_hosts=(*FEED_HOSTS, *HOSTS)), cache_dir=lists / "http", offline=False)
    new = old = missing = 0
    wanted = [tuple(text.split("=", 1)) for text in args.version]
    logs = {}
    for document in map(read_json, map(Path, args.rows)):
        logs |= {(r["package"], r["release"]): None for r in (document.get("applicability") or document)["rows"] if stream.has_one(r)}
        wanted += [(r["package"], r["fixed"]) for r in own_rows((document.get("applicability") or document)["rows"]) if r["distro"] == "debian" and r["package_kind"] == "source"]
    for source, version in dict.fromkeys(wanted):
        target = lists / day_file(source, version)
        if target.is_file():
            old += 1
        else:
            try:
                got = fetcher.get(f"https://snapshot.debian.org/mr/package/{source}/{quote(version, safe='')}/srcfiles?fileinfo=1", max_bytes=4 << 20, purpose="feed")
            except FetchError as exc:
                if exc.status != 404:
                    raise PipelineError(f"{source} {version}: {exc}") from exc
                missing += 1
                continue
            target.write_bytes(got.body)
            new += 1
    print(f"{new} days fetched, {old} were there, {missing} versions are not known to snapshot.debian.org")
    found = none = 0
    for package, major in logs:
        target = lists / stream.file_name(package, major)
        if not target.is_file():
            try:
                target.write_bytes(fetcher.get(stream.address(package, major), max_bytes=64 << 20, purpose="feed").body)
            except FetchError as exc:
                if exc.status not in (403, 404):
                    raise PipelineError(f"{package} in CentOS Stream {major}: {exc}") from exc
                none += 1
                continue
        found += 1
    if logs:
        print(f"{found} change logs of CentOS Stream are there, {none} packages have none")
    return 0


def register(commands: argparse._SubParsersAction) -> None:
    back = commands.add_parser("back", help="states, check, proof, attacks and score of a filled form")
    back.add_argument("cve", nargs="+")
    back.add_argument("--work", required=True, help="the work directory of the pipeline, with <CVE>/forge/form.json")
    back.add_argument("--scanner", help="scanner binary (default: PROVASET_BIN, else bin/provaset)")
    back.add_argument("--evaluator", help="lab/tools/evalmany built from the tree of the scanner")
    back.add_argument("--lists", help="directory with the published versions")
    back.add_argument("--lab", action="store_true", help="prove the states and attack the check on machines in containers")
    back.add_argument("--image-prefix", default="provaset-forge-lab")
    back.add_argument("--jobs", type=int, default=2)
    back.add_argument("--patience", type=int, default=60, metavar="MINUTES", help="how long the lab waits while the load is above 12, before it goes on with one container")
    back.set_defaults(func=_run)
    pictures = commands.add_parser("images", help="the images that the recipes of the lab need, and which are missing. Exit status 1: one is missing")
    pictures.add_argument("kit", nargs="*", help="only those of these recipes")
    pictures.add_argument("--build", action="store_true", help="build what is missing, about 200 MB each. The packages come from the archives of the distributions")
    pictures.add_argument("--image-prefix", default="provaset-forge-lab")
    pictures.set_defaults(func=_images)
    days = commands.add_parser("dates", help="fetch the day on which Debian published each fixed version, to see a row that ends too early")
    days.add_argument("rows", nargs="*", help="rows.json, or a detection")
    days.add_argument("--lists", required=True)
    days.add_argument("--version", action="append", default=[], metavar="SOURCE=VERSION", help="one more build")
    days.set_defaults(func=_dates)
