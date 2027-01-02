"""python -m provaforge.forge back: one flaw from its form to its score."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from urllib.parse import quote
from typing import Any

from ...util import PipelineError, info, read_json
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


def lab_of(args: argparse.Namespace, scanner: Scanner | None, *, always: bool = False) -> Any:
    if not (args.lab or always):
        return None
    from .container import Lab

    return Lab(scanner, image_prefix=args.image_prefix, name_prefix=getattr(args, "name_prefix", "provaset-forge"), jobs=args.jobs, patience=args.patience * 60)


def _dress(check: dict[str, Any], evidence: Any, claims: dict[str, Any], form: dict[str, Any]) -> dict[str, Any]:
    """What only the evidence knows, and a test for each bound of the rows, both made by the front half."""
    from ..front import build

    out = build.dress(check, evidence, claims, form)
    # A check holds 64 tests. Some places stay free for those that steps.strengthen needs, or a change of the condition could pass unnoticed.
    free = build.MAX_TESTS - len(out["tests"]) - (KEPT_FREE if out["exposure"] is not None else 0)
    out["tests"] = out["tests"] + [t | {"_allowed": [t["expect"]["verdict"]]} for t in build.row_tests(out, max(free, 0))]
    return out


KEPT_FREE = 12


def _run(args: argparse.Namespace) -> int:
    scanner = scanner_of(args)
    if not args.lab:
        for cve in args.cve:
            _one(args, cve, scanner)
        return 0
    from . import space

    with space.alone(args.name_prefix):
        space.tidy(args.name_prefix)
        for cve in args.cve:
            made: list[str] = []
            try:
                made = _pictures(args, cve)
                _one(args, cve, scanner)
            finally:
                if not args.keep_images:
                    space.remove(args.image_prefix, cve)
                    for name in made:
                        subprocess.run(["docker", "rmi", name], capture_output=True, check=False)
    return 0


def _pictures(args: argparse.Namespace, cve: str) -> list[str]:
    """Makes the images that the lab needs for this flaw and does not have. Without one its states stay unproven, and that is said."""
    from . import kits, on_demand, space

    where = engine.forge_dir(Path(args.work), cve)
    form = read_json(where.form)
    if args.lists:
        try:
            on_demand.ready(where, form, Path(args.lists), args.image_prefix, args.name_prefix, make=True)
        except PipelineError as exc:
            info(f"{cve}: no images of its own: {exc}")
    made, known = [], where.root / "images.json"
    wanted = dict.fromkeys(n for kit in kits.for_form(form, read_json(known) if known.is_file() else None) if kit.name in args.kit or not args.kit for n in [kit.image, *kit.fixed])
    lab = lab_of(args, None)
    lab.images |= {name: picture["tag"] for name, picture in (read_json(known) if known.is_file() else {}).items()}
    for name in wanted:
        if not lab.there(name):
            try:
                space.need(args.name_prefix, args.image_prefix, cve, on_demand.ROOM)
                lab.build([name])
                space.mark(lab.tag(name), cve)
                made.append(lab.tag(name))
            except PipelineError as exc:
                info(f"{cve}: no image {name}: {exc}")
    return made


def _one(args: argparse.Namespace, cve: str, scanner: Scanner) -> None:
    from ..front import review

    where = engine.forge_dir(Path(args.work), cve)
    form, made = read_json(where.form), where.root / "images.json"
    options = engine.options_of(form, read_json(where.claims) if where.claims.is_file() else None, Published(Path(args.lists) if args.lists else None), lab_of(args, scanner),
                                read_json(made) if made.is_file() else None)
    options.kits = [kit for kit in options.kits if not args.kit or kit.name in args.kit]
    options.dress, options.review = _dress, review.write
    if options.lab is not None:
        options.lab.kept = where.root / "lab"
    path = engine.run(Path(args.work), cve, scanner, options=options)
    score = read_json(path)
    print(f"{cve}: {score['decision'].replace('_', ' ')}, {score['tier'] or 'no tier'}. {score['tier_why']}")
    print(f"  {where.page}")


def _clean(args: argparse.Namespace) -> int:
    """Takes away what runs of the lab left here: containers and directories of runs that ended, and the images of flaws."""
    from . import space

    before = space.free()
    if args.look:
        print(json.dumps(space.report(args.name_prefix, args.image_prefix), indent=2))
        return 0
    gone = space.tidy(args.name_prefix)
    images = space.remove(args.image_prefix)
    if args.cache:
        subprocess.run(["docker", "builder", "prune", "-af"], capture_output=True, check=False)
    after = space.free()
    print(f"{gone} remains of old runs and {images} images are gone. {before:.1f} GB were free, now {after:.1f} GB")
    return 0 if after >= space.MIN_FREE else 1


def _images(args: argparse.Namespace) -> int:
    if args.cve:
        if not (args.work and args.lists):
            raise PipelineError("--for needs --work and --lists")
        from . import on_demand, space

        where = engine.forge_dir(Path(args.work), args.cve)
        with space.alone(args.name_prefix):
            missing = on_demand.ready(where, read_json(where.form), Path(args.lists), args.image_prefix, args.name_prefix, make=args.build)
        return 1 if missing else 0
    from .container import Lab
    from .kits import recipes

    lab = Lab(None, image_prefix=args.image_prefix)  # type: ignore[arg-type] - nothing is scanned here
    names = dict.fromkeys(n for kit, entry in recipes().items() if (not args.kit or kit in args.kit) and entry.get("release") for n in [entry["image"], *entry.get("fixed", [])])
    missing = [n for n in names if not lab.there(n)]
    for name in names:
        print(f"{name}: {'missing' if name in missing else 'there'}")
    if args.build and missing:
        lab.build(missing)
        missing = [n for n in missing if not lab.there(n)]
        print(f"built, {len(missing)} are still missing")
    return 1 if missing else 0


def _dates(args: argparse.Namespace) -> int:
    """Every version that Debian and Ubuntu published of the sources in the rows, one small request for each fixed version of
    Debian, and the change log of CentOS Stream for each row of a whole release of Red Hat. All of it stays in the directory of the lists."""
    from .. import stream
    from ..front.published import HOSTS, MAX_PAGES, launchpad_url, snapshot_url
    from ...config import FEED_HOSTS, HostPolicy
    from ...fetch import FetchError, HttpFetcher
    from .attacks.rows import day_file
    from .machine import own_rows

    lists = Path(args.lists)
    fetcher = HttpFetcher(policy=HostPolicy(feed_hosts=(*FEED_HOSTS, *HOSTS)), cache_dir=lists / "http", offline=False)
    new = old = missing = lists_new = 0
    wanted = [tuple(text.split("=", 1)) for text in args.version]
    logs = {}
    for document in map(read_json, map(Path, args.rows)):
        logs |= {(r["package"], r["release"]): None for r in (document.get("applicability") or document)["rows"] if stream.has_one(r)}
        wanted += [(r["package"], r["fixed"]) for r in own_rows((document.get("applicability") or document)["rows"]) if r["distro"] == "debian" and r["package_kind"] == "source"]
        for row in (document.get("applicability") or document)["rows"]:
            distro, source = row["distro"], row["package"]
            # Ubuntu has dozens of kernels with thousands of builds each, and the attacks on a kernel do not ask for them.
            if row["package_kind"] != "source" or distro not in ("debian", "ubuntu") or distro == "ubuntu" and source.startswith("linux"):
                continue
            url, page = snapshot_url(source) if distro == "debian" else launchpad_url(source), 0
            while url and page < MAX_PAGES:
                target = lists / (f"snapshot-{source}.json" if distro == "debian" else f"launchpad-{source}-{page}.json")
                if not target.is_file():
                    try:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(fetcher.get(url, max_bytes=64 << 20, purpose="feed").body)
                        lists_new += 1
                    except FetchError as exc:
                        if exc.status != 404:
                            raise PipelineError(f"{source}: {exc}") from exc
                        target.write_text('{"result": [], "entries": []}', encoding="utf-8")
                url, page = read_json(target).get("next_collection_link") if distro == "ubuntu" else None, page + 1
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
    print(f"{lists_new} lists of published versions fetched")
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
    back.add_argument("--name-prefix", default="provaset-forge", help="what the names of the containers begin with")
    back.add_argument("--jobs", type=int, default=2)
    back.add_argument("--patience", type=int, default=60, metavar="MINUTES", help="how long the lab waits while the load is above 12, before it goes on with one container")
    back.add_argument("--kit", action="append", default=[], help="with --lab: only this recipe. Can be given more than once")
    back.add_argument("--keep-images", action="store_true", help="with --lab: leave the images that were made for this flaw. Otherwise they go, and so does what a run left that was cut off")
    back.set_defaults(func=_run)
    pictures = commands.add_parser("images", help="the images that the recipes of the lab need, and which are missing. Exit status 1: one is missing")
    pictures.add_argument("kit", nargs="*", help="only those of these recipes")
    pictures.add_argument("--for", dest="cve", default=None, metavar="CVE", help="the images with the builds of this flaw, made from its version rows")
    pictures.add_argument("--work", default=None, help="with --for: the work directory of the pipeline")
    pictures.add_argument("--lists", default=None, help="with --for: directory with the published versions")
    pictures.add_argument("--build", action="store_true", help="build what is missing, about 200 MB each. The packages come from the archives of the distributions")
    pictures.add_argument("--image-prefix", default="provaset-forge-lab")
    pictures.add_argument("--name-prefix", default="provaset-forge")
    pictures.set_defaults(func=_images)
    clean = commands.add_parser("clean", help="take away what the lab left on this machine. Exit status 1: the disk is still too full for the lab")
    clean.add_argument("--look", action="store_true", help="only say what there is")
    clean.add_argument("--cache", action="store_true", help="also empty the build cache of Docker. Only where nobody else uses this Docker")
    clean.add_argument("--image-prefix", default="provaset-forge-lab")
    clean.add_argument("--name-prefix", default="provaset-forge")
    clean.set_defaults(func=_clean)
    days = commands.add_parser("dates", help="fetch what back --lists reads: every published version of the sources in the rows, the day of each fixed version of Debian, and the change logs of CentOS Stream")
    days.add_argument("rows", nargs="*", help="rows.json, or a detection")
    days.add_argument("--lists", required=True)
    days.add_argument("--version", action="append", default=[], metavar="SOURCE=VERSION", help="one more build")
    days.set_defaults(func=_dates)
