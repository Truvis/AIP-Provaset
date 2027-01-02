"""The provaforge command line. One subcommand per stage, plus run and keygen."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Any

from . import __version__
from .config import EFFORT_LEVELS, HostPolicy, Settings
from .util import PipelineError


def _print(value: Any) -> None:
    json.dump(value, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--work", type=Path, default=Path("work"), help="work directory (default: work)")
    parser.add_argument("--scope", type=Path, default=None, help="YAML scope file of packages and products")


def _add_fetch(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--refresh", action="store_true", help="ignore the HTTP cache")
    group.add_argument("--offline", action="store_true", help="read the HTTP cache of the work directory only, whatever its age; open no connection to a feed or an advisory page")


def _add_ids(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", dest="ids", action="append", default=[], metavar="CVE", help="CVE id, repeatable; default: the candidates of the last discover")


def _add_model(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--backend", choices=("anthropic", "replay", "record"), default=None, help="model backend (default: PROVAFORGE_BACKEND or anthropic)")
    parser.add_argument("--replay-dir", type=Path, default=None, help="directory of recorded responses for replay and record")
    parser.add_argument("--model", default=None, help="model id (default: PROVAFORGE_MODEL or claude-opus-5-6)")
    parser.add_argument("--effort", choices=EFFORT_LEVELS, default=None, help="thinking effort (default: PROVAFORGE_EFFORT or medium)")
    parser.add_argument("--no-refusal-fallback", action="store_true", help="do not ask the API to retry a declined request on its fallback model")


def _add_provaset(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--provaset-bin", default=None, help="path of the provaset binary (default: PROVASET_BIN)")
    parser.add_argument("--require-provaset", action="store_true", help="fail when the provaset binary is absent instead of skipping lint and tests")


def _add_missing_feeds(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--allow-missing-feeds", action="store_true", help="go on when a structured feed or the KEV catalogue could not be read; the gap is named in the report and the pull request")


def _add_unlinted(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--allow-unlinted", action="store_true", help="publish a detection that provaset lint and provaset test have not passed")


def _add_remote(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo", type=Path, default=Path("."), help="git working copy (default: this directory)")
    parser.add_argument("--remote", default=None, help="name or address of the remote (default: origin)")
    parser.add_argument("--base", default=None, help="the default branch (default: what the remote says)")
    parser.add_argument("--no-fetch", action="store_true", help="read the branches as the last git fetch left them, and contact nobody")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="provaforge", description="Content pipeline for the provaset scanner.")
    parser.add_argument("--version", action="version", version=f"provaforge {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("discover", help="list candidate CVE ids")
    _add_common(p)
    p.add_argument("--source", choices=("ids", "kev", "delta"), required=True)
    p.add_argument("--id", dest="ids", action="append", default=[], metavar="CVE")
    p.add_argument("--since", default=None, help="delta: only log runs after this RFC 3339 time")
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--max-records", type=int, default=300, help="delta: most CVE records to examine in one run")
    _add_fetch(p)

    p = sub.add_parser("research", help="gather the evidence bundle")
    _add_common(p)
    _add_ids(p)
    p.add_argument("--url", dest="urls", action="append", default=[], help="extra advisory URL on an allowlisted host, repeatable")
    p.add_argument("--lists", type=Path, default=None, metavar="DIR", help="add what the lists of provaforge lists build say about the CVE, for the reviewer")
    p.add_argument("--no-repairs", action="store_true", help="do not fetch the change in the source that ended the flaw (with git, one commit)")
    _add_fetch(p)

    p = sub.add_parser("rows", help="build version rows from the structured feeds")
    _add_common(p)
    _add_ids(p)

    p = sub.add_parser("extract", help="draft exposure logic with the model, twice, and compare")
    _add_common(p)
    _add_ids(p)
    _add_model(p)
    p.add_argument("--accept", choices=("a", "b"), default=None, help="resolve a disagreement by accepting one recorded run")
    p.add_argument("--reviewer", default="", help="name of the person accepting a run")

    p = sub.add_parser("assemble", help="build and validate the detection JSON")
    _add_common(p)
    _add_ids(p)
    _add_provaset(p)
    p.add_argument("--rows-only", action="store_true", help="ignore the model draft and build a T2 detection")
    _add_missing_feeds(p)

    p = sub.add_parser("publish", help="commit to a proposal branch and open a pull request")
    _add_common(p)
    _add_ids(p)
    p.add_argument("--repo", type=Path, default=Path("."), help="git working copy of the content repository")
    p.add_argument("--base", default=None, help="branch to propose against (default: the default branch)")
    p.add_argument("--no-push", action="store_true")
    p.add_argument("--no-pr", action="store_true")
    _add_unlinted(p)

    p = sub.add_parser("sources", help="the register of lists and feeds: check them politely, or write docs/SOURCES.md")
    what = p.add_subparsers(dest="what", required=True, metavar="ACTION")
    q = what.add_parser("check", help="ask whether the sources still answer, with the same terms and the same form. Opens connections")
    q.add_argument("--id", dest="ids", action="append", default=[], metavar="ID", help="look at this source only, repeatable (default: every source in use)")
    q.add_argument("--every-open", action="store_true", help="look at the open sources that are not in use too")
    q.add_argument("--out", type=Path, default=None, metavar="FILE", help="write the report to this file as well")
    q = what.add_parser("doc", help="write the readable register")
    q.add_argument("--out", type=Path, default=None, metavar="FILE", help="default: docs/SOURCES.md of the repository")
    q.add_argument("--check", action="store_true", help="write nothing and end with 1 when the file is not the one of the register")

    p = sub.add_parser("lists", help="lists of public facts: end of support, attacked flaws, KB numbers, libraries, malware, names, settings")
    what = p.add_subparsers(dest="what", required=True, metavar="ACTION")
    q = what.add_parser("build", help="fetch the sources and write the lists with a report of the changes")
    q.add_argument("--out", type=Path, default=Path("dist/lists"), help="output directory, replaced as a whole (default: dist/lists)")
    q.add_argument("--downloads", type=Path, default=Path("work/feeds"), help="directory of the downloaded files (default: work/feeds)")
    q.add_argument("--only", action="append", default=[], metavar="LIST", help="make this list only and keep the others, repeatable")
    q.add_argument("--accept-move", action="append", default=[], metavar="LIST", help="this list may shrink by more than a tenth, repeatable")
    q.add_argument("--offline", action="store_true", help="use the downloaded files and open no connection")
    q.add_argument("--jobs", type=int, default=1, help="processes that read archives (default: 1)")
    q = what.add_parser("about", help="what the lists say about a CVE, with source and licence")
    q.add_argument("cve", nargs="+", metavar="CVE")
    q = what.add_parser("device", help="flaws of a controller, a building or a medical device in a version that the operator names. Asks nothing of the machine")
    q.add_argument("name", help="words of the product name, or an order number")
    q.add_argument("version", help="for example V7.1 SP2")
    q = what.add_parser("key", help="is the private half of a public key published? Reads a certificate, a public key in PEM or a line of an SSH host key")
    q.add_argument("file", nargs="+", type=Path, metavar="FILE")
    q = what.add_parser("next", help="attacked flaws that no detection and no row covers, the most urgent first")
    q.add_argument("--limit", type=int, default=50)
    q.add_argument("--ids", action="store_true", help="print the ids only, one per line")
    q.add_argument("--bundles", type=Path, default=None, metavar="DIR", help="count the rows of this output directory of provaforge bundle")
    a = what.add_parser("attacks", help="write the lists about attacks as attacks/<feed>.jsonl.gz, the form that the console reads (docs/ATTACK_LISTS.md)")
    a.add_argument("--out", type=Path, default=Path("dist/attack-lists"), help="output directory (default: dist/attack-lists)")
    a.add_argument("--bundles", type=Path, default=None, metavar="DIR", help="only flaws that a row of this output directory of provaforge bundle or a detection names")
    m = what.add_parser("rows", help="write the lists of the makers of programs as rows files for provaforge bundle --prepared")
    m.add_argument("--out", type=Path, required=True, metavar="DIR", help="output directory")
    m.add_argument("--records", type=Path, default=None, metavar="FILE", help="archive of the CVE List. What Apache and Atlassian say there about old versions is put beside their lists")
    r = what.add_parser("platforms", help="compare content/platforms.json with the list end-of-support. Changes nothing")
    for one in (*(a for a in what.choices.values() if a is not what.choices["build"]),):
        one.add_argument("--lists", type=Path, default=Path("dist/lists"), metavar="DIR", help="directory made by lists build (default: dist/lists)")
    for one in (q, a, r):
        one.add_argument("--content", type=Path, default=Path("content"))

    p = sub.add_parser("gather", help="fetch what is new about programs, Windows and network devices, and make their rows files for provaforge bundle --gathered")
    p.add_argument("--work", type=Path, default=Path("work/gather"), help="directory that keeps the downloads and the rows files between runs (default: work/gather)")
    p.add_argument("--only", action="append", default=[], metavar="KIND", help="only this kind: programs, windows or network, repeatable (default: all three)")
    p.add_argument("--accept-move", action="append", default=[], metavar="LIST", help="a list of a maker of programs that may shrink by more than 10%%, for example maker-tomcat, repeatable")
    p.add_argument("--offline", action="store_true", help="open no connection, and make the rows files again from what is on disk")

    p = sub.add_parser("bundle", help="make row bundles for every supported release from the bulk feeds, with a change report")
    p.add_argument("--out", type=Path, default=Path("dist/bundles"), help="output directory, replaced as a whole (default: dist/bundles)")
    p.add_argument("--content", type=Path, default=Path("content"), help="directory of the release in use, to compare with and to keep bundles from (default: content)")
    p.add_argument("--downloads", type=Path, default=Path("work/feeds"), help="directory of the downloaded feed files (default: work/feeds)")
    p.add_argument("--prepared", type=Path, action="append", default=[], metavar="DIR", help="take the files about Windows, systems, programs and libraries from this directory of python -m provaforge.cvelist, python -m provaforge.microsoft or provaforge lists rows, repeatable. Without it the ones in use stay")
    p.add_argument("--with-kernel-parts", action="store_true", help="take the file about the parts of the kernel that comes with the pipeline, unless a directory of --prepared has a newer one")
    p.add_argument("--with-applies", action="store_true", help="take the files about what flaws take that come with the pipeline, unless a directory of --prepared has the one of a release, and carry what was read about the kernel of Debian to its new builds")
    p.add_argument("--gathered", type=Path, default=None, metavar="DIR", help="the work directory of provaforge gather: take every file that it has made, and say in the report which maker did not answer")
    p.add_argument("--hold-back", action="store_true", help="for a run that nobody watches: a list that moved too much keeps its files in use, and the others go on. Without it the gate stops the batch as a whole")
    p.add_argument("--only", action="append", default=[], metavar="FEED", help="read this feed only and keep the bundles of the others: debian, ubuntu, redhat, alpine, almalinux, rocky, azurelinux, suse, amazon, elts, kev, the lists about attacks attack, ctid and vulnrichment, or prepared for none but the directories of --prepared, repeatable")
    p.add_argument("--meta-from", default="redhat,debian,suse", metavar="FEEDS", help="feeds that titles and severities come from, the first one goes first; ubuntu is possible and makes the files share-alike (default: redhat,debian,suse)")
    p.add_argument("--accept-move", action="append", default=[], metavar="GROUP", help="a group that may move by more than 10%%, for example rows/debian-12 or meta, or new for every file that the release in use does not have, repeatable; the report names it")
    p.add_argument("--jobs", type=int, default=2, help="processes that parse the archives (default: 2)")
    p.add_argument("--offline", action="store_true", help="use the downloaded files only, whatever their age")

    p = sub.add_parser("intel", help="link CVEs to the threat reports that prove their exploitation, with a change report (docs/INTEL.md)")
    p.add_argument("--content", type=Path, default=Path("content"), help="content directory; its intel/tti.json is written, its intel/tti-review.yaml is read (default: content)")
    p.add_argument("--work", type=Path, default=Path("work/intel"), help="directory for the cache and the change report (default: work/intel)")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--refresh", action="store_true", help="ask for every report again, also when the site map names no change")
    group.add_argument("--offline", action="store_true", help="use the cache only, whatever its age, and open no connection")
    group.add_argument("--check", action="store_true", help="only check the files in the content directory, read and write nothing else")
    p.add_argument("--pause", type=float, default=None, metavar="SECONDS", help="pause between two requests, at least 1 (default: 1)")
    p.add_argument("--accept-missing", action="store_true", help="go on although more than a tenth of the reports left the index")

    p = sub.add_parser("attacks", help="our own claims about attacks: look for their words in the pages, and make content/intel/provaset.json (docs/INTEL.md section 6)")
    p.add_argument("step", choices=("prove", "notes", "check"), help="prove: open the page of each claim that has no digest yet and look for its words. notes: write content/intel/provaset.json. check: only say what is ready and what waits")
    p.add_argument("--content", type=Path, default=Path("content"), help="content directory (default: content)")
    p.add_argument("--cache", type=Path, default=Path("work/attacks"), help="directory for the pages that were read (default: work/attacks)")
    p.add_argument("--again", action="store_true", help="prove: look up every claim, also those that were proved before")

    p = sub.add_parser("approve", help="the step of the person: show the summary of a batch of version data, ask on a terminal, and write the approval")
    p.add_argument("--bundles", type=Path, default=None, metavar="DIR", help="a batch made here by provaforge bundle. Default: the batch that is offered on the remote")
    p.add_argument("--in-use", type=Path, default=None, metavar="DIR", help="with --bundles: directory of the release that the batch was compared with (default: --content)")
    p.add_argument("--content", type=Path, default=Path("content"), help="content directory that gets approvals/<id>/approval.json (default: content)")
    p.add_argument("--show", action="store_true", help="only show the summary. Asks nothing and writes nothing")
    _add_remote(p)

    p = sub.add_parser("offer", help="offer a batch of version data: its files on a branch without history, its report as a pull request")
    p.add_argument("--bundles", type=Path, default=Path("dist/bundles"), metavar="DIR", help="made by provaforge bundle (default: dist/bundles)")
    p.add_argument("--content", type=Path, default=Path("content"), help="content directory of the default branch (default: content)")
    p.add_argument("--check", action="store_true", help="only say whether a new batch may be offered now")
    p.add_argument("--no-pr", action="store_true", help="push the branches and open no pull request")
    _add_remote(p)

    p = sub.add_parser("collect", help="get what git does not hold: the bundles in use, and the batch that a person approved and no release has taken")
    p.add_argument("--content", type=Path, default=Path("content"), help="content directory; the bundles in use are put there, where git ignores them (default: content)")
    p.add_argument("--out", type=Path, default=None, metavar="DIR", help="directory for the approved batch. Without it only the bundles in use are fetched")
    _add_remote(p)

    p = sub.add_parser("deliver", help="put the released index with all its files on the branch that scanners pull")
    p.add_argument("--content", type=Path, default=Path("content"), help="content directory with the signed index (default: content)")
    p.add_argument("--provaset-bin", default=None, help="path of the provaset binary (default: PROVASET_BIN)")
    _add_remote(p)

    p = sub.add_parser("release", help="rebuild and sign content/index.json")
    p.add_argument("--content", type=Path, default=Path("content"), help="content directory (default: content)")
    p.add_argument("--key-file", type=Path, default=None, help="signing key JSON (default: PROVAFORGE_SIGNING_KEY)")
    p.add_argument("--expires-days", type=int, default=14)
    p.add_argument("--min-engine", default="0.1.0")
    p.add_argument("--revoke", action="append", default=[], metavar="ID", help="detection id to revoke, repeatable")
    p.add_argument("--unrevoke", action="append", default=[], metavar="ID", help="detection id to take off the revoked list, repeatable")
    p.add_argument("--accept-unverified-previous", action="store_true", help="take the version and the revoked list from the existing index although its signature does not verify, after its key was removed")
    p.add_argument("--pending", type=Path, default=None, metavar="DIR", help="directory with index.json and index.json.sig of a release that is not merged yet; the new version is above it and its revocations are kept")
    p.add_argument("--index-out", type=Path, default=None, metavar="FILE", help="write the finished index unsigned to FILE and change nothing in the content directory; python -m provaforge.signing signs it")
    p.add_argument("--bundles", type=Path, default=None, metavar="DIR", help="row bundles made by provaforge bundle; they replace all bundles in use. A person has to have approved their report: provaforge approve. With --allow-unreviewed nobody has to, and the index then says that nobody did")
    p.add_argument("--drop-bundle", action="append", default=[], metavar="PATH", help="take a bundle out of the index in use, for example rows/debian-12.jsonl.gz, repeatable")
    p.add_argument("--revoke-row", action="append", default=[], metavar="ROW", help="take one row of a bundle back: CVE/distro/release/package, and /module:stream for a module, repeatable")
    p.add_argument("--unrevoke-row", action="append", default=[], metavar="ROW", help="take a row off the list of revoked rows, repeatable")
    p.add_argument("--kev", type=Path, default=None, metavar="FILE", help="CISA's known_exploited_vulnerabilities.json: count the attacked flaws that the content finds, before and after, and put the numbers into the result (python -m provaforge.attacked)")
    p.add_argument("--allow-unreviewed", action="store_true", help="development only: release detections that no person has reviewed, and bundles that no person has approved; needs a key whose id starts with dev-")
    _add_provaset(p)

    p = sub.add_parser("catalogue", help="check how the detections are sorted, and build the searchable catalogue and the coverage list")
    p.add_argument("--content", type=Path, default=Path("content"), help="source directory with detections, taxonomy.yaml and withdrawn.yaml (default: content)")
    p.add_argument("--check", action="store_true", help="only check, write nothing; exit status 1 when there is an error")
    p.add_argument("--index", type=Path, default=None, metavar="DIR", help="directory of a signed release: make the catalogue of its index. Default: a list of work in progress")
    p.add_argument("--bundles", type=Path, default=None, metavar="DIR", help="row bundles made by provaforge bundle, to count what the feeds cover")
    p.add_argument("--out", type=Path, default=Path("dist/catalogue"), help="output directory (default: dist/catalogue)")
    p.add_argument("--key-file", type=Path, default=None, help="signing key JSON (default: PROVAFORGE_SIGNING_KEY)")
    p.add_argument("--unsigned", action="store_true", help="write the catalogue without a signature, to look at it")

    p = sub.add_parser("devices", help="pack and sign the rules that say what a device is, for one signed release")
    p.add_argument("--content", type=Path, default=Path("content"), help="source directory with fingerprints/ (default: content)")
    p.add_argument("--index", type=Path, required=True, metavar="DIR", help="directory of the signed release that they belong to")
    p.add_argument("--out", type=Path, required=True, metavar="DIR", help="directory to write fingerprints.json and its signature to")
    p.add_argument("--key-file", type=Path, default=None, help="signing key JSON (default: PROVAFORGE_SIGNING_KEY)")
    p.add_argument("--allow-unreviewed", action="store_true", help="development only: also take rules that no person has read; needs a key whose id starts with dev-")

    p = sub.add_parser("run", help="run every stage for a batch of candidates")
    _add_common(p)
    p.add_argument("--source", choices=("ids", "kev", "delta"), required=True)
    p.add_argument("--id", dest="ids", action="append", default=[], metavar="CVE")
    p.add_argument("--since", default=None)
    p.add_argument("--limit", type=int, default=None, help="most candidates to process")
    p.add_argument("--dry-run", action="store_true", help="stop after assemble: no commit, no push, no pull request")
    p.add_argument("--rows-only", action="store_true", help="no model calls, T2 detections only")
    p.add_argument("--repo", type=Path, default=None)
    p.add_argument("--base", default=None)
    p.add_argument("--no-push", action="store_true")
    p.add_argument("--no-pr", action="store_true")
    _add_missing_feeds(p)
    _add_unlinted(p)
    _add_fetch(p)
    _add_model(p)
    _add_provaset(p)

    p = sub.add_parser("keygen", help="create a development signing key pair")
    p.add_argument("--out", type=Path, default=Path(".dev-keys"))
    p.add_argument("--key-id", default="dev-1")
    p.add_argument("--force", action="store_true")
    return parser


def _ids(args: argparse.Namespace) -> list[str]:
    from .discover import load_candidates
    from .util import require_cve_id

    if args.ids:
        return [require_cve_id(i.strip().upper()) for i in args.ids]
    return load_candidates(args.work)


def _fetcher(args: argparse.Namespace, scope):
    from .fetch import HttpFetcher
    from .workdir import WorkDir

    policy = HostPolicy(extra_advisory_hosts=scope.advisory_hosts)
    return HttpFetcher(policy, WorkDir(args.work).http_cache, refresh=args.refresh, offline=args.offline), policy


def _backend(args: argparse.Namespace, settings: Settings):
    from .model import make_backend

    name = args.backend or settings.backend
    return make_backend(
        name,
        replay_dir=args.replay_dir or settings.replay_dir,
        refusal_fallback=settings.refusal_fallback and not args.no_refusal_fallback,
    )


def _each(ids: list[str], action) -> tuple[list[dict[str, Any]], int]:
    """Run action for every id. One id failing does not stop the others."""
    results: list[dict[str, Any]] = []
    failures = 0
    for cve_id in ids:
        try:
            results.append({"id": cve_id, **action(cve_id)})
        except PipelineError as exc:
            from .model import ModelFatalError

            if isinstance(exc, ModelFatalError):
                raise
            failures += 1
            results.append({"id": cve_id, "status": "failed", "detail": str(exc)})
        except Exception as exc:
            failures += 1
            results.append({"id": cve_id, "status": "failed", "detail": f"unexpected {type(exc).__name__}: {exc}"[:500]})
    return results, failures


def _shipped_kernel_parts(args: argparse.Namespace, prepared: list[Path]) -> list[Path]:
    """The directory with the file that comes with the pipeline. Making it reads the sources of 19 kernels, so no machine of a customer does that."""
    if not args.with_kernel_parts or any((d / "kernel.jsonl.gz").is_file() for d in prepared):
        return []
    return [Path(__file__).parent / "data" / "kernel"]


def _shipped_applies(args: argparse.Namespace, prepared: list[Path], into: Path) -> list[Path]:
    """A directory with the files about what flaws take that come with the pipeline, packed."""
    if not args.with_applies:
        return []
    from .applies import write as applies
    from .bundles.model import FeedError

    there = {p.name for d in prepared for p in (d / "applies").glob("*.jsonl.gz")}
    sources = [p for p in sorted(applies.DATA.glob("*.jsonl")) if p.name + ".gz" not in there]
    try:
        applies.write(sources, into)
    except FeedError as exc:
        raise PipelineError(f"a file that comes with the pipeline cannot be used: {exc}") from None
    return [into] if sources else []


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except PipelineError as exc:
        print(f"provaforge: error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"provaforge: error: {exc}", file=sys.stderr)
        return 2
    except Exception:
        # 1 says "done, and somebody has to look at it". Whoever calls this may not take a program that broke off for that.
        traceback.print_exc()
        return 3


def _lists(args: argparse.Namespace) -> int:
    from .bundles.model import FeedError

    try:
        return _lists_action(args)
    except FeedError as exc:  # a file in a directory that somebody named is damaged or of another version
        raise PipelineError(str(exc)) from None


def _lists_action(args: argparse.Namespace) -> int:
    if args.what == "build":
        from .bundles.download import Downloads
        from .lists.build import build

        downloads = Downloads(args.downloads, offline=args.offline, pause_seconds=2)
        try:
            summary = build(args.out, downloads=downloads, only=tuple(args.only), accept_moves=tuple(args.accept_move), jobs=max(args.jobs, 1))
        finally:
            downloads.close()
        _print(summary)
        return 1 if summary["failed"] else 0

    from .lists import use
    from .util import utc_now

    lists = use.Lists(args.lists)
    if args.what == "about":
        _print([lists.about(cve.strip().upper()) for cve in args.cve])
        return 0
    if args.what == "device":
        found = use.device(lists, args.name, args.version)
        _print(found)
        return 0 if found["products"] else 1
    if args.what == "key":
        try:
            _print([{"file": str(path), **lists.key(path.read_bytes())} for path in args.file])
        except ValueError as exc:
            raise PipelineError(str(exc)) from None
        return 0
    if args.what == "next":
        work = use.next_work(lists, use.covered(args.content, args.bundles), max(args.limit, 0))
        if args.ids:
            print("\n".join(item["id"] for item in work))
        else:
            _print(work)
        return 0
    if args.what == "rows":
        from .lists import rows

        _print(rows.write(args.lists, args.out, archive=args.records))
        return 0
    if args.what == "attacks":
        from .lists import attacks

        named = use.covered(args.content, args.bundles) if args.bundles else None
        _print(attacks.write(lists, args.out, named.__contains__ if named is not None else lambda cve: True))
        return 0
    found = use.compare_platforms(lists, args.content, utc_now().date())
    _print(found)
    return 0


def _sources(args: argparse.Namespace) -> int:
    from . import register

    known = register.load()
    if args.what == "doc":
        from .sourcedoc import render

        out = args.out or register.find_register().parent.parent / "docs" / "SOURCES.md"
        text = render(known)
        if args.check:
            same = out.is_file() and out.read_text(encoding="utf-8") == text
            print(f"{out} is {'' if same else 'not '}the one of the register")
            return 0 if same else 1
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}")
        return 0

    from .sourcecheck import Finding, Visitor, check, choose

    def tell(finding: Finding) -> None:
        print(f"{'ok  ' if finding.fine else 'LOOK'} {finding.id}: list {finding.data} {finding.data_detail}; terms {finding.terms} {finding.terms_detail}".rstrip(), file=sys.stderr)

    visitor = Visitor()
    try:
        report = check(choose(known, ids=args.ids, every_open=args.every_open), visitor, each=tell)
    finally:
        visitor.close()
    if args.out is not None:
        from .util import write_json

        write_json(args.out, report)
    _print(report)
    return 1 if report["to_look_at"] else 0


def _version_data(args: argparse.Namespace) -> int:
    """approve, offer, collect and deliver: the way of version data from a batch to the scanners."""
    from . import deliver
    from .approval import approve
    from .publish import default_branch

    if args.command == "approve" and args.bundles is not None:
        result = approve(args.bundles, args.content, args.in_use or args.content, show=args.show)
        return 0 if result["approved"] or args.show else 1

    repo = deliver.Repo(args.repo, args.remote, fetch=not args.no_fetch)
    if args.command == "approve":
        if args.in_use is not None:
            raise PipelineError("--in-use belongs to --bundles. For an offered batch the data in use comes from the remote")
        with tempfile.TemporaryDirectory(prefix="provaforge-approve-") as scratch:
            base = args.base or default_branch(repo.path, repo.remote)
            batch, in_use, version = deliver.fetch_offer(repo, args.content, base, Path(scratch))
            result = approve(batch, args.content, in_use, version=version, show=args.show, report_at=Path(args.content) / "approvals", found=lambda folder: deliver.where_from(repo, base, folder))
        if result["approved"] and not args.show and not result.get("merged"):
            print(
                f"\nNow give it to the release:\n  git add {Path(result['folder']).as_posix()}\n  git commit -m \"content: approve version data\"\n  git push {repo.remote} HEAD:{deliver.OFFER}\n  git switch {base}\n"
                "Then look at the pull request. It is from this repository and not from a fork, and it has two files, both under content/approvals. Approve it there and merge it."
            )
        return 0 if result["approved"] or args.show else 1
    if args.command == "offer":
        if args.check:
            why = deliver.offer_state(repo, args.content)
            _print({"may_offer": not why, "why": why})
            return 0
        result = deliver.offer(repo, args.bundles, args.content, base=args.base or default_branch(repo.path, repo.remote), pull_request=not args.no_pr)
        _print({key: value for key, value in result.items() if key != "body"})
        return 0
    if args.command == "collect":
        _print(deliver.collect(repo, args.content, args.out) if args.out is not None else {"files_in_use_fetched": deliver.take_in_use(repo, args.content)})
        return 0
    _print(deliver.deliver(repo, args.content, provaset_bin=args.provaset_bin))
    return 0


def _dispatch(args: argparse.Namespace) -> int:
    from .scope import load_scope

    if args.command == "keygen":
        from .release import keygen

        _print(keygen(args.out, args.key_id, args.force))
        return 0

    if args.command == "sources":
        return _sources(args)

    if args.command == "lists":
        return _lists(args)

    if args.command == "gather":
        from .gather import kinds, run, steps

        asked = args.only or [kind for kind in kinds.KINDS if kind != kinds.LINUX]
        if wrong := sorted(set(asked) - {kinds.PROGRAMS, kinds.WINDOWS, kinds.NETWORK}):
            raise PipelineError(f"unknown kind: {', '.join(wrong)}. Known are programs, windows and network")
        result = run.gather(steps.Context(args.work, offline=args.offline, accept=tuple(args.accept_move)), asked)
        _print(result)
        return 1 if any(source["status"] != steps.NEW for source in result["sources"]) else 0

    if args.command == "bundle":
        from .bundles.build import FEEDS, build
        from .bundles.download import Downloads

        prepared, sources = args.prepared, []
        if args.gathered:
            from .gather import run, steps

            prepared, sources = [*prepared, *steps.directories_of(args.gathered)], (run.read(args.gathered) or {"sources": []})["sources"]
        downloads = Downloads(args.downloads, offline=args.offline, pause_seconds=1)
        try:
            with tempfile.TemporaryDirectory(prefix="provaforge-applies-") as packed:
                shipped = _shipped_kernel_parts(args, prepared) + _shipped_applies(args, prepared, Path(packed))
                summary = build(
                    args.out, downloads=downloads, content=args.content, only=tuple(f for f in args.only if f != "prepared") if args.only else FEEDS, prepared=prepared + shipped, sources=sources, hold_back=args.hold_back,
                    meta_from=tuple(name for name in args.meta_from.split(",") if name), accept_moves=args.accept_move, jobs=max(args.jobs, 1), carry_on=args.with_applies,
                )
        finally:
            downloads.close()
        _print(summary)
        # 1: the output is complete and usable, and a person has to look at something first.
        return 1 if summary["stops"] or summary["held_back"] or any(state != "new" for state in summary["feeds"].values()) else 0

    if args.command == "intel":
        from .intel import links
        from .util import utc_now

        if args.check:
            entries = links.index_entries(args.content, utc_now())
            _print({"file": str(args.content / links.PATH), "links": sum(e["records"] for e in entries), "sha256": entries[0]["sha256"] if entries else None})
            return 0
        from .intel.build import build
        from .intel.site import Site

        pause = {} if args.pause is None else {"pause": max(args.pause, 1.0)}
        site = Site(args.work, offline=args.offline, refresh=args.refresh, **pause)
        try:
            summary = build(args.content, args.work, site, accept_missing=args.accept_missing)
        finally:
            site.close()
        _print(summary)
        # 1: the links are written, and the change report has something to look at first.
        return 1 if summary["trouble"] else 0

    if args.command == "attacks":
        from .intel import notes
        from .util import utc_now

        problems: list[str] = []
        proved = 0
        if args.step == "prove":
            from .fetch import HttpFetcher
            from .intel.prove import policy, prove

            fetcher = HttpFetcher(policy(args.content), args.cache)
            try:
                proved, problems = prove(args.content, fetcher, utc_now(), again=args.again)
            finally:
                fetcher.close()
        document, waiting = notes.write(args.content, utc_now()) if args.step == "notes" else notes.make(args.content, utc_now())
        _print({"proved": proved, "problems": problems, "ready": [note["id"] for note in (document or {"notes": []})["notes"]], "waiting": waiting})
        return 1 if problems else 0

    if args.command in ("approve", "offer", "collect", "deliver"):
        return _version_data(args)

    if args.command == "release":
        from .release import load_signing_key, release

        if args.kev and args.index_out:
            raise PipelineError("--kev counts what is in the content directory, and --index-out leaves that as it is. Run python -m provaforge.attacked after the signing")
        key = None if args.index_out else load_signing_key(args.key_file)
        if args.kev:
            from . import attacked

            before = attacked.count(args.kev, args.content) if (args.content / "index.json").is_file() else None
        done = release(
            args.content,
            key=key,
            expires_days=args.expires_days,
            min_engine=args.min_engine,
            revoke=args.revoke,
            unrevoke=args.unrevoke,
            allow_unreviewed=args.allow_unreviewed,
            provaset_bin=args.provaset_bin,
            require_provaset=args.require_provaset,
            accept_unverified_previous=args.accept_unverified_previous,
            pending=args.pending,
            index_out=args.index_out,
            bundles=args.bundles,
            drop_bundles=args.drop_bundle,
            revoke_rows=args.revoke_row,
            unrevoke_rows=args.unrevoke_row,
        )
        if args.kev:
            done["attacked"] = attacked.change(before, attacked.count(args.kev, args.content))
        _print(done)
        return 0

    if args.command == "catalogue":
        if args.check:
            from .taxonomy import check

            result = check(args.content)
            _print({"detections": len(result.detections), "withdrawn": len(result.withdrawn), "errors": result.errors, "warnings": result.warnings})
            return 1 if result.errors else 0
        from .contentlist import build
        from .release import load_signing_key

        key = None if args.unsigned else load_signing_key(args.key_file)
        _print(build(args.content, args.out, key=key, index_dir=args.index, bundles=args.bundles))
        return 0

    if args.command == "devices":
        from .devicerules import pack
        from .release import load_signing_key

        _print(pack(args.content, args.index, args.out, key=load_signing_key(args.key_file), allow_unreviewed=args.allow_unreviewed))
        return 0

    settings = Settings.from_env()
    scope = load_scope(args.scope)

    if args.command == "discover":
        from .discover import discover

        fetcher = None
        if args.source != "ids":
            fetcher, _ = _fetcher(args, scope)
        result = discover(
            args.work, source=args.source, scope=scope, ids=args.ids, fetcher=fetcher,
            since=args.since, limit=args.limit, max_records=args.max_records,
        )
        _print(result)
        return 0

    if args.command == "research":
        from .repairs import Git
        from .research import research
        from .workdir import WorkDir

        fetcher, policy = _fetcher(args, scope)
        repair = None if args.no_repairs else Git(WorkDir(args.work).http_cache, offline=args.offline)

        def action(cve_id: str) -> dict[str, Any]:
            bundle = research(args.work, cve_id, fetcher=fetcher, scope=scope, policy=policy, extra_urls=args.urls, lists=args.lists, repair=repair)
            counts: dict[str, int] = {}
            for item in bundle["items"]:
                counts[item["status"]] = counts.get(item["status"], 0) + 1
            return {"status": "ok", "items": counts}

        results, failures = _each(_ids(args), action)
        _print(results)
        return 1 if failures else 0

    if args.command == "rows":
        from .rows import rows

        def action(cve_id: str) -> dict[str, Any]:
            built = rows(args.work, cve_id, scope=scope)
            return {"status": "ok", "rows": len(built["rows"]), "skipped": len(built["skipped"])}

        results, failures = _each(_ids(args), action)
        _print(results)
        return 1 if failures else 0

    if args.command == "extract":
        from .extract import STATUS_ACCEPTED, STATUS_AGREED, accept_run, extract

        if args.accept:
            results, failures = _each(_ids(args), lambda cve_id: accept_run(args.work, cve_id, args.accept, args.reviewer))
        else:
            backend = _backend(args, settings)

            def action(cve_id: str) -> dict[str, Any]:
                return extract(
                    args.work, cve_id, backend=backend, model=args.model or settings.model,
                    effort=args.effort or settings.effort, max_tokens=settings.max_tokens,
                )

            results, failures = _each(_ids(args), action)
        _print(results)
        blocked = [r for r in results if r.get("status") not in (STATUS_AGREED, STATUS_ACCEPTED)]
        return 1 if failures or blocked else 0

    if args.command == "assemble":
        from .assemble import assemble

        results, failures = _each(
            _ids(args),
            lambda cve_id: assemble(
                args.work, cve_id, scope=scope, rows_only=args.rows_only,
                provaset_bin=args.provaset_bin or settings.provaset_bin, require_provaset=args.require_provaset,
                allow_missing_feeds=args.allow_missing_feeds,
            ),
        )
        _print(results)
        return 1 if failures else 0

    if args.command == "publish":
        from .publish import publish

        results, failures = _each(
            _ids(args),
            lambda cve_id: publish(
                args.work, cve_id, repo=args.repo, base=args.base, push=not args.no_push, pull_request=not args.no_pr,
                allow_unlinted=args.allow_unlinted,
            ),
        )
        _print(results)
        return 1 if failures else 0

    if args.command == "run":
        from .run import run

        fetcher, _ = _fetcher(args, scope)
        backend = None if args.rows_only else _backend(args, settings)
        summary = run(
            args.work, source=args.source, scope=scope, fetcher=fetcher, backend=backend,
            model=args.model or settings.model, effort=args.effort or settings.effort, max_tokens=settings.max_tokens,
            ids=args.ids, since=args.since, limit=args.limit, dry_run=args.dry_run, rows_only=args.rows_only,
            repo=args.repo, base=args.base, push=not args.no_push, pull_request=not args.no_pr,
            provaset_bin=args.provaset_bin or settings.provaset_bin, require_provaset=args.require_provaset,
            allow_missing_feeds=args.allow_missing_feeds, allow_unlinted=args.allow_unlinted,
        )
        _print(summary)
        if summary["fatal"]:
            return 2
        done = {"published", "assembled"}
        return 0 if all(r["status"] in done for r in summary["results"]) else 1

    raise PipelineError(f"unknown command {args.command!r}")


if __name__ == "__main__":
    sys.exit(main())
