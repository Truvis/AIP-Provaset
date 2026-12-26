"""The provaforge command line. One subcommand per stage, plus run and keygen."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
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

    p = sub.add_parser("bundle", help="make row bundles for every supported release from the bulk feeds, with a change report")
    p.add_argument("--out", type=Path, default=Path("dist/bundles"), help="output directory, replaced as a whole (default: dist/bundles)")
    p.add_argument("--content", type=Path, default=Path("content"), help="directory of the release in use, to compare with and to keep bundles from (default: content)")
    p.add_argument("--downloads", type=Path, default=Path("work/feeds"), help="directory of the downloaded feed files (default: work/feeds)")
    p.add_argument("--only", action="append", default=[], metavar="FEED", help="read this feed only and keep the bundles of the others: debian, ubuntu, redhat, alpine or kev, repeatable")
    p.add_argument("--meta-from", default="redhat,debian", metavar="FEEDS", help="feeds that titles and severities come from, the first one goes first; ubuntu is possible and makes the files share-alike (default: redhat,debian)")
    p.add_argument("--accept-move", action="append", default=[], metavar="GROUP", help="a group that may move by more than 10%%, for example rows/debian-12 or meta, repeatable; the report names it")
    p.add_argument("--jobs", type=int, default=2, help="processes that parse the archives (default: 2)")
    p.add_argument("--offline", action="store_true", help="use the downloaded files only, whatever their age")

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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except PipelineError as exc:
        print(f"provaforge: error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"provaforge: error: {exc}", file=sys.stderr)
        return 2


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

    if args.command == "bundle":
        from .bundles.build import FEEDS, build
        from .bundles.download import Downloads

        downloads = Downloads(args.downloads, offline=args.offline)
        try:
            summary = build(
                args.out, downloads=downloads, content=args.content, only=tuple(args.only) or FEEDS,
                meta_from=tuple(name for name in args.meta_from.split(",") if name), accept_moves=args.accept_move, jobs=max(args.jobs, 1),
            )
        finally:
            downloads.close()
        _print(summary)
        # 1: the output is complete and usable, and a person has to look at something first.
        return 1 if summary["stops"] or any(state != "new" for state in summary["feeds"].values()) else 0

    if args.command in ("approve", "offer", "collect", "deliver"):
        return _version_data(args)

    if args.command == "release":
        from .release import load_signing_key, release

        key = None if args.index_out else load_signing_key(args.key_file)
        _print(
            release(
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
        )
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
        from .research import research

        fetcher, policy = _fetcher(args, scope)

        def action(cve_id: str) -> dict[str, Any]:
            bundle = research(args.work, cve_id, fetcher=fetcher, scope=scope, policy=policy, extra_urls=args.urls)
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
