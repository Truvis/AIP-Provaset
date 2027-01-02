"""The step of the person: "provaforge approve".

One person looks at the summary of a change report and decides whether a batch
of version data is released. This command shows the summary, asks on a terminal
and writes the answer to

    <content>/approvals/<start of the sha256 of the report>/approval.json
                                                            report.md

That folder is committed and merged. The step that signs reads it from the
reviewed checkout (signing.py) and believes nobody else.

There is no option for the name and none for a yes. Without a terminal nothing
is written, so no workflow, no script and no agent approves by accident. A
program that pretends to be a terminal could still do it. What stands against
that is the rule that a person merges, and the history of the repository, which
says who did. So an approval that is there already and is not merged is no
reason to merge: the person is asked whether it is their own.

An approval holds for the one release that follows the index in use. The file
says which version that was.
"""

from __future__ import annotations

import sys
import textwrap
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Callable

from . import signing
from .bundles import summary
from .bundles.manifest import APPROVE_DAYS
from .release import read_batch
from .signing import VOUCHES
from .util import PipelineError, parse_json, pretty_json, sha256_hex, write_bytes_atomic

YES = "approve"


def index_in_use(directory: Path) -> dict[str, Any]:
    """The index in a content directory, {} when there is none. The signature is checked when an index is built and signed, not here."""
    path = Path(directory) / signing.INDEX_FILE
    try:
        index = parse_json(path.read_bytes()) if path.is_file() else {}
        if not isinstance(index, dict) or index and type(index["content_version"]) is not int:
            raise ValueError
        return index
    except (OSError, ValueError, KeyError) as exc:
        raise PipelineError(f"{path} is no content index: {type(exc).__name__}") from None


def in_use(directory: Path) -> list[dict[str, Any]]:
    """The version data of the index in a content directory. The links to threat reports are no part of a batch."""
    return signing.feed_bundles(index_in_use(directory).get("bundles", []))


def version_in_use(directory: Path) -> int:
    """The content version of the index in a content directory, 0 when there is none."""
    return int(index_in_use(directory).get("content_version", 0))


@dataclass
class Found:
    """What is known about an approval that is there before this person has said anything."""

    merged: bool  # it stands on the default branch
    who: str  # who committed it and when, in words


def record(content: Path, text: bytes, name: str, day: date, accepted: list[str], version: int) -> Path:
    """Write what a person has decided, and read it back the way the signing step does. Returns the folder.

    version is the content version of the release in use, 0 when there is none.
    """
    digest = sha256_hex(text)
    try:
        report = signing.read_report(text)
        directory = signing.approval_dir(content, digest)
        document = {
            "format": signing.APPROVAL_FORMAT,
            "approved_by": name,
            "approved_on": day.isoformat(),
            "content_version": version,
            "vouches_for": VOUCHES,
            "report_sha256": digest,
            "accepted": sorted(accepted),
            "files": [{"path": path, "sha256": numbers[0]} for path, numbers in report["files"].items()],
        }
        write_bytes_atomic(directory / signing.REPORT_FILE, text)
        write_bytes_atomic(directory / signing.APPROVAL_FILE, pretty_json(document))
        try:
            signing.read_approval(directory)
        except signing.SigningError:
            (directory / signing.APPROVAL_FILE).unlink()
            raise
    except signing.SigningError as exc:
        raise PipelineError(str(exc)) from None
    return directory


def approve(
    bundles: Path, content: Path, in_use_dir: Path, *, version: int | None = None, show: bool = False, report_at: Path | None = None,
    found: Callable[[Path], Found] | None = None, today: date | None = None,
    ask: Callable[[str], str] = input, say: Callable[[str], None] = print, terminal: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Show the summary of a batch and ask a person. Writes the approval only after a yes.

    The report is made again from the files first, so the person reads about
    exactly these files, whoever made the report. show only shows it. report_at
    is the folder of approvals of a checkout that has the report already.
    version is the content version of the release in use, by default the one in
    in_use_dir. found tells where an approval comes from that is there already.
    """
    today = today or date.today()
    version = version_in_use(in_use_dir) if version is None else version
    _, text, _ = read_batch(bundles, in_use_dir, in_use(in_use_dir), today=today, oldest=APPROVE_DAYS)
    digest = sha256_hex(text)
    if not show and not (terminal or (lambda: sys.stdin.isatty() and sys.stdout.isatty()))():
        raise PipelineError(
            "this step asks a person and needs a terminal, and there is none. Nothing was approved. "
            "Run provaforge approve yourself in a terminal. No option says yes for you. --show only shows the summary"
        )
    say(summary.plain(summary.of_report(text)))
    say(f"The full report: {((Path(report_at) / digest[:16] if report_at else Path(bundles)) / signing.REPORT_FILE).as_posix()}")
    result = {"report_sha256": digest, "approved": False, "folder": None}
    if show:
        return result
    try:
        already = signing.find_approval(content, digest)
    except signing.SigningError as exc:
        say(f"\nThere is an approval for this report that cannot be used: {exc}")
        already = None
    if already and already["content_version"] != version:
        say(f"\n{already['approved_by']} has approved this report on {already['approved_on']}, while another release was in use. An approval holds for the next release only, so it needs a new one.")
        already = None
    if already:
        done = {**result, "approved": True, "folder": str(already["directory"])}
        where = found(already["directory"]) if found else Found(False, "It lies in this folder")
        said = f"{already['approved_by']} has approved this report on {already['approved_on']}."
        if where.merged:
            say(f"\n{said} It is merged. There is nothing left to do here.")
            return {**done, "merged": True}
        say("\n" + textwrap.fill(f"SOMEBODY HAS APPROVED THIS REPORT ALREADY. The file says: {said} {where.who}. A program can write such a file too, so only you can say whether it is right.", 100, break_long_words=False, break_on_hyphens=False))
        try:
            mine = ask("Did you write this approval yourself, or did its author tell you about it? Type yes, or Enter alone: ").strip().lower() == "yes"
        except EOFError:
            mine = False
        if mine:
            return done
        say("\nThen do not merge it. Close the pull request, delete its branch, and find out who made the file. A new offer comes with the next run.")
        return result

    report = signing.read_report(text)
    accepted: list[str] = []
    try:
        for group in report["over_limit"]:
            short = group.removesuffix(".jsonl.gz")
            say(f"\nMORE CHANGED THAN USUAL: {summary.system(group)}. The reason stands above, under \"What is unusual\".")
            if ask(f"To accept this change, type its name, {short}. Enter alone stops: ").strip() not in (group, short):
                say("\nStopped. Nothing was approved.")
                return result
            accepted.append(group)
        say("\nWHAT YOU VOUCH FOR")
        say(textwrap.fill(f'With your name you say: "{VOUCHES}"', 100, break_on_hyphens=False) + "\n")
        name = " ".join(ask("Your name, as it goes into every report: ").split())
        if not signing.is_name(name):
            say("\nThat is no name. Nothing was approved.")
            return result
        if ask(f"{name}, type {YES} to approve. Anything else stops: ").strip().lower() != YES:
            say("\nStopped. Nothing was approved.")
            return result
    except EOFError:
        say("\nStopped. Nothing was approved.")
        return result
    directory = record(content, text, name, today, accepted, version)
    say(f"\nWritten: {(directory / signing.APPROVAL_FILE).as_posix()}")
    return {**result, "approved": True, "folder": str(directory)}
