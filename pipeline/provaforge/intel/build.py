""""provaforge intel": read the site, apply the rule, write the links and the change report.

Nothing is written when the index, the feed or the site map cannot be read, when the site
seems to have gone back in time, or when a tenth of its reports is missing. One report
that cannot be read does not stop the others: what is known of it stays, and the change
report names it.

The same state of the site, of the review file and of the links in use gives the same
bytes. A link that did not change keeps the time at which it was read first.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from .. import config
from ..fetch import FetchError
from ..util import PipelineError, info, parse_rfc3339, pretty_json, sha256_hex, write_bytes_atomic
from . import links as links_file
from . import report, review
from .links import PERSON, RULE
from .rule import NEVER, PROVEN, WAITS, Decision, decide
from .site import Listed, Read, Site, SiteStopped, report_requests

REPORT_FILE = "report.md"
# The index of a site that is being rebuilt can be cut off. Its reports would seem to be gone.
MAX_MISSING = 0.10


def _link(listed: Listed, read: Read, decision: Decision, confirmed: dict[str, Any] | None) -> dict[str, Any]:
    activity = decision.activity
    link: dict[str, Any] = {
        "id": decision.cve, "report": listed.report, "title": read.head.title, "url": listed.page, "activity": activity.words,
    }
    if activity.last_reported:
        link["last_reported"] = activity.last_reported
    link |= {"as_of": activity.as_of, "proofs": list(decision.proofs), "made_by": PERSON if confirmed else RULE}
    if confirmed:
        link |= {"confirmed_by": confirmed["confirmed_by"], "confirmed_on": confirmed["confirmed_on"]}
    return link | {"read_at": read.read_at}


def _confirmation_problem(decision: Decision, read: Read, confirmed: dict[str, Any]) -> str:
    """Why a confirmed link still waits, "" when it can be made."""
    if confirmed["statement"] != decision.statement:
        return f"{confirmed['confirmed_by']} confirmed it on {confirmed['confirmed_on']}, and the report says something else since then"
    if decision.activity.problem or not decision.activity.as_of or not read.head.title:
        return "it was confirmed, and the title or the dates of the report cannot be read"
    if not decision.proofs:
        return "it was confirmed, and the report gives no address as proof that Provaset can name"
    return ""


def build(content: Path, work: Path, site: Site, *, accept_missing: bool = False) -> dict[str, Any]:
    """Write <content>/intel/tti.json and <work>/report.md. Returns a summary."""
    directory, work = Path(content) / links_file.DIRECTORY, Path(work)
    decided = review.load(directory, site.clock())
    old = links_file.load(directory)
    old_links = {links_file.key_of(link): link for link in old["links"]} if old else {}
    try:
        site.open()
        feed_time, in_feed = site.feed()
        listed, trouble = site.reports()
        if old and parse_rfc3339(feed_time) < parse_rfc3339(old["feed_time"]):
            raise PipelineError(f"the site was built at {feed_time}, and the links in use are from {old['feed_time']}. Scanners refuse data that goes back, so nothing was changed")
        if old and len(listed) < old["reports"] * (1 - MAX_MISSING) and not accept_missing:
            raise PipelineError(f"the index lists {len(listed)} reports, and it had {old['reports']}. Nothing was changed. When that is right, use --accept-missing")
        missing = sorted(in_feed - {item.page for item in listed})
        trouble += [f"{page} is in the feed and cannot be found in the index" for page in missing]

        links: list[dict[str, Any]] = []
        waiting: list[dict[str, Any]] = []
        never: list[dict[str, Any]] = []
        refused: list[dict[str, Any]] = []
        why_gone: dict[tuple[str, str], str] = {}
        elsewhere: dict[str, set[str]] = {}
        how: Counter[str] = Counter({"new": 0, "same": 0, "known": 0})
        used: set[tuple[str, str]] = set()
        stopped, unread = "", 0
        for item in listed:
            read, why, gone = _read(site, item)
            before = [link for link in old_links.values() if link["report"] == item.report]
            if gone:
                trouble.append(f"{item.report} is in the index, and the site does not have it: {why}")
                why_gone |= {links_file.key_of(link): f"the site does not have the report any more: {why}" for link in before}
                continue
            if isinstance(why, SiteStopped):
                stopped = str(why)
            elif why:
                trouble.append(f"{item.report} could not be read: {why}. " + ("What was read earlier is used" if read else "Its links stay as they are" if before else "Nothing is known about it"))
            if read is None:
                # Not read is not gone. A link stays until the report can be asked for again,
                # except when a person refused it in the meantime.
                unread += isinstance(why, SiteStopped)
                links += [link for link in before if (item.report, link["id"]) not in decided.refused]
                why_gone |= {links_file.key_of(link): "refused by a person" for link in before}
                used |= {(item.report, link["id"]) for link in before}
                continue
            how[read.how] += 1
            if read.head.problems:
                trouble.append(f"{item.report}: {read.head.problems[0]}")
            for cve in read.head.elsewhere:
                elsewhere.setdefault(cve, set()).add(item.report)
            seen = {"report": item.report, "page": item.page, "title": read.head.title or item.report}
            for decision in decide(read.head, parse_rfc3339(read.read_at).date()):
                key = (item.report, decision.cve)
                used.add(key)
                confirmed, no = decided.confirmed.get(key), decided.refused.get(key)
                reason = decision.reason
                if no:
                    refused.append({**seen, "cve": decision.cve, "why": f"{no['reason']} ({no['refused_by']}, {no['refused_on']})"})
                    why_gone[(decision.cve, item.report)] = f"refused by {no['refused_by']}: {no['reason']}"
                    continue
                if decision.answer == WAITS and confirmed:
                    reason = _confirmation_problem(decision, read, confirmed)
                    if not reason:
                        links.append(_link(item, read, decision, confirmed))
                        continue
                if decision.answer == PROVEN:
                    links.append(_link(item, read, decision, None))
                    continue
                why_gone[(decision.cve, item.report)] = reason
                if decision.answer == NEVER:
                    never.append({**seen, "cve": decision.cve, "reason": reason})
                    if confirmed:
                        trouble.append(f"{decision.cve}, {item.report}: {confirmed['confirmed_by']} confirmed it, and the report now denies it. The entry in {review.REVIEW_FILE} has no effect")
                    continue
                waiting.append({
                    **seen, "cve": decision.cve, "reason": reason, "said": decision.said, "activity_said": decision.activity_said, "statement": decision.statement,
                    "activity": decision.activity.words, "proofs": decision.proofs, "not_cited": decision.not_cited,
                })
        if stopped:
            trouble.insert(0, f"The run stopped early: {stopped}. {unread} reports are not known yet. Run it again later, it goes on from here")
        site.forget_others({item.source for item in listed})
    finally:
        if site.requests:
            site.save()
        report_requests(site)

    known = {item.report for item in listed}
    for report_id, cve in sorted((decided.confirmed.keys() | decided.refused.keys()) - used):
        what = "the report does not name this CVE in its CVEs line" if report_id in known else "the report is not in the index"
        trouble.append(f"{review.REVIEW_FILE} decides about {cve}, {report_id}, and {what}. The entry has no effect")
    for cve, report_id in old_links:
        if report_id not in known:
            why_gone[(cve, report_id)] = "the report is not in the index of the site any more"
        else:
            why_gone.setdefault((cve, report_id), "the report no longer names this CVE in its CVEs line")

    for link in links:
        before_ = old_links.get(links_file.key_of(link))
        if before_ and {**before_, "read_at": ""} == {**link, "read_at": ""}:
            link["read_at"] = before_["read_at"]
    document = links_file.document(feed_time, len(listed), links)
    raw = pretty_json(document)
    links_file.check(raw, "the new list of links")
    linked: dict[str, list[str]] = {}
    for link in document["links"]:
        linked.setdefault(link["id"], []).append(link["report"])
    for item_ in waiting:
        item_["also"] = linked.get(item_["cve"], [])
    order = lambda entry: (entry["cve"], entry["report"])  # noqa: E731
    in_lines = set(linked) | {i["cve"] for i in (*waiting, *never, *refused)}
    others = {cve: reports for cve, reports in elsewhere.items() if cve not in in_lines}
    text = report.make({
        "feed_time": feed_time, "listed": len(listed), "how": how, "links": document["links"], "old_links": list(old_links.values()),
        "waiting": sorted(waiting, key=order), "never": sorted(never, key=order), "refused": sorted(refused, key=order), "trouble": trouble, "why_gone": why_gone,
        "elsewhere_cves": len(others), "elsewhere_reports": len(set().union(*others.values())) if others else 0, "raw": raw,
    })
    added, changed, removed = report.changes(list(old_links.values()), document["links"])
    write_bytes_atomic(directory / links_file.FILE, raw)
    write_bytes_atomic(work / REPORT_FILE, text)
    info(f"intel: {len(linked)} CVEs linked, {len(waiting)} mentions wait for a person. Read {work / REPORT_FILE}")
    return {
        "file": str(directory / links_file.FILE),
        "sha256": sha256_hex(raw),
        "report": str(work / REPORT_FILE),
        "feed_time": feed_time,
        "reports": len(listed),
        "linked": sorted(linked),
        "waiting": [f"{i['cve']} {i['report']}" for i in sorted(waiting, key=order)],
        "never": len(never),
        "refused": len(refused),
        "changes": {"new": len(added), "changed": len(changed), "taken_out": len(removed)},
        "trouble": trouble,
    }


def _read(site: Site, item: Listed) -> tuple[Read | None, SiteStopped | FetchError | None, bool]:
    """(the head of a report, why the site was not asked or did not send it, whether it is gone)."""
    try:
        return site.report(item), None, False
    except SiteStopped as exc:
        return site.last(item), exc, False
    except FetchError as exc:
        gone = exc.kind == "gone"
        return None if gone else site.last(item), exc, gone
