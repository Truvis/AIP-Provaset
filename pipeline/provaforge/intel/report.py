"""The change report of the links, in plain words.

It is for the person who reviews a change, stays on the machine that made it (or in the
files of a workflow run) and is never shipped. For a link that waits it quotes the line
of the report that the person has to judge, and what its Activity line adds.
"""

from __future__ import annotations

import re
from typing import Any

from .. import config
from ..util import sha256_hex
from .links import PERSON
from .review import REVIEW_FILE

WHAT = {
    "title": "the title", "url": "the address", "activity": "the words about the activity", "last_reported": "the latest activity",
    "as_of": "the day of the statement", "proofs": "the proof", "made_by": "who made the link", "confirmed_by": "who confirmed it", "confirmed_on": "when it was confirmed",
}


def _text(value: str) -> str:
    """Text from outside in running Markdown: no markup, no mention, no link."""
    return re.sub(r"([\\`*_\[\]<>|#@~!()])", r"\\\1", " ".join(value.split()))


def _quote(value: str) -> str:
    """Text from outside as a block of code, where Markdown and GitHub read nothing in it."""
    return "    " + " ".join(value.split())


def _count(number: int, one: str, many: str | None = None) -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def _activity(link: dict[str, Any]) -> str:
    last = f"latest activity in the report {link['last_reported']}" if "last_reported" in link else "date of the last activity not given"
    return f"{link['activity']}, {last}, as of {link['as_of']}"


def changes(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[tuple[dict[str, Any], list[str]]], list[dict[str, Any]]]:
    """(added, changed with what changed, taken out). The time a report was read is no change."""
    before = {(link["id"], link["report"]): link for link in old}
    after = {(link["id"], link["report"]): link for link in new}
    changed = []
    for key in sorted(before.keys() & after.keys()):
        fields = [WHAT[f] for f in WHAT if before[key].get(f) != after[key].get(f)]
        if fields:
            changed.append((after[key], fields))
    return [after[k] for k in sorted(after.keys() - before.keys())], changed, [before[k] for k in sorted(before.keys() - after.keys())]


def make(state: dict[str, Any]) -> bytes:
    """state is what build.py found out, see there."""
    links = state["links"]
    added, changed, removed = changes(state["old_links"], links)
    waiting, never, refused = state["waiting"], state["never"], state["refused"]
    out = [
        "# Links to TRUV.IS threat reports: what changed", "",
        f"Read from {config.TTI_URL}, built by the publisher at {state['feed_time']}. {_count(state['listed'], 'report')} in the index: "
        f"{state['how']['new']} read now, {state['how']['same']} asked again and unchanged, {state['how']['known']} taken from the cache without asking.", "",
        f"- **{_count(len({link['id'] for link in links}), 'CVE')} linked**, through {_count(len({link['report'] for link in links}), 'report')}. "
        f"{sum(link['made_by'] == PERSON for link in links)} of the {_count(len(links), 'link')} were confirmed by a person, the others follow from the rule.",
        f"- **{_count(len(waiting), 'mention')} {'waits' if len(waiting) == 1 else 'wait'} for a person.** Nothing is linked until a named person has read the line below and confirmed it.",
        f"- {_count(len(never), 'mention')} will never be linked: the report says that the CVE was not used, or knows no use.",
        f"- {_count(state['elsewhere_cves'], 'CVE')} {'is' if state['elsewhere_cves'] == 1 else 'are'} named in {_count(state['elsewhere_reports'], 'report')} outside of the CVEs line. That is no statement about use and is only counted.",
        f"- Changes against the file in use: {len(added)} new, {len(changed)} changed, {len(removed)} taken out.", "",
    ]
    if state["trouble"]:
        out += ["## Look at this first", "", *(f"- {_text(line)}" for line in state["trouble"]), ""]

    if removed:
        out += ["## Taken out", "", "These CVEs lose their link and, when nothing else says that they are exploited, their place in the order of work.", ""]
        out += [f"- **{link['id']}**, {link['report']}: {_text(state['why_gone'].get((link['id'], link['report']), 'the proof is gone'))}" for link in removed]
        out += [""]
    if added:
        out += ["## New links", ""]
        for link in added:
            by = f"confirmed by {_text(link['confirmed_by'])} on {link['confirmed_on']}" if link["made_by"] == PERSON else "by the rule"
            out += [f"- **{link['id']}**: {_activity(link)}. [{link['report']}]({link['url']}), {_text(link['title'])}. Linked {by}. Proof: {', '.join(f'<{p}>' for p in link['proofs'])}"]
        out += [""]
    if changed:
        out += ["## Changed links", ""]
        out += [f"- **{link['id']}**, [{link['report']}]({link['url']}): {', '.join(fields)}. Now: {_activity(link)}" for link, fields in changed]
        out += [""]

    if waiting:
        out += [
            "## Waits for a person", "",
            "Read the line, and then the page: its summary, the source conflicts and the Confidence line. The line can say \"used\" where the text says \"attempted\". "
            "The question is: **does the report say that this CVE was used in a real attack?** No is the answer for an attempt that failed or whose result nobody knows, for a tool that "
            "only carries the exploit or the driver, and for a sample that was built in a panel or run in a laboratory. "
            f"If yes, add the entry to `confirmed` in `content/intel/{REVIEW_FILE}` with your name and the day. If no, add it to `refused` with a reason. Then run `provaforge intel` again.", "",
        ]
        for item in waiting:
            out += [f"### {item['cve']}, {item['report']}", "", f"[{_text(item['title'])}]({item['page']}). The report says: {_text(item['activity'] or 'nothing that can be read')}.", ""]
            out += [f"Why it waits: {_text(item['reason'])}.", "", _quote(item["said"] or "(the line cannot be read)"), ""]
            if item["activity_said"]:
                out += ["Behind the dates of its Activity line the report says:", "", _quote(item["activity_said"]), ""]
            if item["proofs"]:
                out += ["A link would name as proof: " + ", ".join(f"<{p}>" for p in item["proofs"]) + (". One more is from a publisher that Provaset does not name." if item["not_cited"] else "."), ""]
            else:
                out += [("The report gives a proof for this CVE only from a publisher that Provaset does not name" if item["not_cited"] else "The report gives no address as proof for this CVE") + ". So a confirmation makes no link.", ""]
            if item["also"]:
                out += [f"This CVE is linked already through {', '.join(item['also'])}.", ""]
            out += ["```yaml", f"  - report: {item['report']}", f"    cve: {item['cve']}", f"    statement: \"{item['statement']}\"", "    confirmed_by: ", "    confirmed_on: ", "```", ""]
    if refused:
        out += ["## Refused by a person", ""]
        out += [f"- {item['cve']}, {item['report']}: {_text(item['why'])}" for item in refused]
        out += [""]
    if never:
        out += ["## Never linked", "", "| CVE | Report | Why |", "| --- | --- | --- |"]
        out += [f"| {item['cve']} | [{item['report']}]({item['page']}) | {_text(item['reason'])} |" for item in never]
        out += [""]
    out += ["## All links", "", "| CVE | Report | What the report says | Made by |", "| --- | --- | --- | --- |"]
    out += [f"| {link['id']} | [{link['report']}]({link['url']}) | {_activity(link)} | {'person' if link['made_by'] == PERSON else 'rule'} |" for link in links]
    out += ["", f"The file `content/intel/tti.json` that belongs to this report has the sha256 `{sha256_hex(state['raw'])}`.", ""]
    return "\n".join(out).encode("utf-8")
