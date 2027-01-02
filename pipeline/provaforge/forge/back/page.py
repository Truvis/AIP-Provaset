"""One page for a person (F15): what the check says, the quotes, what stays unknown, what was attacked."""

from __future__ import annotations

from typing import Any

from .. import library

WORDS = {"exposed": "exposed", "affected_not_exposed": "not exposed", "affected_exposure_unknown": "exposure unknown", "version_unknown": "version unknown", "not_affected": "not affected",
         "not_applicable": "no finding", "no_finding": "no finding", "potential": "potential"}
DECISION = {"accept": "can be released", "accept_for_review": "ready for a person", "fall_back": "falls back to the version", "refuse": "refused"}


def page(documents: dict[str, Any]) -> str:
    """Markdown, no longer than a page and a half. A person signs in the check and not here."""
    score, form, detection, attacks, claims = documents["score"], documents["form"], documents["detection"], documents["attacks"], documents.get("claims")
    out = [f"# {score['cve']}: {DECISION[score['decision']]}", "", f"**{score['tier'] or 'No tier'}.** {score['tier_why']}", "",
           "Written by the detection engine. Nobody has reviewed it.", "", "## What the check says", "", f"Shape: {library.shape(score['shape'])['name']}."]
    if detection["exposure"]:
        out += ["", detection["exposure"]["description"], "", f"- Exposed: {detection['exposure'].get('met', 'the condition holds')}",
                f"- Not exposed: {detection['exposure'].get('not_met') or 'never'}", "- Anything else is unknown, and unknown is never shown as safe."]
    else:
        out += ["", "Every affected version is reported as exposed. No setting is read."]
    quotes = [c for c in (claims or {}).get("claims", []) if c.get("quote")]
    out += ["", "## What it rests on", ""]
    out += [f"- \"{c['quote'][:300]}\"" for c in quotes[:6]] or ["No quote stands behind this form."]
    out += ["", "## The gate", "", "| Line | Passed | Detail |", "| --- | --- | --- |"]
    out += [f"| {line['line'].replace('_', ' ')} | {line['passed'].replace('_', ' ')} | {line['detail'].replace('|', '/')} |" for line in score["gate"]]
    if score["wrong_safe"]:
        out += ["", "## Wrong safe answers", ""] + [f"- {w['name']}: says \"{WORDS[w['answer']]}\" about an open machine" for w in score["wrong_safe"][:12]]
    out += ["", "## What was attacked", "", f"{score['attacks']['total'] - score['attacks']['not_run']} cases ran, {score['attacks']['not_run']} classes did not.", ""]
    for group in attacks["classes"]:
        if group["status"] in ("broken", "not_run"):
            out.append(f"- {group['class']}: {group['status'].replace('_', ' ')}. {group['why'] or ''}".rstrip())
    out += ["", "## What a person has to look at", ""]
    out += [f"- {entry['text']}" for entry in score["for_a_person"]] or ["- Nothing by name."]
    if score["unproven"]:
        out.append(f"- {len(score['unproven'])} states were not built on a machine: " + ", ".join(u["state"] for u in score["unproven"][:8]) + (" and more." if len(score["unproven"]) > 8 else "."))
    if form["open"]:
        out += [f"- Open: {slot['slot']}, {slot['why']}" for slot in form["open"]]
    return "\n".join(out) + "\n"
