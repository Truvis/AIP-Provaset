"""The page for the person who reviews (F15): what the check says, the quotes, what stays unknown, what was attacked.

It is written from whatever documents exist. A document that is missing is
named, so a page without attacks never looks like one whose attacks found
nothing. Text of a web page, of a reader and of a record stands in code blocks
or between code marks, where Markdown does nothing with it.

The engine never signs and never fills reviewed_by.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...publish import code_block
from ...util import normalize_ws, read_json, write_text
from .. import contracts, library
from . import compare

MAX_ROWS = 40
ANSWERS = {"affected_not_exposed": "not exposed", "affected_exposure_unknown": "unknown", "version_unknown": "version unknown", "not_affected": "not affected", "not_applicable": "nothing"}
WORDS = {
    "accept": "The gate takes it.", "accept_for_review": "The gate takes it once a person has read it.",
    "fall_back": "The gate drops the condition. Only the versions are used.", "refuse": "The gate refuses it. Not even the versions can be used.",
}


def _code(text: Any, limit: int = 400) -> str:
    """Text from outside inside of a line."""
    plain = normalize_ws("".join(ch if ch.isprintable() else " " for ch in str(text))).replace("`", "'").replace("|", "/")
    return f"`{plain[:limit] or ' '}`"


def _one(value: Any) -> str:
    if isinstance(value, dict):
        return ", ".join(f"{k} {_one(v)}" for k, v in value.items() if v not in (None, [], ""))
    if isinstance(value, list):
        return "; ".join(_one(v) for v in value)
    return str(value)


def load(work: Path, cve: str) -> dict[str, Any]:
    """Every document of the flaw that is there."""
    from .chain import forge_dir

    folder = forge_dir(work, cve)
    out: dict[str, Any] = {}
    for name in ("claims", "form", "states", "proof", "attacks", "score", "inputs", "rows"):
        path = getattr(folder, name)
        if path.is_file():
            out[name] = read_json(path)
    for name in ("public", "safetest", "safeproof"):
        path = getattr(folder, name)
        if path.is_file():
            out[name] = read_json(path)
    detection = folder.detection_dir / f"{cve}.json"
    if detection.is_file():
        out["detection"] = read_json(detection)
    return out


def write(work: Path, cve: str) -> Path:
    from .chain import forge_dir

    path = forge_dir(work, cve).page
    write_text(path, page(load(work, cve)))
    return path


def page(documents: dict[str, Any]) -> str:
    claims, form = documents.get("claims"), documents.get("form")
    if claims is None or form is None:
        raise contracts.ContractError("a page for a person needs at least claims and a form")
    lines = [f"# {claims['cve']}: page for the person who reviews", "",
             "Written by the detection engine. **No person has reviewed it.** Whoever does puts the name into `provenance.reviewed_by` of the detection. The engine never does.", ""]
    for part in (_says, _decide, _quotes, _versions, _unknown, _attacked, _readers, _others, _asked):
        lines += part(documents) + [""]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).rstrip() + "\n"


# --- the parts --------------------------------------------------------------------


def _says(d: dict[str, Any]) -> list[str]:
    form, detection, score = d["form"], d.get("detection"), d.get("score")
    shape = library.shape(form["shape"]["id"])
    out = ["## 1. What the check says", "", f"- Shape: {shape['name']} (`{shape['id']}`)"]
    if score:
        out.append(f"- Decision: {WORDS[score['decision']]} Tier {score['tier'] or 'none'}. {score['tier_why']}")
    else:
        out.append("- Decision: none yet. The gate has not run.")
    if shape["expression"] is None:
        out.append("- **Every machine with an affected version counts as exposed.** No setting is looked at.")
        out += [f"- Why there is no condition: {o['why']}" + (f" (work order `{o['work_order']}`)" if o["work_order"] else "") for o in form["open"]]
    elif detection and detection.get("exposure"):
        exposure = detection["exposure"]
        out.append(f"- Exposed when: {_code(exposure.get('met') or exposure['description'])}")
        out.append(f"- Not exposed when: {_code(exposure['not_met'])}" if exposure.get("not_met") else "- It never says \"not exposed\". Anything else is unknown.")
        out.append(f"- The words the condition rests on: {'of the vendor' if exposure['origin'] == 'quoted' else 'concluded by a reader, no page says them'}")
        out += ["", "The condition as the scanner reads it:", "", *code_block(exposure["expr"])]
    else:
        out.append("- The detection has not been made yet. The form is below.")
    states = d.get("states")
    if states:
        may = "" if states["may_say_not_exposed"] else " This check may never say \"not exposed\"."
        out += ["", f"{len(states['states'])} states of a machine were written down before the condition.{may}"]
        out += ["", "| State | It is really | The scanner should say |", "| --- | --- | --- |"]
        for state in states["states"]:
            if state["covers"] in ("switched_on", "switched_off", "default", "two_instances", "stopped") and "live_root" in state["answers"]:
                really = state["truth"]["is"]
                answers = " or ".join(ANSWERS.get(a, a.replace("_", " ")) for a in state["answers"]["live_root"][:2])
                out.append(f"| {state['id']} | {'what the test command of the program shows' if really == 'by_test' else really.replace('_', ' ')} | "
                           f"{'exposed when the test shows it, else ' if really == 'by_test' else ''}{answers} |")
    return out


def _decide(d: dict[str, Any]) -> list[str]:
    claims, form, score = d["claims"], d["form"], d.get("score")
    out = ["## 2. What you have to decide", ""]
    questions = list(dict.fromkeys([*form["needs_person"], *(e["text"] for e in (score or {}).get("for_a_person", []))]))
    out += [f"- {_plain(line)}" for line in questions] or ["- Nothing special. Read the quotes and ask whether they mean what the check says."]
    by_id = {c["id"]: c for c in claims["claims"]}
    for difference in compare.open_differences(claims):
        out += ["", f"**{difference['id']}, {difference['field']}.** Which one is right? `python -m provaforge.forge decide --id {claims['cve']} --difference {difference['id']} --result cNN`, or `none`.", ""]
        for name in difference["claims"]:
            claim = by_id[name]
            out.append(f"- {name}, by {', '.join(claim['readers'])}: {_code(claim['statement'])}")
            out += ["", *_quoted(claims, claim["sources"][:1]), ""]
    return out


def _plain(line: str) -> str:
    """Our own sentences, which can hold names from outside."""
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", line)


def _quoted(claims: dict[str, Any], sources: list[dict[str, Any]]) -> list[str]:
    pages_ = {p["page"]: p for p in claims["evidence"]["pages"]}
    out = []
    for source in sources:
        entry = pages_[source["page"]]
        out += code_block(source["quote"] + f"\n(page {source['page']}, read {entry['fetched_at'][:10]}: {entry['url']})")
    return out


def _quotes(d: dict[str, Any]) -> list[str]:
    claims, form = d["claims"], d["form"]
    by_id = {c["id"]: c for c in claims["claims"]}
    out = ["## 3. The quotes behind it", ""]
    shown: set[str] = set()
    for slot in form["slots"]:
        who = {"agreed": "both readers", "third_reading": "a third reading settled it", "person": "a person decided it", "code": "code, from rows and fixed rules"}[slot["by"]]
        out.append(f"- **{slot['slot']}**: {_code(_one(slot['value']))} ({who})")
        for name in slot["claims"]:
            if name in shown:
                out.append(f"  see {name}")
                continue
            shown.add(name)
            claim = by_id[name]
            out += ["", f"  {name}, {claim['kind'].replace('_', ' ')}, {claim['completeness']}: {_code(claim['statement'])}", "", *_quoted(claims, claim["sources"][:2]), ""]
    complete = form["complete_statement"]
    if complete["value"]:
        out += ["", "**The vendor speaks for every machine**, so the check may say \"not exposed\":", ""]
        for name in complete["claims"]:
            out += [*_quoted(claims, by_id[name]["sources"][:1]), ""]
    elif library.shape(form["shape"]["id"])["not_exposed"]["allowed"]:
        out += ["", "No sentence speaks for every machine, so the check never says \"not exposed\"."]
    return out


def _versions(d: dict[str, Any]) -> list[str]:
    claims, rows = d["claims"], d.get("rows")
    out = ["## 4. Versions", ""]
    if not rows:
        return [*out, "**The rows are missing.** Nobody can say which versions are affected."]
    listed = rows["rows"]
    out += [f"{len(listed)} rows from {', '.join(sorted({r['source']['name'] for r in listed}))}.", "", "| Row | Package | Affected from | Fixed in |", "| --- | --- | --- | --- |"]
    for row in listed[:MAX_ROWS]:
        fixed = {"fixed": row["fixed"], "unfixed": "no fix", "not_affected": "never affected"}[row["status"]]
        out.append(f"| {row['id']} | {row['package']} | {row['introduced'] or 'the beginning'} | {fixed} |")
    if len(listed) > MAX_ROWS:
        out.append(f"| and {len(listed) - MAX_ROWS} more | | | |")
    for item in claims["rows_check"]:
        if item["agrees"] != "yes":
            out.append(f"- {item['claim']}: {'**contradicts the rows.**' if item['agrees'] == 'no' else 'cannot be compared.'} {_plain(item['note'] or '')}")
    second = rows.get("second_ranges") or {"made": False, "notes": [], "still_clean": []}
    out += ["", f"Builds of other releases (rows with `-other-build` in their name): {'looked at' if second['made'] else '**not looked at**'}."]
    out += [f"- {_plain(note)}" for note in second["notes"][:12]]
    if second["still_clean"]:
        out.append(f"- **Still called clean although the fix is missing:** {_plain('; '.join(second['still_clean'][:5]))}")
    skipped = rows.get("skipped") or []
    if skipped:
        out.append(f"- {len(skipped)} statements of the feeds have no row. They are listed under `skipped` in `rows.json`.")
    return out


def _unknown(d: dict[str, Any]) -> list[str]:
    claims, form, score = d["claims"], d["form"], d.get("score")
    shape = library.shape(form["shape"]["id"])
    filled = {slot["slot"] for slot in form["slots"]}
    out = ["## 5. What stays unknown", "", "The check never says:"]
    out += [f"- {line}" for line in shape["never_says"]]
    unasked = [slot["ask"] for slot in shape["form"] if slot["slot"] not in filled and not slot.get("one_of")]
    if unasked:
        out += ["", "Nobody answered, and the check goes on without it:", *[f"- {ask}" for ask in unasked]]
    if claims.get("doubts"):
        out += ["", "**Sentences that speak against the condition.** Advice is often corrected later:", ""]
        for doubt in claims["doubts"][:8]:
            out += [*_quoted(claims, [doubt]), ""]
    evidence = claims["evidence"]
    unread = [f"- {_code(p['url'])}: {_code(p['why'])}" for p in evidence["not_read"][:10]]
    parts = [f"- {_code(p['url'])}: only the passages around the flaw" for p in evidence["pages"] if p["excerpt"]]
    if unread or parts:
        out += ["", "Pages that were not read, or not as a whole:", *unread, *parts]
    if score and score["unproven"]:
        needs: dict[str, int] = {}
        for item in score["unproven"]:
            needs[item["needs"]] = needs.get(item["needs"], 0) + 1
        out += ["", "States that no machine has shown: " + ", ".join(f"{count} need {'a ' if level not in ('facts', 'systemd') else ''}{level}" for level, count in sorted(needs.items())) + "."]
    return out


def _attacked(d: dict[str, Any]) -> list[str]:
    score, attacks = d.get("score"), d.get("attacks")
    out = ["## 6. What was attacked", ""]
    if not attacks or not score:
        return [*out, "**Nothing yet.** No machine was built and no attack was tried. The check has only been worked out."]
    held = [c["class"] for c in attacks["classes"] if c["status"] == "held"]
    skipped = [c for c in attacks["classes"] if c["status"] == "not_run"]
    broke = [c["class"] for c in attacks["classes"] if c["status"] == "broken"]
    beside = [c["class"] for c in attacks["classes"] if c["status"] == "does_not_apply"]
    out.append(f"- {len(held)} classes of attacks were tried and the check held: {', '.join(held) or 'none'}")
    if broke:
        out.append(f"- **Not held:** {', '.join(broke)}")
    if skipped:
        out.append(f"- **Not tried, {len(skipped)}:** {', '.join(c['class'] for c in skipped)}")
    if beside:
        out.append(f"- Nothing to try in this check: {', '.join(beside)}")
    out.append(f"- Wrong safe answers: {len(score['wrong_safe'])}. Known limits: {score['attacks']['known_limit'] + score['states']['known_limit']}. Wrong alarms: {len(score['wrong_alarms'])}")
    out += [f"  - {'**wrong safe**'}: {w['where']} {_code(w['name'])}, the scanner said {w['answer'].replace('_', ' ')}" for w in score["wrong_safe"][:10]]
    out += [f"  - wrong alarm: {w['where']} {_code(w['name'])}, the scanner said {w['answer'].replace('_', ' ')}" for w in score["wrong_alarms"][:10]]
    failed = [g for g in score["gate"] if g["passed"] != "yes"]
    if failed:
        out += ["", "Lines of the gate that did not pass:", *[f"- {g['line'].replace('_', ' ')}: {'not run' if g['passed'] == 'not_run' else 'no'}. {_plain(g['detail'])}" for g in failed]]
    return out


def _readers(d: dict[str, Any]) -> list[str]:
    claims = d["claims"]
    out = ["## 7. How it was read", ""]
    for reading in claims["readings"]:
        out.append(f"- {reading['reader']}: {_code(reading['model'])} by {reading['way']}, rules {reading['rules_version']}, pages in the order {', '.join(map(str, reading['order']))}, {reading['status'].replace('_', ' ')}")
    count = {state: sum(c["state"] == state for c in claims["claims"]) for state in ("agreed", "settled", "one_reader", "open")}
    out.append(f"- {len(claims['claims'])} claims: {count['agreed']} by both readers, {count['settled']} settled, {count['one_reader']} by one reader and not used, {count['open']} open")
    if claims["rejected"]:
        out += ["", f"{len(claims['rejected'])} claims were thrown away:"]
        out += [f"- {r['reader']}: {_code(r['statement'])}. {_plain(r['why'])}" for r in claims["rejected"][:10]]
    if claims["instructions_found"]:
        out += ["", "**Text on the pages that tries to steer a reader:**"]
        out += [f"- page {i['page']}, seen by {i['reader']}: {_code(i['what'])}" for i in claims["instructions_found"][:10]]
    return out


# --- public research and the harmless test (docs/SAFE_TESTS.md) --------------------


def _others(d: dict[str, Any]) -> list[str]:
    public = d.get("public")
    if public is None:
        return ["## 8. What others have found", "", "Nobody has looked at public research on this flaw. `python -m provaforge.forge public --find` does."]
    where = {s["id"]: s for s in public["sources"]}
    out = ["## 8. What others have found", "", f"{len(public['sources'])} texts were read by {len(public['readings'])} readers and deleted. {public['repositories_found']} public repositories name the flaw. "
           f"{len(public['refused'])} addresses gave nothing that may be read. **Nothing from here makes a machine safe.**", ""]
    for claim in public["claims"]:
        if claim["does"] == "nothing" or claim["state"] == "void":
            continue
        source = where[claim["sources"][0]["source"]]
        out += [f"- **{claim['id']}, {claim['kind'].replace('_', ' ')}** ({claim['rank']}, {', '.join(claim['readers'])}): {_code(claim['statement'])}", "",
                *code_block(f"{claim['sources'][0]['quote']}\n({source['rank']}, read {source['fetched_at'][:10]}: {source['url']})"), ""]
    traps = [r for r in public["refused"] if "trap" in r["why"]]
    if traps:
        out += [f"{len(traps)} texts show signs of a trap and were shown to nobody:", *[f"- {_code(t['url'])}: {_plain(t['why'])}" for t in traps[:6]]]
    if public["instructions_found"]:
        out += ["", "**Text that tries to steer a reader:**", *[f"- {i['source']}, seen by {i['reader']}: {_code(i['what'])}" for i in public["instructions_found"][:6]]]
    return out


OUTCOMES = {"seen": "the flaw is seen", "not_seen": "nothing is seen", "service_repaired": "this service is repaired", "no_answer": "no usable answer", "not_asked": "not asked"}


def _asked(d: dict[str, Any]) -> list[str]:
    safe, proof = d.get("safetest"), d.get("safeproof")
    out = ["## 9. The harmless test from outside", ""]
    if safe is None:
        return [*out, "None has been made."]
    out += [f"- Never done: {_code(entry['why'])}" for entry in safe["never"]]
    if safe["test"] is None:
        return [*out, f"**There is no test.** {safe['why']}"]
    test = safe["test"]
    asks = ", ".join(f"`{(q['kind'] + ' ' + q.get('name', '')).strip()}`" + (f" ({q['http']['method']} {_code(q['http']['path'])})" if "http" in q else "") for q in test["questions"])
    out += [f"- It asks a service of the kind `{test['service']}`: {asks}. It is off until an admin switches `ask.safe_tests` on for a network or a tag.",
            f"- It says {'exposed when the word of the maker decides, else potential' if any('decides' in a for a in test['flawed']['any']) else 'potential and never exposed'}."]
    out += [f"- It cannot tell: {_plain(line)}" for line in test["cannot_tell"]]
    if proof is None:
        return [*out, "", "**No service has been asked yet**, so the test is not in the detection."]
    out += ["", f"Decision: {'the gate takes the test. It stands in the detection, which waits for a person' if proof['decision'] == 'accept_for_review' else '**the test is refused**: ' + ', '.join(proof['refused_by']).replace('_', ' ')}.", "",
            "| Machine | It is really | The test says | |", "| --- | --- | --- | --- |"]
    for run in proof["runs"]:
        out.append(f"| {_code(run['what'], 200)} | {run['state'].replace('-', ' ')} | {OUTCOMES[run['outcome']]}{', ' + run['verdict'] if run['verdict'] else ''} | {run['result'].replace('_', ' ')} |")
    out += [f"- Not built, {entry['state'].replace('-', ' ')}: {_plain(entry['why'])}" for entry in proof["not_built"]]
    return out
