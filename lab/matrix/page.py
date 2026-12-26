"""One page for a person: what was right, what was wrong and what stayed unknown.

Written from expectations.json and results.json only. Everything in it is text
from files, and all of it is escaped: an answer of an old service is data.
"""

from __future__ import annotations

import html
from collections import Counter
from typing import Any

import judge

ORDER = (judge.DANGEROUS, judge.ALARM, judge.UNKNOWN, judge.NO_CHECK, judge.RIGHT)
IS = {"open": "open", "closed": "has the flaw, closed by the setting", "repaired": "repaired", "unclear": "nobody can say"}
SAID = {
    "exposed": "exposed",
    "potential": "perhaps affected",
    "affected_exposure_unknown": "affected, does not know whether it is open",
    "affected_not_exposed": "affected, not exposed",
    "version_unknown": "does not know the version",
    "not_affected": "not affected",
    "not_applicable": "does not apply",
}
VIEWS = {"user": "as the scan account", "root": "as administrator"}
STYLE = """
:root { --paper: #fbfbf9; --ink: #1d2126; --quiet: #5c646e; --line: #d9dcd8; --bad: #a3201a; --soft: #8a5a00; --ask: #35557f; --good: #1f6b3a; --none: #5c646e; }
@media (prefers-color-scheme: dark) { :root { --paper: #15181b; --ink: #e6e8e6; --quiet: #9aa3ab; --line: #333a40; --bad: #ff8a80; --soft: #e6b45c; --ask: #94b8e8; --good: #7fd19a; --none: #9aa3ab; } }
body { margin: 0 auto; max-width: 76rem; padding: 1.5rem; background: var(--paper); color: var(--ink); font: 16px/1.5 system-ui, sans-serif; }
h1 { font-size: 1.6rem; margin: 0 0 .3rem; } h2 { font-size: 1.15rem; margin: 2.2rem 0 .6rem; }
p { max-width: 65ch; } .quiet, footer { color: var(--quiet); }
.wide { overflow-x: auto; } table { border-collapse: collapse; width: 100%; font-size: .92rem; }
th, td { text-align: left; vertical-align: top; padding: .4rem .7rem .4rem 0; border-bottom: 1px solid var(--line); } th { font-weight: 600; color: var(--quiet); }
.n { font-variant-numeric: tabular-nums; } b { font-weight: 600; }
.dangerous { color: var(--bad); font-weight: 600; } .alarm { color: var(--soft); } .unknown { color: var(--ask); } .right { color: var(--good); } .none { color: var(--none); }
summary { cursor: pointer; } code, .id { white-space: nowrap; } code { font: .88em ui-monospace, monospace; }
"""


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def lines(expected: dict[str, Any], results: dict[str, Any]) -> list[dict[str, Any]]:
    """One line for each machine, flaw and view."""
    out = []
    for name, entry in results["machines"].items():
        for view, seen in (entry.get("views") or {}).items():
            out += [{"machine": name, "view": view, **expected["machines"][name], **answer} for answer in seen["answers"]]
    return out


def counts(results: dict[str, Any]) -> Counter[str]:
    return Counter(a["verdict"] for e in results["machines"].values() for v in (e.get("views") or {}).values() for a in v["answers"])


def page(expected: dict[str, Any], results: dict[str, Any]) -> str:
    every, total = lines(expected, results), counts(results)
    machines = results["machines"]
    lost = {n: e for n, e in machines.items() if e["state"] != "scanned"}
    broken = {n: v["error"] for n, e in machines.items() for v in (e.get("views") or {}).values() if v.get("error")}
    harm = {n: e["harm"] for n, e in machines.items() if e.get("harm")}
    extra = Counter((cve, word) for e in machines.values() for v in (e.get("views") or {}).values() for cve, word in v["not_foreseen"].items())
    dangerous = total[judge.DANGEROUS]
    asked = sorted({VIEWS.get(v, v) for e in machines.values() for v in (e.get("views") or {})}, reverse=True)
    first = (f"{dangerous} answers hide a flaw. Look at these first." if dangerous else "No answer hides a flaw." if every else "There is no answer yet.")
    body = [f"<h1>Matrix lab</h1><p>{esc(len(machines))} machines with old and new versions, each asked {esc(" and ".join(asked) or "never")}. <b>{esc(first)}</b></p>",
            f'<p class="quiet">Started {esc(results["started_at"])}. Scanner {esc(results["scanner"])}. Content: {esc(results["content"])}. What is true was written down before the first machine started '
            f'({esc(results["expectations_sha256"][:12])}).</p>',
            '<div class="wide"><table><tr><th>Answer of the scanner</th><th>How often</th></tr>',
            *(f'<tr><td class="{_css(word)}">{esc(judge.WORDS[word])}</td><td class="n">{total[word]}</td></tr>' for word in ORDER), "</table></div>"]
    sections = {word: _section(word, [line for line in every if line["verdict"] == word]) for word in ORDER}
    body += sections.pop(judge.DANGEROUS)  # the worst first, above every overview
    if harm:
        body += ["<h2>A machine was not the same after the scan</h2><ul>", *(f"<li><b>{esc(n)}</b>: {esc('; '.join(what))}</li>" for n, what in harm.items()), "</ul>"]
    if every:
        services: dict[str, Counter[str]] = {}
        for line in every:
            services.setdefault(f"{line['service']}, {line['system']}", Counter())[line["verdict"]] += 1
        head = "".join(f"<th>{esc(word)}</th>" for word in ("hides a flaw", "too careful", "does not know", "no check yet", "right"))
        body += [f'<h2>By service</h2><div class="wide"><table><tr><th>Service</th>{head}</tr>',
                 *(f"<tr><td>{esc(name)}</td>" + "".join(f'<td class="n {_css(word) if found[word] else "none"}">{found[word] or ""}</td>' for word in ORDER) + "</tr>" for name, found in services.items()),
                 "</table></div>"]
    for section in sections.values():
        body += section
    if lost or broken:
        body += ["<h2>Not tested</h2><p>These machines did not come into their state, or the scan gave no report. Nothing is known about them.</p><ul>",
                 *(f"<li><b>{esc(n)}</b>: {esc(e['why'])}</li>" for n, e in lost.items()), *(f"<li><b>{esc(n)}</b>: {esc(why)}</li>" for n, why in broken.items()), "</ul>"]
    rows_only = max((v.get("from_rows_not_judged", 0) for e in machines.values() for v in (e.get("views") or {}).values()), default=0)
    if rows_only:
        body.append(f'<p class="quiet">The version rows named up to {rows_only} further flaws on a machine, mostly of the system itself and without a repair. The table says nothing about them, so they were not judged.</p>')
    if extra:
        body += ["<h2>Reported and not foreseen</h2><p>A studied check named these flaws, and the table says nothing about them. Somebody has to look whether they are true.</p>",
                 '<div class="wide"><table><tr><th>Flaw</th><th>What the scanner said</th><th>How often</th></tr>',
                 *(f'<tr><td>{esc(cve)}</td><td>{esc(SAID.get(word, word))}</td><td class="n">{n}</td></tr>' for (cve, word), n in sorted(extra.items())), "</table></div>"]
    body += ["<h2>What this cannot show</h2><p>A container has the kernel of the lab machine. Flaws of the kernel and of its modules, SELinux in force, Secure Boot and live patches need machines of their own: "
             "lab/matrix/machines.yaml has the list.</p>"]
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Matrix lab</title><style>{STYLE}</style></head>'
            f"<body>{''.join(body)}<footer><p>All of it as data: results.json. The proof of each state is in there as well.</p></footer></body></html>\n")


def _section(word: str, rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return []
    table = ['<div class="wide"><table><tr><th>Machine</th><th>Setting</th><th>Flaw</th><th>What is true</th><th>What the scanner said</th><th>Asked</th></tr>', *_merged(rows), "</table></div>"]
    title = f"{judge.WORDS[word][0].upper()}{judge.WORDS[word][1:]} ({len(rows)})"
    if word == judge.RIGHT:
        return [f"<h2>{esc(title)}</h2><details><summary>Show them</summary>", *table, "</details>"]
    return [f"<h2>{esc(title)}</h2>", *table]


def _css(word: str) -> str:
    return "none" if word == judge.NO_CHECK else word


def _merged(rows: list[dict[str, Any]]) -> list[str]:
    """Both views in one line when they agree."""
    seen: dict[tuple[str, ...], list[str]] = {}
    for line in rows:
        key = tuple(str(line[k]) for k in ("machine", "system", "service", "version", "setting", "cve", "truth", "why", "said"))
        seen.setdefault(key, []).append(VIEWS.get(line["view"], line["view"]))
    out = []
    for (_, system, service, version, setting, cve, truth, why, said), views in seen.items():
        out.append(f"<tr><td><b>{esc(service)}</b><br><code>{esc(version)}</code><br>{esc(system)}</td><td>{esc(setting)}</td><td class='id'>{esc(cve)}</td><td><b>{esc(IS.get(truth, truth))}</b><br>{esc(why)}</td>"
                   f"<td>{esc(SAID.get(said, said))}</td><td>{esc(', '.join(views))}</td></tr>")
    return out
