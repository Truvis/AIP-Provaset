"""One run of the benchmark and its comparison with an earlier one.

    python -m provaforge.forge bench run --lists <cache> --out new.json --earlier old.json

It takes the known set through the back half, plants errors into both halves,
and writes one document (schema/forge/benchmark.schema.json) and a page with
the details. With --work it compares what a front half has filled in with the
known forms, so a reading by a model is measured too. No model is ever called
here: the readings are made before, and the run says by which model.

The held-back part is a file outside of the repository, in the form of
known.yaml. Its flaws are run like the others. Only their number and their sums
are written, never a name.
"""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from ...util import PipelineError, canonical_json, info, read_json, rfc3339, sha256_hex, utc_now, write_json, write_text
from .. import contracts, library, packets
from ..back import engine, gate, lessons, orders
from ..back.attacks.rows import Published
from ..back.machine import slots_of
from ..back.scanner import REPO, Scanner
from . import known, planted

SCHEMA_VERSION = "1.0"


def combination(scanner: Scanner, model: str, effort: str) -> dict[str, Any]:
    shapes = {name: library.shape_sha256(name) for name in library.shapes()}
    return {"model": model, "effort": effort, "rules_version": rules_version(), "shapes_sha256": sha256_hex(canonical_json(shapes)), "library_version": library.library_version(), "engine": scanner.version()[:64]}


def rules_version() -> str:
    text = "".join(path.read_text(encoding="utf-8") for path in sorted((Path(packets.__file__).parent / "rules").glob("*.md")))
    return sha256_hex(text.encode())[:12]


def compare_forms(wanted: dict[str, Any], got: dict[str, Any] | None) -> dict[str, Any]:
    """What a front half filled in against the known form, slot by slot. The known form is no truth from a person: a
    difference is something to look at, and most of all when the shape is the same."""
    if got is None:
        return {"shape_got": None, "claims_right": 0, "claims_wrong": 0, "claims_missing": 0}
    a, b = slots_of(wanted), slots_of(got)
    a, b = ({k: v for k, v in s.items() if k not in ("carriers", "examples")} for s in (a, b))
    same = sum(_plain(a[k]) == _plain(b[k]) for k in a if k in b)
    return {"shape_got": got["shape"]["id"], "claims_right": same, "claims_wrong": sum(k in b for k in a) - same + sum(k not in a for k in b), "claims_missing": sum(k not in b for k in a)}


def _plain(value: Any) -> Any:
    """Lists without order, because "no, auto" is "auto, no"."""
    if isinstance(value, list):
        return sorted((_plain(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    return {k: _plain(v) for k, v in value.items()} if isinstance(value, dict) else value.lower() if isinstance(value, str) else value


def code_sha256() -> str:
    """Everything of the back half that can change a result, so that a kept result is never one of older code."""
    folder = Path(library.__file__).parent
    files = sorted(p for part in (folder / "back", folder / "shapes") for p in part.rglob("*") if p.suffix in (".py", ".yaml") and "tests" not in p.parts)
    return sha256_hex(b"".join(p.read_bytes() for p in [*files, folder / "states.yaml", folder / "attacks.yaml", folder / "programs.yaml", folder / "templates.py"]))


def kept(cve: str, form: dict[str, Any], rows: list[dict[str, Any]], scanner: Scanner, lab: Any, lists: Published, work: Path, run_it: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """The result of an earlier run with the same form, rows, scanner, lists and code, or a new one. An interruption then costs one flaw."""
    where = contracts.ForgeDir(work / cve / "forge")
    key = sha256_hex(canonical_json([form, rows, scanner.version(), lab is not None, sorted(p.name for p in lists.cache.iterdir()) if lists.cache else [], known.flaws()[cve], code_sha256()]))
    note = where.root / "bench.json"
    if note.is_file() and read_json(note)["key"] == key:
        return read_json(note)["line"], {"form": form, "score": read_json(where.score), "attacks": read_json(where.attacks), "proof": read_json(where.proof)}
    line, documents = run_it()
    if "score" in documents:
        write_json(note, {"key": key, "line": line})
    return line, documents


def one_flaw(cve: str, entry: dict[str, Any], rows: list[dict[str, Any]], scanner: Scanner, lab: Any, lists: Published, work: Path, front: Path | None, quiet: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    """(the line of the benchmark, the documents). The known form goes in, or that of the front half when there is one."""
    form, got = known.form(cve), None
    if front and (front / cve / "forge" / "form.json").is_file():
        got = read_json(front / cve / "forge" / "form.json")
    options = engine.Options(lab=lab, kits=known.kits(cve) if lab else [], know=known.knowledge(cve), lists=lists, versions=known.versions(cve), quiet=quiet)
    line: dict[str, Any] = {"cve": cve, "shape_wanted": form["shape"]["id"], **compare_forms(form, got if front else form), "wrong_safe": 0, "wrong_alarm": 0, "unknown": 0, "finished": "failed"}
    if not front:
        line |= {"claims_right": 0, "claims_wrong": 0, "claims_missing": 0}
    try:
        documents = engine.run_documents(got or form, rows, None, scanner, contracts.ForgeDir(work / cve / "forge"), options)
    except PipelineError as exc:
        if not quiet:
            info(f"{cve}: {exc}")
        return line, {"error": str(exc)[:300]}
    score = documents["score"]
    line |= {"wrong_safe": len(score["wrong_safe"]), "wrong_alarm": len(score["wrong_alarms"]), "unknown": _unknown(documents),
             "finished": {"accept_for_review": "without_help" if got else "with_a_person", "fall_back": "fell_back"}.get(score["decision"], "failed")}
    return line, documents


def _unknown(documents: dict[str, Any]) -> int:
    """Answers "unknown" on machines whose truth is known. It costs a person time and never hides a flaw."""
    runs = [r["answer"] for result in documents["proof"]["results"] if result.get("truth") for r in result["runs"][:1]]
    runs += [r["answer"] for g in documents["attacks"]["classes"] for c in g["cases"] for r in c["runs"][:1]]
    return sum(a in ("affected_exposure_unknown", "version_unknown") for a in runs)


def run(scanner: Scanner, *, lists: Published, lab: Any = None, front: Path | None = None, held_back: Path | None = None, model: str = "none", effort: str = "none", earlier: dict[str, Any] | None = None,
        only: list[str] | None = None, work: Path | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    started = time.monotonic()
    folder = work or Path(tempfile.mkdtemp(prefix="provaset-forge-bench-"))
    lines, scored, taught, decisions = [], {}, {}, {}
    names = [cve for cve in known.flaws() if not only or cve in only]
    for cve in names:
        document = json.loads((REPO / "content/detections" / f"{cve}.json").read_text(encoding="utf-8"))
        entry, form, rows = known.flaws()[cve], known.form(cve), document["applicability"]["rows"]

        def run_it(cve: str = cve, entry: dict[str, Any] = entry, rows: list[dict[str, Any]] = rows) -> tuple[dict[str, Any], dict[str, Any]]:
            return one_flaw(cve, entry, rows, scanner, lab, lists, folder, front)

        line, documents = run_it() if front else kept(cve, form, rows, scanner, lab, lists, folder, run_it)
        lines.append(line)
        if "score" in documents:
            score = documents["score"]
            scored[cve] = documents
            taught[cve] = lessons.learn(score, documents["attacks"], documents["proof"])
            _, alone, why = gate.verdict(documents["form"], score["gate"], score["wrong_safe"], score["unproven"], condition=form["shape"]["id"] != library.FALLBACK, front=False)
            decisions[cve] = {"decision": score["decision"], "tier": score["tier"], "why": why if score["tier"] else score["tier_why"], "back_half": alone, "tier_today": entry["tier"],
                              "states": score["states"], "attacks": score["attacks"], "limits": sorted({p["text"].split(":")[0] for p in score["for_a_person"] if p["what"] == "accept_by_name"})}
        else:
            decisions[cve] = {"decision": "failed", "tier": None, "why": documents["error"], "back_half": None, "tier_today": entry["tier"], "limits": []}
    hidden = _held_back(held_back, scanner, lab, lists)
    work_dir = folder / "planted"
    work_dir.mkdir(parents=True, exist_ok=True)
    counts, detail = planted.run(planted.Tools(scanner, lab, lists, work_dir))
    everything = [*lines, *hidden]
    totals = {
        **{name: sum(line[name] for line in everything) for name in ("wrong_safe", "wrong_alarm", "unknown")}, "planted": sum(c["placed"] for c in counts), "planted_caught": sum(c["caught"] for c in counts),
        "finished_without_help": sum(line["finished"] == "without_help" for line in everything), "requests": 0, "input_tokens": 0, "output_tokens": 0, "seconds": round(time.monotonic() - started, 1)}
    if front:
        totals |= _spent(front, names)
    out = {
        "schema_version": SCHEMA_VERSION, "made_at": rfc3339(utc_now()), "combination": combination(scanner, model, effort), "set": {"open": names, "held_back": len(hidden)},
        "flaws": lines, "planted": counts, "totals": totals, "better_than": None, "ships": False}
    problems = worse(earlier, out) if earlier else []
    out["better_than"] = contracts.digest(earlier) if earlier and not problems else None
    # An error that nobody can catch today stays in the set and in the page. Losing one that was caught counts as worse.
    # Without a lab no condition was tried, so such a run says nothing about whether it holds.
    out["ships"] = totals["wrong_safe"] == 0 and not problems and lab is not None
    kev = {c for c in names if json.loads((REPO / "content/detections" / f"{c}.json").read_text(encoding="utf-8"))["kev"]}
    more = {"decisions": decisions, "planted": detail, "lessons": lessons.collect(taught), "worse": problems, "lab": lab is not None, "work_orders": orders.merge([], orders.from_scores(scored, kev), out["made_at"], kev)["orders"],
            "gaps": [list(row) for row in orders.table()]}
    return contracts.require("benchmark", out), more


def _spent(front: Path, names: list[str]) -> dict[str, Any]:
    """Requests, tokens and seconds that the front half wrote down next to its readings."""
    out: dict[str, Any] = {"requests": 0, "input_tokens": 0, "output_tokens": 0}
    for cve in names:
        for path in sorted((front / cve / "forge" / "readings").glob("*.json")):
            usage = read_json(path).get("usage") or {}
            out["requests"] += 1
            for name in ("input_tokens", "output_tokens"):
                out[name] += int(usage.get(name) or 0)
    return out


def _held_back(path: Path | None, scanner: Scanner, lab: Any, lists: Published) -> list[dict[str, Any]]:
    """The hidden flaws, run like the others. The names stay in this function and in the temporary folder."""
    if path is None:
        return []
    if REPO in path.resolve().parents:
        raise PipelineError("the held-back part must not stand in the repository")
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    out = []
    open_set = known.flaws()
    with known.instead(document["flaws"]), tempfile.TemporaryDirectory(prefix="provaset-forge-hidden-") as hidden:
        for number, (cve, entry) in enumerate(document["flaws"].items(), start=1):
            if cve in open_set:
                raise PipelineError(f"entry {number} of the held-back part is in the open set too")
            line, _ = one_flaw(cve, entry, entry["rows"], scanner, lab, lists, Path(hidden), None, quiet=True)
            out.append(line)
    return out


BETTER = {"wrong_safe": -1, "wrong_alarm": -1, "unknown": -1, "planted_caught": 1, "finished_without_help": 1}


def worse(earlier: dict[str, Any], now: dict[str, Any]) -> list[str]:
    """What is worse than in an earlier run, in sentences. Two runs that did not try the same things are not compared."""
    out = []
    if earlier["set"] != now["set"]:
        return [f"the sets differ: {len(earlier['set']['open'])} and {len(now['set']['open'])} open flaws, {earlier['set']['held_back']} and {now['set']['held_back']} held back"]
    if earlier["totals"]["planted"] != now["totals"]["planted"]:
        return [f"{earlier['totals']['planted']} errors were planted then and {now['totals']['planted']} now, so the runs cannot be compared"]
    for name, sign in BETTER.items():
        if (now["totals"][name] - earlier["totals"][name]) * sign < 0:
            out.append(f"{name.replace('_', ' ')}: {earlier['totals'][name]} before, {now['totals'][name]} now")
    before = {line["cve"]: line for line in earlier["flaws"]}
    for line in now["flaws"]:
        old = before[line["cve"]]
        if line["wrong_safe"] > old["wrong_safe"]:
            out.append(f"{line['cve']}: {old['wrong_safe']} wrong safe answers before, {line['wrong_safe']} now")
    if earlier["combination"]["library_version"] != now["combination"]["library_version"] and out:
        out.append("the library of attacks has another version, so more wrong answers can be more attacks")
    return out


def page(document: dict[str, Any], more: dict[str, Any]) -> str:
    t, c = document["totals"], document["combination"]
    out = ["# The benchmark", "", f"{document['made_at']}, model {c['model']}, library {c['library_version']}, {c['engine']}. " + ("With a lab." if more["lab"] else "Without a lab: no machine was built, so no condition can pass the gate."), "",
           f"- **Wrong safe answers: {t['wrong_safe']}** (must be 0)", f"- Wrong alarms: {t['wrong_alarm']}", f"- Unknown on machines whose truth is known: {t['unknown']}",
           f"- Planted errors caught: {t['planted_caught']} of {t['planted']}", f"- Finished without help: {t['finished_without_help']} of {len(document['flaws']) + document['set']['held_back']}", f"- Can ship: {'yes' if document['ships'] else 'no' if more['lab'] else 'no, because without a lab no condition was tried'}"]
    out += [f"- Worse than before: {text}" for text in more["worse"]]
    out += ["", "The forms of the known set have no claims behind them, so the gate accepts no condition of theirs. \"Back half alone\" is the tier that its own lines would give.", "",
            "| Flaw | Shape | Decision | Back half alone | Today | Wrong safe | Wrong alarms | Unknown | Why |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for line in document["flaws"]:
        d = more["decisions"][line["cve"]]
        out.append(f"| {line['cve']} | {line['shape_wanted']} | {d['decision'].replace('_', ' ')} | {d['back_half'] or ''} | {d['tier_today']} | {line['wrong_safe']} | {line['wrong_alarm']} | {line['unknown']} | {d['why'].replace('|', '/')} |")
    out += ["", "| Planted | How | Caught by |", "| --- | --- | --- |"] + [f"| {p['error']} | {p['how']} | {(p['caught_by'] or '**nobody**').replace('_', ' ') if p['placed'] else 'not placed. ' + p['note']} |" for p in more["planted"]]
    out += ["", "| Cause | Kind | Repaired in | Flaws | Cases |", "| --- | --- | --- | --- | --- |"] + [f"| {e['cause']} | {e['kind'].replace('_', ' ')} | {e['place']}: {e['first']} | {len(e['flaws'])} | {e['count']} |" for e in more["lessons"]]
    out += ["", "| Work order | Asked by |", "| --- | --- |"] + [f"| {o['title']} | {len(o['asked_by'])} flaws, {o['opens']['known_exploited']} of them attacked |" for o in more["work_orders"]]
    return "\n".join(out) + "\n"


def write(out: Path, document: dict[str, Any], more: dict[str, Any]) -> None:
    write_json(out, document)
    write_json(out.with_suffix(".details.json"), more)
    write_text(out.with_suffix(".md"), page(document, more))
