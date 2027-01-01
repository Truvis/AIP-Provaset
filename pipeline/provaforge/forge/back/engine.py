"""One flaw through the back half, step by step. Every step writes its file before the next one starts."""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from ...research import load_evidence
from ...util import PipelineError, info, read_json, rfc3339, utc_now, write_json, write_text
from ...workdir import WorkDir
from .. import contracts, library, upstream
from . import detection as detection_module
from . import gate, kits, lessons, packages, page, proof, states, steps
from . import library as attacks_module
from .attacks import rows as rows_module
from .attacks.rows import Knowledge, Published
from .kits import Kit
from .machine import rows_of_form
from .scanner import Scanner


@dataclass
class Options:
    """What a run may use. Without a lab the states stay unproven and the gate falls back, as it should."""

    lab: Any = None  # container.Lab
    kits: list[Kit] = field(default_factory=list)
    builds: list[tuple[str, str]] = field(default_factory=list)  # release and version of the images that were made for this flaw
    kernel: str | None = None  # the release whose kernels on_demand.py made for this flaw (vm.py)
    know: Knowledge = field(default_factory=Knowledge)
    lists: Published = field(default_factory=lambda: Published(None))
    versions: dict[str, str] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)
    rows_checked: str | None = None  # "" when the rows were compared with their feeds today and match
    quotes_checked: str | None = None  # "" when every quote was found again on its page
    questions: list[str] = field(default_factory=list)  # for the person who reviews
    dress: Any = None  # front.build.dress: title, severity, quotes and sources from the evidence
    quiet: bool = False  # the held-back part: no line of the log names the flaw
    review: Any = None  # front.review.write: its page has the quotes with their addresses. Without claims page.py writes one


def forge_dir(work: Path, cve: str) -> contracts.ForgeDir:
    return contracts.ForgeDir(WorkDir(Path(work)).cve(cve).root / "forge")


def options_of(form: dict[str, Any], claims: dict[str, Any] | None, lists: Published, lab: Any = None, pictures: dict[str, Any] | None = None) -> Options:
    """What a run can use for a form that nobody has seen before: the kits of its program, and what its claims say about versions."""
    out = Options(know=knowledge_of(claims, form), lists=lists, lab=lab)
    if lab is not None:
        out.kits = kits.for_form(form, pictures)
        out.builds = [(p["release"], p["version"]) for name, p in (pictures or {}).items() if not name.endswith("-fixed") and name != "machine"]
        out.kernel = (pictures or {}).get("kernel-debian", {}).get("release")
        lab.images |= {name: picture["tag"] for name, picture in (pictures or {}).items()}
    return out


def run(work: Path, cve: str, scanner: Scanner, lab: Any = None, options: Options | None = None) -> Path:
    where = forge_dir(work, cve)
    form = contracts.require("form", read_json(where.form))
    claims = read_json(where.claims) if where.claims.is_file() else None
    if claims is not None:
        found = contracts.form_problems(form, claims)
        if found:
            raise PipelineError(f"{cve}: the form goes back to the front half: {'; '.join(found[:3])}")
    document = read_json(where.rows if where.rows.is_file() else WorkDir(Path(work)).cve(cve).rows)
    options = options or options_of(form, claims, Published(None), lab)
    if options.know.disclosed is None and WorkDir(Path(work)).cve(cve).bundle.is_file():
        # A record can be younger than the fix, so its day is a question for a person and refuses nothing.
        day = str((read_json(WorkDir(Path(work)).cve(cve).bundle).get("summary") or {}).get("date_published") or "")[:10]
        options.questions = [f"{text} The day is that of the CVE record. Does the build have the fix?" for text in rows_module.too_early(document["rows"], replace(options.know, disclosed=day), options.lists)] if day else []
    options.lab = options.lab or lab
    if options.dress and claims is not None:
        evidence, dress = load_evidence(Path(work), cve), options.dress
        options.dress = lambda check: dress(check, evidence, claims, form)
    else:
        options.dress = None
    if options.rows_checked is None and claims is not None:
        # The rows were made from the feeds by code. What the pages say about versions is compared with them.
        options.rows_checked = "; ".join(r["note"] for r in claims.get("rows_check", []) if r["agrees"] == "no")
    if options.quotes_checked is None and claims is not None and WorkDir(Path(work)).cve(cve).bundle.is_file():
        from ..front.pages import quotes_again  # it tells which claims lost their quote, and nothing of the text

        options.quotes_checked = "; ".join(quotes_again(Path(work), cve, claims))
    run_documents(form, document["rows"], claims, scanner, where, options)
    if options.review and claims is not None:
        options.review(Path(work), cve)
    return where.score


def knowledge_of(claims: dict[str, Any] | None, form: dict[str, Any]) -> Knowledge:
    """What agreed claims say about versions. Without claims the classes that need it say so."""
    from .machine import slots_of

    slots = slots_of(form)
    carriers: dict[str, list[str]] = {}
    for carrier in slots.get("carriers", []):
        carriers.setdefault(carrier["manager"], []).append(carrier["package"])
    kept = [c for c in (claims or {}).get("claims", []) if c.get("state") not in ("open", "one_reader") and c["kind"] in ("fixed_version", "affected_range") and c["versions"]]
    # Versions of the project only. A page names builds of distributions in the same words, and such a number means nothing in another package.
    mine = [c for c in kept if not (c.get("about") or {}).get("platform") and upstream.is_project_version(c["versions"]["from"])]
    fixed = tuple(dict.fromkeys(c["versions"]["from"].lstrip("vV") for c in mine if c["kind"] == "fixed_version"))
    since = next((c["versions"]["from"].lstrip("vV") for c in mine if c["kind"] == "affected_range"), None)
    # One reader is enough for the question whether the update ends the flaw. A wrong yes costs an alarm, a wrong no hides open machines.
    left_open = "fix-by-setting" in {form["shape"]["id"], *(r["shape"] for r in (claims or {}).get("readings", []) if r["reader"] in ("a", "b"))}
    closed_from = tuple(dict.fromkeys(c["versions"]["from"] for c in (claims or {}).get("claims", []) if c["kind"] == "default" and c["versions"] and upstream.is_project_version(c["versions"]["from"])))
    return Knowledge(cve=form["cve"], since=since, fixed=fixed, left_open=left_open, closed_from=closed_from if left_open else (), program=slots.get("program"), carriers=tuple((m, tuple(n)) for m, n in carriers.items()))


def run_documents(form: dict[str, Any], rows: list[dict[str, Any]], claims: dict[str, Any] | None, scanner: Scanner, where: contracts.ForgeDir, options: Options) -> dict[str, Any]:
    cve, made_at, started = form["cve"], rfc3339(utc_now()), time.monotonic()
    where.root.mkdir(parents=True, exist_ok=True)

    # 1. the table of states, before any expression
    table = states.make_states(form, rows, made_at=made_at)
    write_json(where.states, table)

    # 2. the check. A section over the cost limit is made again in its flat form
    path = where.detection_dir / f"{cve}.json"
    wrong: list[str] = []
    for flat in (False, True):
        check = detection_module.make_detection(form, table, rows, claims=claims, meta=options.meta, flat=flat)
        if options.dress:
            check = options.dress(check)
        if not flat and detection_module.costs_too_much(check, scanner, path):
            continue
        wrong = detection_module.settle_tests(check, scanner, path) if check["tests"] else []
        if check["tests"] and check["exposure"] is not None and not wrong:
            steps.strengthen(path, scanner, form, detection_module.pool(form, table, rows))
            check = read_json(path)
        lint = scanner.lint(path) if check["tests"] else ["no state of this form can be written as facts"]
        lint = [line for line in lint if not line.startswith("warning")]
        if not any("cost" in line for line in lint):
            break
    lint = lint or [f"a state gives an answer that the table does not allow: {w}" for w in wrong]

    # 3. machines, once for the attacks and for the proof of the states
    machines, results = [], proof.prove_on_facts(form, table, rows, path, scanner) if check["tests"] else [_not_run(s["id"], "No check was made.") for s in table["states"]]
    lab_seconds = 0.0
    if options.lab is not None and check["exposure"] is not None:
        begun = time.monotonic()
        ends = rows_of_form(form, rows)  # where an update leaves the fix switched off, its build is an affected one
        for release, version in options.builds:
            ends = packages.of_branch(ends, release, version)
        usable = [kit for kit in options.kits if options.lab.has(kit) and options.lab.suits(kit, ends, _carriers(form))]
        if len(usable) < len(options.kits) and not options.quiet:
            info(f"{cve}: not used, because the image is missing or has no affected build: {', '.join(k.name for k in options.kits if k not in usable)}")
        machines = [attacks_module.run_kit(options.lab, kit, path, packages.versions(kit, ends, _carriers(form)) | options.versions) for kit in usable]
        from .prove_states import on_machines

        results = on_machines(options.lab, usable, table, results, path, ends, _carriers(form))
        if form["shape"]["id"] in ("kernel-module", "kernel-setting") and options.kernel:
            from . import vm

            seen = vm.prove(options.lab, form, table, results, path, rows, options.kernel, quiet=options.quiet)
            machines.append({"spots": [], "results": seen})
        lab_seconds = time.monotonic() - begun
    marker = any(r.marker for m in machines for _, r in m["results"])
    shown = proof.document(form, table, check, results, scanner.version(), made_at, marker_found=marker)
    write_json(where.proof, shown)

    # 4. attacks, mutations, other machines
    tried = attacks_module.attack(path, form, rows, scanner, know=options.know, lists=options.lists, made_at=made_at, machines=machines, states=results)
    write_json(where.attacks, tried)
    changed = steps.mutations(path, scanner, None if entry_is_free(form) else form) if check["exposure"] is not None and check["tests"] and not lint else None
    own = {n for row in rows for n in [row["package"], *(row.get("binaries") or [])]}
    silent = steps.elsewhere(path, scanner, steps.strangers(own)) if check["tests"] else None

    # 5. the gate
    documents = {"form": form, "states": table, "detection": check, "proof": shown, "attacks": tried, "rows": rows, "claims": claims}
    early = rows_module.too_early(rows, options.know, options.lists)
    if early:
        options.rows_checked = "; ".join(early)[:300]
    score = gate.decide(documents, lint=lint, mutations=changed, elsewhere=silent, rows_checked=options.rows_checked, quotes_checked=options.quotes_checked, made_at=made_at, lab_seconds=lab_seconds, questions=options.questions)
    documents["score"] = score
    write_json(where.score, score)
    for old in ("fallback", "accepted"):  # of an earlier run with another decision
        (where.detection_dir / old / f"{cve}.json").unlink(missing_ok=True)
    if score["decision"] == "fall_back":
        plain = detection_module.fall_back(check, form)
        write_json(where.detection_dir / "fallback" / f"{cve}.json", plain)
    elif score["decision"] == "accept_for_review":
        write_json(where.detection_dir / "accepted" / f"{cve}.json", detection_module.accepted(check, score, shown))
    write_text(where.page, page.page(documents))
    write_json(where.root / "lessons.json", lessons.learn(score, tried, shown))
    if not options.quiet:
        info(f"{cve}: {score['decision']}, {score['tier'] or 'no tier'}, {time.monotonic() - started:.0f} s")
    return documents


def _carriers(form: dict[str, Any]) -> list[str]:
    from .machine import slots_of

    return [c["package"] for c in slots_of(form).get("carriers") or []]


def entry_is_free(form: dict[str, Any]) -> bool:
    """A condition that a person wrote has no form to change, so its text is changed."""
    return form["shape"]["id"] == "custom"


def _not_run(state: str, why: str) -> dict[str, Any]:
    return {"state": state, "proven": "not_run", "proof": [], "runs": [], "outcome": "not_run", "why_not": why}


__all__ = ["Options", "run", "run_documents", "knowledge_of", "library"]
