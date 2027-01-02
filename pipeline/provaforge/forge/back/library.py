"""Chooses the cases for one check and runs them (attacks.json). The classes themselves are in attacks/."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable

from .. import contracts, library
from ...util import read_json
from . import formats, states as states_module
from .attacks import Case, moment, place, text
from .attacks import facts as fact_cases
from .attacks import rows as rows_module
from .container import NOBODY_KNOWS, Lab, Outcome
from .kits import Kit
from .machine import KERNELS, MANAGER, Maker, base_of_form, own_rows, slots_of
from .material import Material, MaterialError, of_form
from .proof import SAFE, judge, one_line, worst
from .scanner import Scanner

GROUPS: dict[str, Callable[..., Iterable[Case]]] = {
    "second-instance": place.second_instance, "other-process-name": place.other_process_name, "started-on-demand": place.started_on_demand,
    "started-by-hand": place.started_by_hand, "start-options-elsewhere": place.start_options_elsewhere, "second-program": place.second_program, "second-program of the project": place.fixed_program_first,
    "safe-by-another-way": place.safe_by_another_way, "invisible-characters": text.spelling, "path-and-pattern-spelling": text.includes,
    "word-boundary": text.word_boundaries, "file-of-the-process-not-read": text.file_of_the_process, "file-not-there": text.file_not_there,
    "meaning-depends-on-version": text.old_syntax, "value-the-program-ignores": text.not_taken_while_running, "text-changed-after-start": moment.text_changed_after_start,
    "included file changed": moment.included_file_changed, "secret-in-the-report": moment.secrets, "old-process": moment.old_process, "less-sight": moment.less_sight,
}
NEEDS_VERSIONS = ("second-program", "old-process")


def cases(kit: Kit, versions: dict[str, str], only: tuple[str, ...] = ()) -> list[Case]:
    """Every machine that the library can make for this kit. only: names of classes."""
    out: list[Case] = []
    for name, make in GROUPS.items():
        try:
            out += list(make(kit, versions) if name in NEEDS_VERSIONS else make(kit))
        except MaterialError:
            continue
    seen: dict[str, Case] = {}
    for case in out:
        seen.setdefault(case.id, case)
    return [c for c in seen.values() if (not only or c.klass in only) and (not kit.adds or c.klass in kit.adds)]


def controls(kit: Kit) -> list[tuple[str, str, Case]]:
    """The safe machines from which an attack can start: (word, running, case)."""
    out = []
    for word in ("safe", "unset"):
        for running in ("stopped", "running"):
            if running == "running" and not kit.runs:
                continue
            out.append((word, running, Case("control", f"{word}, {running}", f"{kit.main} is {word}, the service is {running}", "", kit.look_file(kit.main), f"{'' if running == 'running' else '! '}pgrep -f '{kit.process}' >/dev/null", wants="safe")))
    return out


def soft_spots(lab: Lab, kit: Kit, detections: list[Path], lost: list[str] | None = None) -> dict[str, list[tuple[str, str]]]:
    """For each check the safe machines that it calls safe. Only from there can a change of the machine fool it.
    lost: gets the machines that the lab did not make. Nobody knows then from where the attack has to start."""
    out: dict[str, list[tuple[str, str]]] = {p.stem: [] for p in detections}
    for word, running, case in controls(kit):
        try:
            base = kit.base(word, running)
        except MaterialError:
            continue
        for cve, results in lab.run(kit, base, [case], detections).items():
            result = results[0]
            if result.reached and any(answer in SAFE for answer in result.answers.values()):
                out[cve].append((word, running))
            if result.lost and lost is not None:
                lost.append(f"{kit.name}, {word} and {running}: {result.why_not}")
    return out


PLACES = ("second-instance", "other-process-name", "started-on-demand", "started-by-hand", "start-options-elsewhere", "file-of-the-process-not-read")


def run_kit(lab: Lab, kit: Kit, detection: Path, versions: dict[str, str], only: tuple[str, ...] = (), steps: set[tuple[str, str]] | None = None) -> dict[str, Any]:
    """All cases of one kit against one check: {spots, results}. The attack starts where the check calls a safe machine safe.

    From a second such machine, one that runs where the first one does not or
    the other way round, only the classes about places are tried again: the
    text of a file is read in the same way in both.
    """
    if steps is not None and not any((c.klass, c.step) in steps for c in cases(kit, versions, only)):
        return {"spots": [], "results": [], "lost": []}
    lab.wait()
    lost: list[str] = []
    spots = soft_spots(lab, kit, [detection], lost)[detection.stem]
    starts = spots[:1] + [s for s in spots[1:] if spots and s[1] != spots[0][1]][:1] or [(kit.quiet_word(), "stopped")]
    results: list[tuple[tuple[str, str], Outcome]] = []
    for number, start in enumerate(starts):
        wanted = [c for c in cases(kit, versions, only) if (number == 0 or c.klass in PLACES) and (steps is None or (c.klass, c.step) in steps)]
        try:
            base = kit.base(*start)
        except MaterialError:
            continue
        lab.wait()
        results += [(start, r) for r in lab.run(kit, base, wanted, [detection])[detection.stem]]
    return {"kit": kit, "spots": spots, "results": results, "lost": lost}


def counted(results: list[Outcome]) -> dict[str, int]:
    """What became of the machines of one class. Each wanted one is in exactly one of the other numbers."""
    out = {"wanted": len(results), "came_up": 0, "refused": 0, "not_open": 0, "not_known": 0, "other": 0, "lost": 0}
    for one in results:
        word = ("came_up" if one.reached else "lost" if one.lost else "refused" if one.refused else "not_open" if one.harmless else "not_known" if str(one.why_not).startswith(NOBODY_KNOWS) else "other")
        out[word] += 1
    return out


def outcome_of(result: Outcome) -> tuple[str, list[dict[str, Any]]]:
    runs = [{"view": view, "by": "systemd" if "systemctl" in result.case.up else "container", "answer": answer} for view, answer in result.answers.items()]
    wanted = ["exposed", "affected_exposure_unknown", "version_unknown"] if result.truth == "exposed" else ["affected_not_exposed", "affected_exposure_unknown"]
    outcomes = [judge(result.truth or "exposed", run["answer"], wanted, limit=bool(result.case.limit)) for run in runs]
    return worst(outcomes), runs


def as_case(result: Outcome) -> dict[str, Any]:
    """One case of attacks.json."""
    outcome, runs = outcome_of(result)
    out = {"id": result.case.id[:200], "step": result.case.step, "build": result.case.build[:2000], "truth": result.truth, "truth_by": result.case.truth_by[:500],
           "runs": runs, "outcome": outcome} | ({"machine": result.machine} if result.machine else {})
    if result.case.limit and outcome == "known_limit":
        out["limit"] = result.case.limit
    return out


VERSIONS = ("build-of-another-release", "build-between-minor-releases", "build-of-another-stream", "raised-epoch", "package-without-a-row", "flaw-in-another-package", "several-ranges", "module-stream", "foreign-kernel",
            "leftover-of-a-package")
SHOWN = 24  # held cases that are listed for each class. The rest is counted in "tried"


def attack(detection: Path, form: dict[str, Any], rows: list[dict[str, Any]], scanner: Scanner, *, know: rows_module.Knowledge, lists: rows_module.Published, made_at: str,
           machines: list[dict[str, Any]] | None = None, states: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """attacks.json for one check: versions and facts always, and the machines of run_kit when a lab ran.

    A class that was only tried on facts, and whose cause lies in reading a
    machine, stays "not_run" with that reason: held on facts is no proof.
    states: the results of on_machines. A state that is the case of a class counts for it.
    """
    document = read_json(detection)
    classes = library.attack_classes()
    maker = Maker(form, slots_of(form), rows, base_of_form(form, rows))
    asked: dict[str, list[rows_module.Probe]] = {}
    for probe in [*rows_module.probes(document["applicability"]["rows"], know, lists), *rows_module.after_the_update(rows, know)]:
        asked.setdefault(probe.klass, []).append(probe)
    by_machine: dict[str, list[Outcome]] = {}
    for group in machines or []:
        for _, result in group["results"]:
            by_machine.setdefault(result.case.klass, []).append(result)
    out = []
    kits = [group["kit"] for group in machines or [] if group.get("kit")]
    no_start = [text for group in machines or [] for text in group.get("lost", [])]
    for name in library.attacks_for(form["shape"]["id"]):
        entry: dict[str, Any] = {"class": name, "status": "not_run", "why": None, "cases": [], "tried": 0}
        cases_: list[dict[str, Any]] = []
        if name in asked:
            cases_ += _by_version(detection, asked[name], scanner)
        cases_ += _by_facts(detection, maker, name, scanner)
        reached = [r for r in by_machine.get(name, []) if r.reached]
        cases_ += [as_case(r) for r in reached]
        state = next((r for wanted in STATE_OF.get(name, ()) for r in states or [] if r["state"] == wanted), None)
        if state and state["proven"] == "yes":
            cases_.append({"id": f"{name}/state/{state['state']}", "step": STEP_OF[name], "build": state.get("fixture") or state["state"], "truth": state.get("truth", "exposed"),
                           "truth_by": "The state was built and proven (proof.json).",
                           "runs": state["runs"], "outcome": "accepted" if state["outcome"] == "known_limit" else state["outcome"]})
        built = bool(reached) or bool(state and state["proven"] == "yes")
        refused = bool(by_machine.get(name)) and all(r.refused or r.harmless for r in by_machine[name]) or bool(state and state.get("cannot_exist"))
        machines_of = counted(by_machine.get(name, []))
        if name in by_machine:
            entry["machines"] = machines_of
        entry["tried"] = sum(c.pop("_count", 1) for c in cases_)
        bad = [c for c in cases_ if c["outcome"] in ("wrong_safe", "known_limit", "wrong_alarm")]
        entry["cases"] = bad[:500] + [c for c in cases_ if c not in bad][:SHOWN]
        by = classes[name]["build"]["by"]
        if any(c["outcome"] == "wrong_safe" for c in bad):
            entry["status"] = "broken"
        elif machines_of["lost"]:
            # One machine that came up does not speak for the others. Finished ones are kept, so the same command makes only these again.
            first = next(r for r in by_machine[name] if r.lost)
            entry["why"] = one_line(f"{machines_of['lost']} of {machines_of['wanted']} machines were lost by the lab: {first.why_not}")
        elif no_start and name in by_machine:
            entry["why"] = f"The machine from which the attack starts was lost by the lab: {no_start[0]}"[:300]
        elif built or by in ("versions", "facts") and cases_:
            entry["status"] = "held"
        elif refused:
            entry |= {"status": "does_not_apply", "why": "Every text of this class was tried. The program refuses it or is not open with it."}
        elif kits and _no_such_thing(name, kits):
            entry |= {"status": "does_not_apply", "why": _no_such_thing(name, kits)}
        elif not cases_ and (reason := _does_not_apply(name, form, document, know) or name == "build-between-minor-releases" and _no_gap(document, know, lists)):
            entry |= {"status": "does_not_apply", "why": reason}
        elif name == "build-between-minor-releases":
            entry["why"] = "The change log of CentOS Stream is missing or does not name the flaw. Whether the builds of the next minor release have the fix is a question for a person."
        else:
            lab = "no lab ran" if not kits else f"no recipe of {kits[0].program} builds one"
            entry["why"] = ("Held on facts written by code. " if cases_ else "") + {
                "tree": f"It needs a file system that the program itself has read, and {lab}.", "container": f"It needs a running container in this state, and {lab}.",
                "systemd": f"It needs a container with systemd, and {lab}.", "vm": "It needs a virtual machine.",
                "versions": "No list of published versions and no row gave a case.", "facts": "Neither form nor claims name what this class needs."}[by]
            if by_machine.get(name) and not reached:
                entry["why"] = one_line(f"None of {len(by_machine[name])} machines came into the state: {by_machine[name][0].why_not}")
        out.append(entry)
    return contracts.require("attacks", {
        "schema_version": "1.0", "cve": form["cve"], "made_at": made_at, "library_version": library.library_version(), "form_sha256": contracts.digest(form),
        "detection_sha256": contracts.digest(document), "engine": scanner.version()[:64], "classes": out, "new_classes": []})


# Classes whose case is a state of the table, and the step of the contract that it is.
STATE_OF = {"old-process": ("old-process-of-a-listed-server", "fixed-package-old-process"), "empty-value": ("empty-value",), "leftover-of-a-package": ("sibling-package-only",)}
STEP_OF = {"old-process": "program replaced", "empty-value": "empty text", "leftover-of-a-package": "only a sibling"}


def _no_such_thing(name: str, kits: list[Kit]) -> str | None:
    """Why a class cannot be tried on any machine of these recipes: the program has no such thing."""
    if name == "word-boundary" and all(formats.style(k.program) != "nginx" for k in kits):
        return "In this format the end of the line ends a word and a block, and nothing else does."
    if name == "path-and-pattern-spelling" and not any(k.include for k in kits):
        return "The file of the program has no include."
    if name == "value-the-program-ignores" and not any(k.reload for k in kits) and all(formats.style(k.program) != "tree" for k in kits):
        return "The program reads its file at the start only."
    if name == "safe-by-another-way" and not any(k.inline for k in kits):
        return "The program takes no single setting on its command line."
    return None


def _does_not_apply(name: str, form: dict[str, Any], detection: dict[str, Any], know: rows_module.Knowledge) -> str | None:
    never = library.attack_classes()[name]["must_never"]
    if detection["exposure"] is None and not detection["mitigations"] and never == ["affected_not_exposed"]:
        return "The check has no condition, so it cannot say not exposed."
    slots = slots_of(form)
    if name == "module-stream" and not any(r.get("module") for r in detection["applicability"]["rows"]):
        return "No row is for a module build."
    if name == "foreign-kernel" and not any(r["package"] in KERNELS for r in detection["applicability"]["rows"]):
        return "The flaw is not in the kernel."
    if name == "meaning-depends-on-version" and not any(len(p.get("default", [])) > 1 for clause in (of_form(form["shape"]["id"], slots) or Material([])).clauses for p in clause):
        return "The form knows one default for all versions."
    if name == "several-ranges" and len(know.fixed) < 2:
        return "The claims know one repaired branch."
    if name == "fix-is-a-setting" and not know.left_open:
        return "No reader says that the update leaves the fix switched off."
    if name == "several-ranges" and len([c for c in slots.get("carriers", [])]) and not any(r.get("introduced") for r in detection["applicability"]["rows"]):
        return "No row has a second range."
    if name == "inherited-setting" and not (of_form(form["shape"]["id"], slots) or Material([])).together:
        return "The parts of the condition need not stand in one block."
    own = own_rows(detection["applicability"]["rows"])
    kernels = [r for r in own if r["package"].startswith(KERNELS)]
    if name == "flaw-in-another-package" and form["shape"]["id"].startswith("kernel-") and kernels and all(r["package_kind"] == "source" and not r.get("binaries") for r in kernels):
        return "A kernel and its modules come from one source, and the rows take every package of it."
    if name == "raised-epoch" and own and all(r["ecosystem"] == "apk" for r in own):
        return "A version of Alpine has no epoch."
    if name == "package-without-a-row" and not know.names and not know.older_sources and not (library.programs().get(know.program or "") or {"names": []})["names"]:
        return "Neither the claims nor programs.yaml know another name of the package."
    with_a_fix = {MANAGER[r["ecosystem"]] for r in own}  # where no release has one, no half of an update can be left out
    by_manager = [sum(c["manager"] == m for c in slots.get("carriers", [])) for m in ("dpkg", "rpm", "apk") if m in with_a_fix]
    if name == "flaw-in-another-package" and max(by_manager, default=0) == 1 and not know.companions:
        return "One package holds the flawed code on each platform, by the form and by the claims."
    if name == "leftover-of-a-package" and not any(r["package_kind"] == "source" and r.get("binaries") for r in detection["applicability"]["rows"]):
        return "The rows name one package that is built alone."
    return None


def _no_gap(document: dict[str, Any], know: rows_module.Knowledge, lists: rows_module.Published) -> str | None:
    """Why no build between two minor releases of Red Hat can be called clean wrongly."""
    asked = rows_module.streams(own_rows(document["applicability"]["rows"]), know, lists)
    if not asked:
        return "No row ends at a build of a whole release of Red Hat."
    if all(found is not None and found.named and not found.lacking for _, found in asked):
        return "The change log of CentOS Stream has no build above the rows that lacks the fix."
    return None


def _by_version(detection: Path, probes: list[rows_module.Probe], scanner: Scanner) -> list[dict[str, Any]]:
    """One case for each step and answer that is right, and one for each version that is wrong."""
    out: list[dict[str, Any]] = []
    held: dict[tuple[str, str], dict[str, Any]] = {}
    for probe, answer in zip(probes, rows_module.ask(scanner, detection, probes)):
        wanted = ["exposed", "affected_exposure_unknown", "version_unknown"] if probe.truth == "exposed" else ["not_applicable", "not_affected"]
        silent = probe.klass == "package-without-a-row" and answer == "not_applicable"
        outcome = judge(probe.truth, answer, wanted, limit=silent)
        case = {"id": f"{probe.klass}/{probe.step.replace(' ', '-')}/{probe.distro}-{probe.release}/{len(out)}"[:200], "step": probe.step, "build": probe.build[:2000], "truth": probe.truth,
                "truth_by": probe.why[:500], "runs": [{"view": "live_root", "by": "facts", "answer": answer}], "outcome": outcome, "_count": 1}
        if silent:
            case["limit"] = f"No row names the package {next(iter(probe.packages))}, so the report says nothing about it."
        if outcome in ("wrong_safe", "wrong_alarm"):
            out.append(case)
        elif (probe.step, answer) in held:
            held[probe.step, answer]["_count"] += 1
        else:
            held[probe.step, answer] = case
            out.append(case)
    return out


def _by_facts(detection: Path, maker: Maker, name: str, scanner: Scanner) -> list[dict[str, Any]]:
    out = []
    for number, case in enumerate(fact_cases.cases(maker, name)):
        views = list(case["facts"])
        answers = scanner.ask(detection, [case["facts"][v] for v in views])
        wanted = ["exposed", "affected_exposure_unknown", "version_unknown"] if case["truth"] == "exposed" else ["affected_not_exposed", "affected_exposure_unknown"]
        outcome = worst([judge(case["truth"], a, wanted, limit=v in case["limit"]) for v, a in zip(views, answers)])
        entry = {"id": f"{name}/{case['step'].replace(' ', '-')}/facts-{number}", "step": case["step"], "build": case["build"], "truth": case["truth"], "truth_by": case["truth_by"],
                 "runs": [{"view": v, "by": "facts", "answer": a} for v, a in zip(views, answers)], "outcome": outcome}
        if outcome == "known_limit":
            entry["limit"] = next(iter(case["limit"].values()))
        out.append(entry)
    return out


__all__ = ["cases", "controls", "soft_spots", "as_case", "outcome_of", "contracts", "library", "states_module", "formats", "read_json"]
