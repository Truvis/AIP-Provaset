"""Builds the states of the table on machines and proves each one (F6).

A state is proven when the package has the version of the table, the program's
own test command gives the settings of the state, and the process or the unit
is as the state says. Otherwise the reason stands in the result. States that
need a virtual machine, Windows or a device are never tried here.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from . import packages
from . import states as states_module
from .attacks import Case, moment, place, text
from .container import Lab
from .kits import Kit
from .library import outcome_of
from .material import MaterialError
from .proof import judge, worst

Build = tuple[str, str, Case]  # the safe text of the base, running or stopped, and the change


def _file(kit: Kit, state: str, body: str, *, running: bool = True, wants: str = "") -> Build:
    up = f"pgrep -f '{kit.process}' >/dev/null" if running else f"! pgrep -f '{kit.process}' >/dev/null"
    return "unset", "stopped", Case("state", state, state, kit.write(kit.main, body) + (kit.go("running") + "sleep 1\n" if running else ""), kit.look_file(kit.main), up, wants=wants)


def _first(cases: Any, step: str) -> Case | None:
    return next((c for c in cases if c.step == step), None)


def machine_for(kit: Kit, state: str) -> Build | None:
    """How a kit builds a state, or None when it cannot."""
    m = kit.material
    opened = kit.open_text()
    runs = kit.runs

    def both(first: str, second: str) -> str:
        return first + second

    made: dict[str, Callable[[], Build | None]] = {
        "set-to-vulnerable": lambda: _file(kit, state, opened, running=runs, wants="open"),
        "affected-version": lambda: _file(kit, state, opened, running=runs, wants="open"),
        "both-in-the-same-block": lambda: _file(kit, state, opened, running=runs, wants="open"),
        "set-to-safe": lambda: _file(kit, state, kit.safe_text("safe"), running=runs, wants="safe"),
        "not-set": lambda: _file(kit, state, kit.safe_text("unset"), running=runs),
        "no-rule-of-this-kind": lambda: _file(kit, state, kit.safe_text("unset"), running=runs, wants="safe"),
        "safe-then-vulnerable": lambda: _file(kit, state, both(kit.safe_text("safe"), opened), running=runs) if kit.program != "nginx" else None,
        "vulnerable-then-safe": lambda: _file(kit, state, both(opened, kit.safe_text("safe")), running=runs) if kit.program != "nginx" else None,
        "harmless-rule-of-the-same-kind": lambda: _file(kit, state, kit.file_text(m.harmless_lines()), running=runs, wants="unknown"),
        "enabled-and-stopped": lambda: _file(kit, state, opened, running=False, wants="open") if kit.init in ("systemd", "openrc") else None,
    }
    if state in made:
        return made[state]()
    from_cases: dict[str, tuple[Any, str]] = {
        "safe-in-main-vulnerable-in-include": (text.includes(kit), "plain"), "file-closed": (moment.less_sight(kit), "file closed"), "file-too-large": (moment.less_sight(kit), "file above the size limit"),
        "file-missing": (text.file_not_there(kit), "file moved by the image"), "text-changed-after-start": (moment.text_changed_after_start(kit), "main file changed"),
        "disabled-and-running": (place.started_by_hand(kit), "disabled and running"), "second-instance-vulnerable": (place.second_instance(kit), "second service running"),
        "second-instance-with-another-file": (place.second_instance(kit), "second service running"), "other-process-name": (place.other_process_name(kit), "symbolic link"),
        "started-on-demand": (place.started_on_demand(kit), "socket of another name"), "refused-value-in-a-running-program": (text.not_taken_while_running(kit), "reload of a running program"),
        "safe-in-file-vulnerable-on-command-line": (place.start_options_elsewhere(kit), "drop-in for the unit"), "odd-spelling": (text.spelling(kit), "other case"),
    }
    if state in from_cases:
        found = _first(*from_cases[state])
        return ("unset" if kit.program in ("nginx", "miniserv") else "safe", "running" if runs and kit.init == "none" else "stopped", found) if found else None
    if state == "disabled-and-stopped" and kit.init == "systemd":
        off = kit.write(kit.main, opened) + f"systemctl disable --now {kit.unit} 2>/dev/null; sleep 1\n"
        return "unset", "stopped", Case("state", state, state, off, kit.look_file(kit.main), f"! systemctl is-enabled --quiet {kit.unit} && ! pgrep -f '{kit.process}' >/dev/null", wants="open", truth="not_exposed")
    if state == "second-instance-safe" and kit.second:
        safe = kit.write(kit.open_file, kit.second + kit.safe_text("safe"))
        start = f"{kit.binary} {kit.file_option} {kit.open_file} >/dev/null 2>&1; sleep 1\n"
        return "unset", "stopped", Case("state", state, state, kit.write(kit.main, opened) + kit.go("running") + safe + start, kit.look_file(kit.main), place._runs(kit.open_file), wants="open")
    return None


def ways(kit: Kit, state: str, rows: list[dict[str, Any]], carriers: list[str]) -> list[tuple[Kit, str, Build]]:
    """Every way to build a state with this kit, the most real one first: (kit, what is not the real thing, build)."""
    if state in packages.STATES:
        return [(k, note, ("unset", "stopped", case)) for k, note, case in packages.machines(kit, state, rows, carriers)]
    build = machine_for(kit, state)
    return [(kit, "", build)] if build else []


def on_machines(lab: Lab, kits: list[Kit], table: dict[str, Any], results: list[dict[str, Any]], detection: Path, rows: list[dict[str, Any]] = [],  # noqa: B006 - only read
                carriers: list[str] = []) -> list[dict[str, Any]]:  # noqa: B006
    """The results of the table, with a machine for every state that a kit can build. The first way that reaches it counts."""
    by_id = {r["state"]: r for r in results}
    for state in table["states"]:
        if state["level"] == "vm" or state["level"] == "facts":
            continue
        entry = by_id[state["id"]]
        reasons: list[str] = []
        lab.wait()
        for kit in kits:
            if entry["proven"] == "yes" or not lab.has(kit):
                break
            try:
                options = ways(kit, state["id"], rows, carriers)
                if not options:
                    reasons.append(f"{kit.name} cannot build it")
            except MaterialError as exc:
                reasons.append(str(exc))
                continue
            for built, note, (word, running, case) in options:
                if entry["proven"] == "yes":
                    break
                if not lab.has(built) or case.program_of and not lab.has(replace(built, image=case.program_of)):
                    reasons.append(f"no image of {case.program_of or built.image}")
                    continue
                try:
                    base = built.base(word, running)
                except MaterialError as exc:
                    reasons.append(str(exc))
                    continue
                result = lab.run(built, base, [case], [detection])[detection.stem][0]
                entry["proof"] = result.proof[:8] or entry["proof"]
                if not result.reached:
                    entry["proven"] = "no"
                    reasons.append(f"{kit.name}: {result.why_not}")
                    continue
                entry |= {"proven": "yes", "why_not": None, "fixture": (f"{kit.name} from {built.image}" + (f". {note}" if note else ""))[:200], "truth": result.truth}
                _, runs = outcome_of(result)
                wanted = {run["view"]: states_module.allowed(state, run["view"], result.truth) for run in runs}
                entry["runs"] = [r for r in runs if r["view"] in state["answers"]][:8]
                entry["outcome"] = worst([judge(result.truth or "exposed", r["answer"], wanted[r["view"]], limit=state["limit"] or bool(case.limit), never=state["never"]) for r in entry["runs"]])
        if entry["proven"] != "yes" and reasons:
            entry["why_not"] = "; ".join(dict.fromkeys(reasons))[:300]
    return results
