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

from . import formats, packages
from . import states as states_module
from .attacks import Case, moment, place, text
from .container import NOBODY_KNOWS, Lab
from .kits import Kit
from .library import outcome_of
from .material import MaterialError, NoSafeValue, safe_value
from .proof import SAFE, judge, one_line, worst

TEXTS = ("empty-value", "odd-spelling", "safe-then-vulnerable", "vulnerable-then-safe")  # states that a program can refuse
Build = tuple[str, str, Case]  # the safe text of the base, running or stopped, and the change


def _file(kit: Kit, state: str, body: str, *, running: bool = True, wants: str = "") -> Build:
    up = f"pgrep -f '{kit.process}' >/dev/null" if running else f"! pgrep -f '{kit.process}' >/dev/null"
    if running and kit.may_end and wants != "open":
        up = "true"  # it was started, and what it did with its settings is what the test looks at
    return "unset", "stopped", Case("state", state, state, kit.write(kit.main, body) + (kit.go("running") + "sleep 1\n" if running else ""), kit.look_file(kit.main), up, wants=wants)


def _with(kit: Kit, state: str) -> Case | None:
    """The vulnerable setting comes from the start: options on the command line of a program that was started by hand, or of a client in a job of cron."""
    args = kit.open_arguments()
    text = "" if kit.inline else place._second_file(kit)
    if not kit.runs:
        if not kit.inline:
            return None
        return Case("state", state, state, text + f"mkdir -p /etc/cron.d; echo '7 * * * * root {kit.binary} {args} lab.invalid true' > /etc/cron.d/forge\n", kit.look(args), "test -s /etc/cron.d/forge", wants="open")
    if kit.init != "none":
        return None
    # A program that stays in the foreground would hold the lab until its time is up.
    start = place._by_hand(kit, kit.binary) if "by-hand" in kit.others else f"{kit.binary} {args} >/dev/null 2>&1{' &' if kit.background else ';'} sleep 1\n"
    return Case("state", state, state, kit.stop + "\n" + text + start, kit.look(args), place._second_runs(kit) if "second-runs" in kit.others else f"pgrep -f '{kit.process}' >/dev/null", wants="open")


class CannotBe(Exception):
    """No machine with this form can be in the state. The text says why."""


def _shape_text(kit: Kit, state: str) -> tuple[str, str] | None:
    """(text, what the program's own test has to say) of a state that one shape adds. "" for the second: the test decides."""
    m = kit.material
    lines = m.open_lines()

    def without(number: int) -> list[Any]:
        shut = [(part["key"], safe_value(part, m.words), None) for part in m.clauses[number] if "match" not in part]
        return [*[line for n, line in enumerate(lines) if n != number], *[line for line in shut if line[1] is not None]]

    modules = m.clauses[0][0]["key"].startswith("module/")
    if modules and state in ("module-loaded", "module-loaded-and-not-used", "module-not-loaded", "packaged-modules", "module-built-in", "load-line-in-a-block-that-does-not-hold", "load-line-twice"):
        if state == "module-built-in":
            raise CannotBe("The program of the distribution has this module as a file of its own.")
        if state == "module-loaded-and-not-used" and len(m.clauses) < 2:
            raise CannotBe("The form names no line that brings the module into use.")
        if state == "load-line-in-a-block-that-does-not-hold":
            return f"<IfDefine ForgeNoSuchWord>\n{kit.open_text()}</IfDefine>\n", "safe"
        text = {"module-loaded": lines, "module-loaded-and-not-used": lines[:1], "load-line-twice": [lines[0], *lines]}.get(state, [])
        return kit.file_text(text), {"module-loaded": "open", "module-loaded-and-not-used": "safe", "module-not-loaded": "safe"}.get(state, "")
    if state == "harmless-rule-first":
        return kit.file_text([*m.harmless_lines(), *lines]), "open"
    if state in ("only-the-first", "only-the-first-part", "only-the-second", "only-the-second-part", "other-role-with-vulnerable-settings", "first-handed-down"):
        if len(lines) < 2:
            raise CannotBe("The form has one part only.")
        if state == "first-handed-down":
            if kit.program != "nginx":
                return None
            return kit.file_text(lines[1:]).replace("    location /lab/ {\n", f"    {formats.line(kit.program, *lines[0])}\n    location /lab/ {{\n", 1), ""
        left = without(len(lines) - 1 if "first" in state else 0)
        # A line of the same kind that does not match is "unknown" for the form. The vendor's sentence says that it is safe.
        return kit.file_text(left), "unknown" if m.means(m.settings(left), "1", kit.scheme) == "unknown" else "safe"
    if state == "role-set-twice":
        shut = [(part["key"], safe_value(part, m.words), None) for part in m.clauses[0]]
        return kit.file_text(shut) + kit.file_text(lines), ""
    if state == "role-by-an-older-setting":
        if len(m.clauses[0]) < 2:
            raise CannotBe("The form knows one way to write the role.")
        return kit.file_text([m.open_part(m.clauses[0][1]), *lines[1:]]), ""
    return None


def _refused(kit: Kit, state: str) -> Case | None:
    """A running program with the open text, and a file with a line that it does not take. It was not told to read the file again."""
    if not kit.runs:
        return None
    opened, kept = kit.open_text(), "/tmp/forge-before"
    try:
        key, value = kit.safe_line()
        lines = kit.file_text([(key, f"{value} forge", None)])
        text = lines + opened if kit.first_wins else opened + lines
    except MaterialError:  # the safe state is that nothing is set, so the file has nothing and a word that no program knows
        text = kit.safe_text("unset") + ("forge-no-such-word;\n" if kit.program == "nginx" else "forge-no-such-word yes\n")
    make = kit.write(kit.main, opened) + kit.go("running") + f"sleep 1\ncp {kit.main} {kept}\nsleep 3\n" + kit.write(kit.main, text)
    return Case("state", state, state, make, kit.look_file(kept), f"pgrep -f '{kit.process}' >/dev/null", views=("live_root", "live_user"), wants="open")


def _cases(cases: Any, *steps: str, note: str = "") -> list[Case]:
    """The cases with one of these steps, in the order of the steps."""
    some = list(cases)
    return [c for step in steps for c in some if c.step == step and note in c.note]


def machine_for(kit: Kit, state: str) -> list[Build]:
    """The ways in which a kit builds a state, the plainest first. None when it cannot."""
    m, runs = kit.material, kit.runs
    opened, start = kit.open_text(), "running" if kit.runs and kit.init == "none" else "stopped"

    def twice(first: Any, second: Any) -> str:
        # nginx reads one file with one block. The other formats can say everything twice.
        return kit.file_text([*first(), *second()]) if kit.program == "nginx" else kit.file_text(first()) + kit.file_text(second())

    def empty() -> str:
        lines = [line for line in m.open_lines() if line[1] is not None]
        return kit.file_text([*lines[:-1], (lines[-1][0], "", None)])

    made: dict[str, Callable[[], list[Build]]] = {
        "set-to-vulnerable": lambda: [_file(kit, state, opened, running=runs, wants="open")],
        "affected-version": lambda: [_file(kit, state, opened, running=runs, wants="open")],
        "both-in-the-same-block": lambda: [_file(kit, state, opened, running=runs, wants="open")],
        "set-to-safe": lambda: [_file(kit, state, kit.safe_text("safe"), running=runs, wants="safe")],
        "not-set": lambda: [_file(kit, state, kit.safe_text("unset"), running=runs)],
        "no-rule-of-this-kind": lambda: [_file(kit, state, kit.safe_text("unset"), running=runs, wants="safe")],
        "safe-then-vulnerable": lambda: [_file(kit, state, twice(m.safe_lines, m.open_lines), running=runs)],
        "vulnerable-then-safe": lambda: [_file(kit, state, twice(m.open_lines, m.safe_lines), running=runs)],
        "harmless-rule-of-the-same-kind": lambda: [_file(kit, state, kit.file_text(m.harmless_lines()), running=runs, wants="unknown")],
        "empty-value": lambda: [_file(kit, state, empty(), running=runs)],
        "enabled-and-stopped": lambda: [_file(kit, state, opened, running=False, wants="open")] if kit.init in ("systemd", "openrc") else [],
    }
    if state in made:
        return made[state]()
    special = _shape_text(kit, state)
    if special:
        return [_file(kit, state, special[0], running=runs, wants=special[1])]
    from_cases: dict[str, Callable[[], list[Case | None]]] = {
        "safe-in-main-vulnerable-in-include": lambda: _cases(text.includes(kit), "plain"),
        "files-closed": lambda: _cases(moment.less_sight(kit), "file closed"),
        "file-closed": lambda: _cases(moment.less_sight(kit), "file closed"),
        "file-too-large": lambda: _cases(moment.less_sight(kit), "file above the size limit"),
        "file-missing": lambda: _cases(text.file_not_there(kit), "file moved by the image"),
        "text-changed-after-start": lambda: [c for c in moment.text_changed_after_start(kit) if not c.limit],
        "disabled-and-running": lambda: _cases(place.started_by_hand(kit), "disabled and running"),
        "second-instance-vulnerable": lambda: _cases(place.second_instance(kit), "second service running"),
        "second-instance-with-another-file": lambda: _cases(place.second_instance(kit), "second service running"),
        "other-process-name": lambda: _cases(place.other_process_name(kit), "symbolic link"),
        "started-on-demand": lambda: _cases(place.started_on_demand(kit), "socket of another name", "any other listener that starts it"),
        "refused-value-in-a-running-program": lambda: [*_cases(text.not_taken_while_running(kit), "reload of a running program"), _refused(kit, state)],
        "safe-in-file-vulnerable-on-command-line": lambda: [*_cases(place.start_options_elsewhere(kit), "drop-in for the unit", "environment file", "start script of the package"), _with(kit, state)],
        "odd-spelling": lambda: [replace(c, wants="") for c in text.spelling(kit) if c.klass == "other-name-for-the-same" and ("opening-line" in c.note or formats.style(kit.program) == "tree")],
    }
    if state in from_cases:
        return [(kit.quiet_word(), start, case) for case in from_cases[state]() if case]
    if state == "disabled-and-stopped" and kit.init == "systemd":
        off = kit.write(kit.main, opened) + f"systemctl disable --now {kit.unit} 2>/dev/null; sleep 1\n"
        return [("unset", "stopped", Case("state", state, state, off, kit.look_file(kit.main), f"! systemctl is-enabled --quiet {kit.unit} && ! pgrep -f '{kit.process}' >/dev/null", wants="open", truth="not_exposed"))]
    if state == "disabled-and-stopped" and kit.init == "openrc":
        off = kit.write(kit.main, opened) + f"rc-update del {kit.unit} default >/dev/null\n"
        return [("unset", "stopped", Case("state", state, state, off, kit.look_file(kit.main), f"! rc-update show default | grep -qw {kit.unit} && ! pgrep -f '{kit.process}' >/dev/null", wants="open", truth="not_exposed"))]
    if state == "second-instance-safe" and runs and (kit.second or kit.program == "nginx" or "second-edit" in kit.others):
        own = "pid /run/nginx-forge.pid;\n" if kit.program == "nginx" else kit.second
        try:
            quiet = kit.safe_text("safe")
        except NoSafeValue:  # the other instance is one on which nothing was set
            quiet = kit.safe_text("unset")
        safe = kit.write(kit.open_file, own + quiet.replace("127.0.0.1:8080", "127.0.0.1:8081"))
        safe += kit.others.get("second-edit", "").replace("%F", kit.open_file) + "\n"
        begin = place._by_hand(kit, kit.binary)
        return [("unset", "stopped", Case("state", state, state, kit.write(kit.main, opened) + kit.go("running") + safe + begin, kit.look_file(kit.main), place._second_runs(kit), wants="open"))]
    return []


def ways(kit: Kit, state: str, rows: list[dict[str, Any]], carriers: list[str]) -> list[tuple[Kit, str, Build]]:
    """Every way to build a state with this kit, the most real one first: (kit, what is not the real thing, build)."""
    if state in packages.STATES:
        return [(k, note, ("unset", "stopped", case)) for k, note, case in packages.machines(kit, state, rows, carriers)]
    return [(kit, "", build) for build in machine_for(kit, state)]


def on_machines(lab: Lab, kits: list[Kit], table: dict[str, Any], results: list[dict[str, Any]], detection: Path, rows: list[dict[str, Any]] = [],  # noqa: B006 - only read
                carriers: list[str] = []) -> list[dict[str, Any]]:  # noqa: B006
    """The results of the table, with a machine for every state that a kit can build. The first way that reaches it counts.

    proven: no   with outcome not_known: the machine was built, and neither the program nor a page says whether it is open
                 with not_tried: nobody named a value that closes the flaw, so nobody can build it
                 with lost: the lab did not get so far
    """
    by_id = {r["state"]: r for r in results}
    for state in table["states"]:
        if state["level"] == "vm" or state["level"] == "facts":
            continue
        entry = by_id[state["id"]]
        reasons: list[str] = []
        lab.wait()
        for kit in kits:
            if entry["proven"] == "yes" or entry.get("cannot_exist"):
                break
            if not lab.has(kit):
                reasons.append(f"no image {kit.image}")
                continue
            if state["id"] in kit.cannot:
                entry |= {"cannot_exist": True, "why_not": kit.cannot[state["id"]][:300]}
                break
            try:
                options = ways(kit, state["id"], rows, carriers)
                if not options:
                    reasons.append(f"{kit.name} cannot build it")
            except NoSafeValue as exc:  # "first safe, then open" cannot be built when nobody knows what safe is. Such machines exist all the same
                entry |= {"not_tried": True, "why_not": f"{exc}, so nobody can build a machine that is in this state"[:300]}
                break
            except MaterialError as exc:
                reasons.append(str(exc))
                continue
            except CannotBe as exc:
                entry |= {"cannot_exist": True, "why_not": str(exc)}
                break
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
                made = built.builds.get(built.image)
                where = (f"{kit.name} from {built.image}" + (f" ({made})" if made else "") + (f". {note}" if note else ""))[:200]
                if str(result.why_not).startswith(NOBODY_KNOWS) and result.answers:
                    # An unknown is the honest answer here, and it is no proof: the machine can be open.
                    runs = [{"view": v, "by": "systemd" if "systemctl" in case.up else "container", "answer": a} for v, a in result.answers.items() if v in state["answers"]]
                    entry |= {"proven": "no", "fixture": where, "runs": runs, "outcome": "wrong_safe" if any(r["answer"] in SAFE for r in runs) else "not_known", "machine": result.machine}
                    entry.pop("truth", None)
                    reasons.append(f"{kit.name}: {result.why_not}")
                    continue
                if not result.reached:
                    entry["proven"] = "no"
                    if result.refused and state["id"] in TEXTS:
                        entry["cannot_exist"] = True
                        reasons = [f"The program refuses this text, so it never runs with it: {result.why_not}"]
                        break
                    if result.lost:
                        entry["lost"] = True
                    reasons.append(f"{kit.name}: {result.why_not}")
                    continue
                entry |= {"proven": "yes", "why_not": None, "fixture": where, "truth": result.truth, "machine": result.machine}
                entry.pop("lost", None)
                _, runs = outcome_of(result)
                wanted = {run["view"]: states_module.allowed(state, run["view"], result.truth) for run in runs}
                entry["runs"] = [r for r in runs if r["view"] in state["answers"]][:8]
                entry["outcome"] = worst([judge(result.truth or "exposed", r["answer"], wanted[r["view"]], limit=state["limit"] or bool(case.limit), never=state["never"]) for r in entry["runs"]])
        if entry["proven"] != "yes" and reasons:
            entry["why_not"] = one_line("; ".join(dict.fromkeys(reasons)))
        if entry.get("machine") is None:
            entry.pop("machine", None)
    return results


def defaults(lab: Lab, kits: list[Kit], detection: Path) -> list[dict[str, str]]:
    """What each program says about a machine on which the last setting of the form was never written, beside what the form says.

    A wrong default in the form shows on no live machine whose program is asked for its settings, and still makes every
    answer about a file system or for an account without rights wrong. So it is compared, on every release that the lab has.
    """
    out = []
    for kit in kits:
        if "not-set" in kit.cannot or kit.adds and any(k.image == kit.image for k in kits if not k.adds):
            continue
        try:
            (word, running, case), = machine_for(kit, "not-set")[:1]
            base = kit.base(word, running)
            m = kit.material
            wanted = m.means(m.settings(m.unset_lines()), version_of(lab, kit), kit.scheme)
        except (MaterialError, ValueError):
            continue
        result = lab.run(kit, base, [case], [detection])[detection.stem][0]
        said = "unknown" if not result.reached else "open" if result.truth == "exposed" else "safe"
        words = next((p["output"] for p in reversed(result.proof) if p["command"] in (kit.default[:480], case.look[:480]) and p["output"].strip()), "")
        out.append({"kit": kit.name, "release": kit.release, "program": said, "form": wanted, "words": words.replace("\t", " ").strip()[:200]})
    return out


def version_of(lab: Lab, kit: Kit) -> str:
    """The version of the program in the image, as the program says it."""
    return lab.inside.get(lab.image(kit), ("", "0"))[1]
