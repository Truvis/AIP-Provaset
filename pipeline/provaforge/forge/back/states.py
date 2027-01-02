"""The table of states of one form (F5). It is written and hashed before an expression exists."""

from __future__ import annotations

from typing import Any

from .. import contracts, library
from . import formats
from .machine import Base, CannotExist, Maker, NotPossible, base_of_form, slots_of
from .material import ECOSYSTEM, MaterialError

VERSION_COMMAND = {"dpkg": "dpkg-query -W -f '${Package} ${Version}\\n' %s", "rpm": "rpm -q %s", "apk": "apk info -v | grep -E '^(%s)-[0-9]'"}

MAX_NAMES = 400  # characters. A command of proof.json has at most 500

WHY = {
    "exposed": "The form calls this machine open: an affected build and the settings that open the flaw.",
    "not_exposed": "The form calls this machine safe: a needed part of the condition is missing.",
    "not_affected": "The build has the fix of its release.",
    "absent": "The program with the flaw is not on the machine.",
    "by_test": "The program's own test command decides.",
}


# A machine runs a kernel, so its package is neither removed nor does only a neighbour stay, and image and modules are one package.
# A kernel without a package is the class foreign-kernel.
NOT_OF_A_KERNEL = ("package-removed", "sibling-package-only", "parts-at-two-versions", "program-without-a-package")
# The shape says itself that it answers unknown here, and the set of states that it shares with others wants "exposed".
LESS_SURE = {("listening-service", "enabled-and-stopped")}


def commands(slots: dict[str, Any], base: Base, file: str | None) -> dict[str, str | None]:
    """How the lab shows the state: version, setting and process. No command of these triggers a flaw."""
    names = [c["package"] for c in slots.get("carriers") or [] if c["manager"] == base.manager] or [base.row["package"]]
    while len(" ".join(names)) > MAX_NAMES:  # the first ones are those of the row that the state is made for
        names.pop()
    program = library.programs().get(slots.get("program", ""))
    test = program["test"]["command"] if program else None
    return {
        "version": VERSION_COMMAND[base.manager] % ("|".join(names) if base.manager == "apk" else " ".join(names)),
        "setting": test.replace("FILE", file) if test and file else test,
        "running": f"pgrep -a {slots['program']}" if slots.get("program") else None,
    }


def configuration(maker: Maker, make: dict[str, str], file: str) -> list[dict[str, str]]:
    """The text of the files. Empty when no writer knows the format: the lab then lists the state as not run."""
    m = maker.material
    if m is None or make.get("setting") == "none" or make.get("file") in ("missing", "closed", "too_large"):
        return []
    reader = maker.slots.get("program") or maker.slots["file"]["format"]
    setting = make.get("setting", "vulnerable")
    try:
        opened, safe = formats.text(reader, m.open_lines()), None
        try:
            safe = formats.text(reader, m.safe_lines())
        except MaterialError:
            pass
        where = make.get("where", "main")
        if where in ("include", "second_file", "command_line", "environment", "drop_in"):
            other = {"include": "an included file", "second_file": "the file of a second instance", "command_line": "a file named on the command line",
                     "environment": "a file named by a variable", "drop_in": "a file named in a drop-in"}[where]
            pair = [(file, safe), (other, opened)] if make.get("instance") != "second_is_safe" else [(file, opened), (other, safe)]
            return [{"place": p, "text": t} for p, t in pair if t is not None]
        texts = {"vulnerable": opened, "safe": safe, "not_set": formats.text(reader, m.unset_lines()), "refused": f"{safe or opened}# a value that the program refuses\n",
                 "safe_then_vulnerable": f"{safe or ''}{opened}", "vulnerable_then_safe": f"{opened}{safe or ''}",
                 "empty": formats.text(reader, [(k, "", None) for k, _, _ in m.open_lines()[-1:]]), "odd_spelling": opened.upper() if formats.style(reader) != "nginx" else opened}
        chosen = texts[setting]
    except (MaterialError, KeyError):
        return []
    return [{"place": file, "text": chosen}] if chosen is not None else []


def templates_of(form: dict[str, Any]) -> list[dict[str, Any]]:
    """The states of the shape. A form that reads a file sees no instances, so it gets the states of the set "file"."""
    entry = library.shape(form["shape"]["id"])
    out = library.state_templates(entry["id"])
    if "server" in entry["states"]["sets"] and not slots_of(form).get("program"):
        servers = {t["id"] for t in library.state_sets()["server"]}
        out = [t for t in out if t["id"] not in servers] + library.state_sets()["file"]
    carriers = slots_of(form).get("carriers") or []
    if entry["id"] == "kernel-setting" and carriers and all(library.is_kernel(ECOSYSTEM[c["manager"]], c["package"]) for c in carriers):
        out = [t for t in out if t["id"] not in NOT_OF_A_KERNEL]
    return out


def make_states(form: dict[str, Any], rows: list[dict[str, Any]], *, made_at: str, base: Base | None = None) -> dict[str, Any]:
    """states.json. Reads the shape and the form, and no expression."""
    contracts.require("form", form)
    entry = library.shape(form["shape"]["id"])
    slots = slots_of(form)
    base = base or base_of_form(form, rows)
    maker = Maker(form, slots, rows, base)
    may = may_say_not_exposed(form)
    program = library.programs().get(slots.get("program", ""))
    file = program["files"][0] if program and program["files"] else (slots["file"]["paths"][0] if slots.get("file") else None)
    out, absent, missing = [], [], {}
    for template in templates_of(form):
        try:
            maker.build(template["make"], "live_root", state=template["id"])
        except CannotExist as exc:
            absent.append({"covers": template["id"][:32], "why": f"This state cannot exist: {exc}"[:300]})
            missing.setdefault(template["covers"], f"No state of it can exist: {exc}"[:300])
            continue
        except NotPossible:
            pass
        if set(template["answers"]) == {"outside"}:
            os_, pkgs = (base.distro, base.release), {}
        else:
            try:
                from .machine import packages

                found, os_ = packages(base, rows, slots, template["make"].get("package", "affected"))
                pkgs = {name: p["version"] for name, p in found.items() if name not in ("base-files", "filesystem")}
            except NotPossible:
                pkgs, os_ = {}, (base.distro, base.release)
        never = list(template["never"])
        if template["truth"] in ("exposed", "by_test") and "not_affected" not in never and not template.get("limit"):
            never.append("not_affected")
        answers = {view: library.allowed_answers(entry["id"], template, view, may_say_not_exposed=may) for view in template["answers"]}
        if (entry["id"], template["id"]) in LESS_SURE and "affected_exposure_unknown" not in answers["live_root"]:
            answers["live_root"].append("affected_exposure_unknown")
        for view in answers:  # what is on both lists is never allowed
            answers[view] = [a for a in answers[view] if a not in never] or ["affected_exposure_unknown"]
        state = {
            "id": template["id"], "from": {"kind": "shape", "name": template["id"]}, "covers": template["covers"],
            "platform": {"id": os_[0], "version_id": os_[1]}, "packages": pkgs, "make": dict(template["make"]),
            "configuration": configuration(maker, template["make"], file or "the main file")[:16] if maker.material else [],
            "truth": {"is": template["truth"], "basis": "test" if template["truth"] == "by_test" else "package" if template["truth"] in ("not_affected", "absent") else "vendor",
                      "claims": form["complete_statement"]["claims"] if template["truth"] == "not_exposed" else [], "why": WHY[template["truth"]]},
            "answers": answers, "never": never, "level": template["level"], "proof": commands(slots, base, file), "limit": bool(template.get("limit")),
        }
        if base.invented:
            state["invented"] = True
        out.append(state)
    covered = {state["covers"] for state in out} | set(entry["states"]["without"])
    if entry["id"] == "kernel-setting" and "absent" not in covered:
        missing["absent"] = "a machine always runs a kernel"
    absent = [{"covers": question, "why": why} for question, why in missing.items() if question not in covered] + absent
    document = {
        "schema_version": "1.0", "cve": form["cve"], "made_at": made_at, "form_sha256": contracts.digest(form), "shape": entry["id"],
        "expression_exists": False, "may_say_not_exposed": may, "states": out,
        "not_covered": [{"covers": question, "why": why} for question, why in entry["states"]["without"].items()] + absent[:12],
    }
    problems = contracts.states_problems(document, form)
    if problems:
        raise contracts.ContractError("states: " + "; ".join(problems[:5]))
    return document


def may_say_not_exposed(form: dict[str, Any]) -> bool:
    """The rule of the shape and of the vendor's words, without looking at an expression."""
    wanted = library.shape(form["shape"]["id"])["not_exposed"]
    slots = slots_of(form)
    needs = {"complete_statement": form["complete_statement"]["value"], "of_program": bool(slots.get("program")), "no_section": "section" not in slots}
    return bool(wanted["allowed"] and all(needs.get(need, True) for need in wanted["needs"]))


def wanted_truth(state: dict[str, Any], means: str) -> str | None:
    """The truth of a state in one word for the result, or None when the form does not know it."""
    truth = state["truth"]["is"]
    if truth != "by_test":
        return truth
    return {"open": "exposed", "safe": "not_exposed"}.get(means)


def allowed(state: dict[str, Any], view: str, truth: str | None) -> list[str]:
    """The answers for this state in this view when the truth is known. For by_test the lists of the shape hold the
    answers for a safe result. An open one wants "exposed" from root, where the check could have said "not exposed" about the
    safe twin of this machine, and where nothing is set at all: that is the machine that most people have. Elsewhere an unknown is honest."""
    out = list(state["answers"].get(view, []))
    if state["truth"]["is"] != "by_test":
        return out
    if truth == "exposed":
        return ["exposed"] if view == "live_root" and ("affected_not_exposed" in out or state["id"] in PLAIN) else ["exposed", "affected_exposure_unknown"]
    if truth is None:
        return ["affected_exposure_unknown", "exposed"]
    return out


PLAIN = ("not-set",)  # states without a trick, about which the table cannot say before whether they are open
