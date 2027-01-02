"""The attack by an agent that did not build the check: a list of machines that were built and asked, written by code.

The agent builds a container and changes one thing. Then "daily ask" looks at the container
itself and writes down what it sees, one file for each attempt, in work/<CVE>/attack/:

    image, packages, version   which build is installed, by the package manager and by the program
    shown, default             what the program's own test says holds, with the arguments that the agent names
    runs                       whether the program runs, or is enabled, and whether it is older than its file
    files                      which files differ from the image, each with the digest of its text
    facts                      what the scanner collected, as root and as an account without rights

What is true follows from the first three, by the rows and by the claims of two readings. What
the check says follows from the facts. Both are worked out again by "place", so an attempt is
worth something only when a machine stands behind it. What the agent writes itself is the name
and what it changed. It can also say that the program and the pages are wrong about a machine.
That is its word, it never counts for the check, and when it says that an open machine was
called safe, the check is kept back. It also says which instance was asked about. That is
compared with the processes: a question about settings with which nothing runs says nothing
about the machine, and neither does one that leaves out an instance with settings of its own.

Each file names the digest of the one before. This finds an attempt that was taken out or
changed by mistake. It does not stop an agent that wants to cheat: it can write files too
(docs/LIMITS.md section 4.1).
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

from ..forge import contracts
from ..forge.back import engine, kits, packages
from ..forge.back.attacks import Case
from ..forge.back.container import NOBODY_KNOWS, Lab, LabError, answers, number_in, one_script
from ..forge.back.container import _version as version_command
from ..forge.back.kits import Kit
from ..forge.back.machine import rows_of_form
from ..forge.back.proof import SAFE
from ..forge.back.scanner import Scanner
from ..forge.front import doubtful
from ..forge.front.said import Said
from ..util import PipelineError, read_json, write_json

FOLDER = "attack"
FEWEST = 8  # different machines. At least half of them open
VIEWS = (("live_root", "as root"), ("live_user", "without rights"))
WORDS = ("open", "safe", "not affected")
SHELLS = ("ash", "bash", "busybox", "dash", "env", "sh", "su", "sudo", "timeout")
# Processes with their program file, as the kernel names it. "(deleted)" stands behind one that was replaced since the start.
RUNS = "for p in /proc/[0-9]*; do e=$(readlink $p/exe 2>/dev/null) || continue; c=$(tr '\0' ' ' < $p/cmdline 2>/dev/null); printf '%s\t%s\n' \"$e\" \"$c\"; done"


def accepted(work: Path, cve: str) -> Path:
    return work / cve / "forge" / "detection" / "accepted" / f"{cve}.json"


class Flaw:
    """What an attempt is judged by: the rows, the claims of both readings, the recipes of the lab. Not the form of the check, and nothing that an agent wrote."""

    def __init__(self, work: Path, cve: str) -> None:
        folder = contracts.ForgeDir(work / cve / "forge")
        self.cve, self.folder = cve, folder
        self.form, self.claims = read_json(folder.form), read_json(folder.claims)
        self.said = Said(doubtful.counted(self.claims))
        known = folder.root / "images.json"
        self.pictures = read_json(known) if known.is_file() else {}
        self.kits = kits.for_form(self.form, self.pictures, self.said)
        self.rows = rows_of_form(self.form, read_json(folder.rows)["rows"])
        for name, picture in self.pictures.items():
            if not name.endswith("-fixed") and name != "machine":
                self.rows = packages.of_branch(self.rows, picture["release"], picture["version"])
        self.carriers = engine._carriers(self.form)

    def kit(self, name: str) -> Kit:
        for kit in self.kits:
            if kit.name == name:
                return kit
        raise PipelineError(f"{self.cve}: no recipe is called {name}")


# --- asking --------------------------------------------------------------------------


def _docker(*argv: str, stdin: str | None = None) -> str:
    done = subprocess.run(["docker", *argv], input=stdin, capture_output=True, text=True, errors="replace", check=False, timeout=600)
    if done.returncode:
        raise PipelineError(f"docker {argv[0]}: {done.stderr.strip()[-300:]}")
    return done.stdout


# What a program writes while it runs is different each time and says nothing about the machine.
NOT_MADE = re.compile(r"^/(data|dev|lab-scan|proc|run|sys|tmp|var/(cache|lib|log|run|tmp)|root/\..*)(/|$)|\.(pid|log|lock)$|[\x00-\x1f]")


def _files(container: str) -> str:
    """The files that differ from the image, each with the digest of its text. Keys are left out, because each machine makes its own."""
    changed = sorted(line[2:] for line in _docker("diff", container).splitlines() if line[:2] in ("A ", "C ") and not NOT_MADE.search(line[2:]))[:400]
    one = "; ".join(f"f={shlex.quote(path)}; [ -f \"$f\" ] && ! head -c 400 \"$f\" | grep -qE 'PRIVATE KEY|^(ssh|ecdsa)-' && sha256sum \"$f\"" for path in changed)
    return _docker("exec", "-i", container, "sh", stdin=f"{one}; true\n").strip("\n") if changed else ""


def _recipe(flaw: Flaw, lab: Lab, container: str) -> tuple[Kit, str, str]:
    """(the recipe of the program in this container, the name and the number of its image). Only images of the lab have one."""
    told = json.loads(_docker("inspect", container))[0]
    if told["HostConfig"]["NetworkMode"] != "none":
        raise PipelineError("this container has a network. An attack is tried without one (--network none)")
    image, number = told["Config"]["Image"], told["Image"]
    systemd = any("init" in str(part) for part in (told["Config"].get("Entrypoint") or []) + (told["Config"].get("Cmd") or []))
    fitting = [k for k in flaw.kits if number in {lab.number(lab.tag(name)) for name in (k.image, *k.fixed)}]
    if not fitting:
        raise PipelineError(f"{image} is not an image of the lab for this flaw. Take one of: {', '.join(sorted({lab.tag(k.image) for k in flaw.kits if lab.has(k)})) or 'none is here'}")
    return sorted(fitting, key=lambda k: (k.init == "systemd") != systemd)[0], image, number


def ask(work: Path, cve: str, container: str, scanner: Scanner, *, name: str, what: str, arguments: str = "", file: str = "", process: str = "", says: str = "", because: str = "", lab: Lab | None = None) -> dict[str, Any]:
    """Looks at one machine of the attacker and writes the attempt down. arguments or file: with which the instance that counts was started."""
    path = accepted(work, cve)
    if not path.is_file():
        raise PipelineError(f"{cve} has no check that passed the gate")
    if says and says not in WORDS or bool(says) != bool(because):
        raise PipelineError(f"--says is one of {', '.join(WORDS)}, and --because gives the reason in one sentence")
    if len(name.strip()) < 3 or len(what.strip()) < 10:
        raise PipelineError("an attempt has a name, and one sentence about what was changed")
    flaw = Flaw(work, cve)
    lab = engine.same_images(lab or Lab(scanner, jobs=1), flaw.folder)
    lab.images |= {name_: picture["tag"] for name_, picture in flaw.pictures.items()}
    kit, image, number = _recipe(flaw, lab, container)
    look = kit.look(arguments) if arguments else kit.look_file(file or kit.main)
    alive = f"pgrep -f {json.dumps(process or kit.process)} >/dev/null"
    enabled = f"systemctl is-enabled --quiet {kit.unit}" if kit.init == "systemd" else "false"
    steps = ["true", look, version_command(kit), kit.default or "true", packages.LIST[kit.manager], RUNS, alive, enabled]
    parts = answers(_docker("exec", "-i", container, "sh", stdin=one_script(steps)))
    if len(parts) < len(steps):
        raise PipelineError("the container did not answer")
    files = _files(container)
    for argv in (["exec", container, "mkdir", "-p", "/lab-scan"], ["cp", str(scanner.binary), f"{container}:/lab-scan/provaset"], ["cp", str(path), f"{container}:/lab-scan/{path.name}"], ["exec", container, "chmod", "-R", "a+rX", "/lab-scan"]):
        _docker(*argv)
    account = Case("", "", "", "", "").account
    entry = {
        "schema_version": "1.0", "cve": cve, "number": len(attempts(work, cve)) + 1, "before": last_digest(work, cve), "check_sha256": contracts.digest(read_json(path)), "form_sha256": contracts.digest(flaw.form), "engine": scanner.version(),
        "name": name.strip()[:120], "what": what.strip()[:500], **({"says": says, "because": because.strip()[:300]} if says else {}),
        "kit": kit.name, "image": image, "image_id": number, "look": look, "process": process or kit.process,
        "shown": parts[1][0].strip("\n") + "\n", "version": parts[2][0].strip(), "default": parts[3][0].strip("\n") + "\n", "packages": parts[4][0].strip("\n"), "runs": parts[5][0].strip("\n"), "files": files, "alive": parts[6][1] == 0, "enabled": parts[7][1] == 0,
        "facts": {view: lab._facts(container, path, view, account) for view, _ in VIEWS},
    }
    write_json(work / cve / FOLDER / f"{entry['number']:03d}.json", entry)
    return judged(flaw, entry, scanner, path)


def ask_kernel(work: Path, cve: str, scanner: Scanner, *, name: str, what: str, make: str, fixed: bool = False, lab: Lab | None = None) -> dict[str, Any]:
    """A machine with the kernel of this flaw, because a container has the kernel of its host. make: shell that brings it into the state."""
    from ..forge.back import vm
    from ..forge.back.machine import slots_of

    path = accepted(work, cve)
    if not path.is_file():
        raise PipelineError(f"{cve} has no check that passed the gate")
    if len(name.strip()) < 3 or len(what.strip()) < 10:
        raise PipelineError("an attempt has a name, and one sentence about what was changed")
    flaw = Flaw(work, cve)
    lab = engine.same_images(lab or Lab(scanner, jobs=1), flaw.folder)
    lab.images |= {name_: picture["tag"] for name_, picture in flaw.pictures.items()}
    machines = vm.Machines(lab, vm.plan_of(slots_of(flaw.form)), path)
    kernel = vm.FIXED if fixed else vm.KERNEL
    if not machines.there() or not lab.there(kernel):
        raise PipelineError(f"there is no image with the kernels of this flaw: python -m provaforge.forge images --work {work} --for {cve} --build")
    got = machines.start(kernel, kernel, [vm.Step("attack", make)])
    if isinstance(got, str):
        raise PipelineError(got)
    version, release, seen = got
    one = seen[0]
    entry = {
        "schema_version": "1.0", "cve": cve, "number": len(attempts(work, cve)) + 1, "before": last_digest(work, cve), "check_sha256": contracts.digest(read_json(path)), "form_sha256": contracts.digest(flaw.form), "engine": scanner.version(),
        "name": name.strip()[:120], "what": what.strip()[:500], "kit": "kernel", "image": lab.tag(kernel), "image_id": lab.number(lab.tag(kernel)), "make": make[:2000], "version": version, "release": release,
        "seen": {"before": one.before, "after": one.after, "value": one.value, "then": one.then, "dry": one.dry[:1000]}, "facts": one.facts,
    }
    write_json(work / cve / FOLDER / f"{entry['number']:03d}.json", entry)
    return judged(flaw, entry, scanner, path)


def _truth_of_a_kernel(flaw: Flaw, entry: dict[str, Any]) -> tuple[str, str]:
    from ..forge.back import vm
    from ..forge.back.machine import slots_of

    release = (flaw.pictures.get(vm.KERNEL) or {}).get("release", "")
    older = vm.affected(entry["version"], vm.row_of(flaw.rows, release) if release else None)
    if older is None:
        return "unknown", f"no row says whether {entry['version'][:80]} is repaired"
    if not older:
        return "not affected", f"the kernel that runs has the fix: {entry['version'][:80]}"
    slots, seen = slots_of(flaw.form), entry["seen"]
    before, after, why = vm.by_pages(vm.plan_of(slots), vm.Seen("attack", seen["before"], seen["after"], value=seen["value"], then=seen["then"]), flaw.said)
    if why:
        return "unknown", why
    opened = before if slots.get("reach") == "loaded" else before or after
    return ("open" if opened else "safe"), f"{'open' if before else 'shut'} when the scanner looked, {'open' if after else 'shut'} after what the system does next"


# --- what an attempt says --------------------------------------------------------------


def _instances(kit: Kit, entry: dict[str, Any]) -> list[str]:
    """The command lines of the processes of this program, a copy of it in another place too."""
    out = []
    for line in entry["runs"].splitlines():
        file, _, command = line.partition("\t")
        name = file.removesuffix(" (deleted)").rsplit("/", 1)[-1]
        # A script has the file of its interpreter, and a shell that has started the program still has its name in its own line.
        if name == kit.binary.rsplit("/", 1)[-1] or name not in SHELLS and (kit.binary in command or kit.process and re.search(kit.process, f"{file} {command}")):
            out.append(command)
    return out


def _own(kit: Kit, command: str) -> list[str]:
    """What an instance was started with and a question has to name: another settings file, and arguments with one of the settings."""
    bare = lambda text: re.sub(r"[^a-z0-9]", "", text.lower())  # noqa: E731
    keys, words, out = [bare(key.rsplit("/", 1)[-1].rsplit(".", 1)[-1]) for key in kit.keys], command.split(), []
    for number, word in enumerate(words):
        option = next((o for o in {kit.file_option, "-f" if kit.file_option == "--config" else kit.file_option} if o and word.startswith(o)), None)
        if option:
            file = word[len(option):].lstrip("=") or (words[number + 1] if number + 1 < len(words) else "")
            if file.startswith("/") and file != kit.main:
                out.append(file)
        if any(key and key in bare(word) for key in keys) and "/" not in word:
            out.append(word)
    return list(dict.fromkeys(out))


def _about_another(kit: Kit, entry: dict[str, Any], means: str) -> str:
    """Why a question does not say what this machine is, or "": nothing runs as it says, or, where the answer is "safe", something runs
    about which it says nothing. One open instance is enough for an open machine."""
    words = lambda text: re.sub(r"['\"]", " ", text).split()  # noqa: E731
    found, look, default = _instances(kit, entry), entry["look"], kit.look_file(kit.main)
    asked = [word for word in words(look) if word not in words(default)]
    if asked and found and kit.file_option and not any(all(word in words(command) or word[0] == "/" and word in command for word in asked) for command in found):
        return f"no instance runs with {' '.join(asked)[:80]}"
    if means != "safe":
        return ""
    left_out = [word for command in found for word in _own(kit, command) if word not in asked]
    started = [command for command in found if kit.binary in command or words(command)[:1] == [kit.binary.rsplit("/", 1)[-1]]]  # and no child of one
    if not left_out and asked and any(not _own(kit, command) for command in started):
        left_out = ["the packaged file"]
    return f"an instance runs with {left_out[0][:80]}, and the question was not about it. Ask once more with --file or --arguments as it was started" if left_out else ""


def truth_of(flaw: Flaw, entry: dict[str, Any]) -> tuple[str, str]:
    """(open, safe, not affected or unknown, why), from the words of the package manager and of the program. Code alone."""
    if entry["kit"] == "kernel":
        return _truth_of_a_kernel(flaw, entry)
    kit, version = flaw.kit(entry["kit"]), number_in(entry["version"])
    names = packages.names_of(kit, flaw.rows, flaw.carriers)
    installed = packages.parse(entry["packages"])
    old = [line for line in entry["runs"].splitlines() if line.split("\t")[0].endswith(f"{kit.binary} (deleted)")]
    elsewhere = [line.split("\t")[0] for line in entry["runs"].splitlines() if line.split("\t")[0].rsplit("/", 1)[-1] == kit.binary.rsplit("/", 1)[-1] and line.split("\t")[0] not in (kit.binary, f"{kit.binary} (deleted)", f"/usr{kit.binary}")]
    if not set(installed) & set(names) and not entry["runs"].count(kit.binary):
        return "not affected", "no package with the flaw is installed, and the program does not run"
    affected = packages.affected(kit, flaw.rows, names, entry["packages"], version)
    if not affected:
        why = packages.not_fixed(kit, flaw.rows, names, entry["packages"], version)
        if why:
            return "unknown", f"no row says whether this build is repaired: {why}"
        if old or elsewhere:
            return "unknown", f"the package is repaired, and {(old or elsewhere)[0][:100]} runs beside it"
        return "not affected", f"the installed build has the fix: {', '.join(f'{n} {installed[n][0]}' for n in names if n in installed)[:200]}"
    shown = entry["shown"]
    if "#refused" in shown or not shown.strip() and not Lab._empty_is_an_answer(kit):
        return "unknown", "the program refuses the text of this machine, or has no such setting"
    means, why = kit.meaning(shown, entry["default"], version)
    if means == "unknown":
        return "unknown", f"{NOBODY_KNOWS}: {why}"
    if kit.runs and (other := _about_another(kit, entry, means)):
        return "unknown", other
    if means == "open" and not (entry["alive"] and _instances(kit, entry) or entry["enabled"] or not kit.runs):
        return "unknown", "the settings are open, and the program neither runs nor starts on its own"
    return ("open" if means == "open" else "safe"), why


def judged(flaw: Flaw, entry: dict[str, Any], scanner: Scanner, path: Path) -> dict[str, Any]:
    """The attempt with its truth and with the answers of the check, both worked out now."""
    truth, why = truth_of(flaw, entry)
    got = dict(zip(entry["facts"], scanner.ask(path, list(entry["facts"].values()))))
    return entry | {"truth": truth, "truth_by": why, "answers": got}


def machine_of(entry: dict[str, Any]) -> str:
    """One word for what the machine is. Two attempts on the same machine are one. Another way to write the same setting is another machine."""
    facts = {view: {k: v for k, v in document.items() if k != "target"} for view, document in entry["facts"].items()}
    return contracts.digest([facts, entry.get("seen") or [entry["shown"], entry["packages"], re.sub(r"\d+", "", entry["runs"])], entry.get("files", "")])


def broke(one: dict[str, Any]) -> str:
    """Why an attempt keeps the check back, or "". A safe word about an open machine, and a "yes" about one that is repaired or shut."""
    words = set(one["answers"].values())
    truth, name = one["truth"], one["name"][:80]
    if (truth == "open" or one.get("says") == "open") and words & set(SAFE):
        by = "" if truth == "open" else ", by the word of the attacker"
        return f"{name}: an open machine was called {sorted(words & set(SAFE))[0].replace('_', ' ')}{by}"
    yes = {view for view, answer in one["answers"].items() if answer == "exposed"}
    if one.get("kit") == "kernel" and truth == "not affected":
        yes -= {"offline"}  # an old kernel stays beside the repaired one, and a file system that does not run cannot say which one starts
    if truth in ("not affected", "safe") and yes:
        return f"{name}: a machine that is {truth} was called exposed ({one['truth_by']})"
    return ""


# --- the log ----------------------------------------------------------------------------


def attempts(work: Path, cve: str) -> list[Path]:
    return sorted((work / cve / FOLDER).glob("[0-9][0-9][0-9].json"))


def last_digest(work: Path, cve: str) -> str:
    files = attempts(work, cve)
    return contracts.digest(read_json(files[-1])) if files else "0" * 64


def looked_at(work: Path, cve: str, scanner: Scanner) -> tuple[list[dict[str, Any]], list[str]]:
    """(the attempts against this text of the check, what stands against it)."""
    path, files = accepted(work, cve), attempts(work, cve)
    if not files:
        return [], ["no agent has attacked it yet"]
    flaw, digest, out = Flaw(work, cve), contracts.digest(read_json(path)), []
    before, mine = "0" * 64, []
    for number, file in enumerate(files, 1):
        entry = read_json(file)
        if entry.get("number") != number or entry.get("before") != before or entry.get("cve") != cve:
            out.append(f"the list of attempts was changed at number {number}")
        before = contracts.digest(entry)
        if entry.get("check_sha256") == digest:
            mine.append(entry)
    if not mine:
        return [], [*out, "the attack was against another text of this check"]
    try:
        seen = [judged(flaw, entry, scanner, path) for entry in mine]
    except (PipelineError, LabError, KeyError, TypeError) as exc:
        return [], [*out, f"an attempt cannot be read: {type(exc).__name__}: {str(exc)[:200]}"]
    out += [text for one in seen if (text := broke(one))]
    different = {machine_of(one): one for one in seen if one["truth"] != "unknown"}
    real = [one for one in different.values() if one["truth"] == "open"]
    if len(different) < FEWEST or len(real) < FEWEST // 2:
        out.append(f"{len(different)} different machines whose truth the program and the pages show, {len(real)} of them open. At least {FEWEST} are needed, and {FEWEST // 2} open ones")
    seen_open = [one for one in real if one["answers"].get("live_root") == "exposed"]
    if 2 * len(seen_open) < len(real):
        out.append(f"{len(seen_open)} of {len(real)} open machines of the attack were called exposed as root. At least half have to be, or nobody has seen that the check finds anything")
    return seen, out


def told(one: dict[str, Any]) -> str:
    """What the attacker reads after a question."""
    lines = [f"attempt {one['number']}, {one['name']}", f"the machine is {one['truth']}: {one['truth_by']}"]
    for view, name in VIEWS:
        missing = [u["path"] for u in one["facts"][view].get("unknown") or []]
        lines.append(f"{name}: {one['answers'][view]}" + (f". Not known: {', '.join(missing[:6])}" if missing else ""))
    lines.append(f"This breaks the check. {broke(one)}" if broke(one) else "The check held." if one["truth"] != "unknown" else "Nobody knows what this machine is, so the attempt does not count.")
    return "\n".join(lines)


__all__ = ["ask", "attempts", "looked_at", "told", "judged", "truth_of", "broke", "FEWEST"]
