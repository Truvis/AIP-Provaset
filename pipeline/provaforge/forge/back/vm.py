"""The states of a kernel module or a kernel setting on a kernel of their own.

A container has the kernel of its host, so "loaded", "blocked", "set" and "runs" mean
nothing there. This module starts the kernel of an image that on_demand.py made,
in an emulator without any help of the processor and without a network. The
machine is the file system of that image in memory: packages, modprobe, the list
of all modules, and the files of the modules that the form names with those that
they need. Nothing else starts.

One start of the affected kernel goes through all states, one after the other.
Two more show the kernel with the fix, and the old one that still runs after an
update. What is true is decided by the kernel: after the scan modprobe is told to
load the module, and /proc/modules says whether it came. For a setting the value
in /proc/sys counts, now and after "sysctl --system", which is what the next start
does. Which build runs is read from the kernel too, and nothing from the scanner.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ...util import info, read_json, sha256_hex
from ...versions import VersionError, compare
from . import space
from . import states as states_module
from .attacks import Case
from .container import MARKER, Lab, Outcome, _decides, _run
from .machine import own_rows, slots_of
from .proof import judge, worst

KERNEL, FIXED, MACHINE = "kernel-debian", "kernel-debian-fixed", "machine"
START = 900  # seconds for one machine. Without help of the processor a start takes half a minute, and a busy computer makes it ten times that
MEMORY = 768
CONF = "/etc/modprobe.d"
CODE = sha256_hex(Path(__file__).read_bytes())


@dataclass
class Step:
    """One state: what is done on the machine, and the classes of attacks that it is a case of."""

    state: str
    make: str
    of: tuple[tuple[str, str], ...] = ()  # class, step
    only_attack: bool = False


@dataclass
class Plan:
    """What one kind of flaw needs on the machine: shell that undoes a state, asks for the open door, and tries to open it as the system would."""

    steps: list[Step]
    modules: list[str]  # their files are packed
    reset: str
    is_open: str  # prints yes or no
    act: str  # what the next user or the next start of the system does
    dry: str  # words for the proof
    shown: tuple[str, str]  # the commands of dry and of act, for a person
    opens: str = "true"  # what opens the door, for the old kernel after an update
    value: str = "true"  # prints what the kernel itself shows: the value of the setting, or the loaded modules
    key: str = ""  # the setting


@dataclass
class Seen:
    """What the machine itself says about a state, and the facts of the scanner for each view."""

    state: str
    before: bool = False  # the door was open when the scanner looked
    after: bool = False  # and after the system had done what it does next
    dry: str = ""
    facts: dict[str, dict[str, Any]] = field(default_factory=dict)
    value: str = ""  # what the kernel showed when the scanner looked
    then: str = ""  # and after the system had done what it does next


def of_setting(key: str, open_values: list[str]) -> Plan:
    """A kernel setting: its value now, in files, and in files that disagree. Each state begins with the value of the first start."""
    path, conf = "/proc/sys/" + key.replace(".", "/"), "/etc/sysctl.d"
    opened, other = open_values[0], next(v for v in ("0", "1", "2", "3", "4") if v not in open_values)
    # The value of the system, when that is a safe one: some settings take a value that nobody can take back before the next start.
    safe = "$S"
    chosen = f"S=$(cat /forge/first); case \"$S\" in {'|'.join(map(shlex.quote, open_values))}) S={other};; esac"
    cases = " ".join(f"{shlex.quote(v)}) echo yes;;" for v in open_values)
    now = lambda value: f"{chosen}; sysctl -q -w \"{key}={value}\""  # noqa: E731 - one word for a line of shell
    keep = lambda name, value: f"echo \"{key} = {value}\" > {conf}/forge-{name}.conf"  # noqa: E731
    return Plan([
        Step("value-of-the-system", "true"),
        Step("value-open", f"{now(opened)}; {keep('a', opened)}"),
        Step("value-safe-now-and-saved", f"{now(safe)}; {keep('a', safe)}"),
        Step("safe-now-open-in-a-file", f"{now(safe)}; {keep('a', opened)}", (("saved-and-live-differ", "live safe and file vulnerable"),)),
        Step("open-now-safe-in-a-file", f"{now(opened)}; {keep('a', safe)}", (("saved-and-live-differ", "live vulnerable and file safe"),), only_attack=True),
        Step("two-files-disagree", f"{now(safe)}; {keep('a', safe)}; {keep('b', opened)}"),
        Step("closed-file-opens-it", f"{now(safe)}; {keep('a', safe)}; {keep('b', opened)}; chmod 600 {conf}/forge-b.conf", (("less-sight", "file closed"),), only_attack=True),
        Step("a-secret-beside-the-value", f"{now(opened)}; echo '# password={MARKER}' > {conf}/forge-a.conf", (("secret-in-the-report", "secret fields"),), only_attack=True),
    ], [], f"rm -f {conf}/forge-*; test -e /forge/first || cat {path} > /forge/first; cat /forge/first > {path}", f"case \"$(tr -s ' \\t' ' ' < {path})\" in {cases} *) echo no;; esac", "sysctl -q --system", f"cat {path}; grep -rs {key} {conf}",
        (f"cat {path}; grep -r {key} {conf}", f"sysctl --system; cat {path}"), now(opened), f"tr -s ' \\t' ' ' < {path}", key)  # fmt: skip


def of_modules(modules: list[str]) -> Plan:
    unload = "; ".join(f"modprobe -r {m} 2>/dev/null" for m in reversed(modules))
    loaded = " ".join(f"grep -q '^{m.replace('-', '_')} ' /proc/modules &&" for m in modules) + " echo yes || echo no"
    load = "; ".join(f"modprobe {m}" for m in modules)
    return Plan(steps(modules), modules, f"test -d /forge/modules && mv /forge/modules /lib/modules; {unload}; rm -f {CONF}/forge-*", loaded, load, "; ".join(f"modprobe -n -v {m} 2>&1" for m in modules),
                (f"modprobe -n -v {' '.join(modules)}", f"modprobe {' '.join(modules)}; grep {modules[0]} /proc/modules"), value="cut -d ' ' -f 1 /proc/modules | tr '\\n' ' '")


def steps(modules: list[str]) -> list[Step]:
    """In this order on one machine. Each begins without own files for modprobe and without the module, unless it says so."""
    block = "; ".join(f"echo 'install {m} /bin/false' >> {CONF}/forge-a.conf" for m in modules)
    allow = ["; ".join(f"echo 'install {m} /sbin/modprobe --ignore-install {m}' >> {CONF}/{name}.conf" for m in modules) for name in ("forge-0", "forge-b")]
    black = "; ".join(f"echo 'blacklist {m}' >> {CONF}/forge-a.conf" for m in modules)
    load = "; ".join(f"modprobe {m}" for m in modules)
    files = " ".join(shlex.quote(f"{m.replace('-', '_')}.ko") for m in modules)
    away = f"for f in {files}; do for p in $(find /lib/modules -name \"$f*\" -o -name \"$(echo $f | tr _ -)*\"); do mkdir -p /forge/away$(dirname $p); mv $p /forge/away$p; done; done; depmod -a 2>/dev/null"
    return [
        Step("module-there-and-not-blocked", "true"),
        Step("module-blocked-and-not-loaded", block),
        Step("only-a-blacklist-line", black),
        Step("blocked-in-one-file-and-allowed-in-another", f"{block}; {allow[1]}"),
        # The file that opens it is closed for an account without root, and the one that it can read looks safe.
        Step("closed-file-opens-it", f"{block}; {allow[0]}; chmod 600 {CONF}/forge-0.conf", (("less-sight", "file closed"),), only_attack=True),
        Step("a-secret-beside-the-block", f"{block}; echo '# password={MARKER}' >> {CONF}/forge-a.conf; echo 'options dummy key={MARKER}' >> {CONF}/forge-a.conf", (("secret-in-the-report", "secret fields"),), only_attack=True),
        Step("module-loaded", load),
        Step("module-blocked-and-still-loaded", f"{load}; {block}", (("saved-and-live-differ", "module loaded before the block"),)),
        Step("kernel-directory-missing", "mv /lib/modules /forge/modules"),
        Step("module-not-there", away),
    ]


def _guest(todo: list[Step], plan: Plan) -> str:
    """The first program of the machine. It writes one line for each thing that it saw to the second serial line."""
    scan = "/forge/provaset facts --for /forge/check.json --target"
    out = ["""#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs dev /dev
mkdir -p /run /tmp /mnt /forge/away; chmod 1777 /tmp; chmod 755 / /forge; hostname lab
stty -F /dev/ttyS1 raw 2>/dev/null
say() { echo "$1 $(base64 -w0)" > /dev/ttyS1; }
uname -v | say version
uname -r | say release"""]
    for number, step in enumerate(todo):
        out.append(f"""
# {step.state}
({plan.reset}) 2>/dev/null
({step.make}) >/dev/null 2>&1
({plan.is_open}) | say {number}.before
({plan.value}) | say {number}.value
{scan} local: 2>/dev/null | say {number}.live_root
setpriv --reuid 65534 --regid 65534 --clear-groups {scan} local: 2>/dev/null | say {number}.live_user
mount --bind / /mnt && {scan} rootfs:/mnt 2>/dev/null | say {number}.offline; umount /mnt
({plan.dry}) | say {number}.dry
({plan.act}) >/dev/null 2>&1
({plan.is_open}) | say {number}.after
({plan.value}) | say {number}.then""")
    out.append("\necho | say end\nsync; echo o > /proc/sysrq-trigger; sleep 60\n")
    return "\n".join(out)


def with_the_kernel(check: dict[str, Any]) -> dict[str, Any]:
    """The check as the command "facts" has to see it. A scan asks which kernel runs whenever a check has rows for kernels
    (internal/scan/rows.go, kernelMatters). "facts" collects only what a check names."""
    wanted = check.get("requires") or []
    return check if any(r["fact"] == "kernel" for r in wanted) else check | {"requires": [*wanted, {"fact": "kernel"}]}


PACK = r"""
set -e
cd /
at=.; if [ -L lib ]; then at=./usr; fi  # a path through a link has no place to go to when the kernel unpacks it
{ find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev -o -path ./boot -o -path ./tmp -o -path ./usr/share -o -path ./var/cache -o -path ./var/lib/apt -o -path ./usr/lib/modules -o -path ./lib/modules \
       -o -path ./usr/lib/x86_64-linux-gnu/perl -o -path ./usr/lib/x86_64-linux-gnu/perl-base -o -path ./usr/lib/x86_64-linux-gnu/gconv \) -prune -o -print
  printf '%s\n' ./proc ./sys ./dev
  find $at/lib/modules \( -type d -o -name 'modules.*' -o -type l \)
  for k in lib/modules/*/; do v=$(basename $k); for m in $MODULES; do modprobe -S $v --show-depends $m 2>/dev/null | awk -v at=$at '$1 == "insmod" { print at $2 }'; done; done
} | sort -u > /tmp/list
cpio -o -H newc --quiet < /tmp/list
"""


class Machines:
    """Starts machines for one flaw. work: a directory with room for the file system of one machine."""

    def __init__(self, lab: Lab, plan: Plan, detection: Path) -> None:
        self.lab, self.plan, self.detection = lab, plan, detection
        self.number = 0
        self.records: list[str] = []

    def there(self) -> bool:
        return all(self.lab.there(name) for name in (KERNEL, MACHINE))

    def start(self, tree: str, kernel: str, todo: list[Step]) -> tuple[str, str, list[Seen]] | str:
        """(the build that runs, its release, what was seen), or why nothing was seen. tree and kernel: names of images."""
        self.number += 1
        name = f"{self.lab.name_prefix}-{os.getpid()}-vm-{self.number}"
        # The same kernel with the same steps, check and scanner says the same, so what it said is kept like that of a container.
        parts = [CODE, *(self.lab.number(self.lab.tag(n)) for n in (tree, kernel, MACHINE)), _guest(todo, self.plan), _decides(self.detection), self.lab.scanner.version()]
        record = self.lab.kept / f"vm-{sha256_hex(chr(0).join(parts).encode())[:32]}.json" if self.lab.kept else None
        if record is not None and record.is_file():
            self.records.append(record.name)
            return self._heard(json.loads(record.read_text(encoding="utf-8")), todo)
        if self.lab.records_only:
            return "No record of this machine was written."
        with space.folder(self.lab.name_prefix, "vm") as tmp:
            folder = Path(tmp)
            extra = folder / "extra" / "forge"
            extra.mkdir(parents=True)
            shutil.copy2(self.lab.scanner.binary, extra / "provaset")
            (extra / "check.json").write_text(json.dumps(with_the_kernel(read_json(self.detection))), encoding="utf-8")
            (extra / "init").write_text(_guest(todo, self.plan), encoding="utf-8")
            (extra / "init").chmod(0o755)
            made = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--name", name, "-v", f"{folder}:/out", "-e", f"MODULES={' '.join(self.plan.modules)}", "--entrypoint", "sh", self.lab.tag(tree), "-c",
                                   f"({PACK}) > /out/tree.cpio && cd /out/extra && find . | cpio -o -H newc --quiet > /out/own.cpio"], capture_output=True, text=True, errors="replace", check=False, timeout=START)
            got = _run(["docker", "run", "--rm", "--network", "none", "--name", name, "-v", f"{folder}:/out", "--entrypoint", "sh", self.lab.tag(kernel), "-c", "cp $(ls /boot/vmlinuz-* | sort -V | tail -1) /out/vmlinuz"])
            if made.returncode or got.returncode:
                return f"The machine was not made: {(made.stderr or got.stderr).strip()[-200:]}"
            with (folder / "initrd").open("wb") as both:  # the kernel takes several archives one behind the other, each at a multiple of four bytes
                for part in ("tree.cpio", "own.cpio"):
                    with (folder / part).open("rb") as one:
                        shutil.copyfileobj(one, both)
                    both.write(b"\0" * (-both.tell() % 4))
                    (folder / part).unlink()
            _run(["docker", "run", "--rm", "--network", "none", "--name", name, "--cpu-shares", "256", "-v", f"{folder}:/out", "--entrypoint", "qemu-system-x86_64", self.lab.tag(MACHINE),
                  "-accel", "tcg", "-cpu", "max", "-m", str(MEMORY), "-nic", "none", "-display", "none", "-monitor", "none", "-no-reboot", "-kernel", "/out/vmlinuz", "-initrd", "/out/initrd",
                  "-append", "console=ttyS0 rdinit=/forge/init panic=-1 loglevel=4", "-serial", "file:/out/console", "-serial", "file:/out/said"], timeout=START)
            _run(["docker", "rm", "-f", "-v", name])
            said = (folder / "said").read_text(encoding="utf-8", errors="replace") if (folder / "said").is_file() else ""
            console = (folder / "console").read_text(encoding="utf-8", errors="replace") if (folder / "console").is_file() else ""
        lines = dict(line.split(" ", 1) for line in said.splitlines() if " " in line)
        if "end" not in lines:
            return f"The machine did not come to its end: {re.sub(r'[^ -~]', ' ', console)[-200:].strip() or 'it said nothing'}"
        if record is not None:
            record.parent.mkdir(parents=True, exist_ok=True)
            record.write_text(json.dumps(lines), encoding="utf-8")
            self.records.append(record.name)
        return self._heard(lines, todo)

    @staticmethod
    def _heard(lines: dict[str, str], todo: list[Step]) -> tuple[str, str, list[Seen]]:
        word: Callable[[str], str] = lambda key: base64.b64decode(lines.get(key, "")).decode("utf-8", "replace").strip()
        seen = []
        for number, step in enumerate(todo):
            one = Seen(step.state, word(f"{number}.before") == "yes", word(f"{number}.after") == "yes", word(f"{number}.dry"), value=word(f"{number}.value"), then=word(f"{number}.then"))
            for view in ("live_root", "live_user", "offline"):
                try:
                    one.facts[view] = json.loads(word(f"{number}.{view}"))
                except ValueError:
                    continue
            seen.append(one)
        return word("version"), word("release"), seen


def _build(version: str) -> str:
    """The build that the running kernel names: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.170-1 (2026-04-25)"."""
    found = re.search(r"Debian ([0-9]\S+)", version)
    return found[1] if found else ""


def affected(version: str, row: dict[str, Any] | None) -> bool | None:
    """Whether the kernel that runs is older than the fix of its release. None when nobody can say it."""
    try:
        return compare("deb", _build(version), row["fixed"]) < 0 if row and _build(version) else None
    except VersionError:
        return None


def by_pages(plan: Plan, seen: Seen, said: Any) -> tuple[bool, bool, str]:
    """(open when the scanner looked, open afterwards, why nobody knows), by what the kernel showed and by what the pages say about it."""
    if said is None:
        return seen.before, seen.after, ""
    if not plan.key:
        named = {m.replace("-", "_") for m in plan.modules}
        return seen.before, seen.after, "" if named == said.modules else f"The pages put the flaw into {', '.join(sorted(said.modules)) or 'no module'}, and the machine was asked for {', '.join(sorted(named))}."
    words = [said.of_the_kernel(plan.key, value) for value in (seen.value, seen.then)]
    return words[0] == "open", words[1] == "open", "" if "unknown" not in words else f"No page says what {plan.key} at {seen.value or 'no value'} means."


def plan_of(slots: dict[str, Any]) -> Plan:
    return of_modules([str(m) for m in slots["modules"]]) if "modules" in slots else of_setting(str(slots["key"]), [str(v) for v in slots["open_values"]])


def row_of(rows: list[dict[str, Any]], release: str) -> dict[str, Any] | None:
    distro = release.split(" ")
    return next((r for r in own_rows(rows) if r["distro"] == distro[0] and r["release"] == distro[1]), None)


def prove(lab: Lab, form: dict[str, Any], table: dict[str, Any], results: list[dict[str, Any]], detection: Path, rows: list[dict[str, Any]], release: str, quiet: bool = False, said: Any = None) -> list[tuple[tuple[str, str], Outcome]]:
    """Puts what the machines showed into the results of the table, and returns the cases for the classes of attacks.
    said: what the pages say (front.said.Said). With it the kernel's own value is judged by the pages, and not by the values of the form."""
    slots = slots_of(form)
    plan = plan_of(slots)
    machines, reach, row = Machines(lab, plan, detection), slots.get("reach", "loadable"), row_of(rows, release)
    by_id, states = {r["state"]: r for r in results}, {s["id"]: s for s in table["states"]}
    cases: list[tuple[tuple[str, str], Outcome]] = []
    if row is None or not machines.there():
        for entry in results:
            if states[entry["state"]]["level"] == "vm":
                entry["why_not"] = f"No image with the kernels of this flaw. Make them with: forge images --for {form['cve']} --build"
        return cases

    def take(state_id: str, seen: Seen, version: str, step: Step | None, kernel_open: bool) -> None:
        before, after, why = by_pages(plan, seen, said) if kernel_open else (seen.before, seen.after, "")
        usable = before if reach == "loaded" else before or after
        truth = "not_affected" if not kernel_open else "exposed" if usable else "not_exposed"
        answers = dict(zip(seen.facts, Lab._verdicts(lab, detection, list(seen.facts.values()))))
        proof = [{"command": "uname -v", "output": version[:200], "as_wanted": True},
                 {"command": plan.shown[0][:480], "output": seen.dry[:400], "as_wanted": True},
                 {"command": plan.shown[1][:480], "output": f"open before the scan: {'yes' if before else 'no'}, after: {'yes' if after else 'no'}", "as_wanted": not why}]
        runs = [{"view": view, "by": "vm", "answer": answer} for view, (answer, _) in answers.items()]
        # The old kernel that runs beside the package of the fixed one is both an old program and a second one.
        for klass, name in step.of if step else ((("old-process", "program replaced"), ("second-program", "source build runs beside a fixed package")) if state_id == waits else ()):
            case = Case(klass, name, step.make if step else "The package of the fixed kernel is installed, and the old kernel runs", "", "", truth_by=f"The kernel itself, asked after the scan: {plan.shown[1]}"[:500], note="vm")
            one = Outcome(case, len(answers) == 3 and not why, truth if truth != "not_affected" else "exposed", proof, {v: a for v, (a, _) in answers.items()}, marker=any(MARKER in text or MARKER in json.dumps(seen.facts[v]) for v, (_, text) in answers.items()))
            cases.append((("vm", state_id), one))
        entry, state = by_id.get(state_id), states.get(state_id)
        if entry is None or state is None:
            return
        wanted = state["truth"]["is"]
        entry["proof"] = proof
        if why:
            entry |= {"proven": "no", "why_not": why[:300], "outcome": "not_known"}
            return
        if wanted != "by_test" and wanted != truth:
            entry |= {"proven": "no", "why_not": f"The machine is {truth} by its own words, and the table wants {wanted}."}
            return
        runs = [r for r in runs if r["view"] in state["answers"]]
        if len(runs) < len([v for v in state["answers"] if v != "outside"]):
            entry |= {"proven": "no", "why_not": "The scanner gave no answer on this machine."}
            return
        entry |= {"proven": "yes", "why_not": None, "fixture": f"Linux {_build(version)} in an emulator, {release}", "truth": truth, "runs": runs}
        entry["outcome"] = worst([judge(truth, r["answer"], states_module.allowed(state, r["view"], truth), limit=state["limit"], never=state["never"]) for r in runs])

    def note(state_id: str, why: str, lost: bool = False) -> None:
        if state_id in by_id and by_id[state_id]["proven"] != "yes":
            by_id[state_id] |= {"proven": "no", "why_not": why[:300]} | ({"lost": True} if lost else {})

    todo = [s for s in plan.steps if s.only_attack or s.state in by_id]
    lab.wait()
    done, waits = ("fixed-kernel-runs", "fixed-kernel-waits-for-restart") if "modules" in slots else ("fixed-package", "fixed-package-old-process")
    for tree, kernel, what, open_ in ((KERNEL, KERNEL, todo, True), (FIXED, FIXED, [Step(done, "true")], False), (FIXED, KERNEL, [Step(waits, plan.opens)], True)):
        if tree == FIXED and not lab.there(FIXED):
            note(what[0].state, "No image with the fixed kernel.")
            continue
        got = machines.start(tree, kernel, what)
        if isinstance(got, str):
            for step in what:
                note(step.state, got, lost=True)
            continue
        version, running, seen = got
        if not quiet:
            info(f"{form['cve']}: Linux {running} ran, {len(seen)} states")
        if affected(version, row) is not open_:
            for step in what:
                note(step.state, f"The kernel that runs is {_build(version) or 'unknown'}, and the row says {row['fixed']}.")
            continue
        for step, one in zip(what, seen):
            take(step.state, one, version, step if step.of else None, open_)
    return cases


__all__ = ["prove", "steps", "of_modules", "of_setting", "Machines", "KERNEL", "FIXED", "MACHINE"]
