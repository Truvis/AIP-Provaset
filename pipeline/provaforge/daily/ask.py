"""What a check or a real test says about a machine of the attacker, and the record of it.

An attacker who writes the answers himself can write eight of them without having asked
once. So each question that is put here leaves a line in work/<CVE>/asked.jsonl: for
which text of the check, under which name of an attempt, and the answers as root and
without rights. heard() compares attacker.json with these lines.

A container has the kernel of its host, so a check about the kernel answers "unknown"
there whatever the machine is. For such a flaw ask_guest() starts a virtual machine with
the kernel of the flaw, as the lab does, and goes through the states that are named.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from ..util import PipelineError, read_json

ASKED = "asked.jsonl"
SAYS_SO = ("exposed", "affected")  # answers that name an open machine as open
SAFE = ("affected_not_exposed", "not_affected", "not_applicable", "mitigated", "shut")


def worst(answers: list[str], truth: str) -> str:
    """Of the answers as root and without rights the one that hurts most: on an open machine "safe", on every other one "open"."""
    order = [lambda a: a in SAFE, lambda a: a not in SAFE and a not in (*SAYS_SO, "open"), lambda a: a in (*SAYS_SO, "open")]
    for fits in order if truth == "open" else reversed(order):
        for answer in answers:
            if fits(answer):
                return answer
    return "none"


def note(work: Path, cve: str, path: Path, name: str, answers: dict[str, str], **more: Any) -> None:
    line = {"attempt": name, "check_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "answers": answers, **more}
    book = work / cve / ASKED
    book.parent.mkdir(parents=True, exist_ok=True)
    with book.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(line, ensure_ascii=False) + "\n")


def heard(work: Path, cve: str) -> list[str]:
    """Where attacker.json says something else than the program did, and whether the check ever called an open machine open."""
    try:
        document = read_json(work / cve / "attacker.json")
        tried = [one for one in document["tried"] if isinstance(one, dict)]
    except (PipelineError, OSError, ValueError, KeyError, TypeError):
        return []  # its form is the business of place and of place-test
    book = work / cve / ASKED
    lines = [json.loads(line) for line in book.read_text(encoding="utf-8").splitlines()] if book.is_file() else []
    asked = {line["attempt"]: list(line["answers"].values()) for line in lines if line["check_sha256"] == document.get("check_sha256")}
    out = []
    for one in tried:
        name, answer = str(one.get("name", "")), str(one.get("answer", ""))
        if name not in asked:
            out.append(f"the attempt \"{name[:60]}\" was never asked: python -m provaforge.daily ask with --attempt and this name")
        elif answer != (got := worst(asked[name], str(one.get("truth")))):
            out.append(f"the attempt \"{name[:60]}\" got the answer {got}, and the file says {answer[:40]}")
    real = [one for one in tried if one.get("truth") == "open"]
    seen = [one for one in real if one.get("answer") in (*SAYS_SO, "open")]
    if 2 * len(seen) < len(real):
        out.append(f"{len(seen)} of {len(real)} open machines were called open. At least half have to be, or nobody has seen the check work")
    return out


def _docker(*argv: str) -> None:
    if (done := subprocess.run(["docker", *argv], capture_output=True, text=True, check=False)).returncode:
        raise PipelineError(done.stderr.strip()[-300:])


def _lab(scanner: Path) -> Any:
    from ..forge.back.container import Lab
    from ..forge.back.scanner import Scanner

    return Lab(Scanner(scanner), jobs=1)


def _told(lab: Any, path: Path, views: dict[str, dict[str, Any]]) -> dict[str, str]:
    """Prints the answer for each view, and returns it."""
    out = {}
    for name, facts in views.items():
        (verdict, text), missing = lab._verdicts(path, [facts])[0], [u["path"] for u in facts.get("unknown") or []]
        notes = json.loads(text).get("notes") or []
        print(f"{name}: {verdict}" + (f". Not known: {', '.join(missing[:6])}" if missing else "") + (f". {'; '.join(map(str, notes[:2]))[:300]}" if notes else ""))
        out[name] = verdict
    return out


def ask(work: Path, cve: str, path: Path, container: str, scanner: Path, attempt: str) -> int:
    """A running container, as root and as an account without rights. It reads files and processes, like every scan."""
    from ..forge.back.attacks import Case

    lab, account = _lab(scanner), Case("", "", "", "", "").account
    for argv in (["exec", container, "mkdir", "-p", "/lab-scan"], ["cp", str(scanner), f"{container}:/lab-scan/provaset"], ["cp", str(path), f"{container}:/lab-scan/{path.name}"], ["exec", container, "chmod", "-R", "a+rX", "/lab-scan"]):
        _docker(*argv)
    answers = _told(lab, path, {name: lab._facts(container, path, view, account, Path("/lab-scan")) for view, name in (("live_root", "as root"), ("live_user", "without rights"))})
    if _about_the_kernel(path):
        print("This check is about the kernel, and a container has the one of its host. Ask with --make in place of a container")
    note(work, cve, path, attempt, answers, machine="container")
    return 0


def _about_the_kernel(path: Path) -> bool:
    return any(need.get("fact") == "kernel" for need in read_json(path).get("requires") or [])


def form_of(work: Path, content: Path, cve: str) -> dict[str, Any]:
    """The form of a check of this run, or of one that is in the content."""
    here, proof = work / cve / "forge" / "form.json", content / "added" / "proofs" / f"{cve}.json"
    form = read_json(here) if here.is_file() else (read_json(proof).get("behind") or {}).get("form") if proof.is_file() else None
    if not form:
        raise PipelineError(f"{cve}: nobody knows what the lab has to start, because the form of the check is not there")
    return form


def ask_guest(work: Path, content: Path, cve: str, path: Path, scanner: Path, states: list[str], attempts: list[str], *, fixed: bool = False, machines: Any = None) -> int:
    """A virtual machine with the kernel of this flaw. It starts once and goes through all states. What is open is said by the kernel: the
    value in /proc/sys, or whether the module came. states: one line of shell each. fixed: the kernel with the repair, when there is one."""
    from ..forge.back import vm
    from ..forge.back.machine import slots_of

    if len(attempts) != len(states):
        raise PipelineError(f"{len(states)} states and {len(attempts)} names. Each --make needs its --attempt")
    slots = slots_of(form_of(work, content, cve))
    if not ("modules" in slots or "key" in slots and "open_values" in slots):
        raise PipelineError(f"the check of {cve} is not about a module or a setting of the kernel. Ask it about a container")
    plan = vm.of_modules([str(m) for m in slots["modules"]]) if "modules" in slots else vm.of_setting(str(slots["key"]), [str(v) for v in slots["open_values"]])
    lab = _lab(scanner)
    known = work / cve / "forge" / "images.json"
    lab.images |= {name: picture["tag"] for name, picture in (read_json(known) if known.is_file() else {}).items()}
    machines = machines or vm.Machines(lab, plan, path)
    if not machines.there():
        raise PipelineError(f"there is no image with the kernels of this flaw. Make them in pipeline/ with: python -m provaforge.forge images --work {work} --for {cve} --build")
    kernel = vm.FIXED if fixed else vm.KERNEL
    got = machines.start(kernel, kernel, [vm.Step(name, make) for name, make in zip(attempts, states)])
    if isinstance(got, str):
        raise PipelineError(got)
    version, release, seen = got
    print(f"Linux {release}, {version}")
    for name, one in zip(attempts, seen):
        print(f"\n{name}\nthe door by the kernel's own words: {'open' if one.before else 'shut'} when the scanner looked, {'open' if one.after else 'shut'} after what the system does next")
        if one.dry:
            print(one.dry[:300])
        answers = _told(lab, path, {title: one.facts[view] for view, title in (("live_root", "as root"), ("live_user", "without rights")) if view in one.facts})
        note(work, cve, path, name, answers, machine=f"Linux {release}", before=one.before, after=one.after)
    return 0


def ask_test(work: Path, content: Path, cve: str, name: str, target: str, scanner: Path, attempt: str, key: Path | None) -> int:
    """What a real test says about a machine that runs here."""
    path = content / "tests" / f"{name}.json"
    if not path.is_file():
        raise PipelineError(f"there is no test {name}")
    login = ["--ssh-key", str(key), "--ssh-insecure-host-key"] if key else []
    done = subprocess.run([str(scanner), "try", "--test", str(path), "--target", target, "--times", "1", *login], capture_output=True, text=True, check=False)
    try:
        last = json.loads(done.stdout)["last"]
    except (ValueError, KeyError, TypeError):
        raise PipelineError(f"the scanner gave no answer: {done.stderr.strip()[-300:]}") from None
    print(f"{last['result']}: {last.get('text') or last.get('reason') or ''}"[:400])
    note(work, cve, path, attempt, {"the test": last["result"]}, machine=target.split("://")[0])
    return 0
