"""What a check that is in the content says about a machine, and what a real test says.

The attacks on a new check are attack.py. This is for two other questions:

- The weekly run asks a check that users called wrong. It has nothing of the run that
  built it, so the check and its form come out of the content.
- A real test that stands without a check is attacked too. Each answer leaves a line in
  work/<CVE>/asked.jsonl with the name of the attempt and the digest of the test, and
  heard() compares attacker.json with these lines. Who writes the answers himself can
  write six of them without having asked once.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from ..util import PipelineError, read_json

ASKED = "asked.jsonl"


def heard(work: Path, cve: str) -> list[str]:
    """Where the attacker of a real test says something else than the test did."""
    try:
        document = read_json(work / cve / "attacker.json")
        tried = [one for one in document["tried"] if isinstance(one, dict)]
    except (PipelineError, OSError, ValueError, KeyError, TypeError):
        return []  # its form is the business of doors.attack_problems
    book = work / cve / ASKED
    lines = [json.loads(line) for line in book.read_text(encoding="utf-8").splitlines()] if book.is_file() else []
    asked = {line["attempt"]: line["answer"] for line in lines if line["check_sha256"] == document.get("check_sha256")}
    out = []
    for one in tried:
        name, answer = str(one.get("name", "")), str(one.get("answer", ""))
        if name not in asked:
            out.append(f"the attempt \"{name[:60]}\" was never asked: python -m provaforge.daily ask with --attempt and this name")
        elif answer != asked[name]:
            out.append(f"the attempt \"{name[:60]}\" got the answer {asked[name]}, and the file says {answer[:40]}")
    return out


def note(work: Path, cve: str, path: Path, attempt: str, answer: str, **more: Any) -> None:
    book = work / cve / ASKED
    book.parent.mkdir(parents=True, exist_ok=True)
    with book.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"attempt": attempt, "check_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "answer": answer, **more}, ensure_ascii=False) + "\n")


def ask_test(work: Path, content: Path, cve: str, name: str, target: str, scanner: Path, attempt: str, key: Path | None, what: str = "") -> int:
    """What a real test says about a machine that runs here."""
    path = content / "tests" / f"{name}.json"
    if not path.is_file():
        raise PipelineError(f"there is no test {name}")
    if len(attempt.strip()) < 3:
        raise PipelineError("an attempt has a name: --attempt")
    login = ["--ssh-key", str(key), "--ssh-insecure-host-key"] if key else []
    done = subprocess.run([str(scanner), "try", "--test", str(path), "--target", target, "--times", "1", *login], capture_output=True, text=True, check=False)
    try:
        last = json.loads(done.stdout)["last"]
    except (ValueError, KeyError, TypeError):
        raise PipelineError(f"the scanner gave no answer: {done.stderr.strip()[-300:]}") from None
    print(f"{last['result']}: {last.get('text') or last.get('reason') or ''}"[:400])
    note(work, cve, path, attempt, last["result"], machine=target.split("://")[0], **({"what": what.strip()} if what.strip() else {}))
    return 0


# --- a check that is in the content ----------------------------------------------------


def _lab(scanner: Path) -> Any:
    from ..forge.back.container import Lab
    from ..forge.back.scanner import Scanner

    return Lab(Scanner(scanner), jobs=1)


def _told(lab: Any, path: Path, views: dict[str, dict[str, Any]]) -> None:
    for name, facts in views.items():
        (verdict, text), missing = lab._verdicts(path, [facts])[0], [u["path"] for u in facts.get("unknown") or []]
        notes = json.loads(text).get("notes") or []
        print(f"{name}: {verdict}" + (f". Not known: {', '.join(missing[:6])}" if missing else "") + (f". {'; '.join(map(str, notes[:2]))[:300]}" if notes else ""))


def container(path: Path, name: str, scanner: Path) -> int:
    """A running container, as root and as an account without rights. It reads files and processes, like every scan."""
    from ..forge.back.attacks import Case

    lab, account = _lab(scanner), Case("", "", "", "", "").account
    for argv in (["exec", name, "mkdir", "-p", "/lab-scan"], ["cp", str(scanner), f"{name}:/lab-scan/provaset"], ["cp", str(path), f"{name}:/lab-scan/{path.name}"], ["exec", name, "chmod", "-R", "a+rX", "/lab-scan"]):
        if (done := subprocess.run(["docker", *argv], capture_output=True, text=True, check=False)).returncode:
            raise PipelineError(done.stderr.strip()[-300:])
    _told(lab, path, {title: lab._facts(name, path, view, account, Path("/lab-scan")) for view, title in (("live_root", "as root"), ("live_user", "without rights"))})
    if any(need.get("fact") == "kernel" for need in read_json(path).get("requires") or []):
        print("This check is about the kernel, and a container has the one of its host. Ask with --make in place of a container")
    return 0


def guest(work: Path, content: Path, cve: str, path: Path, scanner: Path, make: str, *, fixed: bool = False, machines: Any = None) -> int:
    """A virtual machine with the kernel of this flaw. make: shell that brings it into the state. Whether the door is open is said by the
    kernel: the value in /proc/sys, or whether the module came. What the lab has to start stands in the form, which the proof has."""
    from ..forge.back import vm
    from ..forge.back.machine import slots_of

    proof = content / "added" / "proofs" / f"{cve}.json"
    form = (read_json(proof).get("behind") or {}).get("form") if proof.is_file() else None
    slots = slots_of(form) if form else {}
    if not ("modules" in slots or "key" in slots and "open_values" in slots):
        raise PipelineError(f"the check of {cve} is not about a module or a setting of the kernel, or its proof does not have the form. Ask it about a container")
    plan, lab = vm.plan_of(slots), _lab(scanner)
    known = work / cve / "forge" / "images.json"
    lab.images |= {name: picture["tag"] for name, picture in (read_json(known) if known.is_file() else {}).items()}
    machines = machines or vm.Machines(lab, plan, path)
    if not machines.there():
        raise PipelineError(f"there is no image with the kernels of this flaw. Make them in pipeline/ with: python -m provaforge.forge images --work {work} --for {cve} --build")
    kernel = vm.FIXED if fixed else vm.KERNEL
    got = machines.start(kernel, kernel, [vm.Step("asked", make)])
    if isinstance(got, str):
        raise PipelineError(got)
    version, release, (one,) = got
    print(f"Linux {release}, {version}\nthe door by the kernel's own words: {'open' if one.before else 'shut'} when the scanner looked, {'open' if one.after else 'shut'} after what the system does next\n{one.dry[:300]}".rstrip())
    _told(lab, path, {title: one.facts[view] for view, title in (("live_root", "as root"), ("live_user", "without rights")) if view in one.facts})
    return 0
