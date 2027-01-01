"""Runs the scripts for Windows against invented machines, in PowerShell on Linux.

Needs Docker and the image named below. The container has no network and is
removed. PROVASET_PSSA may name a directory that holds the folder PSScriptAnalyzer
(MIT, from the PowerShell Gallery) for the static check against Windows
PowerShell 4.0 and 5.1. It is not in the repository.

A run here does not show that the scripts work on Windows. It shows that they
keep "missing" and "refused" apart, that no planted word comes out, and that
they stop safely.

    python3 -m pytest scripts/windows/tests

The files in internal/document/testdata are what the recorder writes here. With
PROVASET_WRITE_TESTDATA=1 they are made again.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

IMAGE = "mcr.microsoft.com/powershell:7.4-alpine-3.20"
HERE = Path(__file__).resolve().parent
TESTDATA = HERE.parents[2] / "internal" / "document" / "testdata"


def available() -> bool:
    return bool(shutil.which("docker")) and subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


GUIDE = HERE.parents[2] / "docs" / "WINDOWS_TESTING.md"


def test_the_guide_and_the_scripts_agree() -> None:
    guide = GUIDE.read_text(encoding="ascii")
    recorder = (HERE.parent / "Record-Provaset.ps1").read_text(encoding="ascii")
    whole, _, behind = guide.partition("\n---\n")
    one, _, round_one = whole.partition("\n## 1. ")
    start, _, one = one.partition("\n## 0. ")
    first = start + "\n## 1. " + round_one
    steps = set(re.findall(r"'([^']+)'", re.search(r"ValidateSet\((.*?)\)\]", recorder).group(1)))
    assert set(re.findall(r"-Test (W[\w-]+)", guide)) <= steps
    # Page one is the round of W1 and W5: three steps, each with both accounts, and nothing about SSH.
    for step in "W5-before", "W5-installed", "W5-restarted":
        lines = [line for line in first.splitlines() if f"-Test {step} " in line and "-Folder C:\\ProvasetTest" in line]
        assert [line.strip().split()[0] for line in lines] == ["powershell.exe", "runas"], step
    assert not re.search(r"\bssh|W2|W3|W4", first), "page one is about W1 and W5 only"
    assert len(first.splitlines()) <= 80 and len(first.split()) <= 1120, "page one has grown"
    # Section 0 is one machine from the first command to the report. It takes one step as well.
    assert one and re.findall(r"-Test (W[\w-]+) ", one) == ["W1"] and len(one.split()) <= 1000, "section 0 has grown"
    # What runs as administrator lies where the second user cannot change it.
    assert not re.search(r"^ *powershell\.exe .*-File C:\\Provaset", guide, re.M) and "copy \\\\vboxsvr\\provaset\\Record-Provaset.ps1 'C:\\Program Files\\ProvasetTest\\'" in first
    # What a person is told to look for is what the script says.
    for words in "THE SCRIPT STOPPED AND WROTE NOTHING", "STOPPED. The result holds something that looks like", "Reason", "Only for you", "Reading", "This is the 32 bit PowerShell", "PLEASE NOTE", "Stopped. Nothing was read", "Windows build", "Started with", "Restart waiting", "Refused or not shown", "Did not work", "Done":
        assert words in guide and words in recorder, words
    questions = set(re.findall(r"'([a-z0-9]+\.[a-z0-9_-]+)'", recorder))
    named = set(re.findall(r"[`\"]((?:os|update|run)\.[a-z_]+)[`\"]", guide))
    assert named and named <= questions, named - questions
    # The narrowest rule that lets the script run, everywhere.
    policies = re.findall(r"-ExecutionPolicy (\w+)", guide + recorder)
    assert policies and set(policies) == {"RemoteSigned"}


def numbered(text: str) -> list[int]:
    return [int(n) for n in re.findall(r"^(\d+)\. ", text, re.M)]


def test_the_pages_for_a_rented_server_and_for_the_own_pc() -> None:
    recorder = (HERE.parent / "Record-Provaset.ps1").read_text(encoding="ascii")
    main, rented, own = (GUIDE.with_name(name).read_text(encoding="ascii") for name in ("WINDOWS_TESTING.md", "WINDOWS_RENTED.md", "WINDOWS_OWN_PC.md"))
    steps = set(re.findall(r"'([^']+)'", re.search(r"ValidateSet\((.*?)\)\]", recorder).group(1)))
    assert "(WINDOWS_RENTED.md)" in main and "(WINDOWS_OWN_PC.md)" in main
    for page in rented, own:
        assert set(re.findall(r"-Test (W[\w-]+)", page)) <= steps
        assert set(re.findall(r"-ExecutionPolicy (\w+)", page)) == {"RemoteSigned"}
        assert "Unblock-File C:\\ProvasetTest\\Record-Provaset.ps1" in page
        for target, _, part in re.findall(r"\]\((WINDOWS_\w+\.md)(#([^)]*))?\)", page):
            heads = [re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-") for h in re.findall(r"^#+ (.*)$", GUIDE.with_name(target).read_text(encoding="ascii"), re.M)]
            assert not part or part in heads, f"{target}#{part}"

    # Rented: the lines of the round in the virtual machine word for word, and the last step deletes.
    run = rented.split("\n## 1.")[1].split("\n## ")[0]
    assert numbered(run) == list(range(1, 13))
    lines = lambda text: [line.strip() for line in text.splitlines() if re.match(r"\s*(powershell\.exe|runas) ", line)]
    assert lines(run) == lines(main.partition("\n---\n")[0].partition("\n## 1. ")[2]) and len(lines(run)) == 6
    last = run[run.index("\n12. ") :]
    assert all(word in last for word in ("Terminate", "Volumes", "Snapshots", "Elastic IPs", "Billing"))
    assert '"My IP"' in run and "0.0.0.0/0" in run
    # One image by its full name, from before the last update day, and a limit before the clock runs.
    assert re.findall(r"^ *(Windows_Server-2022-English-Full-Base-\d{4}\.\d\d\.\d\d)$", run, re.M)
    assert run.index("Set spend limits") < run.index("Launch instance from image")
    # Nobody reads a guide that grows, and a recording does not belong where others can see it.
    assert len(rented.split()) <= 2710 and len(own.split()) <= 1330, "a page has grown"
    assert all(re.search(r"not (on|put them on) GitHub", page) for page in (main, rented, own))

    # The own PC: at most eight steps, two runs of the one step made for it, no second user and no other step.
    run = own.split("\n## 1.")[1].split("\n## ")[0]
    assert numbered(run) == list(range(1, len(numbered(run)) + 1)) and len(numbered(run)) <= 8
    assert re.findall(r"-Test (\S+)", own) == ["W1-own-pc", "W1-own-pc"]
    assert not re.search(r"net user|runas", own)
    kept = re.search(r"^\$PvsPrivate = (.*)$", recorder, re.M).group(1).count("'") // 2
    assert f"Read and not kept: {kept}" in own and "NotKept" in own and "Read and not kept:" in recorder
    commands = re.search(r"^\$reading = (.*)$", (HERE / "run.ps1").read_text(encoding="ascii"), re.M).group(1).count("'") // 2
    assert f"uses {commands} commands" in own


@pytest.mark.skipif(not available(), reason=f"needs Docker and the image {IMAGE}")
def test_the_scripts_on_invented_machines(tmp_path: Path) -> None:
    name = "provaset-wrc-pwsh-" + uuid.uuid4().hex[:8]
    command = ["docker", "run", "--rm", "--name", name, "--network", "none", "--memory", "3g", "--cpus", "2", "--tmpfs", "/small:size=4k", "-v", f"{HERE.parent}:/src:ro", "-v", f"{tmp_path}:/out"]
    analyzer = os.environ.get("PROVASET_PSSA")
    if analyzer:
        command += ["-v", f"{analyzer}:/mod:ro"]
    try:
        done = subprocess.run([*command, IMAGE, "pwsh", "-NoProfile", "-File", "/src/tests/run.ps1"], capture_output=True, text=True, timeout=1500)
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    print(done.stdout, done.stderr)
    assert done.returncode == 0, "\n".join(line for line in done.stdout.splitlines() if not line.startswith("ok"))
    for machine in sorted((HERE / "machines").glob("*.json")):
        text = re.sub(r'("collected_at": ")[^"]+', r"\g<1>2026-12-25T10:00:00Z", (tmp_path / machine.name).read_text(encoding="ascii"))
        if os.environ.get("PROVASET_WRITE_TESTDATA"):
            (TESTDATA / machine.name).write_text(text, encoding="ascii")
        assert text == (TESTDATA / machine.name).read_text(encoding="ascii"), f"internal/document/testdata/{machine.name} is not what the recorder writes"
