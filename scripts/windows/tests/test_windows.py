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
