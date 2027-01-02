"""The scanner as a program. It is asked, and what it answers is never the truth about a machine."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ...util import PipelineError, sha256_hex

REPO = Path(__file__).resolve().parents[4]


class ScannerError(PipelineError):
    """The scanner did not answer."""


def find_binary() -> Path | None:
    """PROVASET_BIN, or the binary that "make build" leaves in the tree."""
    named = os.environ.get("PROVASET_BIN", "").strip()
    path = Path(named) if named else REPO / "bin" / "provaset"
    return path if path.is_file() else None


class Scanner:
    """One build of the scanner.

    evaluator is lab/tools/evalmany built from the same tree. It answers many
    questions in one process. Without it every question starts the scanner.
    """

    def __init__(self, binary: str | Path, evaluator: str | Path | None = None) -> None:
        self.binary = Path(binary).resolve()
        if not self.binary.is_file():
            raise ScannerError(f"{self.binary} is no scanner")
        named = evaluator or os.environ.get("PROVASET_EVALMANY", "").strip()
        self.evaluator = Path(named).resolve() if named else None
        self._version: tuple[tuple[int, int], str] | None = None

    def _run(self, *argv: str, **more: Any) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run([str(self.binary), *argv], capture_output=True, text=True, timeout=300, check=False, **more)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ScannerError(f"{self.binary.name} {argv[0]}: {exc}") from exc

    def version(self) -> str:
        """The version and the hash of the program, because two builds of a working tree share a version. It is asked for each machine, and reading the whole file takes longer than the question."""
        stat = self.binary.stat()
        state = (stat.st_mtime_ns, stat.st_size)
        if self._version is None or self._version[0] != state:
            lines = self._run("version").stdout.split("\n")
            self._version = (state, f"{lines[0].strip()[:40]} {sha256_hex(self.binary.read_bytes())[:12]}")
        return self._version[1]

    def lint(self, detection: Path) -> list[str]:
        """What the lint says against a detection. Empty when it passes."""
        done = self._run("lint", str(detection))
        if done.returncode == 0:
            return []
        lines = [line.strip() for line in (done.stdout + done.stderr).splitlines() if "[" in line and line.strip()]
        return lines or [(done.stdout + done.stderr).strip()[:300] or f"the lint ended with {done.returncode}"]

    def test(self, detection: Path) -> tuple[bool, str]:
        done = self._run("test", str(detection))
        return done.returncode == 0, (done.stdout + done.stderr).strip()

    def build_evaluator(self) -> None:
        """Builds lab/tools/evalmany of this tree when there is a Go tool. Only right for a scanner of this tree."""
        if self.evaluator or not shutil.which("go") or not (REPO / "lab/tools/evalmany/main.go").is_file():
            return
        target = Path(tempfile.gettempdir()) / f"provaset-evalmany-{sha256_hex(self.binary.read_bytes())[:12]}"
        if not target.is_file():
            env = dict(os.environ, CGO_ENABLED="0")
            done = subprocess.run(["go", "build", "-o", str(target), "./lab/tools/evalmany"], cwd=REPO, env=env,
                                  capture_output=True, text=True, check=False)
            if done.returncode:
                return
        self.evaluator = target

    def ask(self, detection: Path, documents: list[dict[str, Any]]) -> list[str]:
        """The verdict for each facts document, in the same order."""
        if not documents:
            return []
        if self.evaluator:
            lines = "".join(json.dumps({"detection": str(detection), "facts": d}) + "\n" for d in documents)
            done = subprocess.run([str(self.evaluator)], input=lines, capture_output=True, text=True, check=False)
            out = [json.loads(line)["verdict"] for line in done.stdout.splitlines()]
            if done.returncode or len(out) != len(documents):
                raise ScannerError(f"evalmany: {done.stderr.strip()[:300]}")
            return out
        return [self.ask_one(detection, d) for d in documents]

    def ask_one(self, detection: Path, document: dict[str, Any]) -> str:
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as f:
            json.dump(document, f)
            f.flush()
            done = self._run("eval", "--detection", str(detection), "--facts", f.name)
        try:
            return json.loads(done.stdout)["verdict"]
        except (ValueError, KeyError):
            raise ScannerError(f"eval: {done.stderr.strip()[:300]}") from None
