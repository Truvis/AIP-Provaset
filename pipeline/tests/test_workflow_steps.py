"""The shell steps of the release workflows, run as GitHub runs them, with every kind of version data.

The rules that they stand in the files are held by .github/scripts/check_packaging.py. Here they work.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from provaforge.signing import BUNDLE_PATH_RE

ROOT = Path(__file__).resolve().parents[2]
# One file of each kind, in the order of BUNDLE_PATH_RE.
KINDS = ["rows/debian-13.jsonl.gz", "meta/2026.jsonl.gz", "signals.json.gz", "kernel.jsonl.gz", "applies/debian-13.jsonl.gz", "attacks/cisa-kev.jsonl.gz"]
OTHERS = ["../index.json", "index.json", "rows/debian-13.json", "detections/CVE-2026-1.json", "applies/debian-13.jsonl.gz/..", "rows/", "-rf"]


def step(workflow: str, name: str) -> str:
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / workflow).read_text())
    found = [s["run"] for job in doc["jobs"].values() for s in job["steps"] if s.get("name") == name]
    assert len(found) == 1, f"{workflow} has {len(found)} steps {name!r}"
    return found[0]


def run(script: str, cwd: Path, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script], cwd=cwd, env={**os.environ, **env}, capture_output=True, text=True, timeout=60)


def test_every_kind_is_here():
    assert all(BUNDLE_PATH_RE.match(path) for path in KINDS)
    assert len(KINDS) == len(re.split(r"\|", BUNDLE_PATH_RE.pattern))


def test_a_release_takes_every_kind_over_and_changes_the_index_alone(tmp_path):
    """The first try of a release with conditions ended here: the files were not copied, and then called a change."""
    repo, temp = tmp_path / "repo", tmp_path / "temp"
    (repo / "content").mkdir(parents=True)
    shutil.copy(ROOT / ".gitignore", repo / ".gitignore")
    (repo / "content" / "platforms.json").write_text("{}")
    for command in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "first"]):
        subprocess.run(["git", *command], cwd=repo, check=True)
    (temp / "signed").mkdir(parents=True)
    for name in ("index.json", "index.json.sig"):
        (temp / "signed" / name).write_text("{}")
    for path in KINDS:
        (temp / "unsigned" / path).parent.mkdir(parents=True, exist_ok=True)
        (temp / "unsigned" / path).write_text("x")
    done = run(step("content-release.yml", "Take the files over"), repo, RUNNER_TEMP=str(temp))
    assert done.returncode == 0, done.stderr
    assert [path for path in KINDS if not (repo / "content" / path).is_file()] == []
    guard = step("content-release.yml", "Refuse a release that changed anything but the index")
    done = run(guard, repo)
    assert done.returncode == 0, done.stdout
    # And it still stops what it is there for.
    (repo / "content" / "platforms.json").write_text("[]")
    (repo / "content" / "detections").mkdir()
    (repo / "content" / "detections" / "CVE-2026-1.json").write_text("{}")
    done = run(guard, repo)
    assert done.returncode == 1 and "platforms.json" in done.stdout and "CVE-2026-1.json" in done.stdout


@pytest.mark.parametrize("path", KINDS)
def test_every_kind_can_be_taken_out_of_a_release(path, tmp_path):
    out = tmp_path / "out"
    done = run(step("content-release.yml", "Check the inputs"), tmp_path, IN_REVOKE="", IN_UNREVOKE="", IN_DROP=f"{path} rows/debian-12.jsonl.gz", GITHUB_OUTPUT=str(out))
    assert done.returncode == 0, done.stderr
    assert f"drop={path} rows/debian-12.jsonl.gz\n" in out.read_text()


@pytest.mark.parametrize("path", OTHERS)
def test_nothing_else_can(path, tmp_path):
    done = run(step("content-release.yml", "Check the inputs"), tmp_path, IN_REVOKE="", IN_UNREVOKE="", IN_DROP=path, GITHUB_OUTPUT=str(tmp_path / "out"))
    assert done.returncode == 1 and "not a file of version data" in done.stderr


def accept(names: str, tmp_path: Path) -> tuple[int, list[str], str]:
    """Runs the step that makes the batch with a stand-in for provaforge, which writes down what it was given."""
    (tmp_path / "bin").mkdir(exist_ok=True)
    python = tmp_path / "bin" / "python"
    python.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$SAW"\n')
    python.chmod(0o755)
    saw = tmp_path / "saw"
    done = run(step("version-data.yml", "Read the lists and make the batch"), tmp_path, IN_ACCEPT=names, RUNNER_TEMP=str(tmp_path), GITHUB_OUTPUT=str(tmp_path / "out"), SAW=str(saw), PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    args = saw.read_text().split("\n") if saw.exists() else []
    return done.returncode, [b for a, b in zip(args, args[1:], strict=False) if a == "--accept-move"], done.stdout


@pytest.mark.parametrize("name", [*KINDS, *(path.removesuffix(".jsonl.gz") for path in KINDS if path.endswith(".jsonl.gz")), "meta", "new"])
def test_a_person_can_accept_a_smaller_list_of_every_kind(name, tmp_path):
    """The program tells people to name kernel.jsonl.gz, and the step refused it."""
    assert accept(name, tmp_path)[:2] == (0, [name])


def test_a_maker_stands_for_its_rows_and_nothing_else_is_taken(tmp_path):
    assert accept("maker-tomcat meta", tmp_path)[:2] == (0, ["rows/maker-tomcat-all", "meta"])
    for name in OTHERS:
        if name == "rows/debian-13.json":
            continue  # a release could have this name. No list has, and the batch says so
        code, given, said = accept(name, tmp_path)
        assert code == 1 and given in ([], ["rows/maker-tomcat-all", "meta"]) and "not the name of a list" in said
