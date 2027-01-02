"""The texts that a run without a person follows. They hold together, or a run gets lost in them at night."""

import argparse
import importlib
import re
import shlex
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[4]
PROCEDURE = ROOT / "docs" / "RUN-PROMPTS.md"
AGENTS = sorted((ROOT / ".claude" / "agents").glob("*.md"))
SKILLS = sorted((ROOT / ".claude" / "skills").glob("*/SKILL.md"))
TEXTS = [ROOT / "CLAUDE.md", PROCEDURE, *SKILLS, *AGENTS]
MOST_WORDS = 6000  # every run reads them
SECTION = re.compile(r"^#{2,3} ([0-9]+)[a-z]?\. |^### ([0-9]+\.[0-9]+[a-z]?)", re.M)


def head(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8").split("---\n")[1])


def name(path: Path) -> str:
    return str(path.relative_to(ROOT))


def commands(text: str) -> list[str]:
    """Every command in a block of shell or between backticks, one line each."""
    blocks = "\n".join(re.findall(r"```sh\n(.*?)```", text, re.S)).splitlines()
    inline = re.findall(r"`([^`\n]+)`", re.sub(r"```.*?```", "", text, flags=re.S))
    return [re.sub(r"\s+#.*$", "", line).strip() for line in [*blocks, *inline] if line.strip()]


def test_all_of_it_can_be_read_in_every_run():
    count = {name(p): len(p.read_text(encoding="utf-8").split()) for p in TEXTS}
    assert sum(count.values()) <= MOST_WORDS, count


@pytest.mark.parametrize("path", TEXTS, ids=name)
def test_the_words(path):
    text = path.read_text(encoding="utf-8")
    assert "\u2014" not in text and "\u2013" not in text
    assert not re.search(r"(?i)\b(opus|sonnet|haiku|fable|gpt-?[0-9])\b", text), "no name of a model"


def test_nothing_that_is_published_names_a_model():
    """A check says "AI agent". The name of a model is in the settings of the pipeline and in the work folder."""
    from provaforge.onlyadds import AGENT

    seen = 0
    for place in ("content", "internal/console/demo/sample", "lab/realtests/detections", "examples/detections"):
        for path in sorted((ROOT / place).rglob("*.json")):
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"(?i)\bclaude-[a-z0-9]|\b(claude|opus|sonnet|haiku|fable) [0-9]|\bgpt-[0-9]", text), name(path)
            for model in re.findall(r'"authored_by":[^{}]*"model": ?("[^"]*"|null)', text):
                assert model in ("null", f'"{AGENT}"', '"none: written by hand as an example"'), name(path)
                seen += model == f'"{AGENT}"'
    assert seen >= 26
    assert "Claude" not in (ROOT / "docs/RUNBOOK.md").read_text(encoding="utf-8").split("### 7.2")[1].split("### 7.3")[0]


@pytest.mark.parametrize("path", TEXTS, ids=name)
def test_every_file_that_is_named_exists(path):
    missing = []
    for word in re.findall(r"`([^`\n]+)`", path.read_text(encoding="utf-8")):
        if re.fullmatch(r"(docs|pipeline|content|internal|lab|scripts|schema|\.claude|\.github|cmd)/[A-Za-z0-9_./-]*", word) and not (ROOT / word).exists() and not re.search(r"YYYY|CVE", word):
            missing.append(word)
    # These come into being with the first check of a run, and with the first packet that somebody has read.
    assert set(missing) <= {"content/added/", "content/tests/", "pipeline/provaforge/data/applies/packets/cost.jsonl"}


@pytest.mark.parametrize("path", TEXTS, ids=name)
def test_every_section_that_is_named_exists(path):
    text = path.read_text(encoding="utf-8")
    for document, first, second in re.findall(r"`(docs/[A-Z_-]+\.md)`,? sections? ([0-9.]+)(?:(?:,| and| to) (?:section )?([0-9.]+))?", text):
        there = {a or b for a, b in SECTION.findall((ROOT / document).read_text(encoding="utf-8"))}
        for number in filter(None, (first.rstrip("."), second.rstrip("."))):
            assert number in there, f"{name(path)}: {document} has no section {number}"


def test_every_step_that_is_named_exists():
    text = PROCEDURE.read_text(encoding="utf-8")
    steps = [int(n) for n in re.findall(r"^\*\*Step ([0-9]+)\.", text, re.M)]
    assert steps == list(range(1, len(steps) + 1))
    for path in (PROCEDURE, *SKILLS):
        for numbers in re.findall(r"[Ss]teps? ([0-9]+(?:(?:,| to| and) [0-9]+)*)", path.read_text(encoding="utf-8")):
            assert {int(n) for n in re.findall("[0-9]+", numbers)} <= set(steps), path


def parser_of(module: str) -> argparse.ArgumentParser:
    """The parser of a tool, caught at the moment in which it reads its arguments."""
    caught = []

    class Found(Exception):
        pass

    def parse(self, args=None, namespace=None):
        caught.append(self)
        raise Found

    where = {"provaforge.forge": "provaforge.forge.__main__", "provaforge.applies": "provaforge.applies.__main__", "provaforge.daily": "provaforge.daily.cli", "provaforge": "provaforge.cli"}.get(module, module)
    original, argparse.ArgumentParser.parse_args = argparse.ArgumentParser.parse_args, parse
    try:
        importlib.import_module(where).main([])
    except Found:
        pass
    finally:
        argparse.ArgumentParser.parse_args = original
    return caught[0]


OF_A_LANE = ROOT / "docs" / "BACKLOG.md"  # a text of its own, because those above are full
FILLED = {"CVE": "CVE-2026-0001", "CVE-A": "CVE-2026-0001", "CVE-B": "CVE-2026-0002", "CVE-...": "CVE-2026-0001", "NAME": "a-name", "CONTAINER": "a-container", "PATH": "a-path"}


def test_every_command_of_ours_is_one_that_the_tools_take(capsys):
    """Every "python -m provaforge..." and "provaforge ..." with its options. An option that is gone stops a run at night."""
    seen = 0
    for path in (*TEXTS, OF_A_LANE):
        for line in commands(path.read_text(encoding="utf-8")):
            for part in re.split(r"&&|\||;", line):
                part = part.strip().strip("()").strip()
                found = re.match(r"(?:python3? -m (provaforge(?:\.[a-z]+)*)|(provaforge))(?: (.*))?$", part)
                if not found or not (found[3] or "").strip():
                    continue
                words = [FILLED.get(w, w) for w in shlex.split(re.sub(r"\$\(.*", "", found[3]))]
                if words in (["approve"], ["clean"], ["attacked"]) or words[0].startswith("...") or words == ["ask"]:
                    words = [*words, "--help"]
                elif "$(" in part:
                    words = [*words, "--id", "CVE-2026-0001", "--work", "w", *(["--refresh"] if "--refresh" in part else [])]
                parser = parser_of(found[1] or "provaforge")
                try:
                    parser.parse_args(words)
                except SystemExit as exc:
                    assert exc.code == 0, f"{name(path)}: {part}\n{capsys.readouterr().err[-400:]}"
                seen += 1
    assert seen >= 20


def test_make_and_workflows_that_are_named_exist():
    make = set(re.findall(r"^([a-z-]+):", (ROOT / "Makefile").read_text(encoding="utf-8"), re.M))
    for path in TEXTS:
        for line in commands(path.read_text(encoding="utf-8")):
            if line.startswith("make "):
                assert set(line.split()[1:]) <= make, f"{name(path)}: {line}"
            if "--workflow" in line:
                assert (ROOT / ".github" / "workflows" / f"{line.split('--workflow ')[1].split()[0]}.yml").is_file()


def test_nobody_types_the_way_into_main_by_hand():
    """Lines to paste were run to the end, whatever the one before had said. One program pushes, waits and merges."""
    for path in TEXTS:
        for line in commands(path.read_text(encoding="utf-8")):
            assert not re.match(r"git (push|merge|rebase|stash|reset)\b|gh (pr|issue|repo)\b|gh api .", line), f"{name(path)}: {line}"
    text = PROCEDURE.read_text(encoding="utf-8")
    assert all(f"provaforge.daily {step}" in text for step in ("save", "publish", "sift", "refresh", "changed", "issues", "place-test", "digest"))


def test_the_kinds_of_work_are_named_where_they_are_explained():
    from provaforge.daily import worklist

    text, brief = PROCEDURE.read_text(encoding="utf-8"), (ROOT / ".claude/agents/attacker.md").read_text(encoding="utf-8")
    for data in ("doors.yaml", "conditions.yaml"):
        assert f"`pipeline/provaforge/daily/{data}`" in text
    assert (worklist.PLACES["test"], worklist.PLACES["due"], worklist.PLACES["condition of the kernel"]) == (2, 2, 1) and "two a day" in text and "one a day about the kernel" in text
    assert "virtual machine" in brief and "--make" in brief and "--attempt" in brief, "a check about the kernel cannot be attacked in a container"


def test_the_text_of_the_lane_holds_together():
    from provaforge.daily import backlog, claims, progress

    text, procedure = OF_A_LANE.read_text(encoding="utf-8"), PROCEDURE.read_text(encoding="utf-8")
    assert len(text.split()) < 1800 and "\u2014" not in text and "\u2013" not in text
    test_every_file_that_is_named_exists(OF_A_LANE), test_every_section_that_is_named_exists(OF_A_LANE)
    steps = {int(n) for n in re.findall(r"^\*\*Step ([0-9]+)\.", procedure, re.M)}
    assert {int(n) for n in re.findall(r"[Ss]teps? ([0-9]+)", text)} <= steps
    (task,) = re.findall(r"```text\n(.*?)```", text, re.S)
    assert "docs/BACKLOG.md section 5" in task and "docs/RUN-PROMPTS.md" in task and "stop and say so" in task
    for word in ("seven days" if claims.DAYS == 7 else "?", "twenty hours" if claims.OWN_HOURS == 20 else "?", *(f"`{name}`" for name in progress.OF_A_PACKET), str(backlog.HOURS), "one in three", "one in five"):
        assert word in text, word
    assert (backlog.ATTACKED, backlog.RANSOMWARE, backlog.COMMON) == (20, 40, 1.5) and backlog.CHANCE == 1 / 3 and backlog.CHANCE_WITHOUT_RECIPE == 0.2
    assert not [path for path in TEXTS if "BACKLOG" in path.read_text(encoding="utf-8")], "a lane adds nothing to what every run reads"


def test_the_scheduled_tasks_name_what_exists():
    tasks = re.findall(r"```text\n(.*?)```", PROCEDURE.read_text(encoding="utf-8"), re.S)
    assert len(tasks) == 2
    skills = {head(p)["name"]: p for p in SKILLS}
    for task in tasks:
        named = re.findall(r"skill ([a-z-]+)", task)
        assert len(named) == 1 and named[0] in skills
        assert "docs/RUN-PROMPTS.md" in task and "stop and say so" in task
        section = re.search(r"section 1 and section ([0-9])", task)[1]
        assert f"section {section} in full" in skills[named[0]].read_text(encoding="utf-8")


def test_a_skill_leads_to_the_procedure_and_repeats_nothing():
    for path in SKILLS:
        text = path.read_text(encoding="utf-8")
        assert head(path)["name"] == path.parent.name
        assert "docs/RUN-PROMPTS.md" in text and "```" not in text and len(text.split()) < 160


def test_the_procedure_starts_the_agents_that_exist():
    there = {head(p)["name"] for p in AGENTS}
    assert {p.stem for p in AGENTS} == there
    text = PROCEDURE.read_text(encoding="utf-8")
    assert set(re.findall(r"`(reader|lab-builder|attacker)`", text)) == there


def test_a_brief_holds_the_rules_that_bind_it():
    """An agent sees its own brief and not CLAUDE.md."""
    for path in AGENTS:
        text = path.read_text(encoding="utf-8")
        assert "What binds you" in text
        assert re.search(r"(?i)\bdata\b", text), f"{path.name}: what it reads is data"
    by_name = {p.stem: p.read_text(encoding="utf-8") for p in AGENTS}
    assert set(re.split(r",\s*", head(ROOT / ".claude/agents/reader.md")["tools"])) == {"Read", "Write"}, "a reader has no shell and no network"
    for one in ("lab-builder", "attacker"):
        assert all(words in by_name[one] for words in ("No exploit code", "2.5 GB", "No name of a person", "no command of git"))
        assert "WebFetch" not in head(ROOT / f".claude/agents/{one}.md")["tools"]


def test_what_a_run_may_write_is_the_same_everywhere():
    from provaforge import onlyadds

    text = PROCEDURE.read_text(encoding="utf-8")
    for prefix in (*onlyadds.BRANCHES, onlyadds.READINGS):
        assert prefix.rstrip("/") in text
    assert all(f"`{prefix}" in OF_A_LANE.read_text(encoding="utf-8") for prefix in (*onlyadds.BRANCHES, *onlyadds.LANES, *onlyadds.FOR_A_PERSON))
    for path in ("content/added/detections/CVE-2026-0001.json", "content/tests/a-test.json"):
        assert onlyadds.CHECK.fullmatch(path) or onlyadds.TEST.fullmatch(path)
    for path in ("CLAUDE.md", "docs/RUN-PROMPTS.md", ".claude/agents/reader.md", "pipeline/provaforge/daily/place.py"):
        assert onlyadds.file_problems(path, "modified", b"", b"")
