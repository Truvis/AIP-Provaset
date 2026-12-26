"""The README's commands parse, and the statements that must be exact are."""

from __future__ import annotations

import re
import shlex

from conftest import REPO_ROOT

from provaforge.cli import build_parser
from provaforge.config import DEFAULT_MAX_TOKENS, DEFAULT_MODEL, MAX_ITEM_TEXT_CHARS, MAX_NONSTREAMING_TOKENS, MAX_PROMPT_EVIDENCE_CHARS

README = (REPO_ROOT / "pipeline" / "README.md").read_text(encoding="utf-8")


def commands() -> list[list[str]]:
    blocks = re.findall(r"```sh\n(.*?)```", README, flags=re.DOTALL)
    lines = "\n".join(blocks).replace("\\\n", " ").splitlines()
    return [shlex.split(line, comments=True) for line in lines if line.startswith("provaforge ")]


def test_every_documented_command_parses():
    found = [c for c in commands() if c != ["provaforge", "--version"]]
    assert {c[1] for c in found} == {"run", "discover", "research", "rows", "extract", "assemble", "publish", "release", "keygen", "bundle"}
    for command in found:
        build_parser().parse_args(command[1:])  # exits when an option does not exist


def test_every_documented_command_of_the_detection_engine_parses():
    from provaforge.forge.__main__ import parser

    start = "python -m provaforge.forge "
    blocks = re.findall(r"```sh\n(.*?)```", README, flags=re.DOTALL)
    found = [shlex.split(line, comments=True)[3:] for block in blocks for line in block.splitlines() if line.startswith(start)]
    assert {c[0] for c in found} == {"read", "build", "queue", "public", "safe-test", "dates", "back", "attack", "bench"}
    for command in found:
        parser().parse_args(command)


def test_the_sign_in_line_is_exact():
    line = "ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart"
    assert README.splitlines().count(line) == 1


def test_statements_that_are_made_once():
    assert README.count("30-day data retention") == 1
    assert README.count("were written by a build agent that followed the production prompt") == 1


def test_numbers_match_the_code():
    assert f"`{DEFAULT_MODEL}`" in README and f"`{DEFAULT_MAX_TOKENS}`" in README and f"At most {MAX_NONSTREAMING_TOKENS}" in README
    assert f"{MAX_ITEM_TEXT_CHARS:,} characters" in README and f"{MAX_PROMPT_EVIDENCE_CHARS:,} characters" in README


def test_files_the_readme_names_exist():
    for path in re.findall(r"(pipeline/[\w./-]+\.(?:py|yaml))", README):
        assert (REPO_ROOT / path).is_file(), path
    for path in re.findall(r"`((?:tests|provaforge)/[\w./-]+)`", README):
        assert (REPO_ROOT / "pipeline" / path).exists(), path


def test_the_skill_names_only_commands_and_files_that_exist():
    """Somebody who has never seen the project follows .claude/skills/build-detection word by word."""
    from provaforge.forge.__main__ import parser

    text = (REPO_ROOT / ".claude/skills/build-detection/SKILL.md").read_text(encoding="utf-8")
    assert 'pip install -e "./pipeline[dev]"' in text and "PROVASET_BIN" in text  # nothing below works without them
    commands = re.findall(r"`F ([a-z][^`]*)`", text)
    assert len(commands) > 8
    for command in commands:
        words = shlex.split(command.replace("CVE-... ", "CVE-2099-0001 ").replace(" ...", ""))
        if words[0] not in ("queue", "back"):
            words += ["--id", "CVE-2099-0001"]
        parser().parse_args(words)
    for path in re.findall(r"`((?:docs|pipeline|lab|content)/[^`*. ]+\.(?:md|yaml|py))`", text):
        assert (REPO_ROOT / path).is_file(), path
