"""Attacked flaws whose door can be tried without harm, and the way of a real test into the content without a check.

doors.yaml has them, from docs/research/real-tests.md. Most are programs that no
distribution packages, so the lab of the checks cannot build them. A real test needs
less: an image or a release of the maker, and four machines (lab/realtests/prove.py).

A test alone has the same gate as a check has. Its proof comes from the program
prove.py, somebody who did not write it has attacked it, and the ledger names it.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .. import ledger, realtests, signing
from ..onlyadds import parse
from ..util import PipelineError, read_json

HERE = Path(__file__).resolve().parent
ATTEMPTS = 6  # of the attacker of a test, half of them or more on a machine whose door is open
ANSWERS = ("open", "shut", "not_checked")
PRODUCT_ROW = "a-product-row-for-"  # what the ledger says when the scanner knows no product of this name


LAYERS = {"ghcr.io": "pkg-containers.githubusercontent.com"}  # from where a registry gives the layers of its images, when that is another host


@lru_cache(maxsize=1)
def known() -> dict[str, dict[str, str]]:
    return {one["id"]: one for one in yaml.safe_load((HERE / "doors.yaml").read_text(encoding="utf-8"))["doors"]}


@lru_cache(maxsize=1)
def _programs() -> list[Any]:
    """The programs and libraries outside of packages whose version the engine reads, with the flaws that somebody typed for each."""
    from ..attacked import READABLE
    from ..programs import reader

    return [p for path in (reader.TABLE, reader.LIBRARIES) for p in reader.load(path) if (("lib", p.kind) if p.kind else ("program", p.id)) in READABLE]


def product(name: str) -> str:
    """What the engine reads the version of under this name: "program drupal", "pypi litellm". "" when it is nothing that it knows."""
    from ..forge.front import fill

    wanted = name.lower()
    for p in _programs():
        if wanted in (p.id.lower(), p.id.lower().rsplit(":", 1)[-1], p.name.lower()):
            return f"{p.kind or 'program'} {p.id}"
    return f"program {wanted}" if wanted in fill.instance_programs() else ""


def found_by(one: dict[str, str]) -> str:
    """By what the scanner finds this flaw on a machine, or "": then it has no finding, the test never runs by itself, and prove.py has nothing to prove.

    A flaw that somebody typed for a program or a library is found. So is one of a package, by the tracker of its distribution.
    For some programs the engine takes every record of the maker, and they are known by the name of the image or of the program."""
    short = one["id"].removeprefix("CVE-")
    for p in _programs():
        if short in p.typed:
            return f"{p.kind or 'program'} {p.id}"
    if one.get("get") == "debian":
        return "package"
    names = {one["program"].lower(), *(part.lower() for part in one.get("get", "").rstrip("/").split("/")[-1:] if part)}
    spoken = one["program"].lower() if len(one["program"]) > 4 else "\0"  # CISA writes "NG/MF" for "PaperCut NG/MF", and "Core" for anything
    return next((f"program {p.id}, by the records of its maker" for p in _programs()
                 if p.records and not p.kind and short not in p.left_out and ({p.id.lower(), p.name.lower()} & names or p.name.lower().endswith(f" {spoken}"))), "")


def nobody_finds(one: dict[str, str]) -> dict[str, Any]:
    """The line for the ledger about a door whose flaw the scanner finds on no machine."""
    image = one.get("get", "")
    name = image.rstrip("/").split("/")[-1] if image and not image.startswith("https:") else one["program"]
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60]
    return {"needs": [f"{PRODUCT_ROW}{slug}"], "why": f"A test without harm is possible ({one['door']}), and the scanner reads no version of {name[:60]}. So it finds no flaw on any machine, and a test of it can never be proven."}


def hosts() -> list[str]:
    """From where the programs come, for the network of a cloud environment."""
    out = {get.removeprefix("https://").split("/")[0] for one in known().values() if (get := one.get("get", "")) and get != "debian"}
    return sorted({host for host in out if host != "docker.io"} | {LAYERS[host] for host in out & LAYERS.keys()})


@lru_cache(maxsize=1)
def _schema() -> dict[str, Any]:
    return signing._schema(realtests.SCHEMA)


def phrase_there(name: str) -> bool:
    """Whether the engine has a step or a phrase whose name begins with this word by now: "ldap" for "ldap-root"."""
    words: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, inner in value.items():
                if key in ("phrase", "question", "step", "family") and isinstance(inner, dict):
                    words.extend([*inner.get("enum", []), inner.get("const", "")])
                walk(inner)
        elif isinstance(value, list):
            for inner in value:
                walk(inner)

    walk(_schema())
    return any(str(word).startswith(name) for word in words if word)


def tested(content: Path) -> set[str]:
    """Flaws that a test in the content names."""
    out: set[str] = set()
    for path in sorted((Path(content) / "tests").glob("*.json")):
        if not path.name.endswith(".proof.json"):
            out |= {str(flaw.get("id")) for flaw in read_json(path).get("flaws", [])}
    return out


def attack_problems(document: Any, cve: str, digest: str) -> list[str]:
    """What is wrong with the file of the attacker of a test, or what the attack found."""
    if not isinstance(document, dict) or document.get("id") != cve or not isinstance(document.get("tried"), list):
        return ["the file of the attacker does not have its form"]
    out = [] if document.get("check_sha256") == digest else ["the attack was against another text of this test"]
    tried = [one for one in document["tried"] if isinstance(one, dict)]
    for number, one in enumerate(tried, 1):
        lacks = [k for k in ("name", "what", "truth", "truth_by", "answer") if not isinstance(one.get(k), str) or not one[k].strip()]
        lacks += [f"{k} is {' or '.join(words)}" for k, words in (("truth", ("open", "shut")), ("answer", ANSWERS)) if k not in lacks and one[k] not in words]
        if lacks:
            out.append(f"attempt {number} does not have its form: {', '.join(lacks)}")
        elif one["answer"] != "not_checked" and one["answer"] != one["truth"] or one.get("held") is not True:
            out.append(f"attempt {number} broke the test: {one['name'][:80]}")
    said = [one for one in tried if one.get("truth") == "open" and one.get("answer") == "open"]
    if len(tried) < ATTEMPTS or len(said) < ATTEMPTS // 2:
        out.append(f"{len(tried)} attempts, and {len(said)} times an open door was called open. At least {ATTEMPTS} are needed, and {ATTEMPTS // 2} open doors that were seen")
    return out


def proven(content: Path, cve: str, name: str) -> tuple[bytes, dict[str, Any], dict[str, Any], list[str]]:
    """(the test, as read, its proof, what stands against it), for a test alone and for one that comes with a check"""
    path, shown = content / "tests" / f"{name}.json", content / "tests" / f"{name}.proof.json"
    if not ledger.NAME_RE.match(name) or not path.is_file() or not shown.is_file():
        return b"", {}, {}, [f"content/tests/{name}.json is not there with its proof. lab/realtests/prove.py writes the proof, and only when everything fits"]
    raw = path.read_bytes()
    test, proof = parse(raw), read_json(shown)
    wrong = realtests.proof_problems(raw, test, proof)
    if test.get("class") != "asks":
        wrong.append("only a test of the class asks may come without a person")
    if cve not in {flaw.get("id") for flaw in test.get("flaws", [])}:
        wrong.append(f"it does not name {cve}")
    # A proof from before this was kept does not have it. What is added to a test needs a new proof.
    elif "flaws_found" in proof and cve not in proof["flaws_found"]:
        wrong.append(f"its proof has no machine on which the scanner found {cve}")
    return raw, test, proof, wrong


def checked(work: Path, content: Path, cve: str, name: str) -> tuple[bytes, dict[str, Any], dict[str, Any], list[str]]:
    """The same, and whether somebody else has attacked it."""
    raw, test, proof, wrong = proven(content, cve, name)
    if not raw:
        return raw, test, proof, wrong
    attacker = work / cve / "attacker.json"
    wrong += attack_problems(read_json(attacker), cve, hashlib.sha256(raw).hexdigest()) if attacker.is_file() else ["no agent has attacked it yet"]
    return raw, test, proof, wrong


def place_test(work: Path, content: Path, cve: str, name: str, *, run: str, source: str, scanner: Path, day: date) -> dict[str, Any]:
    """Writes the line for a test that stands alone. Raises PipelineError with the reason, and then nothing was written."""
    raw, test, proof, wrong = checked(work, content, cve, name)
    if raw and "flaws_found" not in proof:
        wrong.append("its proof does not say on which flaws it was tried: make it again with lab/realtests/prove.py")
    if not wrong:
        done = subprocess.run([str(scanner), "lint-test", str(content / "tests" / f"{name}.json")], capture_output=True, text=True, check=False)
        wrong = [f"the scanner refuses it: {(done.stdout + done.stderr).strip()[-400:]}"] if done.returncode else []
    if wrong:
        raise PipelineError("; ".join(wrong)[:600])
    waits = realtests.waits(test)
    said = " ".join("".join(ch if ch.isprintable() else " " for ch in str(test["title"])).replace("\u2014", "-").split())
    line = {"id": cve, "day": day.isoformat(), "run": run, "from": source, "state": "tested", "test": {"name": name, "sha256": hashlib.sha256(raw).hexdigest()},
            "why": f"{said[:200]} Proven on {len(proof['states'])} machines." + (f" It waits for a person who reads it: {waits}." if waits else "")}  # fmt: skip
    if problems := ledger.problems(line):
        raise PipelineError("; ".join(problems))
    ledger.add(line, content / "ledger.jsonl")
    return line
