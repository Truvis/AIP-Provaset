"""The last step of a check before it goes into the content: nothing thinner than what the gate let through.

"place" believes files and no sentence. The gate has to say accept_for_review today,
the attack by an agent that did not build the check has to be there and to have
failed, and the scanner has to accept the check under the rules of the part that may
only add. Then it writes three things: the check, what was tried to prove it, and the
line in the ledger. What does not get through is put off in the ledger, and nothing
of it is published.

The attacker writes work/<CVE>/attacker.json:

    {"id": "CVE-...", "check_sha256": "...", "tried": [
        {"name": "a second instance", "what": "...", "truth": "open", "truth_by": "nginx -T", "answer": "exposed", "held": true}, ...]}
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import date
from pathlib import Path
from typing import Any

from .. import added, ledger
from ..forge import contracts
from ..forge.front.fill import FALSE_ALARM
from ..onlyadds import MAX_BYTES, claims
from ..util import PipelineError, read_json

FEWEST = 8  # attempts of the attacker
SAFE = ("affected_not_exposed", "not_affected", "not_applicable", "mitigated")
TRUTHS = ("open", "safe", "not affected")


def attack_problems(document: Any, cve: str, digest: str) -> list[str]:
    """What is wrong with the file of the attacker, or what the attack found."""
    if not isinstance(document, dict) or document.get("id") != cve or not isinstance(document.get("tried"), list):
        return ["the file of the attacker does not have its form"]
    out = []
    if document.get("check_sha256") != digest:
        out.append("the attack was against another text of this check")
    for number, one in enumerate(document["tried"], 1):
        if not isinstance(one, dict) or not all(isinstance(one.get(k), str) and one[k].strip() for k in ("name", "what", "truth", "truth_by", "answer")) or one["truth"] not in TRUTHS:
            out.append(f"attempt {number} does not have its form")
        elif one["truth"] == "open" and one["answer"] in SAFE or one.get("held") is not True:
            out.append(f"attempt {number} broke the check: {one['name'][:80]}")
    real = [one for one in document["tried"] if isinstance(one, dict) and one.get("truth") == "open"]
    if len(document["tried"]) < FEWEST or len(real) < FEWEST // 2:
        out.append(f"{len(document['tried'])} attempts, {len(real)} of them on an open machine. At least {FEWEST} are needed, and {FEWEST // 2} on an open one")
    return out


def checked(work: Path, cve: str) -> tuple[bytes, dict[str, Any], list[str]]:
    """(the check as it would be published, its score, what stands against it)"""
    folder = work / cve / "forge"
    score = read_json(folder / "score.json") if (folder / "score.json").is_file() else {}
    path = folder / "detection" / "accepted" / f"{cve}.json"
    if score.get("decision") != "accept_for_review" or not path.is_file():
        return b"", score, [f"the gate says {str(score.get('decision') or 'nothing').replace('_', ' ')}: {str(score.get('tier_why', 'it did not run'))[:200]}"]
    raw = path.read_bytes()
    form = read_json(folder / "form.json")
    # A person would weigh this. Here nobody does, and a "yes" for machines that are not open makes every other one worth less.
    unread = [line for line in form.get("needs_person", []) if FALSE_ALARM in line]
    attacker = work / cve / "attacker.json"
    wrong = attack_problems(read_json(attacker), cve, hashlib.sha256(raw).hexdigest()) if attacker.is_file() else ["no agent has attacked it yet"]
    return raw, score, [*(f"the pages name a condition that it does not read. {line}" for line in unread), *wrong]


def published(raw: bytes) -> bytes:
    """The check in the form that the part may hold: no tier T1, no reader, no requests, and no name of a model."""
    document = json.loads(raw)
    document["provenance"]["authored_by"] = "pipeline"
    for name in ("model", "reviewed_by"):
        document["provenance"].pop(name, None)
    document["validation"] = {**document["validation"], "tier": "T3" if document["validation"].get("tier") == "T1" else document["validation"].get("tier"), "may_lower": False}
    document["validation"].pop("approved_by", None)
    document.pop("probes", None)
    if wrong := claims(document):
        raise PipelineError("; ".join(wrong))
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode()


def proof(work: Path, cve: str, score: dict[str, Any], day: str) -> bytes:
    """What was tried, short, and what a later run needs to see whether something behind the check has changed."""
    folder = work / cve / "forge"
    shown, tried, attacker = read_json(folder / "proof.json"), read_json(folder / "attacks.json"), read_json(work / cve / "attacker.json")
    out: dict[str, Any] = {
        "schema_version": "1.0", "id": cve, "made_on": day, "engine": shown["engine"], "gate": {line["line"]: line["passed"] for line in score["gate"]},
        "states": [{"state": r["state"], "proven": r["proven"], "where": r.get("fixture"), "truth": r.get("truth"), "answers": {x["view"]: x["answer"] for x in r["runs"]}} for r in shown["results"]],
        "attacks": {c["class"]: {"status": c["status"], "tried": c["tried"]} for c in tried["classes"]},
        "attacker": [{k: one[k] for k in ("name", "truth", "answer")} for one in attacker["tried"]],
        "unproven": [u["state"] for u in score.get("unproven", [])],
    }  # fmt: skip
    behind = {name: _without_model(read_json(folder / f"{name}.json")) for name in ("form", "claims", "inputs", "rows") if (folder / f"{name}.json").is_file()}
    if {"form", "claims", "inputs"} <= behind.keys():  # each names the digest of the one before, and the name of a model is gone from them
        behind["form"]["claims_sha256"] = contracts.digest(behind["claims"])
        behind["inputs"]["form_sha256"] = contracts.digest(behind["form"])
    for names in (("form", "claims", "inputs", "rows"), ("form", "claims", "inputs"), ()):
        whole = out | {"behind": {n: behind[n] for n in names if n in behind}}
        raw = (json.dumps(_without_model(whole), ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        if len(raw) <= MAX_BYTES:
            return raw
    raise PipelineError(f"{cve}: the proof has more than {MAX_BYTES} bytes")


def _without_model(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _without_model(v) for k, v in value.items() if k != "model"}
    return [_without_model(v) for v in value] if isinstance(value, list) else value


def _summary(check: dict[str, Any], shown: dict[str, Any]) -> str:
    """One line for the ledger and the digest: what the check looks at, and what stands behind it."""
    exposure = check.get("exposure") or {}
    said = str(exposure.get("met") or exposure.get("description") or "Only the version decides").strip().rstrip(".")
    said = " ".join("".join(ch if ch.isprintable() else " " for ch in said).replace("\u2014", "-").split())
    proven, tried = sum(s["proven"] == "yes" for s in shown["states"]), sum(a["tried"] for a in shown["attacks"].values())
    return f"{said[:300]}. {proven} states were proven on machines, {tried} attacks of the library and {len(shown['attacker'])} of an attacker held."


def place(work: Path, content: Path, cve: str, *, run: str, source: str, scanner: Path, day: date, tests: list[str] | None = None) -> dict[str, Any]:
    """Writes the check, its proof and its line. Raises PipelineError with the reason, and then nothing was written."""
    if (content / "detections" / f"{cve}.json").is_file() and added.has_reader(read_json(content / "detections" / f"{cve}.json")):
        raise PipelineError("a person has read the check that is there, and only a person changes it")
    raw, score, wrong = checked(work, cve)
    if wrong:
        raise PipelineError("; ".join(wrong)[:600])
    out = published(raw)
    kept = proof(work, cve, score, day.isoformat())
    target = content / "added" / "detections" / f"{cve}.json"
    before = target.read_bytes() if target.is_file() else None
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(out)
    done = subprocess.run([str(scanner), "lint", "--only-add", str(target)], capture_output=True, text=True, check=False)
    line = {"id": cve, "day": day.isoformat(), "run": run, "from": source, "state": "built", "why": _summary(json.loads(out), json.loads(kept)),
            "check": {"sha256": hashlib.sha256(out).hexdigest(), "says": "condition" if json.loads(out).get("exposure") else "version", "tests": sorted(tests or [])}}  # fmt: skip
    problems = ([f"the scanner refuses it: {(done.stdout + done.stderr).strip()[-400:]}"] if done.returncode else []) + ledger.problems(line)
    if problems:
        target.unlink() if before is None else target.write_bytes(before)
        raise PipelineError("; ".join(problems))
    path = content / "added" / "proofs" / f"{cve}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(kept)
    ledger.add(line, content / "ledger.jsonl")
    return line


def changed(work: Path, content: Path, scanner: str | None = None) -> list[tuple[str, str, str]]:
    """(flaw, must or look, why) for each check of the run behind which something has changed. The new pages and rows have to be in work."""
    from ..forge.front import reopen

    out = []
    for path in sorted((content / "added" / "proofs").glob("*.json")):
        cve, document = path.stem, read_json(path)
        behind = document.get("behind") or {}
        folder = work / cve / "forge"
        if not (work / cve / "rows.json").is_file():
            out.append((cve, "look", "its pages and rows were not fetched in this run"))
            continue
        if set(behind) < {"form", "claims", "inputs"}:
            out.append((cve, "look", "its proof does not say what it rests on"))
            continue
        folder.mkdir(parents=True, exist_ok=True)
        for name, value in behind.items():
            (folder / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")
        out += [(cve, entry["weight"], entry["why"]) for entry in reopen.look(work, cve, scanner=scanner)]
    return out
