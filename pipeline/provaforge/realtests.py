"""The real tests of the content: is each one proven, and the file with which they go to the scanners.

docs/REAL_TESTS.md says what a real test is. Each one is content/tests/<name>.json with
its proof in content/tests/<name>.proof.json, which lab/realtests/prove.py writes.

"check" looks whether every test has a proof for exactly its bytes, and whether the
proof is complete: an open, a repaired, a shut machine and another program, with the
results that were expected, and 200 runs in a row without a mark that an administrator
would take for an attack. Whether a test could do harm is checked by the scanner itself
("provaset lint-test").

pack() makes real-tests.json for the part of the content that may only add. added.py
signs it. It takes the tests that a scanner runs from there: of the class "asks", and no page
that the engine does not know. The release for which persons
stand does not carry tests yet, so those that a person has read travel here too, and
count as read by nobody.

Runs in the process with the key, so it needs Python and no package.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from . import signing
from .signing import SigningError

FILE, SIGNATURE = "real-tests.json", "real-tests.json.sig"
SCHEMA = "realtest.schema.json"
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
# The same limits as in internal/realtest/realtest.go.
MAX_TEST, MAX_FILE, MOST = 64 * 1024, 4 << 20, 2000
MAX_PROOF = 256 * 1024
MIN_ENGINE = "0.5.0"
RUNS = 200
KINDS = ("open", "repaired", "shut", "other")


def _read(path: Path, most: int) -> tuple[bytes, dict[str, Any]]:
    if path.is_symlink() or not path.is_file():
        raise SigningError(f"{path} is no file")
    raw = path.read_bytes()
    if len(raw) > most:
        raise SigningError(f"{path} has {len(raw)} bytes, at most {most} are allowed")
    try:
        document = signing._parse(raw)
    except (ValueError, RecursionError) as exc:
        raise SigningError(f"{path} cannot be read: {type(exc).__name__}") from None
    if not isinstance(document, dict):
        raise SigningError(f"{path} is no object")
    return raw, document


def _holds(rule: dict[str, Any], answers: dict[str, Any]) -> bool | None:
    """The logic of Rule.holds in internal/realtest/realtest.go. None is "not known"."""
    for name, stop in (("all", False), ("any", True)):
        if name in rule:
            parts = [_holds(x, answers) for x in rule[name]]
            return stop if stop in parts else None if None in parts else not stop
    step, _, field = rule["field"].partition(".")
    answer = answers.get(step, {})
    words = answer.get("fields", {}).get(field)
    if answer.get("outcome") != "answered" or words is None:
        return None
    return bool(set(rule["has"]) & set(words)) if "has" in rule else not set(rule["has_none"]) & set(words)


def judge(test: dict[str, Any], answers: dict[str, Any]) -> str:
    """What the answers mean for the door, as the scanner says it. A test without shut_when never says "shut"."""
    opens, shuts = _holds(test["open_when"], answers), _holds(test["shut_when"], answers) if "shut_when" in test else None
    if opens and shuts is not True:
        return "open"
    return "shut" if shuts and opens is False else "not_checked"


# Lines of a log that an administrator would take for an attack or a fault, as in lab/realtests/prove.py.
ALARM = re.compile(r"error|denied|den(y|ied)|fail|attack|warn|invalid|illegal|refus|exploit|segfault|oops|\bBUG\b|violation|abort|corrupt|malformed|bad |unexpected|terminat|panic|suspicious|not allowed", re.I)


def proof_problems(raw: bytes, test: dict[str, Any], proof: dict[str, Any]) -> list[str]:
    """Why a proof does not stand for a test. raw has the bytes of the test."""
    schema = signing._schema(SCHEMA)
    if wrong := signing.form_problems(proof, schema["$defs"]["proof"], schema, "the proof"):
        return wrong
    out = []
    if proof["test_sha256"] != hashlib.sha256(raw).hexdigest() or (proof["test"], proof["test_version"]) != (test.get("id"), test.get("version")):
        out.append("the proof is for another version of the test. Run lab/realtests/prove.py again")
    states = proof["states"]
    # Of a door that can have another path, port or name no test says that it is shut. Then the machine with the shut door has to give "not checked".
    closed = "shut" if "shut_when" in test else "not_checked"
    for kind in KINDS:
        here = [s for s in states if s["kind"] == kind]
        if not here:
            out.append(f"no machine of the kind {kind}")
        if kind in ("open", "shut") and here and not any(s["got"] == (kind if kind == "open" else closed) and s["finding"] for s in here):
            out.append(f"no machine with the flaw on which the door was {kind}")
    if not any(s["kind"] == "other" and s["got"] == "open" for s in states):
        out.append("the door was open on no machine of the kind other, so nobody knows whether it is taken for the flaw")
    for s in states:
        if s["got"] != s["expected"]:
            out.append(f"{s['name']}: {s['got']} and not {s['expected']}")
        if (said := judge(test, s["answers"])) != s["got"]:
            out.append(f"{s['name']}: the answers that stand there mean {said} and not {s['got']}")
        if s["finding"] and s["kind"] in ("repaired", "other"):
            out.append(f"{s['name']}: the scanner finds the flaw there")
    results = {s["name"]: s["got"] for s in states}
    for row in proof["row"]:
        if row["state"] not in results or row["runs"] < RUNS or row["same"] != row["runs"]:
            out.append(f"{row['state']}: {row['same']} of {row['runs']} runs in a row were the same, and {RUNS} have to be")
        if hidden := [x["text"] for x in row["lines"] if not x.get("from_login") and ALARM.search(x["text"])]:
            out.append(f"{row['state']}: a line in the logs looks like an attack or a fault: {hidden[0][:100]}")
        if row["alarming"]:
            out.append(f"{row['state']}: {row['alarming']} lines in the logs that look like an attack or a fault")
    for want in ("open", closed):
        if want not in {results.get(row["state"]) for row in proof["row"]}:
            out.append(f"no row of runs on a machine whose door was {want.replace('_', ' ')}")
    return out


def load(content: Path) -> dict[str, tuple[bytes, dict[str, Any], dict[str, Any]]]:
    """Every test by name, with its bytes and its proof. Anything that is not as it has to be is an error."""
    folder = Path(content) / "tests"
    out, wrong = {}, []
    names = {path.name for path in folder.iterdir()} if folder.is_dir() else set()
    for name in sorted(names):
        stem = name.removesuffix(".json").removesuffix(".proof")
        if name not in (f"{stem}.json", f"{stem}.proof.json") or not NAME_RE.fullmatch(stem):
            wrong.append(f"{folder / name} does not belong into this folder")
            continue
        if name.endswith(".proof.json"):
            if f"{stem}.json" not in names:
                wrong.append(f"{folder / name} is a proof without a test")
            continue
        raw, test = _read(folder / name, MAX_TEST)
        if test.get("id") != stem or test.get("class") not in ("asks", "touches"):
            wrong.append(f"{folder / name} is no test with the name of its file")
            continue
        if f"{stem}.proof.json" not in names:
            wrong.append(f"{folder / name} has no proof. lab/realtests/prove.py makes one")
            continue
        _, proof = _read(folder / f"{stem}.proof.json", MAX_PROOF)
        if problems := proof_problems(raw, test, proof):
            wrong.append(f"{folder / name}: {'; '.join(problems[:5])}")
            continue
        out[stem] = (raw, test, proof)
    if wrong:
        raise SigningError("\n  ".join(wrong))
    return out


def waits(test: dict[str, Any]) -> str:
    """Why no scanner runs a test of the part that only adds, "" when it does. The same rule as Loaded.Refused in
    internal/realtest/realtest.go: unusual input, or a page that the engine does not know."""
    if test["class"] != "asks":
        return "it has unusual input"
    pages = signing._schema(SCHEMA)["$defs"]["pages"]["enum"]
    for step in test["steps"]:
        if step["step"] == "http" and step["path"] != "*" and step["path"] not in pages:
            return f"it asks for {step['path']}, which is none of the pages that the engine knows"
    return ""


def pack(content: Path, index: bytes) -> bytes | None:
    """real-tests.json for the part whose index has these bytes. None when there is no test."""
    tests = [test for _, test, _ in load(content).values() if not waits(test)]
    if not tests:
        return None
    if len(tests) > MOST:
        raise SigningError(f"{len(tests)} real tests, and a scanner takes at most {MOST}")
    document = {"schema_version": "1.0", "holds": "real-tests", "index_sha256": hashlib.sha256(index).hexdigest(), "min_engine": MIN_ENGINE, "tests": tests}
    raw = (json.dumps(document, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    if len(raw) > MAX_FILE:
        raise SigningError(f"the real tests have {len(raw)} bytes, and a scanner takes at most {MAX_FILE}")
    return raw


def names(raw: bytes | None) -> list[str]:
    return [test["id"] for test in json.loads(raw)["tests"]] if raw else []


def same(one: bytes | None, two: bytes | None) -> bool:
    """Whether two files hold the same tests, also when they belong to two versions of the index."""
    return (json.loads(one)["tests"] if one else []) == (json.loads(two)["tests"] if two else [])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.realtests", description="Check that every real test has its proof (docs/REAL_TESTS.md section 8)")
    parser.add_argument("command", choices=["check"])
    parser.add_argument("--content", type=Path, default=Path("content"))
    args = parser.parse_args(argv)
    try:
        tests = load(args.content)
    except SigningError as exc:
        print(f"realtests: {exc}", file=sys.stderr)
        return 1
    read = sum(1 for _, test, _ in tests.values() if (test.get("provenance") or {}).get("reviewed_by"))
    for name, (_, test, _) in tests.items():
        if why := waits(test):
            print(f"realtests: {name} is not released before the first part carries tests that a person has read: {why}", file=sys.stderr)
    print(json.dumps({"tests": len(tests), "asks": sum(1 for _, t, _ in tests.values() if t["class"] == "asks"), "read_by_a_person": read}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
