#!/usr/bin/env python3
"""Check the provaset JSON Schemas with the Python jsonschema package.

Run from anywhere:  python3 schema/check.py

It does six things and exits non-zero if any of them fails:
  1. Checks each schema against the draft 2020-12 metaschema.
  2. Validates the example documents in docs/SPEC.md (sections 3, 4, 6, 7).
  3. Validates schema/testdata/valid/*.json and expects every file under
     schema/testdata/invalid/ to be rejected. The schema is chosen by the
     file name prefix (detection., facts., index., report., intel., attacks.).
  4. Runs schema/testdata/cases.json: small documents checked against one
     definition each, with the expected outcome.
  5. Validates every line of the bundle examples in schema/testdata/bundles and makers, and
     its index, and checks that the compressed files are what make.py builds.
  6. Checks the schemas that only the pipeline uses (sources, list, ledger),
     sources/register.yaml against the first and content/ledger.jsonl against
     the last. Needs PyYAML.

The Go test in this directory runs the same fixtures through the Go
validator, so both implementations are known to agree on them.
"""
import gzip
import json
import pathlib
import re
import sys

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
BASE = "https://provaset.example/schema/"
NAMES = ["detection", "index", "facts", "report", "bundle", "catalogue", "intel", "attacks", "realtest"]
# Not part of the scanner, so the Go package does not hold them.
PIPELINE_NAMES = ["sources", "list", "ledger"]
# The SPEC examples use two placeholders that cannot satisfy a pattern:
# "<hex>" where a digest goes and "..." where a mitigation evidence URL goes.
# They are replaced before validation. Nothing else is changed.
PLACEHOLDER_HEX = "0" * 64
PLACEHOLDER_URL = ('"url": "..."', '"url": "https://..."')


def load_schemas():
    return {n: json.loads((HERE / f"{n}.schema.json").read_text()) for n in NAMES}


def make_registry(schemas):
    return Registry().with_resources(
        (s["$id"], Resource.from_contents(s)) for s in schemas.values()
    )


def validator(registry, ref):
    """ref is '<name>.schema.json' optionally followed by '#/$defs/<x>'."""
    return Draft202012Validator({"$ref": BASE + ref}, registry=registry)


def errors(registry, ref, doc):
    out = []
    for e in validator(registry, ref).iter_errors(doc):
        path = "/" + "/".join(str(p) for p in e.absolute_path)
        out.append(f"{path}: {e.message[:200]}")
    return sorted(out)


def spec_examples():
    """Return {kind: document} for the fenced json blocks in docs/SPEC.md."""
    text = (ROOT / "docs" / "SPEC.md").read_text()
    found = {}
    for block in re.findall(r"```json\n(.*?)```", text, flags=re.S):
        if '"applicability"' in block:
            kind = "detection"
            block = block.replace(*PLACEHOLDER_URL)
        elif '"collected_at"' in block:
            kind = "facts"
        elif '"protocol"' in block:
            kind = "probe"
        elif '"content_version"' in block:
            kind = "index"
            block = block.replace("<hex>", PLACEHOLDER_HEX)
        else:
            raise SystemExit(f"unrecognised json block in SPEC.md: {block[:60]!r}")
        found[kind] = json.loads(block)
    return found


SPEC_REFS = {
    "detection": "detection.schema.json",
    "facts": "facts.schema.json",
    "probe": "detection.schema.json#/$defs/probe",
    "index": "index.schema.json",
}


def definition(name, head, number):
    """The definition in bundle.schema.json that a line of a bundle file has to fit."""
    if name == "signals.json":
        return "signals"
    kind = name.split("/")[0]
    if head.get("schema_version") == "1.3":
        if head["ecosystem"] == "windows":
            kind = "windows"
        elif number > 1 and "name" in head:
            return "branch_line"
        else:
            kind = "maker"
    return kind + ("_header" if number == 1 else "_line")


def main():
    failures = []
    checked = 0
    schemas = load_schemas()

    for name, s in schemas.items():
        Draft202012Validator.check_schema(s)
        if s.get("$id") != f"{BASE}{name}.schema.json":
            failures.append(f"{name}: unexpected $id {s.get('$id')!r}")
        checked += 1
    registry = make_registry(schemas)

    examples = spec_examples()
    for kind, ref in SPEC_REFS.items():
        if kind not in examples:
            failures.append(f"SPEC example for {kind} not found")
            continue
        errs = errors(registry, ref, examples[kind])
        checked += 1
        if errs:
            failures.append(f"SPEC {kind} example rejected: {errs}")

    for expect_valid, sub in ((True, "valid"), (False, "invalid")):
        for path in sorted((HERE / "testdata" / sub).glob("*.json")):
            kind = path.name.split(".")[0]
            if kind not in NAMES:
                failures.append(f"{path.name}: unknown prefix {kind!r}")
                continue
            errs = errors(registry, f"{kind}.schema.json", json.loads(path.read_text()))
            checked += 1
            if expect_valid and errs:
                failures.append(f"{sub}/{path.name} rejected: {errs}")
            if not expect_valid and not errs:
                failures.append(f"{sub}/{path.name} was accepted but must be rejected")

    cases = json.loads((HERE / "testdata" / "cases.json").read_text())
    for case in cases:
        errs = errors(registry, case["ref"], case["doc"])
        checked += 1
        if case["valid"] and errs:
            failures.append(f"case {case['name']!r} rejected: {errs}")
        if not case["valid"] and not errs:
            failures.append(f"case {case['name']!r} was accepted but must be rejected")

    for example in ("bundles", "makers"):
        bundles = HERE / "testdata" / example
        errs = errors(registry, "index.schema.json", json.loads((bundles / "index.json").read_text()))
        checked += 1
        if errs:
            failures.append(f"{example}/index.json rejected: {errs}")
        for path in sorted(bundles.rglob("*.json*")):
            if path.suffix == ".gz" or path.name == "index.json":
                continue
            name = path.relative_to(bundles).as_posix()
            raw = path.read_bytes()
            if gzip.decompress(path.with_name(path.name + ".gz").read_bytes()) != raw:
                failures.append(f"{example}/{name}: run schema/testdata/bundles/make.py again")
            head = {}
            for number, line in enumerate(raw.decode("utf-8").splitlines(), 1):
                doc = json.loads(line)
                head = head or doc
                errs = errors(registry, f"bundle.schema.json#/$defs/{definition(name, head, number)}", doc)
                checked += 1
                if errs:
                    failures.append(f"{example}/{name} line {number} rejected: {errs}")

    own = {n: json.loads((HERE / f"{n}.schema.json").read_text()) for n in PIPELINE_NAMES}
    for name, s in own.items():
        Draft202012Validator.check_schema(s)
        if s.get("$id") != f"{BASE}{name}.schema.json":
            failures.append(f"{name}: unexpected $id {s.get('$id')!r}")
        checked += 1
    register = yaml.safe_load((ROOT / "sources" / "register.yaml").read_text(encoding="utf-8"))
    errs = errors(make_registry(own), "sources.schema.json", register)
    checked += len(register["sources"])
    failures.extend(f"sources/register.yaml rejected: {e}" for e in errs)

    both = make_registry({**schemas, **own})
    ledger = ROOT / "content" / "ledger.jsonl"
    for number, line in enumerate(ledger.read_text(encoding="utf-8").splitlines() if ledger.is_file() else [], 1):
        failures.extend(f"content/ledger.jsonl, line {number}: {e}" for e in errors(both, "ledger.schema.json", json.loads(line)))
        checked += 1

    for f in failures:
        print("FAIL", f)
    print(f"{checked} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
