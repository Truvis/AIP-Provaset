#!/usr/bin/env python3
"""Helpers for lab/demo.sh. Not meant to be used on their own.

  serve DIR --cert FILE --key FILE --port-file FILE
        Serve DIR over HTTPS on 127.0.0.1, on a free port written to the file.
  flip FILE OLD NEW
        Replace the only occurrence of OLD by NEW, which differs in one byte.
  resign CONTENT KEY_FILE [--age-days N] [--expired-days N]
        Move the dates of an index into the past, raise its version by one and
        sign it again. "provaforge release" cannot do this on purpose.
  verdicts REPORT
        One line per finding: target, id, verdict, priority. For comparing two
        scans of the same target.
  field FILE PATH
        One value of a JSON file, for example content.stale or targets.0.error.
  review FILE NAME
        Put a name into provenance.reviewed_by. Stands in for the person who
        reviews a proposal, on a scratch clone only.
  compare --bin PROVASET --samples DIR --pipeline DIR --sample-report FILE
          --pipeline-report FILE --run-id ID
        Compare the detections the pipeline made with the samples for the same
        CVEs, on every lab fixture, and print every difference.
  remove DIR
        Remove a work directory that demo.sh made (it holds a marker file).

Nothing here opens a connection to anything but this machine.
"""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import ssl
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB.parent / "pipeline"))

MARKER = ".provaset-demo"


class DemoError(Exception):
    pass


def load(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Content server and tampering
# --------------------------------------------------------------------------


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def serve(args) -> int:
    handler = functools.partial(QuietHandler, directory=args.dir)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    # Written under another name first, so that a reader never sees half of it.
    port_file = Path(args.port_file)
    partial = port_file.with_suffix(".tmp")
    partial.write_text(f"{server.server_address[1]}\n")
    partial.rename(port_file)
    server.serve_forever()
    return 0


def flip(args) -> int:
    path = Path(args.file)
    data, old, new = path.read_bytes(), args.old.encode(), args.new.encode()
    if len(old) != len(new) or sum(a != b for a, b in zip(old, new)) != 1:
        raise DemoError("OLD and NEW must differ in exactly one byte")
    # The same version can stand in rows of several releases. --after names the row.
    begin = 0
    if args.after:
        mark = args.after.encode()
        if data.count(mark) != 1:
            raise DemoError(f"{path.name}: found {data.count(mark)} occurrences of {args.after!r}, want 1")
        begin = data.index(mark)
    elif data.count(old) != 1:
        raise DemoError(f"{path.name}: found {data.count(old)} occurrences of {args.old!r}, want 1")
    at = data.find(old, begin)
    if at < 0:
        raise DemoError(f"{path.name}: {args.old!r} does not stand after {args.after!r}")
    path.write_bytes(data[:at] + new + data[at + len(old):])
    print(f"{path.name}, byte {at + [a != b for a, b in zip(old, new)].index(True)}: {args.old} became {args.new}")
    return 0


def resign(args) -> int:
    from provaforge import release
    from provaforge.util import pretty_json, rfc3339

    content = Path(args.content)
    index = load(content / release.INDEX_FILE)
    now = datetime.now(timezone.utc)
    index["content_version"] += 1
    index["generated_at"] = rfc3339(now - timedelta(days=args.age_days))
    index["expires_at"] = rfc3339(now - timedelta(days=args.expired_days))
    data = pretty_json(index)
    key = release.load_signing_key(Path(args.key_file))
    signature = release.signature_document(key, data)
    (content / release.INDEX_FILE).write_bytes(data)
    (content / release.SIGNATURE_FILE).write_bytes(pretty_json(signature))
    print(f"content version {index['content_version']}, generated {index['generated_at']}, expired {index['expires_at']}, signed by {key.key_id}")
    return 0


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------


def verdicts(args) -> int:
    for target in load(args.report)["targets"]:
        if target.get("error"):
            print(f"{target['target']} NOT SCANNED")
        for f in target["findings"]:
            print(f"{target['target']} {f['id']} {f['verdict']} {f['priority']}")
    return 0


def field(args) -> int:
    value = load(args.file)
    for part in args.path.split("."):
        value = value[int(part)] if isinstance(value, list) else value.get(part)
    print(json.dumps(value) if not isinstance(value, str) else value)
    return 0


def review(args) -> int:
    path = Path(args.file)
    detection = load(path)
    if detection["provenance"]["reviewed_by"]:
        raise DemoError(f"{path.name} already names a reviewer")
    detection["provenance"]["reviewed_by"] = [args.name]
    path.write_text(json.dumps(detection, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


# --------------------------------------------------------------------------
# Pipeline detections against the samples
# --------------------------------------------------------------------------

# Fixtures on which the two verdicts are known to differ, and why. A
# difference that is not here, or one that went away, fails the demo: the
# reason has to be understood and written down before this list changes.
NO_ROW = "The Debian feed was captured after Debian 10 and 11 left it, so the pipeline has no row for them. "
NO_PRODUCT = "The CVE record names the product in free text, so the pipeline has no product row and nothing else can decide a build from nginx.org."
KNOWN_DIFFERENCES = {
    ("CVE-2021-23017", "nginx-vuln-on"): ("exposed", "version_unknown", NO_ROW + NO_PRODUCT),
    ("CVE-2021-23017", "nginx-vuln-off"): ("affected_not_exposed", "version_unknown", NO_ROW + NO_PRODUCT),
    ("CVE-2021-23017", "nginx-fixed-on"): ("not_affected", "version_unknown", NO_ROW + NO_PRODUCT),
    ("CVE-2021-23017", "nginx-backport"): ("not_affected", "version_unknown", NO_ROW.strip()),
    ("CVE-2021-23017", "alpine"): (
        "not_affected", "version_unknown",
        "The scope of the recorded run asks for Alpine 3.20 to 3.22 and the fixture is 3.19.",
    ),
}
UNLISTED = ("not_affected", "not_applicable")


def row_text(row: dict) -> str:
    platform = f"{row['distro']} {row['release']}" if row.get("distro") else "any platform"
    package = f"{row['package']} ({row.get('package_kind') or 'product'})"
    return f"{platform}, {package}: {row['status']}" + (f" in {row['fixed']}" if row.get("fixed") else "")


def static_differences(sample: dict, made: dict) -> list[str]:
    """What the two files say differently, whatever a fixture shows."""
    out = []

    def differs(name, a, b):
        if a != b:
            out.append(f"{name}: sample {a}, pipeline {b}")

    differs("tier", sample["validation"]["tier"], made["validation"]["tier"])
    differs("severity", sample["severity"]["label"], made["severity"]["label"])
    differs("cvss_v3", sample["severity"].get("cvss_v3"), made["severity"].get("cvss_v3"))
    for name in ("mitigations", "probes", "tests"):
        differs(name, len(sample.get(name) or []), len(made.get(name) or []))
    a, b = ((d.get("exposure") or {}).get("expr") for d in (sample, made))
    if a != b:
        out += ["exposure:", f"  sample    {a}", f"  pipeline  {b}"]

    def keyed(det):
        rows = {}
        for row in det["applicability"]["rows"]:
            fixed = row.get("fixed") or ""
            # "0:" is the epoch rpm assumes when none is written.
            rows[(row.get("distro"), row.get("release"), row["package"], row.get("package_kind"))] = (row["status"], fixed.removeprefix("0:"), row)
        return rows

    ours, theirs = keyed(sample), keyed(made)
    for label, only, other in (("sample", ours, theirs), ("pipeline", theirs, ours)):
        missing = [row_text(v[2]) for k, v in only.items() if k not in other]
        if missing:
            out.append(f"rows only in the {label}:")
            out += [f"  {m}" for m in missing]
    changed = [f"  {row_text(ours[k][2])} / {row_text(theirs[k][2])}" for k in ours if k in theirs and ours[k][:2] != theirs[k][:2]]
    if changed:
        out += ["rows with another content (sample / pipeline):", *changed]
    return out


def compare(args) -> int:
    import e2e

    made = {p.stem: p for p in sorted(Path(args.pipeline, "detections").glob("*.json"))}
    if not made:
        raise DemoError("the pipeline content has no detection")
    samples = {i: Path(args.samples, "detections", f"{i}.json") for i in made}
    expected = e2e.load_expected(LAB / "expected.yaml", e2e.load_fixtures(LAB / "fixtures" / "fixtures.yaml"))["fixtures"]
    prefix = f"docker:provaset-lab-{args.run_id}-"

    def findings(report):
        out = {}
        for target in load(report)["targets"]:
            if target.get("error"):
                raise DemoError(f"{target['target']} was not scanned: {target['error']}")
            if target["detections_failed"]:
                raise DemoError(f"{target['target']}: {target['detections_failed']}")
            out[target["target"].removeprefix(prefix)] = {f["id"]: f["verdict"] for f in target["findings"]}
        return out

    scanned = {"sample": findings(args.sample_report), "pipeline": findings(args.pipeline_report)}
    fixtures = list(scanned["sample"])
    if set(fixtures) != set(scanned["pipeline"]):
        raise DemoError("the two reports are about different targets")

    def scanner(*argv, codes=(0, 1)):
        done = subprocess.run([args.bin, *map(str, argv)], capture_output=True, text=True, timeout=120)
        if done.returncode not in codes:
            raise DemoError(f"provaset {argv[0]} failed: {done.stderr.strip()}")
        return done.stdout

    # A report counts not_affected and not_applicable and does not list them.
    # To tell them apart, those detections are evaluated once more on the
    # facts of the fixture. Both verdicts follow from the package list alone,
    # except where a detection has a product row, so only those ask for more.
    def verdicts_on(fixture):
        out, open_questions = {}, []
        for kind, files in (("sample", samples), ("pipeline", made)):
            for i, path in files.items():
                listed = scanned[kind][fixture].get(i)
                if listed:
                    out[(kind, i)] = listed
                else:
                    open_questions.append((kind, i, path))
        need = [p for _, _, p in open_questions if any(r["ecosystem"] == "product" for r in load(p)["applicability"]["rows"])]
        facts = scanner("facts", "--target", prefix + fixture, *(["--for", *need] if need else []), codes=(0,))
        with tempfile.NamedTemporaryFile("w", suffix=".json") as fh:
            fh.write(facts)
            fh.flush()
            for kind, i, path in open_questions:
                verdict = json.loads(scanner("eval", "--detection", path, "--facts", fh.name))["verdict"]
                if verdict not in UNLISTED:
                    raise DemoError(f"{i} on {fixture}: the {kind} report does not list it and eval says {verdict}")
                out[(kind, i)] = verdict
        return fixture, out

    with ThreadPoolExecutor(max_workers=4) as pool:
        verdict = dict(pool.map(verdicts_on, fixtures))

    problems, unexplained_gone = [], set(KNOWN_DIFFERENCES)
    print(f"{'CVE':<16}{'FIXTURE':<18}{'SAMPLE':<28}PIPELINE")
    same = different = irrelevant = 0
    explanations = []
    for i in made:
        for fixture in fixtures:
            got = {kind: verdict[fixture][(kind, i)] for kind in ("sample", "pipeline")}
            if got["sample"] not in expected[fixture]["verdicts"][i]["live"]:
                problems.append(f"{i} on {fixture}: the sample gives {got['sample']}, lab/expected.yaml says otherwise")
            if set(got.values()) == {"not_applicable"}:
                irrelevant += 1
                continue
            mark = ""
            if got["sample"] == got["pipeline"]:
                same += 1
            else:
                different += 1
                mark = "differs"
                known = KNOWN_DIFFERENCES.get((i, fixture))
                unexplained_gone.discard((i, fixture))
                if known and known[:2] == (got["sample"], got["pipeline"]):
                    explanations.append(f"{i} on {fixture}: {known[2]}")
                else:
                    problems.append(f"{i} on {fixture}: an unexplained difference: {got['sample']} and {got['pipeline']}")
            print(f"{i:<16}{fixture:<18}{got['sample']:<28}{got['pipeline']:<28}{mark}".rstrip())
    print(f"{same} the same, {different} different, {irrelevant} pairs not shown because neither applies")
    for text in explanations:
        print(f"  {text}")
    for i in sorted(unexplained_gone):
        problems.append(f"{i[0]} on {i[1]}: a known difference is gone, update KNOWN_DIFFERENCES")
    for i in made:
        print(f"\n{i}, what the files say differently:")
        for line in static_differences(load(samples[i]), load(made[i])):
            print(f"  {line}")
    if problems:
        raise DemoError("\n  ".join(["the comparison failed:", *problems]))
    return 0


def remove(args) -> int:
    import e2e

    path = Path(args.dir)
    if path.is_symlink() or not (path / MARKER).is_file():
        raise DemoError(f"{path} is not a work directory of demo.sh, nothing was removed")
    e2e.remove_tree(path)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    def command(name, func, *names):
        s = sub.add_parser(name)
        for n in names:
            s.add_argument(n, **({"required": True} if n.startswith("--") else {}))
        s.set_defaults(func=func)
        return s

    command("serve", serve, "dir", "--cert", "--key", "--port-file")
    command("flip", flip, "file", "old", "new").add_argument("--after", default="", help="text that stands once in the file. The first OLD behind it is changed")
    s = command("resign", resign, "content", "key_file")
    s.add_argument("--age-days", type=int, default=30)
    s.add_argument("--expired-days", type=int, default=16)
    command("verdicts", verdicts, "report")
    command("field", field, "file", "path")
    command("review", review, "file", "name")
    command("compare", compare, "--bin", "--samples", "--pipeline", "--sample-report", "--pipeline-report", "--run-id")
    command("remove", remove, "dir")
    args = p.parse_args(argv)
    try:
        return args.func(args)
    except DemoError as exc:
        print(f"demo_tools: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
