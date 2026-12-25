#!/usr/bin/env python3
"""Self-test of the lab harness, with a stand-in for the scanner.

A red run of lab/e2e.py should point at the scanner or the content, not at
the harness. This script runs the complete harness (build, start, export, ssh
set-up, the five scan modes, comparison, table, results.json, exit code)
against lab/selftest/fake-provaset, a shell script that prints canned reports.

Three runs:
  1. Canned reports that agree with expected.yaml. The harness must exit 0
     and every verdict check must pass. A copy of expected.yaml gets one
     accepted alternative, and the report that uses it must be marked "alt".
  2. Canned reports with deliberate errors. The harness must exit 1 and flag
     exactly those errors.
  3. The harness is stopped with SIGTERM in the middle of its work. It must
     exit 2 and leave no container and no network behind.

The stand-in decides nothing about vulnerabilities. Passing this test says
the harness works, not that any scanner is right.

Usage:  python3 lab/selftest.py [--all] [--keep] [--name-prefix P] [--image-prefix P]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402

LAB = Path(__file__).resolve().parent
FAKE = LAB / "selftest" / "fake-provaset"
# Set by main: containers and networks, and images, as in lab/e2e.py.
NAME_PREFIX = "provaset-lab"
IMAGE_PREFIX = "provaset-lab"
# Same pinned base as lab/fixtures/alpine. Only a shell is needed.
FAKE_BASE = "alpine:3.19.1@sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b"
DEFAULT_FIXTURES = ["ssh-vuln", "ssh-fixed", "cups-fixed", "nginx-vuln-on", "nginx-fixed-on", "nginx-backport", "alpine", "musl-ssh-client-only"]


def fake_image() -> str:
    return f"{IMAGE_PREFIX}/selftest-scanner:lab"


def modes_of(fx: dict) -> list[str]:
    return [m for m in e2e.MODES if (m != "ssh" or fx["ssh"]) and (m != "http" or fx["http"])]


def canned_report(mode: str, verdicts: dict[str, str], missing: dict[str, list[str]], other: dict[str, str]) -> tuple[dict, int]:
    """A minimal scan report with the given verdicts, and the exit code that goes with it.

    "none" stands for a detection that was probed without a finding. other
    names the findings that no detection made.
    """
    counts = {v: 0 for v in e2e.VERDICTS}
    findings = []
    for det, verdict in verdicts.items():
        if verdict == "none":
            continue
        counts[verdict] += 1
        if verdict not in e2e.UNLISTED:
            findings.append(
                {
                    "id": det, "title": "canned", "verdict": verdict,
                    "confidence": "remote_banner" if verdict == "potential" else "local",
                    "missing_facts": missing.get(det, []) if verdict == "affected_exposure_unknown" else [],
                }
            )
    for ident, verdict in other.items():
        counts[verdict] += 1
        findings.append({"id": ident, "kind": "platform", "title": "canned", "verdict": verdict, "confidence": "local", "missing_facts": []})
    report = {
        "schema_version": "1.0",
        "scanner_version": "selftest",
        "strict": False,
        "content": {"content_version": 1, "verified": False, "stale": False, "detections_loaded": len(verdicts), "detections_skipped": []},
        "targets": [
            {
                "target": mode,
                "transport": mode,
                "unknown": [],
                "findings": findings,
                "counts": counts,
                "detections_evaluated": len(verdicts),
                "detections_failed": [],
            }
        ],
        "summary": {"targets": 1, "targets_failed": 0, "counts": counts},
    }
    code = 1 if any(f["verdict"] in ("exposed", "potential") for f in findings) else 0
    return report, code


def concrete(node):
    """Turn an expected-facts subset into a facts document ({any_of} becomes its first value)."""
    if isinstance(node, dict) and set(node) == {"any_of"}:
        return node["any_of"][0]
    if isinstance(node, dict):
        return {k: concrete(v) for k, v in node.items()}
    return node


def named_facts(entry: dict, mode: str) -> list[str]:
    """Fact paths that satisfy missing_facts of expected.yaml for a scan mode."""
    wanted = entry.get("missing_facts", {}).get(e2e.view_of(mode), {})
    return wanted.get("all_of") or wanted.get("any_of") or ["proc.sshd"]


def write_canned(directory: Path, fixtures: list[dict], expected: dict, overrides: dict, facts_overrides: dict, no_missing=(), silent=(), leaky=(), no_other=()):
    """Write canned scan and facts documents for every fixture and mode.

    overrides maps (fixture, mode) to {detection: verdict}.
    facts_overrides maps (fixture, mode) to a function that edits the facts document.
    no_missing lists (fixture, mode) pairs whose report leaves missing_facts empty.
    silent lists fixtures whose web server the stand-in does not ask.
    leaky lists (fixture, mode) pairs whose report shows a planted marker.
    no_other lists (fixture, mode) pairs whose report lacks the findings that no detection makes.
    """
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    for name in silent:
        (directory / f"{name}.http.silent").write_text("", encoding="utf-8")
    for fx in fixtures:
        entry = expected["fixtures"][fx["name"]]
        for mode in modes_of(fx):
            if mode == "http":
                verdicts = {det: v["http"] for det, v in entry["verdicts"].items() if "http" in v}
            else:
                verdicts = {det: e2e.expected_for_mode(v, mode)[0] for det, v in entry["verdicts"].items()}
            verdicts.update(overrides.get((fx["name"], mode), {}))
            missing = {det: named_facts(v, mode) for det, v in entry["verdicts"].items()}
            other = {} if mode == "http" or (fx["name"], mode) in no_other else entry["other"]
            report, code = canned_report(mode, verdicts, {} if (fx["name"], mode) in no_missing else missing, other)
            if (fx["name"], mode) in leaky:
                report["targets"][0]["unknown"] = [{"path": "kv./etc/x", "reason": f"line 3: password={e2e.MARKER}-secret"}]
            base = directory / f"{fx['name']}.{mode}.scan.json"
            base.write_text(json.dumps(report), encoding="utf-8")
            Path(str(base) + ".exit").write_text(str(code), encoding="utf-8")
            if mode == "http":
                continue
            facts = concrete(entry["facts"])
            edit = facts_overrides.get((fx["name"], mode))
            if edit:
                edit(facts)
            (directory / f"{fx['name']}.{mode}.facts.json").write_text(json.dumps(facts), encoding="utf-8")


def build_fake_image(work: Path, canned: Path) -> None:
    context = work / "image"
    if context.exists():
        shutil.rmtree(context)
    context.mkdir()
    shutil.copy(FAKE, context / "provaset")
    shutil.copytree(canned, context / "canned")
    (context / "Dockerfile").write_text(
        f"FROM {FAKE_BASE}\n"
        "COPY --chmod=0755 provaset /usr/local/bin/provaset\n"
        "COPY canned/ /canned/\n"
        'ENTRYPOINT ["/usr/local/bin/provaset"]\n',
        encoding="utf-8",
    )
    e2e.must(["docker", "build", "-q", "-t", fake_image(), str(context)], timeout=600, what="building the stand-in scanner image")


def harness_argv(work: Path, names: list[str], extra: list[str]) -> list[str]:
    return [
        sys.executable, str(LAB / "e2e.py"),
        "--binary", str(FAKE),
        "--image", fake_image(),
        "--name-prefix", NAME_PREFIX, "--image-prefix", IMAGE_PREFIX,
        "--content", str(work / "content"),
        "--expected", str(work / "expected.yaml"),
        "--fixtures", ",".join(names),
        "--out", str(work / "out"),
        *extra,
    ]


def run_harness(work: Path, canned: Path, names: list[str], extra: list[str]) -> tuple[int, dict, str]:
    out = work / "out"
    env = {**os.environ, "PROVASET_FAKE_DIR": str(canned)}
    proc = subprocess.run(harness_argv(work, names, extra), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    text = proc.stdout.decode("utf-8", "replace")
    results = {}
    results_file = out / "results.json"
    if results_file.is_file():
        results = json.loads(results_file.read_text(encoding="utf-8"))
    if proc.returncode not in (0, 1):
        text += proc.stderr.decode("utf-8", "replace")[-3000:]
    return proc.returncode, results, text


def stop_harness(work: Path, names: list[str], marker: str) -> tuple[int, str, float]:
    """Start a dry run, send SIGTERM once `marker` is logged. Returns exit code, log and seconds to stop."""
    proc = subprocess.Popen(harness_argv(work, names, ["--no-build", "--dry-run"]), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    seen = []
    for line in proc.stderr:
        seen.append(line)
        if marker in line:
            break
    t0 = time.monotonic()
    proc.send_signal(signal.SIGTERM)
    seen += proc.stderr.readlines()
    code = proc.wait(timeout=120)
    return code, "".join(seen), time.monotonic() - t0


def left_behind() -> tuple[str, str]:
    """Containers and networks of any lab run. With a prefix of our own, only those that carry it."""
    ours = ["--filter", f"label={e2e.LABEL_RUN}"]
    if NAME_PREFIX != "provaset-lab":
        ours += ["--filter", f"name=^{NAME_PREFIX}-"]
    _, containers, _ = e2e.run(["docker", "ps", "-aq", *ours], timeout=60)
    _, networks, _ = e2e.run(["docker", "network", "ls", "-q", *ours], timeout=60)
    return containers.strip(), networks.strip()


def bad_checks(results: dict) -> set[tuple]:
    return {
        (c["fixture"], c["mode"], c["kind"], c["detection"])
        for c in results.get("checks", [])
        if c["status"] in (e2e.FAIL, e2e.ERROR)
    }


def main() -> int:
    global NAME_PREFIX, IMAGE_PREFIX
    parser = argparse.ArgumentParser(description="Test the lab harness with a stand-in scanner.")
    parser.add_argument("--all", action="store_true", help=f"use every fixture (default: {len(DEFAULT_FIXTURES)} of them)")
    parser.add_argument("--keep", action="store_true", help="keep the work directory and the stand-in image")
    parser.add_argument("--name-prefix", default=NAME_PREFIX, help="prefix of container and network names (default: provaset-lab)")
    parser.add_argument("--image-prefix", default=IMAGE_PREFIX, help="repository prefix of images (default: provaset-lab)")
    args = parser.parse_args()
    NAME_PREFIX, IMAGE_PREFIX = args.name_prefix, args.image_prefix

    all_fixtures = e2e.load_fixtures(LAB / "fixtures" / "fixtures.yaml")
    # A copy of expected.yaml with one alternative added, because the real file
    # has none. The first entry stays what it is.
    alt_case = ("nginx-vuln-on", "rootfs", "CVE-2021-23017")
    alternative = "exposed"
    document = yaml.safe_load((LAB / "expected.yaml").read_text(encoding="utf-8"))
    entry = document["fixtures"][alt_case[0]]["verdicts"][alt_case[2]]
    entry[alt_case[1]] = [entry[alt_case[1]], alternative]
    work = Path(tempfile.mkdtemp(prefix="provaset-lab-selftest-"))
    (work / "expected.yaml").write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    expected = e2e.load_expected(work / "expected.yaml", all_fixtures)
    names = [f["name"] for f in all_fixtures] if args.all else DEFAULT_FIXTURES
    fixtures = [f for f in all_fixtures if f["name"] in names]
    detections = expected["detections"]

    failures: list[str] = []

    def check(condition: bool, message: str):
        print(("ok    " if condition else "FAIL  ") + message)
        if not condition:
            failures.append(message)

    try:
        (work / "content" / "detections").mkdir(parents=True)
        for det in detections:
            # The harness checks that the files exist and counts the ones with
            # a probe. The stand-in never reads them.
            probed = any("http" in entry["verdicts"][det] for entry in expected["fixtures"].values())
            (work / "content" / "detections" / f"{det}.json").write_text(json.dumps({"probes": [{}] if probed else []}), encoding="utf-8")
        canned = work / "canned"

        # ---- run 1: reports that agree with expected.yaml -------------------
        overrides = {(alt_case[0], alt_case[1]): {alt_case[2]: alternative}}
        write_canned(canned, fixtures, expected, overrides, {})
        build_fake_image(work, canned)
        code, results, text = run_harness(work, canned, names, [])
        print(text)
        check(code == 0, f"run 1: harness exits 0 when every report agrees (got {code})")
        check(results.get("ok") is True, "run 1: results.json says ok")
        checks = results.get("checks", [])
        verdict_checks = [c for c in checks if c["kind"] == "verdict"]
        servers = sum(1 for f in fixtures if f["http"])
        local = sum(len(modes_of(f)) for f in fixtures) - servers  # scans that collect facts
        probed = sum(1 for f in fixtures for v in expected["fixtures"][f["name"]]["verdicts"].values() if "http" in v)
        want = local * len(detections) + probed

        def passed(kind):
            return sum(1 for c in checks if c["kind"] == kind and c["status"] == e2e.PASS)

        check(servers > 0, f"run 1: {servers} fixtures are scanned over http")
        check(len(verdict_checks) == want, f"run 1: {want} verdict checks ({local} scans x {len(detections)} detections, {probed} over http), got {len(verdict_checks)}")
        check(passed("counts") == local + servers, f"run 1: {local + servers} counts checks pass")
        check(passed("exit") == local + servers, f"run 1: {local + servers} exit code checks pass")
        with_facts = sum(len(modes_of(f)) - bool(f["http"]) for f in fixtures if expected["fixtures"][f["name"]]["facts"])
        check(passed("facts") == with_facts, f"run 1: {with_facts} facts checks pass")
        planted = sum(len(modes_of(f)) for f in fixtures if f["marker"])
        check(planted > 0 and passed("secrets") == planted, f"run 1: {planted} searches for a planted marker pass")
        check(passed("requests") == servers, f"run 1: {servers} access log checks pass")
        alts = [(c["fixture"], c["mode"], c["detection"]) for c in checks if c["status"] == e2e.ALT]
        check(alts == [alt_case], f"run 1: exactly one check is marked alt ({alt_case}), got {alts}")
        check(not bad_checks(results), "run 1: no failed or errored check")
        order = [c["fixture"] for c in checks if c["kind"] in ("verdict", "counts", "exit", "facts", "requests")]
        check(list(dict.fromkeys(order)) == [f["name"] for f in fixtures] and order == sorted(order, key=names.index), "run 1: scan results are in the order of fixtures.yaml")

        # ---- run 2: deliberate errors -----------------------------------------
        def wrong_os(facts):
            facts["os"]["version_id"] = "0"

        overrides = {
            # a false positive on the patched twin, offline
            ("ssh-fixed", "rootfs"): {"CVE-2024-6387": "exposed"},
            # a false negative on the vulnerable twin, over ssh
            ("ssh-vuln", "ssh"): {"CVE-2024-6387": "not_affected"},
            # a wrong verdict for the account without root only
            ("ssh-vuln", "user"): {"CVE-2024-6387": "affected_not_exposed"},
            # an unlisted verdict swapped for the other unlisted verdict
            ("cups-fixed", "docker"): {"CVE-2024-47176": "not_applicable"},
            # a probe finding for a banner outside the range
            ("nginx-fixed-on", "http"): {"CVE-2021-23017": "potential"},
            # a banner taken as proof that the host is fine
            ("nginx-backport", "http"): {"CVE-2021-23017": "not_affected"},
        }
        facts_overrides = {("alpine", "docker"): wrong_os}
        # a finding that does not say which fact it lacks
        no_missing = [("ssh-vuln", "rootfs")]
        # a report about a web server that was never asked
        silent = ["nginx-vuln-on"]
        # a release without support that is not called one
        no_other = [("nginx-backport", "rootfs")]
        want_bad = {
            ("ssh-fixed", "rootfs", "verdict", "CVE-2024-6387"),
            ("ssh-vuln", "ssh", "verdict", "CVE-2024-6387"),
            ("ssh-vuln", "ssh", "counts", ""),
            ("cups-fixed", "docker", "counts", ""),
            ("alpine", "docker", "facts", ""),
            ("nginx-fixed-on", "http", "verdict", "CVE-2021-23017"),
            ("nginx-backport", "http", "verdict", "CVE-2021-23017"),
            ("nginx-backport", "http", "counts", ""),
            ("ssh-vuln", "rootfs", "verdict", "CVE-2025-26465"),
            ("ssh-vuln", "user", "verdict", "CVE-2024-6387"),
            ("musl-ssh-client-only", "user", "secrets", ""),
            ("nginx-vuln-on", "http", "requests", ""),
            ("nginx-backport", "rootfs", "other", "PLATFORM-EOL"),
        }
        # a report that shows a password from a configuration file
        leaky = [("musl-ssh-client-only", "user")]
        write_canned(canned, fixtures, expected, overrides, facts_overrides, no_missing, silent, leaky, no_other)
        build_fake_image(work, canned)
        code, results, text = run_harness(work, canned, names, ["--no-build"])
        print(text)
        check(code == 1, f"run 2: harness exits 1 on mismatches (got {code})")
        check(results.get("ok") is False, "run 2: results.json says not ok")
        got_bad = bad_checks(results)
        check(got_bad == want_bad, f"run 2: exactly the planted errors are flagged; missing {sorted(want_bad - got_bad)}, unexpected {sorted(got_bad - want_bad)}")

        # ---- nothing left behind ------------------------------------------------
        check(left_behind() == ("", ""), f"runs 1 and 2: no lab container or network is left behind, got {left_behind()}")

        # ---- run 3: stopped half way ----------------------------------------------
        code, text, seconds = stop_harness(work, names, f"start {names[0]}: ready")
        check(code == 2, f"run 3: harness exits 2 when it is stopped (got {code}, {seconds:.1f} s after the signal)")
        check("interrupted" in text and "clean-up is not complete" not in text, "run 3: the log says it was interrupted and cleaned up")
        check(left_behind() == ("", ""), f"run 3: no lab container or network is left behind, got {left_behind()}")
        check(not list((work / "out").glob("rootfs-*")), "run 3: no exported root filesystem is left behind")
    finally:
        if args.keep:
            print(f"kept: {work} and image {fake_image()}")
        else:
            e2e.remove_tree(work)
            e2e.run(["docker", "image", "rm", fake_image()], timeout=120)

    print()
    if failures:
        print(f"selftest: {len(failures)} check(s) failed")
        return 1
    print("selftest: the harness behaves as specified with the stand-in scanner")
    return 0


if __name__ == "__main__":
    sys.exit(main())
