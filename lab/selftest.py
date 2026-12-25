#!/usr/bin/env python3
"""Self-test of the lab harness, with a stand-in for the scanner.

lab/e2e.py cannot be proven end to end until the scanner exists, and after
that a red run should point at the scanner or the content, not at the
harness. This script runs the complete harness (build, start, export, ssh
set-up, the three scan modes, comparison, table, results.json, exit code)
against lab/selftest/fake-vscan, a shell script that prints canned reports.

Two runs:
  1. Canned reports that agree with expected.yaml. The harness must exit 0
     and every verdict check must pass. One report uses an accepted
     alternative verdict, which must be marked "alt".
  2. Canned reports with deliberate errors. The harness must exit 1 and flag
     exactly those errors.

The stand-in decides nothing about vulnerabilities. Passing this test says
the harness works, not that any scanner is right.

Usage:  python3 lab/selftest.py [--all] [--keep]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402

LAB = Path(__file__).resolve().parent
FAKE = LAB / "selftest" / "fake-vscan"
FAKE_IMAGE = "vscan-lab/selftest-scanner:lab"
# Same pinned base as lab/fixtures/alpine. Only a shell is needed.
FAKE_BASE = "alpine:3.19.1@sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b"
DEFAULT_FIXTURES = ["ssh-vuln", "ssh-fixed", "cups-fixed", "nginx-vuln-on", "alpine"]


def canned_report(mode: str, detections: list[str], verdicts: dict[str, str]) -> tuple[dict, int]:
    """A minimal scan report with the given verdicts, and the exit code that goes with it."""
    counts = {v: 0 for v in e2e.VERDICTS}
    findings = []
    for det in detections:
        verdict = verdicts[det]
        counts[verdict] += 1
        if verdict not in e2e.UNLISTED:
            findings.append({"id": det, "title": "canned", "verdict": verdict})
    report = {
        "schema_version": "1.0",
        "scanner_version": "selftest",
        "strict": False,
        "content": {"content_version": 1, "verified": False, "stale": False, "detections_loaded": len(detections), "detections_skipped": []},
        "targets": [
            {
                "target": mode,
                "transport": mode,
                "unknown": [],
                "findings": findings,
                "counts": counts,
                "detections_evaluated": len(detections),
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


def write_canned(directory: Path, fixtures: list[dict], expected: dict, overrides: dict, facts_overrides: dict):
    """Write canned scan and facts documents for every fixture and mode.

    overrides maps (fixture, mode) to {detection: verdict}.
    facts_overrides maps (fixture, mode) to a function that edits the facts document.
    """
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    detections = expected["detections"]
    for fx in fixtures:
        entry = expected["fixtures"][fx["name"]]
        for mode in e2e.MODES:
            if mode == "ssh" and not fx["ssh"]:
                continue
            verdicts = {det: e2e.expected_for_mode(entry["verdicts"][det], mode)[0] for det in detections}
            verdicts.update(overrides.get((fx["name"], mode), {}))
            report, code = canned_report(mode, detections, verdicts)
            base = directory / f"{fx['name']}.{mode}.scan.json"
            base.write_text(json.dumps(report), encoding="utf-8")
            Path(str(base) + ".exit").write_text(str(code), encoding="utf-8")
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
    shutil.copy(FAKE, context / "vscan")
    shutil.copytree(canned, context / "canned")
    (context / "Dockerfile").write_text(
        f"FROM {FAKE_BASE}\n"
        "COPY --chmod=0755 vscan /usr/local/bin/vscan\n"
        "COPY canned/ /canned/\n"
        'ENTRYPOINT ["/usr/local/bin/vscan"]\n',
        encoding="utf-8",
    )
    e2e.must(["docker", "build", "-q", "-t", FAKE_IMAGE, str(context)], timeout=600, what="building the stand-in scanner image")


def run_harness(work: Path, canned: Path, names: list[str], extra: list[str]) -> tuple[int, dict, str]:
    out = work / "out"
    argv = [
        sys.executable, str(LAB / "e2e.py"),
        "--binary", str(FAKE),
        "--image", FAKE_IMAGE,
        "--content", str(work / "content"),
        "--fixtures", ",".join(names),
        "--out", str(out),
        *extra,
    ]
    env = {**os.environ, "VSCAN_FAKE_DIR": str(canned)}
    proc = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    text = proc.stdout.decode("utf-8", "replace")
    results = {}
    results_file = out / "results.json"
    if results_file.is_file():
        results = json.loads(results_file.read_text(encoding="utf-8"))
    if proc.returncode not in (0, 1):
        text += proc.stderr.decode("utf-8", "replace")[-3000:]
    return proc.returncode, results, text


def bad_checks(results: dict) -> set[tuple]:
    return {
        (c["fixture"], c["mode"], c["kind"], c["detection"])
        for c in results.get("checks", [])
        if c["status"] in (e2e.FAIL, e2e.ERROR)
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Test the lab harness with a stand-in scanner.")
    parser.add_argument("--all", action="store_true", help="use every fixture (default: five of them)")
    parser.add_argument("--keep", action="store_true", help="keep the work directory and the stand-in image")
    args = parser.parse_args()

    all_fixtures = e2e.load_fixtures(LAB / "fixtures" / "fixtures.yaml")
    expected = e2e.load_expected(LAB / "expected.yaml", [f["name"] for f in all_fixtures])
    names = [f["name"] for f in all_fixtures] if args.all else DEFAULT_FIXTURES
    fixtures = [f for f in all_fixtures if f["name"] in names]
    detections = expected["detections"]

    work = Path(tempfile.mkdtemp(prefix="vscan-lab-selftest-"))
    failures: list[str] = []

    def check(condition: bool, message: str):
        print(("ok    " if condition else "FAIL  ") + message)
        if not condition:
            failures.append(message)

    try:
        (work / "content" / "detections").mkdir(parents=True)
        for det in detections:
            # The harness only checks that the files exist. The stand-in never reads them.
            (work / "content" / "detections" / f"{det}.json").write_text("{}\n", encoding="utf-8")
        canned = work / "canned"

        # ---- run 1: reports that agree with expected.yaml -------------------
        alt_case = ("nginx-vuln-on", "rootfs", "CVE-2021-23017")
        alt_list = expected["fixtures"][alt_case[0]]["verdicts"][alt_case[2]]["rootfs"]
        overrides = {}
        if alt_case[0] in names and len(alt_list) > 1:
            overrides[(alt_case[0], alt_case[1])] = {alt_case[2]: alt_list[1]}
        write_canned(canned, fixtures, expected, overrides, {})
        build_fake_image(work, canned)
        code, results, text = run_harness(work, canned, names, [])
        print(text)
        check(code == 0, f"run 1: harness exits 0 when every report agrees (got {code})")
        check(results.get("ok") is True, "run 1: results.json says ok")
        checks = results.get("checks", [])
        verdict_checks = [c for c in checks if c["kind"] == "verdict"]
        scans = sum(1 for f in fixtures for m in e2e.MODES if m != "ssh" or f["ssh"])
        check(len(verdict_checks) == scans * len(detections), f"run 1: {scans * len(detections)} verdict checks ({scans} scans x {len(detections)} detections), got {len(verdict_checks)}")
        check(sum(1 for c in checks if c["kind"] == "counts" and c["status"] == e2e.PASS) == scans, f"run 1: {scans} counts checks pass")
        check(sum(1 for c in checks if c["kind"] == "exit" and c["status"] == e2e.PASS) == scans, f"run 1: {scans} exit code checks pass")
        check(sum(1 for c in checks if c["kind"] == "facts" and c["status"] == e2e.PASS) == scans, f"run 1: {scans} facts checks pass")
        if overrides:
            alts = [(c["fixture"], c["mode"], c["detection"]) for c in checks if c["status"] == e2e.ALT]
            check(alts == [alt_case], f"run 1: exactly one check is marked alt ({alt_case}), got {alts}")
        check(not bad_checks(results), "run 1: no failed or errored check")

        # ---- run 2: deliberate errors -----------------------------------------
        def wrong_os(facts):
            facts["os"]["version_id"] = "0"

        overrides = {
            # a false positive on the patched twin, offline
            ("ssh-fixed", "rootfs"): {"CVE-2024-6387": "exposed"},
            # a false negative on the vulnerable twin, over ssh
            ("ssh-vuln", "ssh"): {"CVE-2024-6387": "not_affected"},
            # an unlisted verdict swapped for the other unlisted verdict
            ("cups-fixed", "docker"): {"CVE-2024-47176": "not_applicable"},
        }
        facts_overrides = {("alpine", "docker"): wrong_os}
        want_bad = {
            ("ssh-fixed", "rootfs", "verdict", "CVE-2024-6387"),
            ("ssh-vuln", "ssh", "verdict", "CVE-2024-6387"),
            ("ssh-vuln", "ssh", "counts", ""),
            ("cups-fixed", "docker", "counts", ""),
            ("alpine", "docker", "facts", ""),
        }
        want_bad = {w for w in want_bad if w[0] in names}
        write_canned(canned, fixtures, expected, overrides, facts_overrides)
        build_fake_image(work, canned)
        code, results, text = run_harness(work, canned, names, ["--no-build"])
        print(text)
        check(code == 1, f"run 2: harness exits 1 on mismatches (got {code})")
        check(results.get("ok") is False, "run 2: results.json says not ok")
        got_bad = bad_checks(results)
        check(got_bad == want_bad, f"run 2: exactly the planted errors are flagged; missing {sorted(want_bad - got_bad)}, unexpected {sorted(got_bad - want_bad)}")

        # ---- nothing left behind ------------------------------------------------
        _, left, _ = e2e.run(["docker", "ps", "-aq", "--filter", f"label={e2e.LABEL_RUN}"], timeout=60)
        check(left.strip() == "", "no lab container is left behind")
        _, nets, _ = e2e.run(["docker", "network", "ls", "-q", "--filter", f"label={e2e.LABEL_RUN}"], timeout=60)
        check(nets.strip() == "", "no lab network is left behind")
    finally:
        if args.keep:
            print(f"kept: {work} and image {FAKE_IMAGE}")
        else:
            e2e.remove_tree(work)
            e2e.run(["docker", "image", "rm", FAKE_IMAGE], timeout=120)

    print()
    if failures:
        print(f"selftest: {len(failures)} check(s) failed")
        return 1
    print("selftest: the harness behaves as specified with the stand-in scanner")
    return 0


if __name__ == "__main__":
    sys.exit(main())
