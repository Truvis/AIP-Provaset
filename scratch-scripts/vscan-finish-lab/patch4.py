import pathlib, sys
def load(path):
    global p, s
    p = pathlib.Path(path); s = p.read_text()
def rep(old, new, count=1):
    global s
    n = s.count(old)
    if n != count:
        sys.exit(f"{p}: expected {count} match(es), found {n}: {old[:110]!r}")
    s = s.replace(old, new)

# ---- fake-vscan -------------------------------------------------------------
load("/home/user/vscan/lab/selftest/fake-vscan")
rep('''# read-only root filesystem, a readable key and a known_hosts entry), then
# prints a canned document.''', '''# read-only root filesystem, a readable key and a known_hosts entry, a web
# server that can be reached), then prints a canned document.''')
rep('''    *) fail "unknown mode '$mode'" ;;
esac

if''', '''    http)
        case $target in
            http://"$fixture":[0-9]*) ;;
            *) fail "http mode needs http://$fixture:<port>, got '$target'" ;;
        esac
        # One GET, like the sample probe. An error status is an answer too.
        # A canned ".silent" file makes the stand-in lie: it reports without
        # having asked, which the harness has to notice.
        if [ ! -f "$dir/$fixture.http.silent" ]; then
            answer=$(wget -q -O /dev/null "$target/" 2>&1) || case $answer in
                *"HTTP/1."*) ;;
                *) fail "no answer from $target: $answer" ;;
            esac
        fi
        ;;
    *) fail "unknown mode '$mode'" ;;
esac

if''')
p.write_text(s)

# ---- selftest.py ------------------------------------------------------------
load("/home/user/vscan/lab/selftest.py")
rep('''lab/e2e.py cannot be proven end to end until the scanner exists, and after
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
''', '''A red run of lab/e2e.py should point at the scanner or the content, not at
the harness. This script runs the complete harness (build, start, export, ssh
set-up, the four scan modes, comparison, table, results.json, exit code)
against lab/selftest/fake-vscan, a shell script that prints canned reports.

Three runs:
  1. Canned reports that agree with expected.yaml. The harness must exit 0
     and every verdict check must pass. A copy of expected.yaml gets one
     accepted alternative, and the report that uses it must be marked "alt".
  2. Canned reports with deliberate errors. The harness must exit 1 and flag
     exactly those errors.
  3. The harness is stopped with SIGTERM in the middle of its work. It must
     exit 2 and leave no container and no network behind.
''')
rep('''import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
''', '''import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml
''')
rep('''DEFAULT_FIXTURES = ["ssh-vuln", "ssh-fixed", "cups-fixed", "nginx-vuln-on", "alpine"]


def canned_report(mode: str, detections: list[str], verdicts: dict[str, str]) -> tuple[dict, int]:
    """A minimal scan report with the given verdicts, and the exit code that goes with it."""
    counts = {v: 0 for v in e2e.VERDICTS}
    findings = []
    for det in detections:
        verdict = verdicts[det]
        counts[verdict] += 1
        if verdict not in e2e.UNLISTED:
            findings.append({"id": det, "title": "canned", "verdict": verdict})
''', '''DEFAULT_FIXTURES = ["ssh-vuln", "ssh-fixed", "cups-fixed", "nginx-vuln-on", "nginx-fixed-on", "nginx-backport", "alpine"]


def modes_of(fx: dict) -> list[str]:
    return [m for m in e2e.MODES if (m != "ssh" or fx["ssh"]) and (m != "http" or fx["http"])]


def canned_report(mode: str, verdicts: dict[str, str], missing: dict[str, list[str]]) -> tuple[dict, int]:
    """A minimal scan report with the given verdicts, and the exit code that goes with it.

    "none" stands for a detection that was probed without a finding.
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
''')
rep('''"detections_loaded": len(detections), "detections_skipped": []},''', '''"detections_loaded": len(verdicts), "detections_skipped": []},''')
rep('''                "detections_evaluated": len(detections),
''', '''                "detections_evaluated": len(verdicts),
''')
rep('''def write_canned(directory: Path, fixtures: list[dict], expected: dict, overrides: dict, facts_overrides: dict):
    """Write canned scan and facts documents for every fixture and mode.

    overrides maps (fixture, mode) to {detection: verdict}.
    facts_overrides maps (fixture, mode) to a function that edits the facts document.
    """
''', '''def write_canned(directory: Path, fixtures: list[dict], expected: dict, overrides: dict, facts_overrides: dict, no_missing=(), silent=()):
    """Write canned scan and facts documents for every fixture and mode.

    overrides maps (fixture, mode) to {detection: verdict}.
    facts_overrides maps (fixture, mode) to a function that edits the facts document.
    no_missing lists (fixture, mode) pairs whose report leaves missing_facts empty.
    silent lists fixtures whose web server the stand-in does not ask.
    """
''')
rep('''    detections = expected["detections"]
    for fx in fixtures:
        entry = expected["fixtures"][fx["name"]]
        for mode in e2e.MODES:
            if mode == "ssh" and not fx["ssh"]:
                continue
            verdicts = {det: e2e.expected_for_mode(entry["verdicts"][det], mode)[0] for det in detections}
            verdicts.update(overrides.get((fx["name"], mode), {}))
            report, code = canned_report(mode, detections, verdicts)
''', '''    for name in silent:
        (directory / f"{name}.http.silent").write_text("", encoding="utf-8")
    for fx in fixtures:
        entry = expected["fixtures"][fx["name"]]
        for mode in modes_of(fx):
            if mode == "http":
                verdicts = {det: v["http"] for det, v in entry["verdicts"].items() if "http" in v}
            else:
                verdicts = {det: e2e.expected_for_mode(v, mode)[0] for det, v in entry["verdicts"].items()}
            verdicts.update(overrides.get((fx["name"], mode), {}))
            missing = {det: v.get("missing_facts", ["proc.sshd"]) for det, v in entry["verdicts"].items()}
            report, code = canned_report(mode, verdicts, {} if (fx["name"], mode) in no_missing else missing)
''')
rep('''            Path(str(base) + ".exit").write_text(str(code), encoding="utf-8")
''', '''            Path(str(base) + ".exit").write_text(str(code), encoding="utf-8")
            if mode == "http":
                continue
''')
rep('''def run_harness(work: Path, canned: Path, names: list[str], extra: list[str]) -> tuple[int, dict, str]:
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
''', '''def harness_argv(work: Path, names: list[str], extra: list[str]) -> list[str]:
    return [
        sys.executable, str(LAB / "e2e.py"),
        "--binary", str(FAKE),
        "--image", FAKE_IMAGE,
        "--content", str(work / "content"),
        "--expected", str(work / "expected.yaml"),
        "--fixtures", ",".join(names),
        "--out", str(work / "out"),
        *extra,
    ]


def run_harness(work: Path, canned: Path, names: list[str], extra: list[str]) -> tuple[int, dict, str]:
    out = work / "out"
    env = {**os.environ, "VSCAN_FAKE_DIR": str(canned)}
    proc = subprocess.run(harness_argv(work, names, extra), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
''')
rep('''def bad_checks(results: dict) -> set[tuple]:
''', '''def stop_harness(work: Path, names: list[str], marker: str) -> tuple[int, str, float]:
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
    _, containers, _ = e2e.run(["docker", "ps", "-aq", "--filter", f"label={e2e.LABEL_RUN}"], timeout=60)
    _, networks, _ = e2e.run(["docker", "network", "ls", "-q", "--filter", f"label={e2e.LABEL_RUN}"], timeout=60)
    return containers.strip(), networks.strip()


def bad_checks(results: dict) -> set[tuple]:
''')
rep('''help="use every fixture (default: five of them)")''', '''help=f"use every fixture (default: {len(DEFAULT_FIXTURES)} of them)")''')
rep('''    expected = e2e.load_expected(LAB / "expected.yaml", [f["name"] for f in all_fixtures])
''', '''    # A copy of expected.yaml with one alternative added, because the real file
    # has none. The first entry stays what it is.
    alt_case = ("nginx-vuln-on", "rootfs", "CVE-2021-23017")
    alternative = "exposed"
    document = yaml.safe_load((LAB / "expected.yaml").read_text(encoding="utf-8"))
    entry = document["fixtures"][alt_case[0]]["verdicts"][alt_case[2]]
    entry[alt_case[1]] = [entry[alt_case[1]], alternative]
    work = Path(tempfile.mkdtemp(prefix="vscan-lab-selftest-"))
    (work / "expected.yaml").write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    expected = e2e.load_expected(work / "expected.yaml", all_fixtures)
''')
rep('''    work = Path(tempfile.mkdtemp(prefix="vscan-lab-selftest-"))
    failures: list[str] = []
''', '''    failures: list[str] = []
''')
rep('''        for det in detections:
            # The harness only checks that the files exist. The stand-in never reads them.
            (work / "content" / "detections" / f"{det}.json").write_text("{}\\n", encoding="utf-8")
''', '''        for det in detections:
            # The harness checks that the files exist and counts the ones with
            # a probe. The stand-in never reads them.
            probed = any("http" in entry["verdicts"][det] for entry in expected["fixtures"].values())
            (work / "content" / "detections" / f"{det}.json").write_text(json.dumps({"probes": [{}] if probed else []}), encoding="utf-8")
''')
rep('''        alt_case = ("nginx-vuln-on", "rootfs", "CVE-2021-23017")
        alt_list = expected["fixtures"][alt_case[0]]["verdicts"][alt_case[2]]["rootfs"]
        overrides = {}
        if alt_case[0] in names and len(alt_list) > 1:
            overrides[(alt_case[0], alt_case[1])] = {alt_case[2]: alt_list[1]}
        write_canned''', '''        overrides = {(alt_case[0], alt_case[1]): {alt_case[2]: alternative}}
        write_canned''')
rep('''        scans = sum(1 for f in fixtures for m in e2e.MODES if m != "ssh" or f["ssh"])
        check(len(verdict_checks) == scans * len(detections), f"run 1: {scans * len(detections)} verdict checks ({scans} scans x {len(detections)} detections), got {len(verdict_checks)}")
        check(sum(1 for c in checks if c["kind"] == "counts" and c["status"] == e2e.PASS) == scans, f"run 1: {scans} counts checks pass")
        check(sum(1 for c in checks if c["kind"] == "exit" and c["status"] == e2e.PASS) == scans, f"run 1: {scans} exit code checks pass")
        check(sum(1 for c in checks if c["kind"] == "facts" and c["status"] == e2e.PASS) == scans, f"run 1: {scans} facts checks pass")
        if overrides:
            alts = [(c["fixture"], c["mode"], c["detection"]) for c in checks if c["status"] == e2e.ALT]
            check(alts == [alt_case], f"run 1: exactly one check is marked alt ({alt_case}), got {alts}")
        check(not bad_checks(results), "run 1: no failed or errored check")
''', '''        servers = sum(1 for f in fixtures if f["http"])
        local = sum(len(modes_of(f)) for f in fixtures) - servers  # scans that collect facts
        probed = sum(1 for f in fixtures for v in expected["fixtures"][f["name"]]["verdicts"].values() if "http" in v)
        want = local * len(detections) + probed

        def passed(kind):
            return sum(1 for c in checks if c["kind"] == kind and c["status"] == e2e.PASS)

        check(servers > 0, f"run 1: {servers} fixtures are scanned over http")
        check(len(verdict_checks) == want, f"run 1: {want} verdict checks ({local} scans x {len(detections)} detections, {probed} over http), got {len(verdict_checks)}")
        check(passed("counts") == local + servers, f"run 1: {local + servers} counts checks pass")
        check(passed("exit") == local + servers, f"run 1: {local + servers} exit code checks pass")
        check(passed("facts") == local, f"run 1: {local} facts checks pass")
        check(passed("requests") == servers, f"run 1: {servers} access log checks pass")
        alts = [(c["fixture"], c["mode"], c["detection"]) for c in checks if c["status"] == e2e.ALT]
        check(alts == [alt_case], f"run 1: exactly one check is marked alt ({alt_case}), got {alts}")
        check(not bad_checks(results), "run 1: no failed or errored check")
        order = [c["fixture"] for c in checks if c["kind"] in ("verdict", "counts", "exit", "facts", "requests")]
        check(list(dict.fromkeys(order)) == [f["name"] for f in fixtures] and order == sorted(order, key=names.index), "run 1: scan results are in the order of fixtures.yaml")
''')
rep('''            ("cups-fixed", "docker"): {"CVE-2024-47176": "not_applicable"},
        }
        facts_overrides = {("alpine", "docker"): wrong_os}
''', '''            ("cups-fixed", "docker"): {"CVE-2024-47176": "not_applicable"},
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
''')
rep('''            ("alpine", "docker", "facts", ""),
        }
        want_bad = {w for w in want_bad if w[0] in names}
        write_canned(canned, fixtures, expected, overrides, facts_overrides)
''', '''            ("alpine", "docker", "facts", ""),
            ("nginx-fixed-on", "http", "verdict", "CVE-2021-23017"),
            ("nginx-backport", "http", "verdict", "CVE-2021-23017"),
            ("nginx-backport", "http", "counts", ""),
            ("ssh-vuln", "rootfs", "verdict", "CVE-2025-26465"),
            ("nginx-vuln-on", "http", "requests", ""),
        }
        write_canned(canned, fixtures, expected, overrides, facts_overrides, no_missing, silent)
''')
rep('''        _, left, _ = e2e.run(["docker", "ps", "-aq", "--filter", f"label={e2e.LABEL_RUN}"], timeout=60)
        check(left.strip() == "", "no lab container is left behind")
        _, nets, _ = e2e.run(["docker", "network", "ls", "-q", "--filter", f"label={e2e.LABEL_RUN}"], timeout=60)
        check(nets.strip() == "", "no lab network is left behind")
''', '''        check(left_behind() == ("", ""), f"runs 1 and 2: no lab container or network is left behind, got {left_behind()}")

        # ---- run 3: stopped half way ----------------------------------------------
        code, text, seconds = stop_harness(work, names, f"start {names[0]}: ready")
        check(code == 2, f"run 3: harness exits 2 when it is stopped (got {code}, {seconds:.1f} s after the signal)")
        check("interrupted" in text and "clean-up is not complete" not in text, "run 3: the log says it was interrupted and cleaned up")
        check(left_behind() == ("", ""), f"run 3: no lab container or network is left behind, got {left_behind()}")
        check(not list((work / "out").glob("rootfs-*")), "run 3: no exported root filesystem is left behind")
''')
p.write_text(s)
print("ok")
