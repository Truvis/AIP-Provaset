import pathlib, sys
p = pathlib.Path("/home/user/vscan/lab/e2e.py")
s = p.read_text()

def rep(old, new, count=1):
    global s
    n = s.count(old)
    if n != count:
        sys.exit(f"expected {count} match(es), found {n}: {old[:90]!r}")
    s = s.replace(old, new)

# ---- docstring, imports, constants ------------------------------------------
rep('''network, checks that each one is in the state it claims, then runs the
scanner against each fixture three ways and compares the verdicts with
lab/expected.yaml:
''', '''network, checks that each one is in the state it claims, then runs the
scanner against each fixture up to four ways and compares the verdicts with
lab/expected.yaml:
''')
rep('''          and a known_hosts file built with ssh-keyscan from inside the lab
          network (only fixtures that run sshd)

It prints''', '''          and a known_hosts file built with ssh-keyscan from inside the lab
          network (only fixtures that run sshd)
  http    the scanner image against http://<fixture>:<port> on the lab
          network, probes only (only fixtures that run a web server)

Fixtures are independent of each other, so every phase works on up to --jobs
of them at a time. Results are put back into the order of fixtures.yaml, so
the output does not depend on which fixture finished first.

It prints''')
rep('''assertions, root filesystem export, ssh key set-up and an ssh login with
strict host key checking. --observe''', '''assertions, root filesystem export, ssh key set-up, an ssh login with strict
host key checking and one HTTP request per web server. --observe''')
rep('''import argparse
import fnmatch
import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
from pathlib import Path
''', '''import argparse
import fnmatch
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
''')
rep('''MODES = ("docker", "rootfs", "ssh")
''', '''MODES = ("docker", "rootfs", "ssh", "http")
# What expected.yaml may say for the http mode. A probe adds a "potential"
# finding or says nothing: it never yields any other verdict (SPEC section 6).
HTTP_RESULTS = ("potential", "none")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
MAX_REQUESTS_PER_DETECTION = 3
''')
rep('''LABEL_FIXTURE = "vscan.lab.fixture"
''', '''LABEL_FIXTURE = "vscan.lab.fixture"

# Fixtures handled at the same time. Four docker commands at once keep four
# CPUs busy; more only makes each one slower.
MAX_DEFAULT_JOBS = 4
''')

# ---- helpers: log buffer, child registry, run -------------------------------
start = s.index("def log(msg: str) -> None:")
end = s.index("def must(argv, *,")
s = s[:start] + '''# Set by Lab.per_fixture in its worker threads: "lines" and "records" collect
# what one fixture produced until it is that fixture's turn to be reported.
_buffer = threading.local()


def log(msg: str) -> None:
    lines = getattr(_buffer, "lines", None)
    if lines is not None:
        lines.append(msg)
        return
    sys.stderr.write(f"[lab] {msg}\\n")
    sys.stderr.flush()


class Children:
    """The commands in progress, so that an interrupted run can end them.

    Commands are started by worker threads, and only the main thread sees a
    signal. stop() kills what is running and refuses new commands, so the
    workers return at once. allow() lifts that for the clean-up. Every
    command gets its own process group: "docker build" runs a plugin process
    that has to go with it.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._running: set[subprocess.Popen] = set()
        self._stopped = False

    def start(self, argv, **kwargs) -> subprocess.Popen:
        with self._lock:
            if self._stopped:
                raise LabError("the run is being stopped")
            proc = subprocess.Popen([str(a) for a in argv], start_new_session=True, **kwargs)
            self._running.add(proc)
            return proc

    def forget(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._running.discard(proc)

    @staticmethod
    def kill(proc: subprocess.Popen) -> None:
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            running = list(self._running)
        for proc in running:
            self.kill(proc)

    def allow(self) -> None:
        with self._lock:
            self._stopped = False


CHILDREN = Children()


def run(argv, *, timeout=None, input_bytes=None, env=None):
    """Run a command without a shell. Returns (exit code, stdout, stderr) as text.

    A timeout is reported as exit code 124 with a note in stderr.
    """
    note = ""
    try:
        proc = CHILDREN.start(
            argv,
            stdin=subprocess.DEVNULL if input_bytes is None else subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    except FileNotFoundError as exc:
        return 127, "", f"[lab] command not found: {exc.filename}"
    try:
        try:
            out, err = proc.communicate(input_bytes, timeout=timeout)
        except subprocess.TimeoutExpired:
            CHILDREN.kill(proc)
            out, err = proc.communicate()
            note = f"\\n[lab] timed out after {timeout} s"
    except BaseException:
        CHILDREN.kill(proc)
        proc.wait()
        raise
    finally:
        CHILDREN.forget(proc)
    return (
        124 if note else proc.returncode,
        out.decode("utf-8", "replace"),
        err.decode("utf-8", "replace") + note,
    )


''' + s[end:]

# ---- fixtures.yaml ----------------------------------------------------------
rep('''def load_fixtures(path: Path) -> list[dict]:
''', '''def load_http(value, where: str) -> dict | None:
    """The optional http block of a fixture."""
    if value is None:
        return None
    if not isinstance(value, dict) or not set(value) <= {"port", "server", "access_log"}:
        raise LabError(f"{where}: http must be a mapping with port, server and optionally access_log")
    port = value.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
        raise LabError(f"{where}: http.port must be a port number")
    if not isinstance(value.get("server"), str) or not value["server"]:
        raise LabError(f"{where}: http.server must be the expected Server header")
    access_log = value.get("access_log", "")
    if not isinstance(access_log, str) or (access_log and not access_log.startswith("/")):
        raise LabError(f"{where}: http.access_log must be an absolute path")
    return {"port": port, "server": value["server"], "access_log": access_log}


def load_fixtures(path: Path) -> list[dict]:
''')
rep('''                "ssh": bool(fx.get("ssh", False)),
''', '''                "ssh": bool(fx.get("ssh", False)),
                "http": load_http(fx.get("http"), where),
''')

# ---- expected.yaml ----------------------------------------------------------
rep('''def load_expected(path: Path, fixture_names: list[str]) -> dict:
''', '''def load_expected(path: Path, all_fixtures: list[dict]) -> dict:
    """Read expected.yaml and check it against the fixtures of fixtures.yaml."""
    fixture_names = [fx["name"] for fx in all_fixtures]
    with_http = {fx["name"] for fx in all_fixtures if fx["http"]}
''')
rep('''            verdicts[det] = {
                "live": as_verdict_list(v.get("live"), where + ": live"),
                "rootfs": as_verdict_list(v.get("rootfs"), where + ": rootfs"),
                "why": why.strip(),
            }
''', '''            unknown = sorted(set(v) - {"live", "rootfs", "http", "missing_facts", "why"})
            if unknown:
                raise LabError(f"{where}: unknown keys {unknown}")
            verdicts[det] = {
                "live": as_verdict_list(v.get("live"), where + ": live"),
                "rootfs": as_verdict_list(v.get("rootfs"), where + ": rootfs"),
                "why": why.strip(),
            }
            if "http" in v:
                if name not in with_http:
                    raise LabError(f"{where}: http is set and the fixture has no http block in fixtures.yaml")
                if v["http"] not in HTTP_RESULTS:
                    raise LabError(f"{where}: http must be one of {', '.join(HTTP_RESULTS)}")
                verdicts[det]["http"] = v["http"]
            if "missing_facts" in v:
                paths = v["missing_facts"]
                if not (isinstance(paths, list) and paths and all(isinstance(p, str) for p in paths)):
                    raise LabError(f"{where}: missing_facts must be a non-empty list of fact paths")
                verdicts[det]["missing_facts"] = list(paths)
        if name in with_http and not any("http" in v for v in verdicts.values()):
            raise LabError(f"{path}: {name}: has a web server and no detection says what http finds")
''')

# ---- comparison -------------------------------------------------------------
rep('''def compare_report(report, detections: list[str], expected: dict[str, list[str]]) -> list[dict]:
    """Compare one scan report (one target) with the expected verdicts.

    Returns check records without fixture and mode. A verdict that the report
    does not list (not_affected, not_applicable) is checked in two steps: the
    detection must have no finding, and the target's counts must be consistent
    with the expected unlisted verdicts.
    """
    records: list[dict] = []

    def rec(kind, status, expected_text, got, detail="", detection=""):
        records.append(
            {"kind": kind, "detection": detection, "expected": expected_text, "got": got, "status": status, "detail": detail}
        )

    if not isinstance(report, dict) or not isinstance(report.get("targets"), list):
        rec("scan", ERROR, "a report with a targets list", "something else", "output is not a scan report")
        return records
    targets = report["targets"]
    if len(targets) != 1 or not isinstance(targets[0], dict):
        rec("scan", ERROR, "1 target", f"{len(targets)} targets", "the harness scans one target per run")
        return records
    target = targets[0]
    if target.get("error"):
        rec("scan", ERROR, "no target error", "target error", first_lines(str(target["error"])))
        return records

    findings = target.get("findings")
    counts = target.get("counts")
    if not isinstance(findings, list) or not isinstance(counts, dict):
        rec("scan", ERROR, "findings and counts", "missing", "target entry lacks findings or counts")
        return records

    listed: dict[str, list[str]] = {}
    for f in findings:
        if isinstance(f, dict) and isinstance(f.get("id"), str):
            listed.setdefault(f["id"], []).append(str(f.get("verdict")))

    skipped = (report.get("content") or {}).get("detections_skipped") or []
    skipped_ids = {s.get("id") for s in skipped if isinstance(s, dict)}
    failed = target.get("detections_failed") or []
    failed_ids = {s.get("id") for s in failed if isinstance(s, dict)}
''', '''def check_record(kind, status, expected_text, got, detail="", detection="") -> dict:
    return {"kind": kind, "detection": detection, "expected": expected_text, "got": got, "status": status, "detail": detail}


def open_target(report) -> tuple[dict | None, dict | None]:
    """The single target of a scan report, or a check record that says why there is none."""
    if not isinstance(report, dict) or not isinstance(report.get("targets"), list):
        return None, check_record("scan", ERROR, "a report with a targets list", "something else", "output is not a scan report")
    targets = report["targets"]
    if len(targets) != 1 or not isinstance(targets[0], dict):
        return None, check_record("scan", ERROR, "1 target", f"{len(targets)} targets", "the harness scans one target per run")
    target = targets[0]
    if target.get("error"):
        return None, check_record("scan", ERROR, "no target error", "target error", first_lines(str(target["error"])))
    if not isinstance(target.get("findings"), list) or not isinstance(target.get("counts"), dict):
        return None, check_record("scan", ERROR, "findings and counts", "missing", "target entry lacks findings or counts")
    return target, None


def findings_by_id(target: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for f in target["findings"]:
        if isinstance(f, dict) and isinstance(f.get("id"), str):
            out.setdefault(f["id"], []).append(f)
    return out


def dropped_ids(report: dict, target: dict) -> tuple[set, set]:
    """Detections the content loader skipped, and detections that failed on the target."""
    skipped = (report.get("content") or {}).get("detections_skipped") or []
    failed = target.get("detections_failed") or []
    return {s.get("id") for s in skipped if isinstance(s, dict)}, {s.get("id") for s in failed if isinstance(s, dict)}


def missing_facts_problem(finding: dict, wanted: list[str]) -> str:
    """Why the missing_facts of an affected_exposure_unknown finding are wrong, or ""."""
    got = finding.get("missing_facts")
    if not isinstance(got, list) or not got:
        return "missing_facts is empty, and this verdict has to name the facts it lacks"
    absent = [p for p in wanted if p not in got]
    return f"missing_facts {got} does not name {absent}" if absent else ""


def compare_report(report, detections: list[str], expected: dict[str, list[str]], missing: dict[str, list[str]] | None = None) -> list[dict]:
    """Compare one scan report (one target) with the expected verdicts.

    Returns check records without fixture and mode. A verdict that the report
    does not list (not_affected, not_applicable) is checked in two steps: the
    detection must have no finding, and the target's counts must be consistent
    with the expected unlisted verdicts. An affected_exposure_unknown finding
    must name the facts it lacks, and at least the ones `missing` lists for
    its detection.
    """
    records: list[dict] = []

    def rec(kind, status, expected_text, got, detail="", detection=""):
        records.append(check_record(kind, status, expected_text, got, detail, detection))

    target, problem = open_target(report)
    if target is None:
        return [problem]
    counts = target["counts"]
    found = findings_by_id(target)
    listed = {i: [str(f.get("verdict")) for f in fs] for i, fs in found.items()}
    skipped_ids, failed_ids = dropped_ids(report, target)
''')
rep('''            got = got_list[0]
            if got == exp[0]:
''', '''            got = got_list[0]
            lacks = missing_facts_problem(found[det][0], (missing or {}).get(det, [])) if got == "affected_exposure_unknown" else ""
            if lacks and got in exp:
                rec("verdict", FAIL, exp_text, got, lacks, det)
            elif got == exp[0]:
''')
rep('''def parse_json_output(stdout: str):
''', '''def compare_http_report(report, detections: list[str], expected: dict[str, str]) -> list[dict]:
    """Compare the report of an http:// target with the expected probe results.

    `expected` maps each detection that has a probe to "potential" or "none".
    The other detections have no probe and must not be listed. A probe only
    ever adds a potential finding, so every other listed verdict must have a
    count of zero, not_affected included: a banner clears nothing. The SPEC
    does not say how detections without a probe are counted on an http
    target, so not_applicable is not judged.
    """
    records: list[dict] = []

    def rec(kind, status, expected_text, got, detail="", detection=""):
        records.append(check_record(kind, status, expected_text, got, detail, detection))

    target, problem = open_target(report)
    if target is None:
        return [problem]
    found = findings_by_id(target)
    skipped_ids, failed_ids = dropped_ids(report, target)

    for det in detections:
        want = expected.get(det)
        exp_text = "potential" if want == "potential" else "no finding"
        if det in skipped_ids:
            rec("verdict", FAIL, exp_text, "skipped", "the content loader skipped this detection", det)
            continue
        if det in failed_ids:
            rec("verdict", FAIL, exp_text, "failed", "the probe could not be completed on this target", det)
            continue
        fs = found.get(det, [])
        got = ",".join(str(f.get("verdict")) for f in fs) or "no finding"
        if want is None:
            if fs:
                rec("verdict", FAIL, exp_text, got, "this detection has no probe, so an http target cannot have a finding for it", det)
            continue
        detail = ""
        if got != exp_text:
            detail = "the banner is outside the probe's range" if want == "none" else "the banner is inside the probe's range"
        elif fs and fs[0].get("confidence") != "remote_banner":
            detail = f"confidence is {fs[0].get('confidence')!r}, a probe finding has 'remote_banner'"
        rec("verdict", FAIL if detail else PASS, exp_text, got, detail, det)

    others = sorted(i for i in found if i not in detections)
    if others:
        text = ", ".join(f"{i}={'/'.join(sorted({str(f.get('verdict')) for f in found[i]}))}" for i in others)
        rec("other", SKIP, "-", f"{len(others)} other finding(s)", "findings for detections outside expected.yaml: " + text)

    potential = sum(1 for fs in found.values() for f in fs if f.get("verdict") == "potential")
    wrong = [f"{v}={target['counts'].get(v)}" for v in VERDICTS if v not in ("potential", "not_applicable") and target["counts"].get(v) != 0]
    if target["counts"].get("potential") != potential:
        wrong.insert(0, f"potential={target['counts'].get('potential')}")
    rec(
        "counts", FAIL if wrong else PASS, f"potential={potential}, no other verdict", ", ".join(wrong) or f"potential={potential}",
        "a probe yields potential or nothing" if wrong else "",
    )
    evaluated = target.get("detections_evaluated")
    if not isinstance(evaluated, int) or evaluated < len(expected):
        rec("counts", FAIL, f"at least {len(expected)} detections evaluated", f"{evaluated} evaluated", "a detection with a probe was not evaluated")
    return records


# One entry of an nginx access log in the "main" or "combined" format:
# address, identity, user, time, request line, status.
ACCESS_LINE = re.compile(r'^\\S+ \\S+ \\S+ \\[[^\\]]*\\] "(.*?)" [0-9]{3} ', re.MULTILINE)


def access_log_requests(text: str) -> list[str]:
    """The request lines in an access log without the protocol, e.g. "GET /"."""
    return [re.sub(r" HTTP/[0-9.]+$", "", line) for line in ACCESS_LINE.findall(text)]


def judge_requests(requests: list[str], limit: int) -> tuple[bool, str, str]:
    """Check what a scan sent to a web server. Returns (ok, got, detail)."""
    got = ", ".join(f"{r} x{n}" for r, n in sorted(Counter(requests).items())) or "no request"
    unsafe = sorted({r for r in requests if r.split(" ")[0] not in SAFE_METHODS or len(r.split(" ")) != 2})
    if unsafe:
        return False, got, f"not a plain {', '.join(SAFE_METHODS)} request: {unsafe}"
    if not requests:
        return False, got, "the web server saw no request, so the report says nothing about its banner"
    if len(requests) > limit:
        return False, got, f"more than {MAX_REQUESTS_PER_DETECTION} requests per detection with a probe"
    return True, got, ""


def parse_json_output(stdout: str):
''')
p.write_text(s)
print("ok")
