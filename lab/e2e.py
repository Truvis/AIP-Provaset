#!/usr/bin/env python3
"""End-to-end harness for the provaset lab.

Builds the fixtures in lab/fixtures, starts them on an isolated Docker
network, checks that each one is in the state it claims, then runs the
scanner against each fixture up to five ways and compares the verdicts with
lab/expected.yaml:

  docker  the host binary with a docker:<container> target (live facts, root)
  user    the same as an account without root (live facts it may read)
  rootfs  the scanner image against the exported root filesystem, mounted
          read-only, with a rootfs:/target target (offline facts)
  ssh     the scanner image over ssh:// with a key pair made for this run
          and a known_hosts file built with ssh-keyscan from inside the lab
          network (only fixtures that run sshd)
  http    the scanner image against http://<fixture>:<port> on the lab
          network, probes only (only fixtures that run a web server)

Fixtures are independent of each other, so every phase works on up to --jobs
of them at a time. Results are put back into the order of fixtures.yaml, so
the output does not depend on which fixture finished first.

It prints a pass or fail table, writes <out>/results.json, removes the
containers, the network and its temporary files, and exits 1 on any
mismatch. Exit code 2 means the harness itself could not run.

--dry-run does everything that needs no scanner: builds, start-up, state
assertions, root filesystem export, ssh key set-up, an ssh login with strict
host key checking and one HTTP request per web server. --observe also records what a collector would
see in each fixture (see lab/observations).

Needs Python 3.11 or later, PyYAML and the docker CLI. Nothing here scans or
probes anything except containers this script starts.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import shutil
import signal
import ssl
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

try:
    import yaml
except ImportError:  # pragma: no cover - environment problem, not logic
    sys.stderr.write("lab/e2e.py needs PyYAML (pip install pyyaml)\n")
    sys.exit(2)

LAB_DIR = Path(__file__).resolve().parent
REPO_DIR = LAB_DIR.parent

VERDICTS = (
    "exposed",
    "potential",
    "affected_exposure_unknown",
    "affected_not_exposed",
    "version_unknown",
    "not_affected",
    "not_applicable",
)
# Verdicts the default report counts and does not list (SPEC section 5).
UNLISTED = ("not_affected", "not_applicable")
MODES = ("docker", "user", "rootfs", "ssh", "http")
# The account of the user mode, "nobody" on every distribution of the lab. As a
# number it needs no entry in the container's /etc/passwd.
PLAIN_USER = "65534:65534"
# What fixtures plant in password fields and account names. No report may show it.
MARKER = "lab-marker"
# What expected.yaml may say for the http mode. A probe adds a "potential"
# finding or says nothing: it never yields any other verdict (SPEC section 6).
HTTP_RESULTS = ("potential", "none")
# Who looks at a target. expected.yaml has one verdict for each: as root, as an
# account without root, and offline.
VIEWS = ("live", "user", "rootfs")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
MAX_REQUESTS_PER_DETECTION = 3
FAMILIES = ("debian", "alpine", "rpm")

LABEL_RUN = "provaset.lab.run"
# Stands in every field of a fixture that holds a secret, see lab/fixtures/settings.
SECRET_MARKER = "PROVASET-LAB-MARKER"
LABEL_FIXTURE = "provaset.lab.fixture"

# Fixtures handled at the same time. Four docker commands at once keep four
# CPUs busy; more only makes each one slower.
MAX_DEFAULT_JOBS = 4

PASS, ALT, LIMIT, FAIL, ERROR, SKIP = "pass", "alt", "limit", "fail", "error", "skip"
# What a known limit may replace, and the answers it may give instead: always
# the one that hides less.
LIMIT_FOR = {"affected_not_exposed", "affected_exposure_unknown"}
LIMIT_ANSWERS = ("exposed", "affected_exposure_unknown")


class LabError(Exception):
    """The harness cannot go on. Reported with exit code 2."""


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


# Set by Lab.per_fixture in its worker threads: "lines" and "records" collect
# what one fixture produced until it is that fixture's turn to be reported.
_buffer = threading.local()


def log(msg: str) -> None:
    lines = getattr(_buffer, "lines", None)
    if lines is not None:
        lines.append(msg)
        return
    sys.stderr.write(f"[lab] {msg}\n")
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
        self.stopped = False

    def start(self, argv, **kwargs) -> subprocess.Popen:
        with self._lock:
            if self.stopped:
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
            self.stopped = True
            running = list(self._running)
        for proc in running:
            self.kill(proc)

    def allow(self) -> None:
        with self._lock:
            self.stopped = False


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
            note = f"\n[lab] timed out after {timeout} s"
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


def must(argv, *, timeout=None, input_bytes=None, what=None):
    """Run a command that has to succeed. Returns stdout."""
    code, out, err = run(argv, timeout=timeout, input_bytes=input_bytes)
    if code != 0:
        shown = " ".join(shlex.quote(str(a)) for a in argv)
        raise LabError(f"{what or 'command'} failed (exit {code}): {shown}\n{(err or out).strip()[-2000:]}")
    return out


def first_lines(text: str, limit: int = 300) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


# --------------------------------------------------------------------------
# Configuration files
# --------------------------------------------------------------------------


def as_verdict_list(value, where: str) -> list[str]:
    """A verdict or a list of verdicts. The first is preferred, the rest accepted."""
    items = value if isinstance(value, list) else [value]
    if not items:
        raise LabError(f"{where}: empty verdict list")
    for v in items:
        if v not in VERDICTS:
            raise LabError(f"{where}: {v!r} is not a verdict")
    if len(set(items)) != len(items):
        raise LabError(f"{where}: duplicate verdicts")
    return list(items)


def load_http(value, where: str) -> dict | None:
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
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise LabError(f"cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("fixtures"), list):
        raise LabError(f"{path}: expected a mapping with a 'fixtures' list")
    seen = set()
    out = []
    for i, fx in enumerate(doc["fixtures"]):
        where = f"{path}: fixtures[{i}]"
        if not isinstance(fx, dict):
            raise LabError(f"{where}: not a mapping")
        name = fx.get("name")
        if not isinstance(name, str) or not name or not all(c.isalnum() or c == "-" for c in name) or name[0] == "-":
            raise LabError(f"{where}: name must be letters, digits and '-'")
        if name in seen:
            raise LabError(f"{where}: duplicate fixture {name}")
        seen.add(name)
        dockerfile = fx.get("dockerfile")
        if not isinstance(dockerfile, str) or not (path.parent / dockerfile).is_file():
            raise LabError(f"{where}: dockerfile {dockerfile!r} not found under {path.parent}")
        if fx.get("family") not in FAMILIES:
            raise LabError(f"{where}: family must be one of {', '.join(FAMILIES)}")
        ready = fx.get("ready")
        if not (isinstance(ready, list) and ready and all(isinstance(a, str) for a in ready)):
            raise LabError(f"{where}: ready must be a non-empty argv list")
        if not isinstance(fx.get("https", False), bool):
            raise LabError(f"{where}: https must be true or false")
        build_args = fx.get("build_args") or {}
        if not isinstance(build_args, dict) or not all(isinstance(v, str) for kv in build_args.items() for v in kv):
            raise LabError(f"{where}: build_args must map names to strings")
        like = fx.get("like")
        if like is not None and like not in seen - {name}:
            raise LabError(f"{where}: like must name a fixture further up")
        if like is not None and next(f for f in out if f["name"] == like)["like"]:
            raise LabError(f"{where}: like names {like}, which has a like of its own")
        # A list inside the list is a block that several fixtures share.
        state = [st for item in fx.get("state") or [] for st in (item if isinstance(item, list) else [item])]
        for j, st in enumerate(state):
            swhere = f"{where}.state[{j}]"
            if not isinstance(st, dict) or not isinstance(st.get("name"), str):
                raise LabError(f"{swhere}: needs a name")
            argv = st.get("argv")
            if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)):
                raise LabError(f"{swhere}: argv must be a non-empty list of strings")
            if not any(k in st for k in ("equals", "contains", "not_contains")):
                raise LabError(f"{swhere}: needs equals, contains or not_contains")
        out.append(
            {
                "name": name,
                "dockerfile": dockerfile,
                "build_args": build_args,
                "https": fx.get("https", False),
                "family": fx["family"],
                "proves": str(fx.get("proves", "")),
                "stand_in": str(fx.get("stand_in", "")),
                "like": like,
                "marker": bool(fx.get("marker", False)),
                "ssh": bool(fx.get("ssh", False)),
                "http": load_http(fx.get("http"), where),
                "privileged": bool(fx.get("privileged", False)),
                "tmpfs": [str(t) for t in fx.get("tmpfs") or []],
                "ready": ready,
                "packages": [str(p) for p in fx.get("packages") or []],
                "units": [str(u) for u in fx.get("units") or []],
                "files": [str(f) for f in fx.get("files") or []],
                "full_package_db": bool(fx.get("full_package_db", False)),
                "state": state,
            }
        )
    return out


def load_feed(feed, where: str, everywhere: list[str]) -> dict | None:
    """The expected findings of version rows, or None when the content has no rows.

    everywhere are the reasons that the content itself gives on each machine.
    """
    if feed is None:
        return None
    known = {"affected", "undetermined", "not_affected", "known_exploited", "incomplete", "not_checked", "live"}
    if not isinstance(feed, dict) or set(feed) - known:
        raise LabError(f"{where}: feed must be a mapping with the keys {', '.join(sorted(known))}")
    affected = feed.get("affected") or {}
    if not isinstance(affected, dict) or not all(isinstance(p, dict) and p for p in affected.values()):
        raise LabError(f"{where}: feed.affected must map each CVE to its packages and their fixed versions")
    out = {"affected": affected}
    for key in ("undetermined", "not_affected", "known_exploited", "incomplete", "not_checked"):
        out[key] = texts(feed.get(key), f"{where}: feed.{key}")
    live = feed.get("live") or {}
    if not isinstance(live, dict) or set(live) - {"absent", "incomplete", "not_checked"}:
        raise LabError(f"{where}: feed.live must be a mapping with the keys absent, incomplete, not_checked")
    out["live"] = {"absent": texts(live.get("absent"), f"{where}: feed.live.absent")}
    for key in ("incomplete", "not_checked"):
        out["live"][key] = texts(live[key], f"{where}: feed.live.{key}") if key in live else out[key]
    for part in (out, out["live"]):
        part["incomplete"] = [*part["incomplete"], *everywhere]
    unknown = sorted(set(out["live"]["absent"]) - {*affected, *out["undetermined"], *out["not_affected"]})
    if unknown:
        raise LabError(f"{where}: feed.live.absent names {', '.join(unknown)}, which is expected nowhere")
    return out


def texts(listed, where: str) -> list[str]:
    listed = listed or []
    if not (isinstance(listed, list) and all(isinstance(i, str) for i in listed)):
        raise LabError(f"{where} must be a list of texts")
    return listed


def feed_in(mode: str, feed: dict | None) -> dict | None:
    """What version rows find in one mode.

    The expectations describe the files of the fixture. A container runs the
    kernel of the machine that hosts the lab, so a live scan does not check the
    kernel package of the fixture and has to say so: "live" names the CVEs
    that are then neither listed nor counted, and what the report says is left
    out, in place of the same two lists for the files.
    """
    if feed is None or mode == "rootfs":
        return feed
    live = feed["live"]
    return {
        **feed,
        "affected": {cve: packages for cve, packages in feed["affected"].items() if cve not in live["absent"]},
        **{key: [i for i in feed[key] if i not in live["absent"]] for key in ("undetermined", "not_affected", "known_exploited")},
        "incomplete": live["incomplete"], "not_checked": live["not_checked"],
    }


def as_missing_facts(value, where: str) -> dict[str, dict]:
    """What an unknown finding has to name, per view.

    A list of fact paths applies to every view: the finding names all of them.
    {any_of: [...]} asks for at least one. A mapping with live, user or rootfs
    gives one of the two forms per view, and a view that is left out only has
    to name some fact.
    A path 'a or b' is named by either of the two: the lab host decides which.
    """

    def one(node, at: str) -> dict:
        kind, paths = ("any_of", node["any_of"]) if isinstance(node, dict) and set(node) == {"any_of"} else ("all_of", node)
        if not (isinstance(paths, list) and paths and all(isinstance(p, str) for p in paths)):
            raise LabError(f"{at} must be a non-empty list of fact paths. Where the lab host decides which one is missing, write 'a or b'")
        return {kind: list(paths)}

    if isinstance(value, dict) and value and set(value) <= set(VIEWS):
        return {view: one(node, f"{where}: missing_facts: {view}") for view, node in value.items()}
    return {view: one(value, f"{where}: missing_facts") for view in VIEWS}


def load_expected(path: Path, all_fixtures: list[dict]) -> dict:
    """Read expected.yaml and check it against the fixtures of fixtures.yaml."""
    fixture_names = [fx["name"] for fx in all_fixtures]
    with_http = {fx["name"] for fx in all_fixtures if fx["http"]}
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise LabError(f"cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise LabError(f"{path}: expected a mapping")
    detections = doc.get("detections")
    if not (isinstance(detections, list) and detections and all(isinstance(d, str) for d in detections)):
        raise LabError(f"{path}: 'detections' must be a non-empty list of ids")
    fixtures = doc.get("fixtures")
    if not isinstance(fixtures, dict):
        raise LabError(f"{path}: 'fixtures' must be a mapping")
    missing = [n for n in fixture_names if n not in fixtures]
    extra = [n for n in fixtures if n not in fixture_names]
    if missing or extra:
        raise LabError(f"{path}: fixtures do not match fixtures.yaml (missing: {missing}, unknown: {extra})")
    everywhere = texts(doc.get("incomplete_everywhere"), f"{path}: incomplete_everywhere")
    out = {"detections": list(detections), "fixtures": {}, "limits": load_limits(doc.get("limits"), path, detections)}
    everywhere = texts(doc.get("incomplete_everywhere"), f"{path}: incomplete_everywhere")
    for name in fixture_names:
        entry = fixtures[name]
        if not isinstance(entry, dict) or not isinstance(entry.get("verdicts"), dict):
            raise LabError(f"{path}: {name}: needs a 'verdicts' mapping")
        strange = sorted(set(entry) - {"verdicts", "rest", "facts", "requested", "other", "feed", "secrets"})
        if strange:
            raise LabError(f"{path}: {name}: unknown keys {strange}")
        verdicts = {}
        for det in detections:
            where = f"{path}: {name}: {det}"
            v = entry["verdicts"].get(det, entry.get("rest"))
            if not isinstance(v, dict):
                raise LabError(f"{where}: missing")
            why = v.get("why")
            if not isinstance(why, str) or not why.strip() or "\n" in why.strip():
                raise LabError(f"{where}: 'why' must be one line of reasoning")
            unknown = sorted(set(v) - {*VIEWS, "http", "missing_facts", "why"})
            if unknown:
                raise LabError(f"{where}: unknown keys {unknown}")
            verdicts[det] = {
                "live": as_verdict_list(v.get("live"), where + ": live"),
                # Left out where the account without root gets the same answer.
                "user": as_verdict_list(v.get("user", v.get("live")), where + ": user"),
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
                verdicts[det]["missing_facts"] = as_missing_facts(v["missing_facts"], where)
        if name in with_http and not any("http" in v for v in verdicts.values()):
            raise LabError(f"{path}: {name}: has a web server and no detection says what http finds")
        unknown = [d for d in entry["verdicts"] if d not in detections]
        if unknown:
            raise LabError(f"{path}: {name}: verdicts for ids not in 'detections': {unknown}")
        facts = entry.get("facts") or {}
        if not isinstance(facts, dict):
            raise LabError(f"{path}: {name}: 'facts' must be a mapping")
        requested = entry.get("requested") or {}
        if not isinstance(requested, dict) or set(requested) - {"both", "live", "rootfs"} or not all(isinstance(v, dict) for v in requested.values()):
            raise LabError(f"{path}: {name}: 'requested' must map both, live or rootfs to facts")
        other = entry.get("other") or {}
        if not isinstance(other, dict) or not all(v in VERDICTS for v in other.values()):
            raise LabError(f"{path}: {name}: 'other' must map the id of a finding to its verdict")
        out["fixtures"][name] = {
            "verdicts": verdicts, "facts": facts, "requested": requested, "other": other,
            "feed": load_feed(entry.get("feed"), f"{path}: {name}", everywhere), "secrets": bool(entry.get("secrets", False)),
        }
    return out


def load_limits(node, path: Path, detections: list[str]) -> dict[str, dict]:
    """The known limits of expected.yaml, by detection.

    A limit says that a detection cannot give the expected verdict and which
    answer it gives instead. The expected verdict stays as it is: it is what
    the state deserves. Only an answer that hides less can stand here, so a
    wrong "not exposed" or "not affected" always fails.
    """
    out: dict[str, dict] = {}
    for i, entry in enumerate(node or []):
        where = f"{path}: limits[{i}]"
        if not isinstance(entry, dict) or set(entry) != {"detections", "answer", "why"}:
            raise LabError(f"{where}: needs detections, answer and why")
        if entry["answer"] not in LIMIT_ANSWERS:
            raise LabError(f"{where}: answer must be one of {', '.join(LIMIT_ANSWERS)}")
        if not isinstance(entry["why"], str) or not entry["why"].strip():
            raise LabError(f"{where}: 'why' must say why the detection cannot do better")
        for det in entry["detections"] or []:
            if det not in detections or det in out:
                raise LabError(f"{where}: {det} is not in 'detections' or has two limits")
            instead = LIMIT_FOR - {entry["answer"]}
            out[det] = {"answer": entry["answer"], "instead_of": instead, "why": " ".join(entry["why"].split())}
    return out


# --------------------------------------------------------------------------
# Comparison logic (pure functions, covered by lab/test_e2e.py)
# --------------------------------------------------------------------------


def view_of(mode: str, ssh_user: str = "root") -> str:
    """The view of expected.yaml that a scan mode has."""
    if mode == "rootfs":
        return "rootfs"
    return "user" if mode == "user" or (mode == "ssh" and ssh_user != "root") else "live"


def expected_for_mode(entry: dict, mode: str, ssh_user: str = "root") -> list[str]:
    return entry[view_of(mode, ssh_user)]


def subset_mismatches(expected, actual, path: str = "") -> list[str]:
    """Differences between an expected subset and an actual JSON value."""
    if isinstance(expected, dict) and set(expected) == {"any_of"}:
        if actual not in expected["any_of"]:
            return [f"{path or '.'}: expected one of {expected['any_of']!r}, got {actual!r}"]
        return []
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [f"{path or '.'}: expected an object, got {type(actual).__name__}"]
        out = []
        for key, value in expected.items():
            sub = f"{path}.{key}" if path else str(key)
            if key not in actual:
                out.append(f"{sub}: missing")
            else:
                out.extend(subset_mismatches(value, actual[key], sub))
        return out
    if actual != expected:
        return [f"{path or '.'}: expected {expected!r}, got {actual!r}"]
    return []


def count_values(node) -> int:
    if isinstance(node, dict) and set(node) != {"any_of"}:
        return sum(count_values(v) for v in node.values())
    return 1


def fill(argument: str, mapping: dict[str, str]) -> str:
    """Put the target and the content directory in place of their names."""
    for name, value in mapping.items():
        argument = argument.replace(name, value)
    return argument


def check_record(kind, status, expected_text, got, detail="", detection="") -> dict:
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


def missing_facts_problem(finding: dict, wanted: dict) -> str:
    """Why the missing_facts of an affected_exposure_unknown finding are wrong, or ""."""
    got = finding.get("missing_facts")
    if not isinstance(got, list) or not got:
        return "missing_facts is empty, and this verdict has to name the facts it lacks"
    if "any_of" in wanted:
        return "" if set(wanted["any_of"]) & set(got) else f"missing_facts {got} names none of {wanted['any_of']}"
    absent = [p for p in wanted.get("all_of", []) if not set(p.split(" or ")) & set(got)]
    return f"missing_facts {got} does not name {absent}" if absent else ""


def packages_of(finding: dict) -> dict[str, str | None]:
    """The affected packages of a finding, "name" or "name (module)", with the version that fixes them."""
    out = {}
    for p in finding.get("affected") or []:
        module = p.get("module") or ""
        out[f"{p.get('source')} ({module})" if module else p.get("source")] = p.get("fixed_version") or None
    return out


def compare_feed(target: dict, feed: dict, other: dict[str, str]) -> list[dict]:
    """Compare the findings that version rows made with the expected ones.

    Every CVE has to have exactly the packages and fixed versions that were
    derived from the rows, and no CVE may be there that is not expected.
    """
    records: list[dict] = []

    def rec(kind, ok, expected_text, got, detail="", detection=""):
        records.append(check_record(kind, PASS if ok else FAIL, expected_text, got, detail, detection))

    found: dict[str, list[dict]] = {}
    for f in target["findings"]:
        if isinstance(f, dict) and f.get("kind") in ("rows", "platform"):
            found.setdefault(str(f.get("id")), []).append(f)

    def text(packages: dict) -> str:
        return ", ".join(f"{name} {version or 'no fix'}" for name, version in sorted(packages.items())) or "none"

    for cve, want in feed["affected"].items():
        listed = found.pop(cve, [])
        got = "; ".join(f"{f.get('verdict')}: {text(packages_of(f))}" for f in listed) or "not listed"
        exploited = cve in feed["known_exploited"]
        ok = len(listed) == 1 and listed[0].get("kind") == "rows" and listed[0].get("verdict") == "exposed" and packages_of(listed[0]) == want
        detail = "" if ok else "not exactly one finding with these packages and fixed versions"
        if ok and bool(listed[0].get("kev")) != exploited:
            ok, detail = False, f"known exploited is {bool(listed[0].get('kev'))}"
        rec("rows", ok, f"exposed: {text(want)}", got, detail, cve)
    for cve in feed["undetermined"]:
        listed = found.pop(cve, [])
        got = ", ".join(str(f.get("verdict")) for f in listed) or "not listed"
        rec("rows", got == "version_unknown", "version_unknown", got, "", cve)
    for cve in feed["not_affected"]:
        got = ", ".join(str(f.get("verdict")) for f in found.pop(cve, [])) or "not listed"
        rec("rows", got == "not listed", "not listed", got, "", cve)
    rest = sorted(set(found) - set(other))
    rec("rows", not rest, "none", f"{len(rest)} more", ", ".join(rest)[:300], "no other finding")

    sentences = [str(s) for s in target.get("incomplete") or []]
    open_ = [w for w in feed["incomplete"] if not any(w in s for s in sentences)]
    rec(
        "incomplete", not open_ and len(sentences) == len(feed["incomplete"]), f"{len(feed['incomplete'])} reason(s)", f"{len(sentences)} reason(s)",
        f"expected {feed['incomplete']}, got {sentences}" if open_ or len(sentences) != len(feed["incomplete"]) else "",
    )
    left = sorted(str(n.get("package")) for n in (target.get("row_data") or {}).get("not_checked") or [] if isinstance(n, dict))
    rec("not_checked", left == sorted(feed["not_checked"]), ", ".join(sorted(feed["not_checked"])) or "nothing", ", ".join(left) or "nothing", "packages that no version check covers")
    return records


def outputs_with_marker(outputs: dict[str, str]) -> list[str]:
    """The outputs of the scanner that hold the marker of the secret fields."""
    return sorted(name for name, text in outputs.items() if SECRET_MARKER.lower() in text.lower())


def within_limit(got: str, expected: list[str], limit: dict | None) -> bool:
    """Whether a verdict that is not expected is the known limit of the detection."""
    return bool(limit) and got == limit["answer"] and bool(set(expected) & limit["instead_of"])


def compare_report(
    report,
    detections: list[str],
    expected: dict[str, list[str]],
    missing: dict[str, dict] | None = None,
    feed: dict | None = None,
    other: dict[str, str] | None = None,
    limits: dict[str, dict] | None = None,
) -> list[dict]:
    """Compare one scan report (one target) with the expected verdicts.

    Returns check records without fixture and mode. A verdict that the report
    does not list (not_affected, not_applicable) is checked in two steps: the
    detection must have no finding, and the target's counts must be consistent
    with the expected unlisted verdicts. An affected_exposure_unknown finding
    must name the facts it lacks, and the ones `missing` asks for: a mapping
    from detection to {"all_of": [...]} or {"any_of": [...]}. `other` names
    findings that no detection makes, and `feed` what version rows find.
    Findings outside of all three are shown and not judged when there is no
    `feed`.

    `limits` holds the known limits of detections (load_limits). A verdict that
    is one is counted apart from those that are right.
    """
    other = other or {}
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

    unlisted_ids = []
    for det in detections:
        exp = expected[det]
        exp_text = " | ".join(exp)
        if det in skipped_ids:
            rec("verdict", FAIL, exp_text, "skipped", "the content loader skipped this detection", det)
            continue
        if det in failed_ids:
            rec("verdict", FAIL, exp_text, "failed", "the detection could not be evaluated on this target", det)
            continue
        got_list = listed.get(det)
        if got_list:
            if len(set(got_list)) > 1:
                rec("verdict", FAIL, exp_text, ",".join(got_list), "more than one finding with different verdicts", det)
                continue
            got = got_list[0]
            lacks = missing_facts_problem(found[det][0], (missing or {}).get(det, {})) if got == "affected_exposure_unknown" else ""
            if lacks and got in exp:
                rec("verdict", FAIL, exp_text, got, lacks, det)
            elif got == exp[0]:
                rec("verdict", PASS, exp_text, got, "", det)
            elif got in exp:
                rec("verdict", ALT, exp_text, got, "accepted alternative, see expected.yaml", det)
            elif within_limit(got, exp, (limits or {}).get(det)):
                rec("verdict", FAIL if lacks else LIMIT, exp_text, got, lacks or "known limit: " + limits[det]["why"], det)
            else:
                rec("verdict", FAIL, exp_text, got, "", det)
            continue
        # No finding listed for this detection.
        allowed = [v for v in exp if v in UNLISTED]
        if not allowed:
            rec("verdict", FAIL, exp_text, "not listed", "no finding in the report", det)
            continue
        unlisted_ids.append(det)
        status = PASS if exp[0] in UNLISTED else ALT
        rec("verdict", status, exp_text, "not listed", "not listed; verdict taken from the counts check", det)

    # Findings for detections that expected.yaml does not cover: shown, not judged.
    for ident, verdict in other.items():
        got = ", ".join(listed.get(ident, [])) or "not listed"
        rec("other", PASS if got == verdict else FAIL, verdict, got, "", ident)
    if feed is not None:
        records += compare_feed(target, feed, other)
    # A finding of another kind was made by no detection.
    others_listed = sorted(i for i in listed if i not in expected and i not in other and found[i][0].get("kind", "detection") == "detection")
    unjudged = sorted(i for i in listed if i not in expected and i not in other and (feed is None or i in others_listed))
    if unjudged:
        text = ", ".join(f"{i}={'/'.join(sorted(set(listed[i])))}" for i in unjudged)
        rec("other", SKIP, "-", f"{len(unjudged)} other finding(s)", "findings for detections outside expected.yaml: " + text)

    # Counts: can the unlisted detections account for the reported numbers?
    evaluated = target.get("detections_evaluated")
    try:
        got_na = int(counts.get("not_affected"))
        got_np = int(counts.get("not_applicable"))
    except (TypeError, ValueError):
        rec("counts", ERROR, "integer counts", "missing", "counts.not_affected or counts.not_applicable is not a number")
        return records
    if feed is not None:
        got_na -= len(feed["not_affected"])  # decided by rows alone
    # A scanner option may list not_affected and not_applicable findings too.
    # Those were compared one by one above, so take them out of the counts.
    for verdict_list in listed.values():
        got_na -= sum(1 for v in verdict_list if v == "not_affected")
        got_np -= sum(1 for v in verdict_list if v == "not_applicable")
    ours = [d for d in detections if d not in skipped_ids and d not in failed_ids]
    if not isinstance(evaluated, int) or evaluated < len(ours):
        rec("counts", FAIL, f"at least {len(ours)} detections evaluated", f"{evaluated} evaluated", "fewer detections evaluated than expected.yaml lists")
        return records
    others_unlisted = max(0, evaluated - len(ours) - len(others_listed))
    must_na = sum(1 for d in unlisted_ids if "not_applicable" not in expected[d])
    can_na = sum(1 for d in unlisted_ids if "not_affected" in expected[d])
    n = len(unlisted_ids)
    if others_unlisted == 0:
        if must_na == can_na:
            exp_text = f"not_affected={must_na} not_applicable={n - must_na}"
        else:
            exp_text = f"not_affected={must_na}..{can_na} not_applicable={n - can_na}..{n - must_na}"
        ok = must_na <= got_na <= can_na and got_na + got_np == n
        rec("counts", PASS if ok else FAIL, exp_text, f"not_affected={got_na} not_applicable={got_np}", "" if ok else "counts do not match the unlisted detections")
        return records
    # The content holds detections that expected.yaml does not cover and that
    # are unlisted on this target. Their split between not_affected and
    # not_applicable is unknown, so only the total and the lower bounds hold.
    total = n + others_unlisted
    ok = got_na + got_np == total and got_na >= must_na and got_np >= n - can_na
    rec(
        "counts",
        PASS if ok else FAIL,
        f"unlisted total {total} ({n} here, {others_unlisted} other)",
        f"not_affected={got_na} not_applicable={got_np}",
        ("total only: " if ok else "counts do not add up: ")
        + f"{others_unlisted} detection(s) outside expected.yaml are unlisted too, so not_affected and not_applicable cannot be told apart per detection",
    )
    return records


def compare_http_report(report, detections: list[str], expected: dict[str, str]) -> list[dict]:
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
ACCESS_LINE = re.compile(r'^\S+ \S+ \S+ \[[^\]]*\] "(.*?)" [0-9]{3} ', re.MULTILINE)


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


def marker_problem(output: str) -> str:
    """Where the output of a scan shows a planted marker, or "".

    Fixtures plant it as a password in a configuration file and as the name of
    an account. A report must hold neither (docs/research/coverage.md, D4).
    """
    at = output.lower().find(MARKER)
    return "" if at < 0 else f"the output holds a planted value: ...{first_lines(output[max(0, at - 60): at + 40], 120)}..."


def parse_json_output(stdout: str):
    """The scanner writes one JSON document to stdout."""
    text = stdout.strip()
    if not text:
        raise ValueError("empty output")
    return json.loads(text)


def proxy_is_loopback(url: str) -> bool:
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return False
    return host in ("localhost", "::1") or host.startswith("127.")


# --------------------------------------------------------------------------
# Root filesystem export
# --------------------------------------------------------------------------

_EXTRACT_KW = {"filter": tarfile.fully_trusted_filter} if hasattr(tarfile, "fully_trusted_filter") else {}


def _clean_member_name(name: str) -> str | None:
    """A relative path without '..', or None if the name must be refused."""
    while name.startswith("./"):
        name = name[2:]
    name = name.rstrip("/")
    if name in ("", "."):
        return ""
    if name.startswith("/"):
        return None
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    return name


def extract_rootfs(tar_stream, dest: Path) -> dict:
    """Unpack a "docker export" stream into dest.

    Regular files, directories, symlinks and hard links are kept. Devices and
    FIFOs are skipped. Symlink targets are stored as they are (absolute ones
    included) and are never followed while unpacking: a member whose parent
    directory resolves outside dest is refused. Set-uid and set-gid bits are
    cleared so that no set-uid file from an image appears on the host.
    Directory modes and times are applied last, so a read-only directory does
    not block its own content.
    """
    dest = dest.resolve()
    dest_prefix = str(dest) + os.sep
    stats = {"files": 0, "dirs": 0, "symlinks": 0, "hardlinks": 0, "skipped": 0}
    safe_parents: set[str] = {str(dest)}
    dir_attrs: list[tuple[str, tarfile.TarInfo]] = []
    as_root = os.geteuid() == 0

    def parent_ok(path: str) -> bool:
        parent = os.path.dirname(path)
        if parent in safe_parents:
            return True
        real = os.path.realpath(parent)
        if real == str(dest) or real.startswith(dest_prefix):
            safe_parents.add(parent)
            return True
        return False

    with tarfile.open(fileobj=tar_stream, mode="r|") as tar:
        for member in tar:
            name = _clean_member_name(member.name)
            if name is None:
                raise LabError(f"rootfs export has an unsafe member name: {member.name!r}")
            if name == "":
                continue
            target = os.path.join(str(dest), name)
            if not parent_ok(target):
                raise LabError(f"rootfs export member {member.name!r} would be written outside {dest}")
            member.name = name
            # Applies to every member type: a hard link carries the mode of
            # the file it points to and would put the bits back.
            member.mode &= ~(stat.S_ISUID | stat.S_ISGID)
            if member.isdir():
                os.makedirs(target, exist_ok=True)
                dir_attrs.append((target, member))
                stats["dirs"] += 1
                continue
            if member.issym():
                stats["symlinks"] += 1
            elif member.islnk():
                link = _clean_member_name(member.linkname)
                if not link:
                    raise LabError(f"rootfs export has an unsafe hard link: {member.name!r} -> {member.linkname!r}")
                member.linkname = link
                stats["hardlinks"] += 1
            elif member.isreg():
                stats["files"] += 1
            else:
                stats["skipped"] += 1
                continue
            if os.path.lexists(target):
                # A later layer entry replaces an earlier one of the same name.
                if os.path.isdir(target) and not os.path.islink(target):
                    raise LabError(f"rootfs export replaces directory {name!r} with a file")
                os.unlink(target)
            tar.extract(member, str(dest), set_attrs=True, numeric_owner=True, **_EXTRACT_KW)

    for target, member in reversed(dir_attrs):
        try:
            if as_root:
                os.chown(target, member.uid, member.gid)
            os.chmod(target, member.mode & ~(stat.S_ISUID | stat.S_ISGID) & 0o7777)
            os.utime(target, (member.mtime, member.mtime))
        except OSError:
            pass
    return stats


def read_in_root(root: Path, rel: str, max_links: int = 16) -> bytes:
    """Read a file inside an unpacked root, resolving symlinks inside that root."""
    root = root.resolve()
    parts = [p for p in rel.strip("/").split("/") if p]
    current = root
    i = 0
    hops = 0
    while i < len(parts):
        part = parts[i]
        if part == "..":
            current = current.parent if current != root else root
            i += 1
            continue
        candidate = current / part
        if candidate.is_symlink():
            hops += 1
            if hops > max_links:
                raise OSError(f"too many symlinks reading {rel}")
            link = os.readlink(candidate)
            rest = parts[i + 1 :]
            if link.startswith("/"):
                current = root
                parts = [p for p in link.strip("/").split("/") if p] + rest
            else:
                parts = [p for p in link.split("/") if p and p != "."] + rest
            i = 0
            continue
        current = candidate
        i += 1
    if root != current and root not in current.parents:
        raise OSError(f"{rel} resolves outside the root")
    return current.read_bytes()


def parse_os_release(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def remove_tree(path: Path) -> None:
    """Remove a directory this harness created, even if parts are read-only."""

    def on_error(func, target, _exc):
        try:
            os.chmod(os.path.dirname(target), 0o700)
            os.chmod(target, 0o700)
            func(target)
        except OSError:
            pass

    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, onexc=on_error) if sys.version_info >= (3, 12) else shutil.rmtree(path, onerror=on_error)


# --------------------------------------------------------------------------
# The lab
# --------------------------------------------------------------------------


class Lab:
    def __init__(self, args, fixtures: list[dict], expected: dict):
        self.args = args
        self.fixtures = fixtures
        self.expected = expected
        self.run_id = time.strftime("%H%M%S") + f"{os.getpid() % 10000:04d}"
        self.name_prefix = getattr(args, "name_prefix", "provaset-lab")
        self.network = f"{self.name_prefix}-{self.run_id}"
        self.out_dir = Path(args.out).resolve()
        self.rootfs_base = self.out_dir / f"rootfs-{self.run_id}"
        self.ssh_dir: Path | None = None
        self.shim_dir: Path | None = None  # see plain_docker
        self.helper = ""  # image with the ssh client, see ssh_helper
        self.records: list[dict] = []
        self.timings: dict[str, float] = {}
        # Workers write to these two, each only the entry of its own fixture.
        self.broken: set[str] = set()  # fixtures that are not usable for verdict checks
        self.rootfs: dict[str, Path] = {}
        self.with_probes = 0  # detections in the content directory that have a probe
        self.user = args.container_user or f"{os.getuid()}:{os.getgid()}"

    # ---- naming -----------------------------------------------------------

    def image(self, fx: dict) -> str:
        return f"{self.args.image_prefix}/{fx['name']}:lab"

    def container(self, fx: dict) -> str:
        return f"{self.name_prefix}-{self.run_id}-{fx['name']}"

    # ---- records ----------------------------------------------------------

    def record(self, kind, fixture, status, *, mode="", detection="", expected="", got="", detail="", seconds=None):
        rec = {
            "kind": kind,
            "fixture": fixture,
            "mode": mode,
            "detection": detection,
            "expected": expected,
            "got": got,
            "status": status,
            "detail": detail,
        }
        if seconds is not None:
            rec["seconds"] = round(seconds, 2)
        buffered = getattr(_buffer, "records", None)
        (self.records if buffered is None else buffered).append(rec)
        return rec

    # ---- workers ----------------------------------------------------------

    def usable(self) -> list[dict]:
        return [fx for fx in self.fixtures if fx["name"] not in self.broken]

    def per_fixture(self, fixtures: list[dict], work) -> None:
        """Run work(fixture) for every fixture, at most --jobs of them at a time.

        What a fixture records and logs is held back until every fixture
        before it is done. Checks of one fixture always run one after the
        other, so they cannot disturb each other.
        """

        def task(fx):
            _buffer.lines, _buffer.records = [], []
            try:
                work(fx)
                return _buffer.lines, _buffer.records
            finally:
                _buffer.lines = _buffer.records = None

        pool = ThreadPoolExecutor(max_workers=self.args.jobs)
        try:
            for future in [pool.submit(task, fx) for fx in fixtures]:
                lines, records = future.result()
                for line in lines:
                    log(line)
                self.records.extend(records)
        except BaseException:
            CHILDREN.stop()
            raise
        finally:
            pool.shutdown(wait=True, cancel_futures=True)

    # ---- preflight --------------------------------------------------------

    def preflight(self):
        code, out, err = run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=30)
        if code != 0:
            raise LabError(f"the Docker daemon is not reachable: {first_lines(err or out)}")
        log(f"docker server {out.strip()}, run id {self.run_id}, {self.args.jobs} fixture(s) at a time")
        if self.args.dry_run:
            return
        ids = self.expected["detections"]
        content = Path(self.args.content)
        if not content.is_dir():
            raise LabError(f"content directory {content} does not exist (sign a copy of the content with 'make content-release-dev')")
        missing = [d for d in ids if not (content / "detections" / f"{d}.json").is_file()]
        if missing:
            raise LabError(f"content directory {content} has no detection file for: {', '.join(missing)}")
        if {"docker", "user"} & set(self.args.modes):
            binary = Path(self.args.binary)
            if not (binary.is_file() and os.access(binary, os.X_OK)):
                raise LabError(f"scanner binary {binary} does not exist or is not executable (build it with 'make build')")
        if set(self.args.modes) - {"docker", "user"}:
            code, _, err = run(["docker", "image", "inspect", self.args.image], timeout=30)
            if code != 0:
                raise LabError(f"scanner image {self.args.image} does not exist (build it with 'make docker'): {first_lines(err)}")
        for path in sorted((content / "detections").glob("*.json")):
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue  # judged by the scanner, which has to skip and report it
            if isinstance(doc, dict) and doc.get("probes"):
                self.with_probes += 1

    # ---- build ------------------------------------------------------------

    def build_settings(self) -> list[str]:
        """Proxy, CA and network arguments shared by every fixture build."""
        a = self.args
        proxy = a.build_proxy
        if proxy is None:
            proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""
        ca = a.build_ca
        if ca is None:
            ca = os.environ.get("LAB_CA_BUNDLE") or ""
            if not ca and proxy:
                ca = os.environ.get("SSL_CERT_FILE") or ""
        network = a.build_network
        if network is None:
            network = "host" if proxy and proxy_is_loopback(proxy) else ""
        extra: list[str] = []
        if network:
            extra += ["--network", network]
        if proxy:
            extra += ["--build-arg", f"HTTPS_PROXY={proxy}"]
        if ca:
            if not Path(ca).is_file():
                raise LabError(f"build CA bundle {ca} does not exist")
            extra += ["--secret", f"id=lab_ca,src={ca}"]
        log(
            "build settings: "
            + (f"proxy {proxy}, " if proxy else "no proxy, ")
            + (f"CA {ca}, " if ca else "no extra CA, ")
            + (f"network {network}" if network else "default network")
        )
        return extra

    def build(self):
        context = Path(self.args.fixtures_file).resolve().parent
        build_logs = self.out_dir / "build"
        build_logs.mkdir(parents=True, exist_ok=True)
        if self.args.no_build:
            self.per_fixture(self.fixtures, self.check_image)
            return
        extra = self.build_settings()
        self.per_fixture(self.fixtures, lambda fx: self.build_one(fx, extra, context, build_logs))

    def check_image(self, fx: dict):
        code, _, err = run(["docker", "image", "inspect", self.image(fx)], timeout=30)
        if code != 0:
            self.broken.add(fx["name"])
            self.record("build", fx["name"], FAIL, expected="image exists", got="missing", detail=first_lines(err))
        else:
            self.record("build", fx["name"], PASS, expected="image exists", got="image exists", detail="--no-build")

    def build_one(self, fx: dict, extra: list[str], context: Path, build_logs: Path):
        t0 = time.monotonic()
        own = [a for key, value in fx["build_args"].items() for a in ("--build-arg", f"{key}={value}")]
        if fx["https"] and not any(a.startswith("id=lab_ca,") for a in extra):
            # An archive of it answers over https alone, and its image has no certificates: it gets those of this computer.
            ca = next((c for c in (ssl.get_default_verify_paths().cafile, "/etc/ssl/certs/ca-certificates.crt") if c and Path(c).is_file()), None)
            own += ["--secret", f"id=lab_ca,src={ca}"] if ca else []
        argv = ["docker", "build", *extra, *own, "-f", str(context / fx["dockerfile"]), "-t", self.image(fx), str(context)]
        code, out, err = run(argv, timeout=self.args.build_timeout)
        seconds = time.monotonic() - t0
        (build_logs / f"{fx['name']}.log").write_text(
            "$ " + " ".join(shlex.quote(a) for a in argv) + "\n" + out + err, encoding="utf-8"
        )
        if code != 0:
            self.broken.add(fx["name"])
            self.record(
                "build", fx["name"], FAIL, expected="build succeeds", got=f"exit {code}",
                detail=f"see {build_logs / (fx['name'] + '.log')}: " + first_lines((err or out)[-600:]), seconds=seconds,
            )
            log(f"build {fx['name']}: FAILED in {seconds:.1f} s")
        else:
            self.record("build", fx["name"], PASS, expected="build succeeds", got="built", seconds=seconds)
            log(f"build {fx['name']}: ok in {seconds:.1f} s")

    # ---- start ------------------------------------------------------------

    def start(self):
        must(
            ["docker", "network", "create", "--internal", "--label", f"{LABEL_RUN}={self.run_id}", self.network],
            what="creating the lab network",
        )
        log(f"network {self.network} (internal: no route in or out)")
        self.per_fixture(self.usable(), self.start_one)

    def start_one(self, fx: dict):
        name = self.container(fx)
        argv = [
            "docker", "run", "-d",
            "--name", name,
            "--hostname", fx["name"],
            "--network", self.network,
            "--network-alias", fx["name"],
            "--label", f"{LABEL_RUN}={self.run_id}",
            "--label", f"{LABEL_FIXTURE}={fx['name']}",
        ]
        if fx["privileged"]:
            argv.append("--privileged")
        for t in fx["tmpfs"]:
            argv += ["--tmpfs", t]
        if self.args.inside:
            argv += ["-v", f"{Path(self.args.binary).resolve()}:/lab-scan/provaset:ro", "-v", f"{Path(self.args.content).resolve()}:/lab-scan/content:ro"]
        argv.append(self.image(fx))
        t0 = time.monotonic()
        code, out, err = run(argv, timeout=120)
        if code != 0:
            self.broken.add(fx["name"])
            self.record("start", fx["name"], FAIL, expected="container starts", got=f"exit {code}", detail=first_lines(err))
            log(f"start {fx['name']}: FAILED")
            return
        ok, detail = self.wait_ready(fx, name)
        seconds = time.monotonic() - t0
        if ok:
            self.record("start", fx["name"], PASS, expected="ready", got="ready", seconds=seconds)
        else:
            self.broken.add(fx["name"])
            self.record("start", fx["name"], FAIL, expected="ready", got="not ready", detail=detail, seconds=seconds)
        log(f"start {fx['name']}: {'ready' if ok else 'NOT READY'} in {seconds:.1f} s")

    def wait_ready(self, fx: dict, name: str) -> tuple[bool, str]:
        deadline = time.monotonic() + self.args.ready_timeout
        last = ""
        while time.monotonic() < deadline:
            code, out, _ = run(["docker", "inspect", "--format", "{{.State.Running}}", name], timeout=30)
            if code != 0 or out.strip() != "true":
                _, logs, logs_err = run(["docker", "logs", "--tail", "20", name], timeout=30)
                return False, "container is not running: " + first_lines(logs + logs_err)
            code, out, err = run(["docker", "exec", name, *fx["ready"]], timeout=30)
            if code == 0:
                return True, ""
            last = first_lines(err or out)
            time.sleep(0.5)
        return False, f"ready check did not pass within {self.args.ready_timeout} s: {last}"

    # ---- state assertions -------------------------------------------------

    def check_state(self):
        self.per_fixture(self.usable(), self.check_state_one)

    def check_state_one(self, fx: dict):
        name = self.container(fx)
        for st in fx["state"]:
            code, out, err = run(["docker", "exec", name, *st["argv"]], timeout=60)
            text = (out + err).strip()
            want_exit = int(st.get("exit", 0))
            problems = []
            if code != want_exit:
                problems.append(f"exit {code}, expected {want_exit}")
            if "equals" in st and text != str(st["equals"]):
                problems.append("output differs")
            if "contains" in st and str(st["contains"]) not in text:
                problems.append("expected text not found")
            if "not_contains" in st and str(st["not_contains"]) in text:
                problems.append("unexpected text found")
            want = st.get("equals", st.get("contains", "not: " + str(st.get("not_contains", ""))))
            # Output that is only searched can hold process ids and port
            # numbers that differ between runs, so it is shown on failure only.
            got = first_lines(text, 80) if problems or "equals" in st else "found" if "contains" in st else "not found"
            if problems:
                self.broken.add(fx["name"])
            self.record(
                "state", fx["name"], FAIL if problems else PASS,
                detection=st["name"], expected=str(want), got=got, detail="; ".join(problems),
            )

    # ---- rootfs export ----------------------------------------------------

    def check_exports(self):
        """Dry run: every fixture can be exported and mounted."""
        self.per_fixture(self.usable(), lambda fx: self.with_export(fx, lambda: None))

    def with_export(self, fx: dict, work) -> None:
        """Run work() while the root filesystem of a fixture lies on disk.

        An export takes 10 to 250 MB, so only the ones in use are kept: at
        most --jobs at a time.
        """
        self.rootfs_base.mkdir(parents=True, exist_ok=True)
        try:
            self.export_one(fx)
            if fx["name"] in self.rootfs:
                self.check_mount_one(fx)
            work()
        finally:
            if not self.args.keep:
                self.rootfs.pop(fx["name"], None)
                remove_tree(self.rootfs_base / fx["name"])

    def export_one(self, fx: dict):
        t0 = time.monotonic()
        dest = self.rootfs_base / fx["name"]
        dest.mkdir()
        tmp = f"{self.name_prefix}-{self.run_id}-export-{fx['name']}"
        try:
            # A container that is created and never started: the image at rest.
            must(
                ["docker", "create", "--name", tmp, "--label", f"{LABEL_RUN}={self.run_id}", self.image(fx)],
                what="creating the export container",
            )
            stats = self.unpack_export(tmp, dest)
            osr = parse_os_release(read_in_root(dest, "etc/os-release").decode("utf-8", "replace"))
            live = parse_os_release(must(["docker", "exec", self.container(fx), "cat", "/etc/os-release"]))
            same = (osr.get("ID"), osr.get("VERSION_ID")) == (live.get("ID"), live.get("VERSION_ID"))
            seconds = time.monotonic() - t0
            if not same:
                raise LabError(f"os-release in the export ({osr.get('ID')} {osr.get('VERSION_ID')}) differs from the container")
            self.rootfs[fx["name"]] = dest
            self.record(
                "export", fx["name"], PASS, mode="rootfs",
                expected="root filesystem exported", got=f"{osr.get('ID')} {osr.get('VERSION_ID')}",
                detail=f"{stats['files']} files, {stats['symlinks']} symlinks, {stats['skipped']} skipped", seconds=seconds,
            )
            log(f"export {fx['name']}: {stats['files']} files in {seconds:.1f} s")
        except (LabError, OSError, ValueError) as exc:
            self.record("export", fx["name"], FAIL, mode="rootfs", expected="root filesystem exported", got="failed", detail=first_lines(str(exc)))
            log(f"export {fx['name']}: FAILED: {first_lines(str(exc))}")
        finally:
            if not CHILDREN.stopped:
                run(["docker", "rm", "-f", tmp], timeout=60)

    @staticmethod
    def unpack_export(container: str, dest: Path) -> dict:
        """Pipe "docker export" into this script's --unpack mode.

        Unpacking is Python code that never waits, so threads would take
        turns at it. A process per fixture uses the CPUs that are there.
        """
        exporter = CHILDREN.start(["docker", "export", container], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            unpacker = CHILDREN.start(
                [sys.executable, Path(__file__).resolve(), "--unpack", dest],
                stdin=exporter.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                # Only the unpacker holds the pipe now, so the exporter ends if it does.
                exporter.stdout.close()
                out, unpack_err = unpacker.communicate()
            finally:
                CHILDREN.kill(unpacker)
                CHILDREN.forget(unpacker)
            export_err = exporter.stderr.read()
            code = exporter.wait()
        finally:
            CHILDREN.kill(exporter)
            exporter.wait()
            exporter.stderr.close()
            CHILDREN.forget(exporter)
        if unpacker.returncode != 0:
            raise LabError(f"unpacking the export failed: {first_lines(unpack_err.decode('utf-8', 'replace'))}")
        if code != 0:
            raise LabError(f"docker export failed: {first_lines(export_err.decode('utf-8', 'replace'))}")
        return json.loads(out)

    def check_mount_one(self, fx: dict):
        """The export can be mounted read-only into a container with no network."""
        script = (
            "test -e /target/etc/os-release || test -L /target/etc/os-release || { echo missing; exit 1; }; "
            "if touch /target/.lab-write-probe 2>/dev/null; then echo writable; exit 1; fi; echo read-only"
        )
        code, out, err = run(
            [
                "docker", "run", "--rm", "--network", "none", "--user", self.user,
                "--label", f"{LABEL_RUN}={self.run_id}",
                "-v", f"{self.rootfs[fx['name']]}:/target:ro",
                "--entrypoint", "sh", self.image(fx), "-c", script,
            ],
            timeout=120,
        )
        ok = code == 0 and out.strip() == "read-only"
        self.record(
            "mount", fx["name"], PASS if ok else FAIL, mode="rootfs",
            expected="read-only", got=first_lines(out or err, 60),
            detail="" if ok else "the export could not be mounted read-only",
        )

    # ---- ssh --------------------------------------------------------------

    def ssh_fixtures(self) -> list[dict]:
        return [fx for fx in self.usable() if fx["ssh"]]

    def ssh_helper(self, fixtures: list[dict]) -> str:
        """The image that plays the client: the first one that has the OpenSSH tools."""
        for fx in fixtures:
            code, _, _ = run(
                [
                    "docker", "run", "--rm", "--network", "none", "--label", f"{LABEL_RUN}={self.run_id}",
                    "--entrypoint", "sh", self.image(fx), "-c", "command -v ssh && command -v ssh-keygen && command -v ssh-keyscan",
                ],
                timeout=120,
            )
            if code == 0:
                self.helper = self.image(fx)
                return self.helper
        raise LabError("no chosen fixture with ssh: true has an ssh client. Add ssh-vuln to --fixtures, or leave the ssh mode out")

    def setup_ssh(self):
        fixtures = self.ssh_fixtures()
        if not fixtures:
            return
        helper = self.ssh_helper(fixtures)
        self.ssh_dir = Path(tempfile.mkdtemp(prefix="provaset-lab-ssh-"))
        os.chmod(self.ssh_dir, 0o755)
        marker = "-----LAB-SPLIT-----"
        out = must(
            [
                "docker", "run", "--rm", "--network", "none", "--label", f"{LABEL_RUN}={self.run_id}",
                "--entrypoint", "sh", helper, "-c",
                "ssh-keygen -q -t ed25519 -N '' -C provaset-lab-throwaway -f /tmp/k && cat /tmp/k && "
                f"echo '{marker}' && cat /tmp/k.pub",
            ],
            timeout=120,
            what="generating the throwaway ssh key",
        )
        private, _, public = out.partition(marker + "\n")
        if "PRIVATE KEY" not in private or not public.startswith("ssh-ed25519 "):
            raise LabError("ssh-keygen in the helper container did not return a key pair")
        key_file = self.ssh_dir / "id_ed25519"
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(private)
        (self.ssh_dir / "id_ed25519.pub").write_text(public, encoding="ascii")
        log(f"ssh key pair for this run in {self.ssh_dir} (removed at the end)")

        host_keys: dict[str, list[str]] = {}
        self.per_fixture(fixtures, lambda fx: self.trust_one(fx, helper, public, host_keys))
        known_hosts = [line for fx in fixtures for line in host_keys.get(fx["name"], [])]
        (self.ssh_dir / "known_hosts").write_text("\n".join(known_hosts) + "\n", encoding="ascii")

    def trust_one(self, fx: dict, helper: str, public: str, host_keys: dict[str, list[str]]):
        """Install the public key in one fixture and collect its host keys."""
        install = (
            "umask 077; mkdir -p /root/.ssh && cat > /root/.ssh/authorized_keys && "
            "if id labscan >/dev/null 2>&1; then "
            "mkdir -p /home/labscan/.ssh && cp /root/.ssh/authorized_keys /home/labscan/.ssh/authorized_keys && "
            "chown -R labscan:labscan /home/labscan/.ssh; fi"
        )
        name = self.container(fx)
        try:
            must(["docker", "exec", "-i", name, "sh", "-c", install], input_bytes=public.encode("ascii"), what="installing the public key")
            # Host keys as the server holds them, read through docker exec.
            trusted = set()
            listing = must(["docker", "exec", name, "sh", "-c", "cat /etc/ssh/ssh_host_*_key.pub"])
            for line in listing.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    trusted.add((parts[0], parts[1]))
            # Host keys as seen over the lab network.
            code, scanned, err = run(
                [
                    "docker", "run", "--rm", "--network", self.network, "--label", f"{LABEL_RUN}={self.run_id}",
                    "--entrypoint", "ssh-keyscan", helper, "-T", "10", "-t", "rsa,ecdsa,ed25519", fx["name"],
                ],
                timeout=120,
            )
            lines = []
            for line in scanned.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[0] == fx["name"] and not line.startswith("#"):
                    lines.append(line.strip())
                    if (parts[1], parts[2]) not in trusted:
                        raise LabError(f"ssh-keyscan returned a {parts[1]} key that is not the container's host key")
            if code != 0 or not lines:
                raise LabError(f"ssh-keyscan found no host key: {first_lines(err)}")
            host_keys[fx["name"]] = lines
            self.record("ssh", fx["name"], PASS, mode="ssh", detection="host keys", expected="keyscan matches container", got=f"{len(lines)} keys")
        except LabError as exc:
            self.broken.add(fx["name"])
            self.record("ssh", fx["name"], FAIL, mode="ssh", detection="host keys", expected="keyscan matches container", got="failed", detail=first_lines(str(exc)))

    def check_ssh_login(self):
        """Log in from a second container with strict host key checking."""
        if self.ssh_dir is not None:
            self.per_fixture(self.ssh_fixtures(), self.check_login_one)

    def check_login_one(self, fx: dict):
        for user in dict.fromkeys([self.args.ssh_user, "labscan"]):
            code, out, err = run(
                [
                    "docker", "run", "--rm", "--network", self.network, "--label", f"{LABEL_RUN}={self.run_id}",
                    "-v", f"{self.ssh_dir}:/lab-ssh:ro",
                    "--entrypoint", "ssh", self.helper,
                    "-i", "/lab-ssh/id_ed25519",
                    "-o", "UserKnownHostsFile=/lab-ssh/known_hosts",
                    "-o", "GlobalKnownHostsFile=/dev/null",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", "BatchMode=yes",
                    "-o", "IdentitiesOnly=yes",
                    "-o", "ConnectTimeout=10",
                    f"{user}@{fx['name']}", "id -un; cat /etc/hostname",
                ],
                timeout=120,
            )
            want = f"{user} {fx['name']}"
            got = " ".join(out.split())
            ok = code == 0 and got == want
            self.record(
                "ssh", fx["name"], PASS if ok else FAIL, mode="ssh", detection=f"login as {user}",
                expected=want, got=got or f"exit {code}", detail="" if ok else first_lines(err),
            )

    # ---- http -------------------------------------------------------------

    def check_http(self):
        """Each web server answers on the lab network with the banner it should have."""
        self.per_fixture([fx for fx in self.usable() if fx["http"]], self.check_http_one)

    def check_http_one(self, fx: dict):
        # A second container of the same image sends the request. These images
        # have bash and no HTTP client.
        port = fx["http"]["port"]
        script = (
            f"exec 3<>/dev/tcp/{fx['name']}/{port} && "
            f"printf 'GET / HTTP/1.1\\r\\nHost: {fx['name']}\\r\\nUser-Agent: provaset-lab-check\\r\\nConnection: close\\r\\n\\r\\n' >&3 && "
            "cat <&3"
        )
        code, out, err = run(
            [
                "docker", "run", "--rm", "--network", self.network, "--label", f"{LABEL_RUN}={self.run_id}",
                "--entrypoint", "bash", self.image(fx), "-c", script,
            ],
            timeout=60,
        )
        head = out.replace("\r\n", "\n").split("\n\n", 1)[0].split("\n")[1:]
        servers = [line.split(":", 1)[1].strip() for line in head if line.lower().startswith("server:")]
        got = ", ".join(servers) or f"no Server header (exit {code})"
        ok = servers == [fx["http"]["server"]]
        if not ok:
            self.broken.add(fx["name"])
        self.record(
            "http", fx["name"], PASS if ok else FAIL, mode="http", detection=f"banner on port {port}",
            expected=fx["http"]["server"], got=got, detail="" if ok else first_lines(err or out),
        )

    def http_requests(self, fx: dict) -> list[str]:
        """What the web server of a fixture has logged so far."""
        name = self.container(fx)
        log_file = fx["http"]["access_log"]
        # The official nginx image logs to standard output, which "docker logs" shows.
        argv = ["docker", "exec", name, "cat", log_file] if log_file else ["docker", "logs", name]
        code, out, err = run(argv, timeout=60)
        if code != 0:
            raise LabError(f"cannot read the access log of {fx['name']}: {first_lines(err)}")
        return access_log_requests(out)

    def check_requests(self, fx: dict, before: int, seconds: float = 5.0) -> bool:
        """Judge what the scan sent, from the log of the server that received it."""
        deadline = time.monotonic() + seconds
        sent = self.http_requests(fx)[before:]
        while not sent and time.monotonic() < deadline:
            time.sleep(0.2)
            sent = self.http_requests(fx)[before:]
        limit = MAX_REQUESTS_PER_DETECTION * self.with_probes
        ok, got, detail = judge_requests(sent, limit)
        self.record(
            "requests", fx["name"], PASS if ok else FAIL, mode="http",
            expected=f"1 to {limit} GET, HEAD or OPTIONS requests", got=got, detail=detail,
        )
        return ok

    # ---- scanner ----------------------------------------------------------

    def scanner_env(self, fx: dict, mode: str) -> dict[str, str]:
        # Names the fixture and mode for lab/selftest's stand-in scanner.
        # The real scanner does not read these.
        return {"PROVASET_LAB_FIXTURE": fx["name"], "PROVASET_LAB_MODE": mode}

    def plain_docker(self) -> str:
        """A directory with a "docker" that runs "docker exec" as PLAIN_USER.

        The docker: transport of the scanner calls the docker CLI it finds in
        PATH and always gets root. This wrapper adds --user to "exec" and
        passes everything else on, so the user mode needs no change to the
        scanner and no account, key or sshd in a fixture.
        """
        if self.shim_dir is None:
            raise LabError("the wrapper for the user mode was not written")
        return str(self.shim_dir)

    def write_plain_docker(self):
        real = shutil.which("docker")
        if real is None:
            raise LabError("no docker CLI in PATH")
        self.shim_dir = Path(tempfile.mkdtemp(prefix="provaset-lab-user-"))
        shim = self.shim_dir / "docker"
        shim.write_text(
            "#!/bin/sh\n"
            f'if [ "$1" = exec ]; then shift; exec {shlex.quote(real)} exec --user {PLAIN_USER} "$@"; fi\n'
            f'exec {shlex.quote(real)} "$@"\n',
            encoding="ascii",
        )
        shim.chmod(0o755)

    def scanner_argv(self, fx: dict, mode: str, sub: list[str]) -> tuple[list[str], dict | None]:
        """Command line that runs the scanner with subcommand arguments `sub`.

        `sub` uses the placeholders {target} and {content} and, for ssh,
        the key and known_hosts flags are appended here.
        """
        labels = self.scanner_env(fx, mode)
        if mode in ("docker", "user") and self.args.inside:
            mapping = {"{target}": "local:", "{content}": "/lab-scan/content"}
            argv = ["docker", "exec", *(["--user", PLAIN_USER] if mode == "user" else [])]
            for key, value in labels.items():
                argv += ["-e", f"{key}={value}"]
            return argv + [self.container(fx), "/lab-scan/provaset"] + [fill(a, mapping) for a in sub], None
        if mode in ("docker", "user"):
            mapping = {"{target}": f"docker:{self.container(fx)}", "{content}": str(Path(self.args.content).resolve())}
            argv = [str(Path(self.args.binary).resolve())] + [fill(a, mapping) for a in sub]
            env = {**os.environ, **labels}
            if mode == "user":
                env["PATH"] = self.plain_docker() + os.pathsep + env.get("PATH", os.defpath)
            return argv, env
        base = [
            "docker", "run", "--rm", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--tmpfs", "/tmp",
            "--user", self.user,
            "--label", f"{LABEL_RUN}={self.run_id}",
            "-v", f"{Path(self.args.content).resolve()}:/content:ro",
        ]
        for key, value in labels.items():
            base += ["-e", f"{key}={value}"]
        if mode == "rootfs":
            mapping = {"{target}": "rootfs:/target", "{content}": "/content"}
            base += ["--network", "none", "-v", f"{self.rootfs[fx['name']]}:/target:ro"]
            tail: list[str] = []
        elif mode == "http":
            mapping = {"{target}": f"http://{fx['name']}:{fx['http']['port']}", "{content}": "/content"}
            base += ["--network", self.network]
            tail = []
        else:
            mapping = {"{target}": f"ssh://{self.args.ssh_user}@{fx['name']}:22", "{content}": "/content"}
            base += ["--network", self.network, "-v", f"{self.ssh_dir}:/lab-ssh:ro"]
            tail = ["--ssh-key", "/lab-ssh/id_ed25519", "--known-hosts", "/lab-ssh/known_hosts"]
        if self.args.image_entrypoint:
            base += ["--entrypoint", self.args.image_entrypoint]
        return base + [self.args.image] + [fill(a, mapping) for a in sub] + tail, None

    def modes_for(self, fx: dict) -> list[str]:
        """The modes that apply to a fixture, whatever became of it in this run."""
        return [m for m in self.args.modes if (m != "ssh" or fx["ssh"]) and (m != "http" or fx["http"])]

    def scan_all(self):
        (self.out_dir / "reports").mkdir(parents=True, exist_ok=True)
        if "user" in self.args.modes:
            self.write_plain_docker()
        self.per_fixture(self.fixtures, self.scan_fixture)

    def scan_fixture(self, fx: dict):
        name = fx["name"]
        for mode in self.modes_for(fx):
            if name in self.broken:
                self.not_scanned(fx, mode, "not run", "the fixture failed an earlier step")
            elif mode == "rootfs":
                self.with_export(fx, lambda: self.scan_or_say_why(fx, "rootfs"))
            else:
                self.scan_or_say_why(fx, mode)

    def scan_or_say_why(self, fx: dict, mode: str):
        if mode == "rootfs" and fx["name"] not in self.rootfs:
            self.not_scanned(fx, mode, "not run", "the export failed")
            return
        try:
            self.scan_one(fx, mode)
        except LabError as exc:
            self.record("scan", fx["name"], ERROR, mode=mode, expected="a completed scan", got="harness error", detail=first_lines(str(exc)))

    def expectations(self, fx: dict, mode: str) -> dict:
        """Detection id to the accepted verdicts, or to the probe result for http."""
        verdicts = self.expected["fixtures"][fx["name"]]["verdicts"]
        if mode == "http":
            return {det: v["http"] for det, v in verdicts.items() if "http" in v}
        return {det: expected_for_mode(v, mode, self.args.ssh_user) for det, v in verdicts.items()}

    def not_scanned(self, fx: dict, mode: str, got: str, detail: str, seconds=None):
        """One error per expected verdict, so a scan that did not happen is never overlooked."""
        for det, exp in self.expectations(fx, mode).items():
            text = exp if isinstance(exp, str) else " | ".join(exp)
            self.record("verdict", fx["name"], ERROR, mode=mode, detection=det, expected=text, got=got, detail=detail, seconds=seconds)

    def scan_one(self, fx: dict, mode: str):
        name = fx["name"]
        detections = self.expected["detections"]
        entry = self.expected["fixtures"][name]
        reports_dir = self.out_dir / "reports"
        expected = self.expectations(fx, mode)
        requests_before = len(self.http_requests(fx)) if mode == "http" else 0
        t0 = time.monotonic()
        argv, env = self.scanner_argv(
            fx, mode, ["scan", "--target", "{target}", "--content", "{content}", "--format", "json", *self.args.scan_arg]
        )
        code, out, err = run(argv, timeout=self.args.scan_timeout, env=env)
        seconds = time.monotonic() - t0
        (reports_dir / f"{name}.{mode}.scan.json").write_text(out, encoding="utf-8")
        (reports_dir / f"{name}.{mode}.scan.stderr").write_text(err, encoding="utf-8")
        # Exit 0: no exposed or potential finding. Exit 1: findings. Both are a completed scan.
        if code not in (0, 1):
            self.not_scanned(fx, mode, f"exit {code}", first_lines(err or out), seconds)
            log(f"scan {name} [{mode}]: scanner exit {code}")
            return
        try:
            report = parse_json_output(out)
        except ValueError as exc:
            self.not_scanned(fx, mode, "no report", f"stdout is not JSON ({exc}): {first_lines(out, 120)}", seconds)
            log(f"scan {name} [{mode}]: no report")
            return
        if mode == "http":
            recs = compare_http_report(report, detections, expected)
        else:
            view = view_of(mode, self.args.ssh_user)
            missing = {det: v["missing_facts"].get(view, {}) for det, v in entry["verdicts"].items() if "missing_facts" in v}
            recs = compare_report(report, detections, expected, missing, feed_in(mode, entry["feed"]), entry["other"], self.expected["limits"])
        # Exit code 1 if and only if an exposed or potential finding is listed.
        actionable = any(
            isinstance(f, dict) and f.get("verdict") in ("exposed", "potential")
            for t in report.get("targets", []) if isinstance(t, dict)
            for f in t.get("findings", []) or []
        ) if isinstance(report, dict) else False
        want_code = 1 if actionable else 0
        recs.append(
            check_record(
                "exit", PASS if code == want_code else FAIL, f"exit {want_code}", f"exit {code}",
                "" if code == want_code else "exit code does not match the findings in the report",
            )
        )
        if fx["marker"]:
            shown = marker_problem(out + err)
            recs.append(check_record("secrets", FAIL if shown else PASS, "no planted marker", "marker in the output" if shown else "none", shown))
        for r in recs:
            self.record(r["kind"], name, r["status"], mode=mode, detection=r["detection"], expected=r["expected"], got=r["got"], detail=r["detail"], seconds=seconds if r is recs[0] else None)
        bad = sum(1 for r in recs if r["status"] in (FAIL, ERROR))
        if mode == "http" and not self.check_requests(fx, requests_before):
            bad += 1
        log(f"scan {name} [{mode}]: {'ok' if not bad else str(bad) + ' problem(s)'} in {seconds:.1f} s")

        # An http target has probes only and no facts.
        outputs = {"report": out, "messages": err}
        if mode != "http" and not self.args.no_facts:
            if entry["facts"]:
                self.check_facts(fx, mode, entry["facts"], reports_dir, outputs)
            side = "rootfs" if mode == "rootfs" else "live"
            asked = [facts for key in ("both", side) if (facts := entry["requested"].get(key))]
            for number, facts in enumerate(asked, 1):
                self.check_facts(fx, mode, facts, reports_dir, outputs, asked=number)
        if entry["secrets"]:
            self.check_secrets(fx, mode, outputs)

    def check_secrets(self, fx: dict, mode: str, outputs: dict[str, str]):
        """Nothing the scanner writes may hold the marker that stands in every secret field of the fixture."""
        argv, env = self.scanner_argv(fx, mode, ["scan", "--target", "{target}", "--content", "{content}", "--format", "table", "--all"])
        code, out, err = run(argv, timeout=self.args.scan_timeout, env=env)
        outputs = {**outputs, "table": out, "messages of the table": err}
        leaks = outputs_with_marker(outputs)
        ok = code in (0, 1) and bool(out) and not leaks and "requested facts" in outputs
        self.record(
            "secrets", fx["name"], PASS if ok else FAIL, mode=mode, expected=f"no marker in {len(outputs)} outputs", got=f"in {', '.join(leaks)}" if leaks else "none",
            detail="" if ok or leaks else "the table or the requested facts are missing, so this proves nothing",
        )

    def check_facts(self, fx: dict, mode: str, want: dict, reports_dir: Path, outputs: dict[str, str], asked: int = 0):
        """Compare "provaset facts" with the expected values. asked: with the requests of all detections of the content."""
        name = fx["name"]
        files = sorted((Path(self.args.content) / "detections").glob("*.json")) if asked else []
        argv, env = self.scanner_argv(fx, mode, ["facts", "--target", "{target}", *(a for p in files for a in ("--for", "{content}/detections/" + p.name))])
        t0 = time.monotonic()
        code, out, err = run(argv, timeout=self.args.scan_timeout, env=env)
        seconds = time.monotonic() - t0
        outputs["requested facts" if asked else "facts"] = out + err
        (reports_dir / f"{name}.{mode}.facts{'-asked' if asked else ''}.json").write_text(out, encoding="utf-8")
        total = count_values(want)
        if code != 0:
            self.record("facts", name, ERROR, mode=mode, expected=f"{total} values", got=f"exit {code}", detail=first_lines(err or out), seconds=seconds)
            return
        try:
            facts = parse_json_output(out)
        except ValueError as exc:
            self.record("facts", name, ERROR, mode=mode, expected=f"{total} values", got="no facts", detail=f"stdout is not JSON ({exc})", seconds=seconds)
            return
        problems = subset_mismatches(want, facts)
        self.record(
            "facts", name, FAIL if problems else PASS, mode=mode,
            expected=f"{total} values", got=f"{total - len(problems)} match" if problems else "all match",
            detail="; ".join(problems)[:600], seconds=seconds,
        )

    # ---- observations -----------------------------------------------------

    def observe(self, base: Path):
        """Record the fixtures that have packages of their own. The others say so with "like"."""
        self.per_fixture([fx for fx in self.fixtures if not fx["like"]], lambda fx: self.observe_one(fx, base / fx["name"]))

    def observe_one(self, fx: dict, dest: Path):
        if fx["name"] in self.broken:
            log(f"observe {fx['name']}: skipped, the fixture is not in its declared state")
            return
        if dest.exists():
            remove_tree(dest)
        dest.mkdir(parents=True)
        Observer(self, fx, dest).capture()
        log(f"observe {fx['name']}: written to {dest}")

    # ---- cleanup ----------------------------------------------------------

    def own_containers(self) -> list[str]:
        """Every container of this run, by label: scanner and helper containers too."""
        _, out, _ = run(["docker", "ps", "-a", "--filter", f"label={LABEL_RUN}={self.run_id}", "--format", "{{.Names}}"], timeout=60)
        return sorted(out.split())

    def own_networks(self) -> list[str]:
        _, out, _ = run(["docker", "network", "ls", "--filter", f"label={LABEL_RUN}={self.run_id}", "--format", "{{.Name}}"], timeout=60)
        return sorted(out.split())

    def cleanup(self):
        CHILDREN.allow()
        names = self.own_containers()
        networks = self.own_networks()
        if self.args.keep:
            log("--keep: leaving containers, network and files in place")
            log(f"  containers: {' '.join(names) or '(none)'}")
            log(f"  network:    {' '.join(networks) or '(none)'}")
            log(f"  rootfs:     {self.rootfs_base}")
            log(f"  ssh files:  {self.ssh_dir or '(none)'}")
            return
        problems = []
        if names:
            code, _, err = run(["docker", "rm", "-f", "-v", *names], timeout=300)
            if code != 0:
                problems.append(first_lines(err))
        if networks:
            code, _, err = run(["docker", "network", "rm", *networks], timeout=60)
            if code != 0:
                problems.append(first_lines(err))
        if problems:
            log(f"clean-up is not complete, run lab/e2e.py --purge: {'; '.join(problems)}")
        if self.rootfs_base.exists():
            self.per_fixture(self.fixtures, lambda fx: remove_tree(self.rootfs_base / fx["name"]))
            remove_tree(self.rootfs_base)
        for directory in (self.ssh_dir, self.shim_dir):
            if directory is not None and directory.exists():
                remove_tree(directory)


# --------------------------------------------------------------------------
# Observations: what a read-only collector would see
# --------------------------------------------------------------------------


class Observer:
    """Records raw, read-only observations of one running fixture.

    Command output is stored unmodified (stdout and stderr in separate files)
    so collector tests can feed it to their parsers. manifest.json lists every
    command with its argv and exit code, and every copied file with its mode.
    """

    def __init__(self, lab: Lab, fx: dict, dest: Path):
        self.lab = lab
        self.fx = fx
        self.dest = dest
        self.container = lab.container(fx)
        self.manifest = {
            "fixture": fx["name"],
            "family": fx["family"],
            "proves": fx["proves"],
            "note": "Listener ports on 127.0.0.11 belong to Docker's embedded DNS and change on every start. Process ids change too.",
            "commands": [],
            "files": [],
        }

    def exec(self, argv, timeout=60):
        return run(["docker", "exec", self.container, *argv], timeout=timeout)

    def command(self, label: str, argv: list[str], *, note: str = ""):
        code, out, err = self.exec(argv)
        entry = {"name": label, "argv": argv, "exit_code": code}
        if note:
            entry["note"] = note
        cmd_dir = self.dest / "cmd"
        cmd_dir.mkdir(exist_ok=True)
        if out:
            (cmd_dir / f"{label}.stdout").write_text(out, encoding="utf-8")
            entry["stdout"] = f"cmd/{label}.stdout"
        if err:
            (cmd_dir / f"{label}.stderr").write_text(err, encoding="utf-8")
            entry["stderr"] = f"cmd/{label}.stderr"
        self.manifest["commands"].append(entry)
        return code, out, err

    def absent(self, label: str, argv: list[str], note: str):
        """Record a command that was not run because its tool is missing."""
        self.manifest["commands"].append({"name": label, "argv": argv, "exit_code": None, "tool_missing": True, "note": note})

    def has(self, tool: str) -> bool:
        code, _, _ = self.exec(["sh", "-c", f"command -v {shlex.quote(tool)} >/dev/null 2>&1"])
        return code == 0

    def copy_file(self, path: str, *, copy: bool = True, note: str = ""):
        code, out, err = self.exec(["stat", "-c", "%a %s %F", path])
        if code != 0:
            self.manifest["files"].append({"path": path, "exists": False})
            return
        mode, size, kind = out.strip().split(" ", 2)
        entry = {"path": path, "exists": True, "mode": mode.zfill(4), "size": int(size), "type": kind}
        code, link, _ = self.exec(["readlink", path])
        if code == 0 and link.strip():
            entry["symlink_to"] = link.strip()
        if note:
            entry["note"] = note
        if copy and kind.startswith("regular"):
            proc = subprocess.run(["docker", "exec", self.container, "cat", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            if proc.returncode == 0:
                target = self.dest / "files" / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(proc.stdout)
                entry["copy"] = "files/" + path.lstrip("/")
        self.manifest["files"].append(entry)

    def expand(self, pattern: str) -> list[str]:
        if not any(c in pattern for c in "*?["):
            return [pattern]
        directory, _, leaf = pattern.rpartition("/")
        code, out, _ = self.exec(["ls", "-1", directory or "/"])
        if code != 0:
            return []
        return [f"{directory}/{n}" for n in sorted(out.split()) if fnmatch.fnmatchcase(n, leaf)]

    def capture(self):
        fx = self.fx
        family = fx["family"]
        self.copy_file("/etc/os-release")
        self.command("os-release", ["cat", "/etc/os-release"])

        # Package database.
        if family == "debian":
            self.command(
                "packages",
                ["dpkg-query", "-W", "-f", "${binary:Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\t${Architecture}\\t${db:Status-Abbrev}\\n"],
                note="columns: binary package, version, source package, source version, architecture, status (ii = installed)",
            )
            self.copy_file(
                "/var/lib/dpkg/status",
                copy=fx["full_package_db"],
                note="" if fx["full_package_db"] else "not copied for this fixture; see cmd/packages.stdout and the pkg-* entries",
            )
            for pkg in fx["packages"]:
                self.command(f"pkg-{pkg}", ["dpkg-query", "-s", pkg], note="the package's entry in /var/lib/dpkg/status")
        elif family == "alpine":
            self.command("packages", ["apk", "list", "--installed"], note="name-version arch {origin} (licence) [installed]")
            self.copy_file("/lib/apk/db/installed")
            for pkg in fx["packages"]:
                self.command(
                    f"pkg-{pkg}",
                    ["awk", "-v", f"want=P:{pkg}", "BEGIN{RS=\"\";ORS=\"\\n\\n\"} { split($0, l, \"\\n\"); for (i in l) if (l[i] == want) print }", "/lib/apk/db/installed"],
                    note="the package entry in /lib/apk/db/installed, including its file list lines",
                )
        else:
            self.command(
                "packages",
                ["rpm", "-qa", "--qf", "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n"],
                note="columns: name, epoch (0 when unset), version, release, architecture, source rpm. gpg-pubkey rows are keys, not packages. The database itself is /var/lib/rpm/rpmdb.sqlite (binary, not copied).",
            )
            self.command("rpmdb-files", ["ls", "-l", "/var/lib/rpm"])
            for pkg in fx["packages"]:
                self.command(f"pkg-{pkg}", ["rpm", "-qi", pkg], note="the package's header as rpm prints it")

        # OpenSSH.
        if self.has("sshd"):
            self.command("sshd-T", ["sshd", "-T"], note="effective configuration; fails without host keys")
            self.command("sshd-V", ["sshd", "-V"], note="version; older releases print 'unknown option' first and exit 1")
        # nginx.
        if self.has("nginx"):
            self.command("nginx-v", ["nginx", "-v"], note="nginx writes the version to stderr")
            self.command("nginx-V", ["nginx", "-V"], note="version and build options, on stderr")
            self.command("nginx-T", ["nginx", "-T"], note="the parsed configuration with includes, on stdout")

        for pattern in fx["files"]:
            for path in self.expand(pattern):
                self.copy_file(path)

        # Listeners.
        if self.has("ss"):
            self.command("ss-lntu", ["ss", "-H", "-lntu"], note="the command in the SPEC fact catalogue")
            self.command("ss-lntup", ["ss", "-H", "-lntup"], note="with process names (needs root)")
        else:
            self.absent("ss-lntu", ["ss", "-H", "-lntu"], "ss is not installed in this fixture, so listeners cannot be collected live")

        # Units.
        systemctl = self.has("systemctl")
        for unit in fx["units"]:
            if systemctl:
                self.command(f"systemctl-is-enabled-{unit}", ["systemctl", "is-enabled", unit])
                self.command(f"systemctl-is-active-{unit}", ["systemctl", "is-active", unit])
            else:
                self.absent(
                    f"systemctl-is-enabled-{unit}",
                    ["systemctl", "is-enabled", unit],
                    "systemctl is not installed in this fixture; enabled comes from the symlinks, active is unknown",
                )
        self.command(
            "unit-symlinks",
            ["sh", "-c", "for d in /etc/systemd/system/*.wants; do [ -d \"$d\" ] || continue; for l in \"$d\"/*; do [ -L \"$l\" ] && printf '%s -> %s\\n' \"$l\" \"$(readlink \"$l\")\"; done; done"],
            note="enablement symlinks, the fallback source for unit.enabled",
        )
        if self.has("rc-update"):
            self.command(
                "runlevels",
                ["sh", "-c", "for l in /etc/runlevels/*/*; do [ -L \"$l\" ] && printf '%s -> %s\\n' \"$l\" \"$(readlink \"$l\")\"; done; true"],
                note="enabled OpenRC services",
            )
        for unit in fx["units"]:
            self.command(
                f"unit-file-{unit}",
                ["sh", "-c", f"for p in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do [ -e \"$p/{unit}\" ] && echo \"$p/{unit}\"; done; true"],
                note="where the unit file exists",
            )

        # Processes.
        if self.has("ps"):
            self.command("ps", ["ps", "-e", "-o", "pid,ppid,user,comm,args"] if family != "alpine" else ["ps", "-o", "pid,ppid,user,comm,args"])
        else:
            self.command(
                "proc-comm",
                ["sh", "-c", "for d in /proc/[0-9]*; do [ -r \"$d/comm\" ] && printf '%s %s\\n' \"${d#/proc/}\" \"$(cat \"$d/comm\")\"; done"],
                note="ps is not installed; pid and /proc/<pid>/comm",
            )

        (self.dest / "manifest.json").write_text(json.dumps(self.manifest, indent=2) + "\n", encoding="utf-8")


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------


def print_table(records: list[dict], out=sys.stdout) -> None:
    headers = ["FIXTURE", "CHECK", "MODE", "EXPECTED", "GOT", "RESULT"]
    rows = []
    for r in records:
        check = r["kind"] if not r["detection"] else (r["detection"] if r["kind"] == "verdict" else f"{r['kind']}: {r['detection']}")
        result = {PASS: "PASS", ALT: "PASS (alt)", LIMIT: "PASS (limit)", FAIL: "FAIL", ERROR: "ERROR", SKIP: "SKIP"}[r["status"]]
        rows.append([r["fixture"], check, r["mode"] or "-", first_lines(str(r["expected"]), 44), first_lines(str(r["got"]), 44), result])
    widths = [max(len(h), *(len(row[i]) for row in rows)) if rows else len(h) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    out.write(line.rstrip() + "\n" + "  ".join("-" * w for w in widths) + "\n")
    for row, r in zip(rows, records):
        out.write("  ".join(c.ljust(widths[i]) for i, c in enumerate(row)).rstrip() + "\n")
        if r["status"] in (FAIL, ERROR) and r["detail"]:
            out.write(f"      {r['detail']}\n")
    out.flush()


def summarise(records: list[dict]) -> dict:
    summary = {s: 0 for s in (PASS, ALT, LIMIT, FAIL, ERROR, SKIP)}
    for r in records:
        summary[r["status"]] += 1
    summary["total"] = len(records)
    return summary


def purge() -> int:
    """Remove containers and networks left behind by earlier runs of this harness."""
    _, out, _ = run(["docker", "ps", "-aq", "--filter", f"label={LABEL_RUN}"], timeout=60)
    ids = out.split()
    if ids:
        run(["docker", "rm", "-f", "-v", *ids], timeout=300)
    _, out, _ = run(["docker", "network", "ls", "-q", "--filter", f"label={LABEL_RUN}"], timeout=60)
    nets = out.split()
    for n in nets:
        run(["docker", "network", "rm", n], timeout=60)
    log(f"purge: removed {len(ids)} container(s) and {len(nets)} network(s) labelled {LABEL_RUN}")
    return 0


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Build the lab fixtures, scan them up to five ways and compare the verdicts with expected.yaml.",
    )
    p.add_argument("--binary", default=str(REPO_DIR / "bin" / "provaset"), help="scanner binary for the docker: target (default: bin/provaset)")
    p.add_argument("--image", default="provaset:dev", help="scanner container image for the rootfs:, ssh:// and http:// targets (default: provaset:dev)")
    p.add_argument("--content", default=str(REPO_DIR / "dist" / "content"), help="signed content directory handed to --content (default: dist/content, which 'make content-release-dev' writes)")
    p.add_argument("--fixtures", default="", help="comma-separated fixture names or patterns such as 'webmin-*' (default: all)")
    p.add_argument("--part", type=part, default=(1, 1), metavar="N/M", help="only the part N of M equal ones, in the order of the file: all of them at once fit on no ordinary machine (default: 1/1)")
    p.add_argument("--modes", default=",".join(MODES), help="comma-separated scan modes: docker, user, rootfs, ssh, http (default: all)")
    p.add_argument("--jobs", type=int, default=min(MAX_DEFAULT_JOBS, os.cpu_count() or 1), metavar="N", help=f"fixtures handled at the same time (default: the number of CPUs, at most {MAX_DEFAULT_JOBS})")
    p.add_argument("--dry-run", action="store_true", help="do everything that needs no scanner: build, start, state, export, ssh login, http banner")
    p.add_argument("--observe", nargs="?", const=str(LAB_DIR / "observations"), default=None, metavar="DIR", help="record collector observations of every fixture (default DIR: lab/observations)")
    p.add_argument("--out", default=str(LAB_DIR / ".out"), help="output directory (default: lab/.out)")
    p.add_argument("--expected", default=str(LAB_DIR / "expected.yaml"), help="expected verdicts file")
    p.add_argument("--fixtures-file", default=str(LAB_DIR / "fixtures" / "fixtures.yaml"), help="fixture definitions; its directory is the build context")
    p.add_argument("--no-build", action="store_true", help="use fixture images that already exist")
    p.add_argument(
        "--inside", action="store_true",
        help="docker and user modes: run the binary in the container with the target local: and not through docker exec for each command. "
        "Same facts, a different transport, and about twenty times faster. The binary has to be static",
    )
    p.add_argument("--no-facts", action="store_true", help="skip the 'provaset facts' checks")
    p.add_argument("--keep", action="store_true", help="leave containers, network, exports and ssh files in place")
    p.add_argument("--purge", action="store_true", help="remove containers and networks left by earlier runs, then exit")
    p.add_argument("--scan-arg", action="append", default=[], metavar="ARG", help="extra argument for 'provaset scan' (repeatable)")
    p.add_argument("--ssh-user", default="root", help="account for ssh:// targets: root or labscan (default: root)")
    p.add_argument("--container-user", default="", metavar="UID:GID", help="user for the scanner container (default: the uid and gid running this script, so it can read the export and the key)")
    p.add_argument("--image-entrypoint", default="", help="override the scanner image entry point")
    p.add_argument("--name-prefix", default="provaset-lab", help="prefix of container and network names (default: provaset-lab)")
    p.add_argument("--image-prefix", default="provaset-lab", help="repository prefix of fixture images (default: provaset-lab)")
    p.add_argument("--build-proxy", default=None, metavar="URL", help="HTTPS proxy for fixture builds (default: $HTTPS_PROXY; '' for none)")
    p.add_argument("--build-ca", default=None, metavar="FILE", help="CA bundle for fixture builds behind a TLS-inspecting proxy (default: $LAB_CA_BUNDLE, or $SSL_CERT_FILE when a proxy is set)")
    p.add_argument("--build-network", default=None, metavar="NAME", help="docker build --network value (default: host when the proxy is on loopback)")
    p.add_argument("--build-timeout", type=int, default=900, help="seconds per fixture build")
    p.add_argument("--ready-timeout", type=int, default=90, help="seconds to wait for a fixture to become ready")
    p.add_argument("--scan-timeout", type=int, default=300, help="seconds per scanner run")
    p.add_argument("--unpack", default=None, metavar="DIR", help=argparse.SUPPRESS)  # internal, see Lab.unpack_export
    args = p.parse_args(argv)
    if args.jobs < 1:
        p.error("--jobs must be at least 1")
    args.modes = [m for m in args.modes.split(",") if m]
    for m in args.modes:
        if m not in MODES:
            p.error(f"unknown mode {m!r}")
    if args.ssh_user not in ("root", "labscan"):
        p.error("--ssh-user must be root or labscan")
    return args


def part(text: str) -> tuple[int, int]:
    """The value of --part."""
    found = re.fullmatch(r"([0-9]{1,4})/([0-9]{1,4})", text)
    number, of = (int(found[1]), int(found[2])) if found else (0, 0)
    if not 1 <= number <= of:
        raise argparse.ArgumentTypeError(f"{text!r} is no part such as 2/12")
    return number, of


def part_of(fixtures: list[dict], which: tuple[int, int]) -> list[dict]:
    """Neighbours stay together, because they share the layers of their images."""
    number, of = which
    return fixtures[len(fixtures) * (number - 1) // of : len(fixtures) * number // of]


def unpack(dest: Path) -> int:
    """The --unpack mode: a "docker export" stream on stdin, the statistics on stdout."""
    try:
        stats = extract_rootfs(sys.stdin.buffer, dest)
    except (LabError, OSError, tarfile.TarError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    print(json.dumps(stats))
    return 0


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.unpack is not None:
        return unpack(Path(args.unpack))
    if args.purge:
        return purge()

    def on_term(signum, _frame):
        raise KeyboardInterrupt(f"signal {signum}")

    signal.signal(signal.SIGTERM, on_term)

    lab = None
    started = time.monotonic()
    try:
        fixtures = load_fixtures(Path(args.fixtures_file))
        expected = load_expected(Path(args.expected), fixtures)
        if args.fixtures:
            wanted = [n for n in args.fixtures.split(",") if n]
            unknown = [n for n in wanted if not any(fnmatch.fnmatchcase(fx["name"], n) for fx in fixtures)]
            if unknown:
                raise LabError(f"unknown fixture(s): {', '.join(unknown)}")
            fixtures = [fx for fx in fixtures if any(fnmatch.fnmatchcase(fx["name"], n) for n in wanted)]
        fixtures = part_of(fixtures, args.part)
        lab = Lab(args, fixtures, expected)
        lab.out_dir.mkdir(parents=True, exist_ok=True)
        lab.preflight()

        phases = [("build", lab.build), ("start", lab.start), ("state", lab.check_state)]
        if "rootfs" in args.modes and args.dry_run:
            phases.append(("export", lab.check_exports))
        if "ssh" in args.modes:
            phases += [("ssh setup", lab.setup_ssh), ("ssh login", lab.check_ssh_login)]
        if "http" in args.modes:
            phases.append(("http banner", lab.check_http))
        if args.observe is not None:
            phases.append(("observe", lambda: lab.observe(Path(args.observe).resolve())))
        if not args.dry_run:
            phases.append(("scan", lab.scan_all))
        for label, func in phases:
            t0 = time.monotonic()
            func()
            lab.timings[label] = round(time.monotonic() - t0, 1)
    except (LabError, OSError) as exc:
        # OSError: above all a full disk, because every root filesystem is unpacked.
        log(f"error: {exc}")
        if lab is not None:
            lab.cleanup()
        return 2
    except KeyboardInterrupt as exc:
        log(f"interrupted ({str(exc) or 'keyboard'}); cleaning up")
        if lab is not None:
            lab.cleanup()
        return 2
    except BaseException:
        if lab is not None:
            lab.cleanup()
        raise

    t0 = time.monotonic()
    lab.cleanup()
    lab.timings["clean-up"] = round(time.monotonic() - t0, 1)
    lab.timings["total"] = round(time.monotonic() - started, 1)
    summary = summarise(lab.records)
    results = {
        "schema": "provaset-lab-results/1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dry_run": bool(args.dry_run),
        "modes": args.modes,
        "jobs": args.jobs,
        "binary": None if args.dry_run else args.binary,
        "image": None if args.dry_run else args.image,
        "content": None if args.dry_run else args.content,
        "fixtures": [fx["name"] for fx in fixtures],
        "detections": expected["detections"],
        "timings_seconds": lab.timings,
        "summary": summary,
        "ok": summary[FAIL] == 0 and summary[ERROR] == 0,
        "checks": lab.records,
    }
    results_path = lab.out_dir / "results.json"
    results_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print_table(lab.records)
    print()
    print(
        f"{'dry run: ' if args.dry_run else ''}{summary['total']} checks: {summary[PASS]} passed, "
        f"{summary[ALT]} passed on an accepted alternative, {summary[LIMIT]} on a known limit, {summary[FAIL]} failed, "
        f"{summary[ERROR]} errors, {summary[SKIP]} skipped. "
        f"Time {lab.timings['total']} s. Results: {results_path}"
    )
    return 0 if results["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
