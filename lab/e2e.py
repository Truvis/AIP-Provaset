#!/usr/bin/env python3
"""End-to-end harness for the vscan lab.

Builds the fixtures in lab/fixtures, starts them on an isolated Docker
network, checks that each one is in the state it claims, then runs the
scanner against each fixture three ways and compares the verdicts with
lab/expected.yaml:

  docker  the host binary with a docker:<container> target (live facts)
  rootfs  the scanner image against the exported root filesystem, mounted
          read-only, with a rootfs:/target target (offline facts)
  ssh     the scanner image over ssh:// with a key pair made for this run
          and a known_hosts file built with ssh-keyscan from inside the lab
          network (only fixtures that run sshd)

It prints a pass or fail table, writes <out>/results.json, removes the
containers, the network and its temporary files, and exits 1 on any
mismatch. Exit code 2 means the harness itself could not run.

--dry-run does everything that needs no scanner: builds, start-up, state
assertions, root filesystem export, ssh key set-up and an ssh login with
strict host key checking. --observe also records what a collector would
see in each fixture (see lab/observations).

Needs Python 3.11 or later, PyYAML and the docker CLI. Nothing here scans or
probes anything except containers this script starts.
"""

from __future__ import annotations

import argparse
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
MODES = ("docker", "rootfs", "ssh")
FAMILIES = ("debian", "alpine", "rpm")

LABEL_RUN = "vscan.lab.run"
LABEL_FIXTURE = "vscan.lab.fixture"

PASS, ALT, FAIL, ERROR, SKIP = "pass", "alt", "fail", "error", "skip"


class LabError(Exception):
    """The harness cannot go on. Reported with exit code 2."""


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def log(msg: str) -> None:
    sys.stderr.write(f"[lab] {msg}\n")
    sys.stderr.flush()


def run(argv, *, timeout=None, input_bytes=None, env=None):
    """Run a command without a shell. Returns (exit code, stdout, stderr) as text.

    A timeout is reported as exit code 124 with a note in stderr.
    """
    try:
        proc = subprocess.run(
            [str(a) for a in argv],
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"").decode("utf-8", "replace")
        err = (exc.stderr or b"").decode("utf-8", "replace")
        return 124, out, err + f"\n[lab] timed out after {timeout} s"
    except FileNotFoundError as exc:
        return 127, "", f"[lab] command not found: {exc.filename}"
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", "replace"),
        proc.stderr.decode("utf-8", "replace"),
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
        for j, st in enumerate(fx.get("state") or []):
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
                "family": fx["family"],
                "proves": str(fx.get("proves", "")),
                "ssh": bool(fx.get("ssh", False)),
                "privileged": bool(fx.get("privileged", False)),
                "tmpfs": [str(t) for t in fx.get("tmpfs") or []],
                "ready": ready,
                "packages": [str(p) for p in fx.get("packages") or []],
                "units": [str(u) for u in fx.get("units") or []],
                "files": [str(f) for f in fx.get("files") or []],
                "full_package_db": bool(fx.get("full_package_db", False)),
                "state": fx.get("state") or [],
            }
        )
    return out


def load_expected(path: Path, fixture_names: list[str]) -> dict:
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
    out = {"detections": list(detections), "fixtures": {}}
    for name in fixture_names:
        entry = fixtures[name]
        if not isinstance(entry, dict) or not isinstance(entry.get("verdicts"), dict):
            raise LabError(f"{path}: {name}: needs a 'verdicts' mapping")
        verdicts = {}
        for det in detections:
            where = f"{path}: {name}: {det}"
            v = entry["verdicts"].get(det)
            if not isinstance(v, dict):
                raise LabError(f"{where}: missing")
            why = v.get("why")
            if not isinstance(why, str) or not why.strip() or "\n" in why.strip():
                raise LabError(f"{where}: 'why' must be one line of reasoning")
            verdicts[det] = {
                "live": as_verdict_list(v.get("live"), where + ": live"),
                "rootfs": as_verdict_list(v.get("rootfs"), where + ": rootfs"),
                "why": why.strip(),
            }
        unknown = [d for d in entry["verdicts"] if d not in detections]
        if unknown:
            raise LabError(f"{path}: {name}: verdicts for ids not in 'detections': {unknown}")
        facts = entry.get("facts") or {}
        if not isinstance(facts, dict):
            raise LabError(f"{path}: {name}: 'facts' must be a mapping")
        out["fixtures"][name] = {"verdicts": verdicts, "facts": facts}
    return out


# --------------------------------------------------------------------------
# Comparison logic (pure functions, covered by lab/test_e2e.py)
# --------------------------------------------------------------------------


def expected_for_mode(entry: dict, mode: str) -> list[str]:
    return entry["rootfs"] if mode == "rootfs" else entry["live"]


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


def compare_report(report, detections: list[str], expected: dict[str, list[str]]) -> list[dict]:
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
            if got == exp[0]:
                rec("verdict", PASS, exp_text, got, "", det)
            elif got in exp:
                rec("verdict", ALT, exp_text, got, "accepted alternative, see expected.yaml", det)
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
    others_listed = sorted(i for i in listed if i not in expected)
    if others_listed:
        text = ", ".join(f"{i}={'/'.join(sorted(set(listed[i])))}" for i in others_listed)
        rec("other", SKIP, "-", f"{len(others_listed)} other finding(s)", "findings for detections outside expected.yaml: " + text)

    # Counts: can the unlisted detections account for the reported numbers?
    evaluated = target.get("detections_evaluated")
    try:
        got_na = int(counts.get("not_affected"))
        got_np = int(counts.get("not_applicable"))
    except (TypeError, ValueError):
        rec("counts", ERROR, "integer counts", "missing", "counts.not_affected or counts.not_applicable is not a number")
        return records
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
        self.network = f"vscan-lab-{self.run_id}"
        self.out_dir = Path(args.out).resolve()
        self.rootfs_base = self.out_dir / f"rootfs-{self.run_id}"
        self.ssh_dir: Path | None = None
        self.records: list[dict] = []
        self.timings: dict[str, float] = {}
        self.containers: list[str] = []
        self.network_created = False
        self.broken: set[str] = set()  # fixtures that are not usable for verdict checks
        self.rootfs: dict[str, Path] = {}
        self.user = args.container_user or f"{os.getuid()}:{os.getgid()}"

    # ---- naming -----------------------------------------------------------

    def image(self, fx: dict) -> str:
        return f"{self.args.image_prefix}/{fx['name']}:lab"

    def container(self, fx: dict) -> str:
        return f"vscan-lab-{self.run_id}-{fx['name']}"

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
        self.records.append(rec)
        return rec

    # ---- preflight --------------------------------------------------------

    def preflight(self):
        code, out, err = run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=30)
        if code != 0:
            raise LabError(f"the Docker daemon is not reachable: {first_lines(err or out)}")
        log(f"docker server {out.strip()}, run id {self.run_id}")
        if self.args.dry_run:
            return
        ids = self.expected["detections"]
        content = Path(self.args.content)
        missing = [d for d in ids if not (content / "detections" / f"{d}.json").is_file()]
        if missing:
            raise LabError(f"content directory {content} has no detection file for: {', '.join(missing)}")
        if "docker" in self.args.modes:
            binary = Path(self.args.binary)
            if not (binary.is_file() and os.access(binary, os.X_OK)):
                raise LabError(f"scanner binary {binary} does not exist or is not executable (build it with 'make build')")
        if "rootfs" in self.args.modes or "ssh" in self.args.modes:
            code, _, err = run(["docker", "image", "inspect", self.args.image], timeout=30)
            if code != 0:
                raise LabError(f"scanner image {self.args.image} does not exist (build it with 'make docker'): {first_lines(err)}")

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
            for fx in self.fixtures:
                code, _, err = run(["docker", "image", "inspect", self.image(fx)], timeout=30)
                if code != 0:
                    self.broken.add(fx["name"])
                    self.record("build", fx["name"], FAIL, expected="image exists", got="missing", detail=first_lines(err))
                else:
                    self.record("build", fx["name"], PASS, expected="image exists", got="image exists", detail="--no-build")
            return
        extra = self.build_settings()
        for fx in self.fixtures:
            t0 = time.monotonic()
            argv = ["docker", "build", *extra, "-f", str(context / fx["dockerfile"]), "-t", self.image(fx), str(context)]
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
        self.network_created = True
        log(f"network {self.network} (internal: no route in or out)")
        for fx in self.fixtures:
            if fx["name"] in self.broken:
                continue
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
            argv.append(self.image(fx))
            t0 = time.monotonic()
            code, out, err = run(argv, timeout=120)
            if code != 0:
                self.broken.add(fx["name"])
                # "docker run" can leave a created container behind on failure.
                self.containers.append(name)
                self.record("start", fx["name"], FAIL, expected="container starts", got=f"exit {code}", detail=first_lines(err))
                continue
            self.containers.append(name)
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
        for fx in self.fixtures:
            if fx["name"] in self.broken:
                continue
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
                if problems:
                    self.broken.add(fx["name"])
                self.record(
                    "state", fx["name"], FAIL if problems else PASS,
                    detection=st["name"], expected=str(want), got=first_lines(text, 80),
                    detail="; ".join(problems),
                )

    # ---- rootfs export ----------------------------------------------------

    def export_rootfs(self):
        self.rootfs_base.mkdir(parents=True, exist_ok=True)
        for fx in self.fixtures:
            if fx["name"] in self.broken:
                continue
            t0 = time.monotonic()
            dest = self.rootfs_base / fx["name"]
            dest.mkdir()
            tmp = f"vscan-lab-{self.run_id}-export-{fx['name']}"
            try:
                # A container that is created and never started: the image at rest.
                must(
                    ["docker", "create", "--name", tmp, "--label", f"{LABEL_RUN}={self.run_id}", self.image(fx)],
                    what="creating the export container",
                )
                self.containers.append(tmp)
                proc = subprocess.Popen(["docker", "export", tmp], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    stats = extract_rootfs(proc.stdout, dest)
                finally:
                    proc.stdout.close()
                    err = proc.stderr.read().decode("utf-8", "replace")
                    proc.stderr.close()
                    code = proc.wait()
                if code != 0:
                    raise LabError(f"docker export failed: {first_lines(err)}")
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
            except (LabError, OSError, tarfile.TarError) as exc:
                self.record("export", fx["name"], FAIL, mode="rootfs", expected="root filesystem exported", got="failed", detail=first_lines(str(exc)))
                log(f"export {fx['name']}: FAILED: {first_lines(str(exc))}")
            finally:
                run(["docker", "rm", "-f", tmp], timeout=60)

    def check_rootfs_mount(self):
        """The export can be mounted read-only into a container with no network."""
        for fx in self.fixtures:
            dest = self.rootfs.get(fx["name"])
            if dest is None:
                continue
            script = (
                "test -e /target/etc/os-release || test -L /target/etc/os-release || { echo missing; exit 1; }; "
                "if touch /target/.lab-write-probe 2>/dev/null; then echo writable; exit 1; fi; echo read-only"
            )
            code, out, err = run(
                [
                    "docker", "run", "--rm", "--network", "none", "--user", self.user,
                    "--label", f"{LABEL_RUN}={self.run_id}",
                    "-v", f"{dest}:/target:ro",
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
        return [fx for fx in self.fixtures if fx["ssh"] and fx["name"] not in self.broken]

    def setup_ssh(self):
        fixtures = self.ssh_fixtures()
        if not fixtures:
            return
        helper = self.image(fixtures[0])
        self.ssh_dir = Path(tempfile.mkdtemp(prefix="vscan-lab-ssh-"))
        os.chmod(self.ssh_dir, 0o755)
        marker = "-----LAB-SPLIT-----"
        out = must(
            [
                "docker", "run", "--rm", "--network", "none", "--label", f"{LABEL_RUN}={self.run_id}",
                "--entrypoint", "sh", helper, "-c",
                "ssh-keygen -q -t ed25519 -N '' -C vscan-lab-throwaway -f /tmp/k && cat /tmp/k && "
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

        known_hosts: list[str] = []
        install = (
            "umask 077; mkdir -p /root/.ssh && cat > /root/.ssh/authorized_keys && "
            "if id labscan >/dev/null 2>&1; then "
            "mkdir -p /home/labscan/.ssh && cp /root/.ssh/authorized_keys /home/labscan/.ssh/authorized_keys && "
            "chown -R labscan:labscan /home/labscan/.ssh; fi"
        )
        for fx in fixtures:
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
                known_hosts += lines
                self.record("ssh", fx["name"], PASS, mode="ssh", detection="host keys", expected="keyscan matches container", got=f"{len(lines)} keys")
            except LabError as exc:
                self.broken.add(fx["name"])
                self.record("ssh", fx["name"], FAIL, mode="ssh", detection="host keys", expected="keyscan matches container", got="failed", detail=first_lines(str(exc)))
        (self.ssh_dir / "known_hosts").write_text("\n".join(known_hosts) + "\n", encoding="ascii")

    def check_ssh_login(self):
        """Log in from a second container with strict host key checking."""
        if self.ssh_dir is None:
            return
        for fx in self.ssh_fixtures():
            for user in dict.fromkeys([self.args.ssh_user, "labscan"]):
                code, out, err = run(
                    [
                        "docker", "run", "--rm", "--network", self.network, "--label", f"{LABEL_RUN}={self.run_id}",
                        "-v", f"{self.ssh_dir}:/lab-ssh:ro",
                        "--entrypoint", "ssh", self.image(fx),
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

    # ---- scanner ----------------------------------------------------------

    def scanner_env(self, fx: dict, mode: str) -> dict[str, str]:
        # Names the fixture and mode for lab/selftest's stand-in scanner.
        # The real scanner does not read these.
        return {"VSCAN_LAB_FIXTURE": fx["name"], "VSCAN_LAB_MODE": mode}

    def scanner_argv(self, fx: dict, mode: str, sub: list[str]) -> tuple[list[str], dict | None]:
        """Command line that runs the scanner with subcommand arguments `sub`.

        `sub` uses the placeholders {target} and {content} and, for ssh,
        the key and known_hosts flags are appended here.
        """
        labels = self.scanner_env(fx, mode)
        if mode == "docker":
            mapping = {"{target}": f"docker:{self.container(fx)}", "{content}": str(Path(self.args.content).resolve())}
            argv = [str(Path(self.args.binary).resolve())] + [mapping.get(a, a) for a in sub]
            return argv, {**os.environ, **labels}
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
        else:
            mapping = {"{target}": f"ssh://{self.args.ssh_user}@{fx['name']}:22", "{content}": "/content"}
            base += ["--network", self.network, "-v", f"{self.ssh_dir}:/lab-ssh:ro"]
            tail = ["--ssh-key", "/lab-ssh/id_ed25519", "--known-hosts", "/lab-ssh/known_hosts"]
        if self.args.image_entrypoint:
            base += ["--entrypoint", self.args.image_entrypoint]
        return base + [self.args.image] + [mapping.get(a, a) for a in sub] + tail, None

    def modes_for(self, fx: dict) -> list[str]:
        modes = []
        for mode in self.args.modes:
            if mode == "ssh" and not fx["ssh"]:
                continue
            if mode == "rootfs" and fx["name"] not in self.rootfs:
                continue
            if mode == "ssh" and self.ssh_dir is None:
                continue
            modes.append(mode)
        return modes

    def scan_all(self):
        detections = self.expected["detections"]
        reports_dir = self.out_dir / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        for fx in self.fixtures:
            name = fx["name"]
            entry = self.expected["fixtures"][name]
            if name in self.broken:
                for mode in [m for m in self.args.modes if m != "ssh" or fx["ssh"]]:
                    for det in detections:
                        exp = expected_for_mode(entry["verdicts"][det], mode)
                        self.record("verdict", name, ERROR, mode=mode, detection=det, expected=" | ".join(exp), got="not run", detail="the fixture failed an earlier step")
                continue
            for mode in self.modes_for(fx):
                expected = {det: expected_for_mode(entry["verdicts"][det], mode) for det in detections}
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
                    for det in detections:
                        self.record(
                            "verdict", name, ERROR, mode=mode, detection=det, expected=" | ".join(expected[det]),
                            got=f"exit {code}", detail=first_lines(err or out), seconds=seconds,
                        )
                    log(f"scan {name} [{mode}]: scanner exit {code}")
                    continue
                try:
                    report = parse_json_output(out)
                except ValueError as exc:
                    for det in detections:
                        self.record(
                            "verdict", name, ERROR, mode=mode, detection=det, expected=" | ".join(expected[det]),
                            got="no report", detail=f"stdout is not JSON ({exc}): {first_lines(out, 120)}", seconds=seconds,
                        )
                    continue
                recs = compare_report(report, detections, expected)
                # Exit code 1 if and only if an exposed or potential finding is listed.
                actionable = any(
                    isinstance(f, dict) and f.get("verdict") in ("exposed", "potential")
                    for t in report.get("targets", []) if isinstance(t, dict)
                    for f in t.get("findings", []) or []
                ) if isinstance(report, dict) else False
                want_code = 1 if actionable else 0
                recs.append(
                    {
                        "kind": "exit", "detection": "", "expected": f"exit {want_code}", "got": f"exit {code}",
                        "status": PASS if code == want_code else FAIL,
                        "detail": "" if code == want_code else "exit code does not match the findings in the report",
                    }
                )
                for r in recs:
                    self.record(r["kind"], name, r["status"], mode=mode, detection=r["detection"], expected=r["expected"], got=r["got"], detail=r["detail"], seconds=seconds if r is recs[0] else None)
                bad = sum(1 for r in recs if r["status"] in (FAIL, ERROR))
                log(f"scan {name} [{mode}]: {'ok' if not bad else str(bad) + ' problem(s)'} in {seconds:.1f} s")

                if not self.args.no_facts and entry["facts"]:
                    self.check_facts(fx, mode, entry["facts"], reports_dir)

    def check_facts(self, fx: dict, mode: str, want: dict, reports_dir: Path):
        name = fx["name"]
        argv, env = self.scanner_argv(fx, mode, ["facts", "--target", "{target}"])
        t0 = time.monotonic()
        code, out, err = run(argv, timeout=self.args.scan_timeout, env=env)
        seconds = time.monotonic() - t0
        (reports_dir / f"{name}.{mode}.facts.json").write_text(out, encoding="utf-8")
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
        for fx in self.fixtures:
            if fx["name"] in self.broken:
                log(f"observe {fx['name']}: skipped, the fixture is not in its declared state")
                continue
            dest = base / fx["name"]
            if dest.exists():
                remove_tree(dest)
            dest.mkdir(parents=True)
            Observer(self, fx, dest).capture()
            log(f"observe {fx['name']}: written to {dest}")

    # ---- cleanup ----------------------------------------------------------

    def cleanup(self):
        if self.args.keep:
            log("--keep: leaving containers, network and files in place")
            log(f"  containers: {' '.join(self.containers) or '(none)'}")
            log(f"  network:    {self.network if self.network_created else '(none)'}")
            log(f"  rootfs:     {self.rootfs_base}")
            log(f"  ssh files:  {self.ssh_dir or '(none)'}")
            return
        for name in self.containers:
            run(["docker", "rm", "-f", "-v", name], timeout=120)
        if self.network_created:
            run(["docker", "network", "rm", self.network], timeout=60)
        if self.rootfs_base.exists():
            remove_tree(self.rootfs_base)
        if self.ssh_dir is not None and self.ssh_dir.exists():
            remove_tree(self.ssh_dir)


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
        result = {PASS: "PASS", ALT: "PASS (alt)", FAIL: "FAIL", ERROR: "ERROR", SKIP: "SKIP"}[r["status"]]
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
    summary = {s: 0 for s in (PASS, ALT, FAIL, ERROR, SKIP)}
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
        description="Build the lab fixtures, scan them three ways and compare the verdicts with expected.yaml.",
    )
    p.add_argument("--binary", default=str(REPO_DIR / "bin" / "vscan"), help="scanner binary for the docker: target (default: bin/vscan)")
    p.add_argument("--image", default="vscan:dev", help="scanner container image for the rootfs: and ssh:// targets (default: vscan:dev)")
    p.add_argument("--content", default=str(REPO_DIR / "content"), help="content directory handed to --content (default: content)")
    p.add_argument("--fixtures", default="", help="comma-separated fixture names (default: all)")
    p.add_argument("--modes", default=",".join(MODES), help="comma-separated scan modes: docker, rootfs, ssh (default: all)")
    p.add_argument("--dry-run", action="store_true", help="do everything that needs no scanner: build, start, state, export, ssh login")
    p.add_argument("--observe", nargs="?", const=str(LAB_DIR / "observations"), default=None, metavar="DIR", help="record collector observations of every fixture (default DIR: lab/observations)")
    p.add_argument("--out", default=str(LAB_DIR / ".out"), help="output directory (default: lab/.out)")
    p.add_argument("--expected", default=str(LAB_DIR / "expected.yaml"), help="expected verdicts file")
    p.add_argument("--fixtures-file", default=str(LAB_DIR / "fixtures" / "fixtures.yaml"), help="fixture definitions; its directory is the build context")
    p.add_argument("--no-build", action="store_true", help="use fixture images that already exist")
    p.add_argument("--no-facts", action="store_true", help="skip the 'vscan facts' checks")
    p.add_argument("--keep", action="store_true", help="leave containers, network, exports and ssh files in place")
    p.add_argument("--purge", action="store_true", help="remove containers and networks left by earlier runs, then exit")
    p.add_argument("--scan-arg", action="append", default=[], metavar="ARG", help="extra argument for 'vscan scan' (repeatable)")
    p.add_argument("--ssh-user", default="root", help="account for ssh:// targets: root or labscan (default: root)")
    p.add_argument("--container-user", default="", metavar="UID:GID", help="user for the scanner container (default: the uid and gid running this script, so it can read the export and the key)")
    p.add_argument("--image-entrypoint", default="", help="override the scanner image entry point")
    p.add_argument("--image-prefix", default="vscan-lab", help="repository prefix of fixture images (default: vscan-lab)")
    p.add_argument("--build-proxy", default=None, metavar="URL", help="HTTPS proxy for fixture builds (default: $HTTPS_PROXY; '' for none)")
    p.add_argument("--build-ca", default=None, metavar="FILE", help="CA bundle for fixture builds behind a TLS-inspecting proxy (default: $LAB_CA_BUNDLE, or $SSL_CERT_FILE when a proxy is set)")
    p.add_argument("--build-network", default=None, metavar="NAME", help="docker build --network value (default: host when the proxy is on loopback)")
    p.add_argument("--build-timeout", type=int, default=900, help="seconds per fixture build")
    p.add_argument("--ready-timeout", type=int, default=90, help="seconds to wait for a fixture to become ready")
    p.add_argument("--scan-timeout", type=int, default=300, help="seconds per scanner run")
    args = p.parse_args(argv)
    args.modes = [m for m in args.modes.split(",") if m]
    for m in args.modes:
        if m not in MODES:
            p.error(f"unknown mode {m!r}")
    if args.ssh_user not in ("root", "labscan"):
        p.error("--ssh-user must be root or labscan")
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.purge:
        return purge()

    def on_term(signum, _frame):
        raise KeyboardInterrupt(f"signal {signum}")

    signal.signal(signal.SIGTERM, on_term)

    lab = None
    started = time.monotonic()
    try:
        fixtures = load_fixtures(Path(args.fixtures_file))
        expected = load_expected(Path(args.expected), [fx["name"] for fx in fixtures])
        if args.fixtures:
            wanted = [n for n in args.fixtures.split(",") if n]
            unknown = [n for n in wanted if n not in {fx["name"] for fx in fixtures}]
            if unknown:
                raise LabError(f"unknown fixture(s): {', '.join(unknown)}")
            fixtures = [fx for fx in fixtures if fx["name"] in wanted]
        lab = Lab(args, fixtures, expected)
        lab.out_dir.mkdir(parents=True, exist_ok=True)
        lab.preflight()

        phases = [("build", lab.build), ("start", lab.start), ("state", lab.check_state)]
        if "rootfs" in args.modes:
            phases += [("export", lab.export_rootfs), ("mount", lab.check_rootfs_mount)]
        if "ssh" in args.modes:
            phases += [("ssh setup", lab.setup_ssh), ("ssh login", lab.check_ssh_login)]
        if args.observe is not None:
            phases.append(("observe", lambda: lab.observe(Path(args.observe).resolve())))
        if not args.dry_run:
            phases.append(("scan", lab.scan_all))
        for label, func in phases:
            t0 = time.monotonic()
            func()
            lab.timings[label] = round(time.monotonic() - t0, 1)
    except LabError as exc:
        log(f"error: {exc}")
        if lab is not None:
            lab.cleanup()
        return 2
    except KeyboardInterrupt as exc:
        log(f"interrupted ({exc}); cleaning up")
        if lab is not None:
            lab.cleanup()
        return 2
    except BaseException:
        if lab is not None:
            lab.cleanup()
        raise

    lab.cleanup()
    lab.timings["total"] = round(time.monotonic() - started, 1)
    summary = summarise(lab.records)
    results = {
        "schema": "vscan-lab-results/1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dry_run": bool(args.dry_run),
        "modes": args.modes,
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
        f"{summary[ALT]} passed on an accepted alternative, {summary[FAIL]} failed, "
        f"{summary[ERROR]} errors, {summary[SKIP]} skipped. "
        f"Time {lab.timings['total']} s. Results: {results_path}"
    )
    return 0 if results["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
