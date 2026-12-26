#!/usr/bin/env python3
"""Unit tests for the parts of lab/e2e.py that need no Docker.

Run with:  python3 -m unittest -v lab/test_e2e.py   (from the repository root)
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402

LAB = Path(__file__).resolve().parent
DETS = ["CVE-A", "CVE-B", "CVE-C"]


def report(findings, counts, evaluated=3, error=None, skipped=None, failed=None):
    all_counts = {v: 0 for v in e2e.VERDICTS}
    all_counts.update(counts)
    target = {
        "target": "docker:x",
        "transport": "docker",
        "unknown": [],
        "findings": [{"id": i, "verdict": v} for i, v in findings],
        "counts": all_counts,
        "detections_evaluated": evaluated,
        "detections_failed": failed or [],
    }
    if error:
        target["error"] = error
    return {
        "content": {"detections_skipped": skipped or []},
        "targets": [target],
    }


def statuses(records, kind=None):
    return [(r["kind"], r["detection"], r["status"]) for r in records if kind is None or r["kind"] == kind]


class CompareReportTest(unittest.TestCase):
    def test_listed_and_unlisted_pass(self):
        exp = {"CVE-A": ["exposed"], "CVE-B": ["not_affected"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([("CVE-A", "exposed")], {"exposed": 1, "not_affected": 1, "not_applicable": 1}), DETS, exp)
        self.assertEqual(
            statuses(recs),
            [("verdict", "CVE-A", "pass"), ("verdict", "CVE-B", "pass"), ("verdict", "CVE-C", "pass"), ("counts", "", "pass")],
        )

    def test_wrong_listed_verdict_fails(self):
        exp = {"CVE-A": ["affected_not_exposed"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([("CVE-A", "exposed")], {"exposed": 1, "not_applicable": 2}), DETS, exp)
        self.assertEqual(statuses(recs, "verdict")[0], ("verdict", "CVE-A", "fail"))

    def test_expected_finding_missing_fails(self):
        exp = {"CVE-A": ["exposed"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([], {"not_applicable": 3}), DETS, exp)
        self.assertEqual(statuses(recs, "verdict")[0], ("verdict", "CVE-A", "fail"))
        # Three detections are unlisted but only two may be: the counts check fails too.
        self.assertEqual(statuses(recs, "counts"), [("counts", "", "fail")])

    def test_unexpected_finding_fails(self):
        exp = {"CVE-A": ["not_applicable"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([("CVE-A", "version_unknown")], {"version_unknown": 1, "not_applicable": 2}), DETS, exp)
        self.assertEqual(statuses(recs, "verdict")[0], ("verdict", "CVE-A", "fail"))

    def test_alternative_listed(self):
        exp = {"CVE-A": ["version_unknown", "exposed"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([("CVE-A", "exposed")], {"exposed": 1, "not_applicable": 2}), DETS, exp)
        self.assertEqual(statuses(recs)[0], ("verdict", "CVE-A", "alt"))
        self.assertEqual(statuses(recs, "counts"), [("counts", "", "pass")])

    def test_alternative_unlisted(self):
        # Preferred is a listed verdict, the accepted alternative is unlisted.
        exp = {"CVE-A": ["version_unknown", "not_affected"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([], {"not_affected": 1, "not_applicable": 2}), DETS, exp)
        self.assertEqual(statuses(recs)[0], ("verdict", "CVE-A", "alt"))
        self.assertEqual(statuses(recs, "counts"), [("counts", "", "pass")])

    def test_counts_swap_is_caught(self):
        # Expected one not_affected and two not_applicable; the report says three not_applicable.
        exp = {"CVE-A": ["not_affected"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([], {"not_applicable": 3}), DETS, exp)
        self.assertEqual(statuses(recs, "counts"), [("counts", "", "fail")])

    def test_counts_range_with_alternatives(self):
        exp = {"CVE-A": ["not_affected", "not_applicable"], "CVE-B": ["not_applicable"], "CVE-C": ["not_affected"]}
        for na, np_, ok in ((1, 2, True), (2, 1, True), (0, 3, False), (3, 0, False)):
            recs = e2e.compare_report(report([], {"not_affected": na, "not_applicable": np_}), DETS, exp)
            self.assertEqual(statuses(recs, "counts")[0][2], "pass" if ok else "fail", (na, np_))

    def test_extra_detections_total_only(self):
        exp = {"CVE-A": ["exposed"], "CVE-B": ["not_applicable"], "CVE-C": ["not_affected"]}
        # Ten detections evaluated: three of ours, one other that is listed, six others unlisted.
        findings = [("CVE-A", "exposed"), ("CVE-X", "version_unknown")]
        good = report(findings, {"exposed": 1, "version_unknown": 1, "not_affected": 3, "not_applicable": 5}, evaluated=10)
        recs = e2e.compare_report(good, DETS, exp)
        self.assertEqual(statuses(recs, "counts"), [("counts", "", "pass")])
        self.assertEqual(statuses(recs, "other"), [("other", "", "skip")])
        self.assertIn("CVE-X=version_unknown", [r for r in recs if r["kind"] == "other"][0]["detail"])
        # One unlisted verdict too few.
        bad = report(findings, {"exposed": 1, "version_unknown": 1, "not_affected": 3, "not_applicable": 4}, evaluated=10)
        self.assertEqual(statuses(e2e.compare_report(bad, DETS, exp), "counts"), [("counts", "", "fail")])
        # CVE-C must be not_affected, so zero not_affected cannot be right.
        bad = report(findings, {"exposed": 1, "version_unknown": 1, "not_affected": 0, "not_applicable": 8}, evaluated=10)
        self.assertEqual(statuses(e2e.compare_report(bad, DETS, exp), "counts"), [("counts", "", "fail")])

    def test_report_that_lists_every_finding(self):
        # With a scanner option that lists not_affected and not_applicable,
        # every verdict is compared directly and nothing is left to the counts.
        exp = {"CVE-A": ["exposed"], "CVE-B": ["not_applicable"], "CVE-C": ["not_affected"]}
        full = report(
            [("CVE-A", "exposed"), ("CVE-B", "not_applicable"), ("CVE-C", "not_affected")],
            {"exposed": 1, "not_affected": 1, "not_applicable": 1},
        )
        recs = e2e.compare_report(full, DETS, exp)
        self.assertEqual([r["got"] for r in recs if r["kind"] == "verdict"], ["exposed", "not_applicable", "not_affected"])
        self.assertTrue(all(r["status"] == "pass" for r in recs))
        swapped = report(
            [("CVE-A", "exposed"), ("CVE-B", "not_affected"), ("CVE-C", "not_applicable")],
            {"exposed": 1, "not_affected": 1, "not_applicable": 1},
        )
        recs = e2e.compare_report(swapped, DETS, exp)
        self.assertEqual([r["status"] for r in recs if r["kind"] == "verdict"], ["pass", "fail", "fail"])

    def test_fewer_detections_evaluated_fails(self):
        exp = {"CVE-A": ["exposed"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([("CVE-A", "exposed")], {"exposed": 1, "not_applicable": 1}, evaluated=2), DETS, exp)
        self.assertEqual(statuses(recs, "counts"), [("counts", "", "fail")])

    def test_skipped_and_failed_detections_fail(self):
        exp = {"CVE-A": ["not_applicable"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(
            report([], {"not_applicable": 1}, evaluated=1, skipped=[{"id": "CVE-A", "reason": "lint"}], failed=[{"id": "CVE-B", "reason": "x"}]),
            DETS,
            exp,
        )
        self.assertEqual(statuses(recs, "verdict")[:2], [("verdict", "CVE-A", "fail"), ("verdict", "CVE-B", "fail")])

    def test_target_error_and_bad_shapes(self):
        exp = {d: ["not_applicable"] for d in DETS}
        recs = e2e.compare_report(report([], {}, error="connection refused"), DETS, exp)
        self.assertEqual(statuses(recs), [("scan", "", "error")])
        self.assertEqual(statuses(e2e.compare_report({"targets": []}, DETS, exp)), [("scan", "", "error")])
        self.assertEqual(statuses(e2e.compare_report([], DETS, exp)), [("scan", "", "error")])

    def test_conflicting_duplicate_findings_fail(self):
        exp = {"CVE-A": ["exposed"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        recs = e2e.compare_report(report([("CVE-A", "exposed"), ("CVE-A", "potential")], {"exposed": 1, "potential": 1, "not_applicable": 2}), DETS, exp)
        self.assertEqual(statuses(recs, "verdict")[0], ("verdict", "CVE-A", "fail"))


    def test_exposure_unknown_must_name_the_missing_facts(self):
        exp = {"CVE-A": ["affected_exposure_unknown"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        counts = {"affected_exposure_unknown": 1, "not_applicable": 2}
        rep = report([("CVE-A", "affected_exposure_unknown")], counts)
        finding = rep["targets"][0]["findings"][0]
        for facts, wanted, status in (
            (None, [], "fail"),
            ([], [], "fail"),
            (["proc.sshd"], [], "pass"),
            (["proc.sshd"], ["kv./etc/x"], "fail"),
            (["kv./etc/x", "proc.sshd"], ["kv./etc/x"], "pass"),
        ):
            finding["missing_facts"] = facts
            recs = e2e.compare_report(rep, DETS, exp, {"CVE-A": wanted})
            self.assertEqual(statuses(recs, "verdict")[0], ("verdict", "CVE-A", status), (facts, wanted))
        # The rule must not turn a wrong verdict into a different failure.
        wrong = {"CVE-A": ["exposed"], "CVE-B": ["not_applicable"], "CVE-C": ["not_applicable"]}
        finding["missing_facts"] = []
        self.assertEqual(statuses(e2e.compare_report(rep, DETS, wrong), "verdict")[0], ("verdict", "CVE-A", "fail"))


def http_report(findings, counts=None, evaluated=1, confidence="remote_banner", **kwargs):
    if counts is None:
        counts = {"potential": sum(1 for _, v in findings if v == "potential")}
    rep = report(findings, counts, evaluated=evaluated, **kwargs)
    for f in rep["targets"][0]["findings"]:
        f["confidence"] = confidence
    return rep


class CompareHttpReportTest(unittest.TestCase):
    """CVE-A has a probe, CVE-B and CVE-C have none."""

    def compare(self, rep, want):
        return statuses(e2e.compare_http_report(rep, DETS, {"CVE-A": want}))

    def test_expected_results_pass(self):
        ok = [("verdict", "CVE-A", "pass"), ("counts", "", "pass")]
        self.assertEqual(self.compare(http_report([("CVE-A", "potential")]), "potential"), ok)
        self.assertEqual(self.compare(http_report([]), "none"), ok)

    def test_detections_without_a_probe_may_be_counted_or_not(self):
        ok = [("verdict", "CVE-A", "pass"), ("counts", "", "pass")]
        self.assertEqual(self.compare(http_report([], {"not_applicable": 2}, evaluated=3), "none"), ok)

    def test_missed_and_false_findings_fail(self):
        self.assertEqual(self.compare(http_report([]), "potential")[0], ("verdict", "CVE-A", "fail"))
        self.assertEqual(self.compare(http_report([("CVE-A", "potential")]), "none")[0], ("verdict", "CVE-A", "fail"))

    def test_a_probe_yields_potential_only(self):
        recs = self.compare(http_report([("CVE-A", "exposed")], {"exposed": 1}), "potential")
        self.assertEqual(recs, [("verdict", "CVE-A", "fail"), ("counts", "", "fail")])
        recs = self.compare(http_report([], {"not_affected": 1}), "none")
        self.assertEqual(recs, [("verdict", "CVE-A", "pass"), ("counts", "", "fail")])
        recs = self.compare(http_report([("CVE-A", "potential")], confidence="local"), "potential")
        self.assertEqual(recs[0], ("verdict", "CVE-A", "fail"))

    def test_finding_without_a_probe_fails(self):
        recs = self.compare(http_report([("CVE-A", "potential"), ("CVE-B", "potential")]), "potential")
        self.assertEqual(recs, [("verdict", "CVE-A", "pass"), ("verdict", "CVE-B", "fail"), ("counts", "", "pass")])

    def test_probe_that_was_not_run_fails(self):
        self.assertEqual(self.compare(http_report([], evaluated=0), "none")[-1], ("counts", "", "fail"))
        self.assertEqual(self.compare(http_report([], failed=[{"id": "CVE-A", "reason": "x"}]), "none")[0], ("verdict", "CVE-A", "fail"))
        self.assertEqual(self.compare(http_report([], error="connection refused"), "none"), [("scan", "", "error")])

    def test_other_detections_are_shown(self):
        recs = self.compare(http_report([("CVE-X", "potential")], evaluated=2), "none")
        self.assertEqual(recs, [("verdict", "CVE-A", "pass"), ("other", "", "skip"), ("counts", "", "pass")])


class AccessLogTest(unittest.TestCase):
    LOG = (
        "/docker-entrypoint.sh: Configuration complete; ready for start up\n"
        '172.18.0.5 - - [25/Dec/2026:00:31:58 +0000] "GET / HTTP/1.1" 200 612 "-" "provaset/0.1.0" "-"\n'
        '172.18.0.5 - - [25/Dec/2026:00:31:59 +0000] "HEAD /x HTTP/1.0" 404 0 "-" "provaset/0.1.0"\n'
    )

    def test_parse(self):
        self.assertEqual(e2e.access_log_requests(self.LOG), ["GET /", "HEAD /x"])
        self.assertEqual(e2e.access_log_requests(""), [])

    def test_judge(self):
        self.assertEqual(e2e.judge_requests(["GET /", "GET /", "HEAD /x"], 3), (True, "GET / x2, HEAD /x x1", ""))
        self.assertFalse(e2e.judge_requests([], 3)[0])
        self.assertFalse(e2e.judge_requests(["GET /"] * 4, 3)[0])
        self.assertFalse(e2e.judge_requests(["GET /", "POST /"], 3)[0])

    def test_garbage_is_not_a_safe_request(self):
        line = '172.18.0.5 - - [25/Dec/2026:00:31:58 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"\n'
        requests = e2e.access_log_requests(line)
        self.assertEqual(len(requests), 1)
        self.assertFalse(e2e.judge_requests(requests, 3)[0])


class SubsetTest(unittest.TestCase):
    def test_subset(self):
        actual = {"os": {"id": "debian", "version_id": "12", "family": "debian"}, "pkg": {"a": {"version": "1:2-3", "arch": "amd64"}}}
        self.assertEqual(e2e.subset_mismatches({"os": {"id": "debian"}, "pkg": {"a": {"version": "1:2-3"}}}, actual), [])
        self.assertEqual(len(e2e.subset_mismatches({"os": {"id": "alpine"}}, actual)), 1)
        self.assertEqual(e2e.subset_mismatches({"pkg": {"b": {"version": "1"}}}, actual), ["pkg.b: missing"])
        self.assertEqual(len(e2e.subset_mismatches({"os": {"id": {"x": 1}}}, actual)), 1)

    def test_any_of(self):
        want = {"v": {"any_of": ["1-2", "0:1-2"]}}
        self.assertEqual(e2e.subset_mismatches(want, {"v": "0:1-2"}), [])
        self.assertEqual(len(e2e.subset_mismatches(want, {"v": "1-3"})), 1)
        self.assertEqual(e2e.count_values({"a": {"b": 1, "c": {"any_of": [1, 2]}}, "d": "x"}), 3)


class SmallHelpersTest(unittest.TestCase):
    def test_parse_os_release(self):
        text = '# c\nID=debian\nVERSION_ID="12"\nPRETTY_NAME=\'X Y\'\nbroken line\n'
        self.assertEqual(e2e.parse_os_release(text), {"ID": "debian", "VERSION_ID": "12", "PRETTY_NAME": "X Y"})

    def test_proxy_is_loopback(self):
        self.assertTrue(e2e.proxy_is_loopback("http://127.0.0.1:3128"))
        self.assertTrue(e2e.proxy_is_loopback("http://localhost:3128"))
        self.assertFalse(e2e.proxy_is_loopback("http://proxy.example:3128"))
        self.assertFalse(e2e.proxy_is_loopback(""))

    def test_clean_member_name(self):
        self.assertEqual(e2e._clean_member_name("./etc/passwd"), "etc/passwd")
        self.assertEqual(e2e._clean_member_name("usr/lib/systemd/system/a\\x2db.slice"), "usr/lib/systemd/system/a\\x2db.slice")
        self.assertEqual(e2e._clean_member_name("./"), "")
        self.assertIsNone(e2e._clean_member_name("/etc/passwd"))
        self.assertIsNone(e2e._clean_member_name("a/../b"))
        self.assertIsNone(e2e._clean_member_name("../b"))

    def test_parse_json_output(self):
        self.assertEqual(e2e.parse_json_output(' {"a": 1}\n'), {"a": 1})
        with self.assertRaises(ValueError):
            e2e.parse_json_output("")
        with self.assertRaises(ValueError):
            e2e.parse_json_output("warning\n{}")

    def test_print_table(self):
        out = io.StringIO()
        e2e.print_table(
            [
                {"kind": "verdict", "fixture": "f", "mode": "docker", "detection": "CVE-A", "expected": "exposed", "got": "exposed", "status": "pass", "detail": ""},
                {"kind": "counts", "fixture": "f", "mode": "docker", "detection": "", "expected": "x", "got": "y", "status": "fail", "detail": "why"},
            ],
            out,
        )
        text = out.getvalue()
        self.assertIn("PASS", text)
        self.assertIn("FAIL", text)
        self.assertIn("      why", text)


def make_tar(members) -> io.BytesIO:
    """members: (name, type, payload or link, mode)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, kind, data, mode in members:
            info = tarfile.TarInfo(name)
            info.mode = mode
            info.uid = os.getuid()
            info.gid = os.getgid()
            info.mtime = 1_700_000_000
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = data
                tar.addfile(info)
            elif kind == "hard":
                info.type = tarfile.LNKTYPE
                info.linkname = data
                tar.addfile(info)
            elif kind == "chr":
                info.type = tarfile.CHRTYPE
                tar.addfile(info)
            else:
                payload = data.encode()
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
    buf.seek(0)
    return buf


class ExtractRootfsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="provaset-lab-test-"))
        self.addCleanup(e2e.remove_tree, self.tmp)

    def test_extract_keeps_links_and_modes(self):
        dest = self.tmp / "root"
        dest.mkdir()
        tar = make_tar(
            [
                ("usr", "dir", None, 0o755),
                ("usr/lib", "dir", None, 0o555),  # read-only directory with content
                ("usr/lib/os-release", "file", "ID=debian\nVERSION_ID=\"12\"\n", 0o644),
                ("etc", "dir", None, 0o755),
                ("etc/os-release", "sym", "../usr/lib/os-release", 0o777),
                ("etc/abs-link", "sym", "/usr/lib/os-release", 0o777),
                ("etc/secret", "file", "x", 0o600),
                ("usr/bin", "dir", None, 0o755),
                ("usr/bin/su", "file", "elf", 0o4755),
                ("usr/bin/su2", "hard", "usr/bin/su", 0o4755),
                ("dev", "dir", None, 0o755),
                ("dev/null", "chr", None, 0o666),
                ("etc/systemd", "dir", None, 0o755),
                ("etc/systemd/a\\x2db.slice", "file", "", 0o644),
            ]
        )
        stats = e2e.extract_rootfs(tar, dest)
        self.assertEqual(stats["skipped"], 1)
        self.assertFalse((dest / "dev" / "null").exists())
        self.assertEqual(os.readlink(dest / "etc" / "os-release"), "../usr/lib/os-release")
        self.assertEqual(os.readlink(dest / "etc" / "abs-link"), "/usr/lib/os-release")
        self.assertEqual(stat.S_IMODE((dest / "etc" / "secret").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((dest / "usr" / "lib").stat().st_mode), 0o555)
        # set-uid is cleared
        self.assertEqual(stat.S_IMODE((dest / "usr" / "bin" / "su").stat().st_mode), 0o755)
        self.assertTrue(os.path.samefile(dest / "usr" / "bin" / "su", dest / "usr" / "bin" / "su2"))
        self.assertTrue((dest / "etc" / "systemd" / "a\\x2db.slice").is_file())
        # Symlinks are resolved inside the root, never against the host.
        self.assertIn(b"ID=debian", e2e.read_in_root(dest, "etc/os-release"))
        self.assertIn(b"ID=debian", e2e.read_in_root(dest, "etc/abs-link"))
        self.assertEqual(e2e.parse_os_release(e2e.read_in_root(dest, "/etc/os-release").decode())["VERSION_ID"], "12")

    def test_refuses_dotdot(self):
        dest = self.tmp / "root"
        dest.mkdir()
        with self.assertRaises(e2e.LabError):
            e2e.extract_rootfs(make_tar([("../evil", "file", "x", 0o644)]), dest)
        self.assertFalse((self.tmp / "evil").exists())

    def test_refuses_write_through_symlink(self):
        dest = self.tmp / "root"
        dest.mkdir()
        outside = self.tmp / "outside"
        outside.mkdir()
        tar = make_tar([("link", "sym", str(outside), 0o777), ("link/evil", "file", "x", 0o644)])
        with self.assertRaises(e2e.LabError):
            e2e.extract_rootfs(tar, dest)
        self.assertEqual(list(outside.iterdir()), [])

    def test_read_in_root_does_not_escape(self):
        dest = self.tmp / "root"
        (dest / "etc").mkdir(parents=True)
        (self.tmp / "host-secret").write_text("host")
        os.symlink("../../host-secret", dest / "etc" / "up")
        os.symlink("/etc/missing", dest / "etc" / "dangling")
        with self.assertRaises(OSError):
            e2e.read_in_root(dest, "etc/up")
        with self.assertRaises(OSError):
            e2e.read_in_root(dest, "etc/dangling")


class WorkersTest(unittest.TestCase):
    """Running fixtures in parallel, and stopping them."""

    def lab(self, count: int, jobs: int) -> e2e.Lab:
        args = argparse.Namespace(out=tempfile.gettempdir(), container_user="0:0", jobs=jobs)
        return e2e.Lab(args, [{"name": f"f{i}"} for i in range(count)], {})

    def setUp(self):
        self.addCleanup(e2e.CHILDREN.allow)

    def test_output_is_in_fixture_order_and_jobs_is_a_limit(self):
        lab = self.lab(9, 3)
        lock = threading.Lock()
        active, peak, finished = 0, 0, []

        def work(fx):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            # The first fixture is the slowest one.
            time.sleep(0.15 if fx["name"] == "f0" else 0.02)
            lab.record("state", fx["name"], e2e.PASS, detection="a")
            e2e.log(f"line of {fx['name']}")
            lab.record("state", fx["name"], e2e.PASS, detection="b")
            with lock:
                active -= 1
                finished.append(fx["name"])

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            lab.per_fixture(lab.fixtures, work)
        names = [fx["name"] for fx in lab.fixtures]
        self.assertNotEqual(finished, names)
        self.assertEqual([(r["fixture"], r["detection"]) for r in lab.records], [(n, d) for n in names for d in "ab"])
        self.assertEqual(err.getvalue().splitlines(), [f"[lab] line of {n}" for n in names])
        self.assertEqual(peak, 3)

    def test_a_failure_stops_the_other_commands(self):
        lab = self.lab(3, 3)

        def work(fx):
            if fx["name"] == "f0":
                time.sleep(0.2)
                raise e2e.LabError("broken")
            e2e.run(["sleep", "30"])

        t0 = time.monotonic()
        with self.assertRaisesRegex(e2e.LabError, "broken"):
            lab.per_fixture(lab.fixtures, work)
        self.assertLess(time.monotonic() - t0, 10)
        with self.assertRaises(e2e.LabError):
            e2e.run(["true"])
        e2e.CHILDREN.allow()
        self.assertEqual(e2e.run(["true"])[0], 0)

    def test_run(self):
        self.assertEqual(e2e.run(["sh", "-c", "cat; echo e >&2; exit 3"], input_bytes=b"in"), (3, "in", "e\n"))
        self.assertEqual(e2e.run(["/no/such/command"])[0], 127)
        # A timeout ends the whole process group, not only the first process.
        t0 = time.monotonic()
        code, out, err = e2e.run(["sh", "-c", "echo started; sleep 30 & wait"], timeout=0.3)
        self.assertEqual((code, out), (124, "started\n"))
        self.assertIn("timed out", err)
        self.assertLess(time.monotonic() - t0, 10)


class LoadExpectedTest(unittest.TestCase):
    def load(self, verdict: dict | None, http: bool, **entry):
        verdicts = {} if verdict is None else {"CVE-A": {"live": "exposed", "rootfs": "exposed", "why": "x", **verdict}}
        doc = {"detections": ["CVE-A"], "fixtures": {"f": {"verdicts": verdicts, **entry}}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "expected.yaml"
            path.write_text(json.dumps(doc))
            return e2e.load_expected(path, [{"name": "f", "http": {"port": 80} if http else None}])

    def test_http(self):
        self.assertEqual(self.load({"http": "none"}, True)["fixtures"]["f"]["verdicts"]["CVE-A"]["http"], "none")
        for verdict, http in (({"http": "potential"}, False), ({}, True), ({"http": "not_affected"}, True), ({"http": "exposed"}, True)):
            with self.assertRaises(e2e.LabError, msg=(verdict, http)):
                self.load(verdict, http)

    def test_the_rest_and_the_optional_parts(self):
        rest = {"live": "not_applicable", "rootfs": "not_applicable", "why": "nothing it names is installed"}
        got = self.load(None, False, rest=rest, other={"PLATFORM-EOL": "exposed"}, secrets=True, feed={"affected": {"CVE-2099-0001": {"a": None}}})["fixtures"]["f"]
        self.assertEqual(got["verdicts"]["CVE-A"]["live"], ["not_applicable"])
        self.assertEqual((got["other"], got["secrets"], got["feed"]["affected"]), ({"PLATFORM-EOL": "exposed"}, True, {"CVE-2099-0001": {"a": None}}))
        self.assertEqual((got["feed"]["undetermined"], got["feed"]["incomplete"]), ([], []))
        # A live scan says the same as an offline one, unless the file has another list for it.
        said = {"incomplete": ["x"], "not_checked": ["y"]}
        for live, want in (({}, said), ({"incomplete": ["z"]}, {**said, "incomplete": ["z"]}), ({"not_checked": []}, {**said, "not_checked": []})):
            feed = self.load(None, False, rest=rest, feed={**said, "live": live})["fixtures"]["f"]["feed"]
            self.assertEqual({k: v for k, v in e2e.feed_in("ssh", feed).items() if k in said}, want)
            self.assertEqual({k: v for k, v in e2e.feed_in("rootfs", feed).items() if k in said}, said)
        self.assertIsNone(self.load({}, False)["fixtures"]["f"]["feed"])
        for bad in ({"feed": {"afected": {}}}, {"feed": []}, {"feed": {"live": {"gone": []}}}, {"feed": {"live": {"absent": ["CVE-2099-0002"]}}}, {"feed": {"not_checked": "x"}}, {"other": ["PLATFORM-EOL"]}, {"other": {"PLATFORM-EOL": "bad"}}, {"requested": {"offline": {}}}, {"sekrets": True}):
            with self.assertRaises(e2e.LabError, msg=bad):
                self.load({}, False, **bad)
        for rest in ({}, {"rest": {"live": "exposed", "rootfs": "exposed"}}):  # nothing for CVE-A, and no reason
            with self.assertRaises(e2e.LabError):
                self.load(None, False, **rest)

    def test_unknown_keys_and_missing_facts(self):
        self.assertEqual(self.load({"missing_facts": ["proc.x"]}, False)["fixtures"]["f"]["verdicts"]["CVE-A"]["missing_facts"], ["proc.x"])
        for verdict in ({"offline": "exposed"}, {"missing_facts": []}, {"missing_facts": "proc.x"}):
            with self.assertRaises(e2e.LabError, msg=verdict):
                self.load(verdict, False)


def rows_report(findings, counts, incomplete=()):
    r = report([], counts, evaluated=3)
    t = r["targets"][0]
    t["findings"] = findings
    t["incomplete"] = list(incomplete)
    return r


def row(cve, *affected, verdict="exposed", kev=False):
    return {"id": cve, "kind": "rows", "verdict": verdict, "kev": kev, "affected": [dict(zip(("source", "fixed_version", "module"), a)) for a in affected]}


class CompareFeedTest(unittest.TestCase):
    """Findings from version rows, which no detection made."""

    EXP = {"CVE-A": ["not_applicable"], "CVE-B": ["not_affected"], "CVE-C": ["not_applicable"]}
    FEED = {
        "affected": {"CVE-1": {"openssl": "1.1", "nodejs (nodejs:18)": None}, "CVE-2": {"curl": "8"}},
        "undetermined": ["CVE-3"], "not_affected": ["CVE-4", "CVE-5"], "known_exploited": ["CVE-2"], "incomplete": ["no row data"], "not_checked": [],
        "live": {"absent": [], "incomplete": [], "not_checked": []},
    }
    FINDINGS = [
        row("CVE-1", ("openssl", "1.1"), ("nodejs", "", "nodejs:18")), row("CVE-2", ("curl", "8"), kev=True), row("CVE-3", verdict="version_unknown"),
    ]
    COUNTS = {"exposed": 2, "version_unknown": 1, "not_affected": 3, "not_applicable": 2}

    def run_it(self, findings=None, counts=None, incomplete=("there is no row data for x",), feed=None, other=None):
        rep = rows_report(self.FINDINGS if findings is None else findings, self.COUNTS if counts is None else counts, incomplete)
        return e2e.compare_report(rep, DETS, self.EXP, feed=self.FEED if feed is None else feed, other=other)

    def test_everything_as_expected(self):
        recs = self.run_it()
        self.assertEqual({r["status"] for r in recs}, {e2e.PASS}, recs)
        self.assertEqual([r["detection"] for r in recs if r["kind"] == "rows"], ["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "no other finding"])

    def failed(self, **kwargs):
        return [r["detection"] or r["kind"] for r in self.run_it(**kwargs) if r["status"] == e2e.FAIL]

    def test_every_difference_is_seen(self):
        one, two, three = self.FINDINGS
        self.assertEqual(self.failed(findings=[two, three]), ["CVE-1"])
        self.assertEqual(self.failed(findings=[row("CVE-1", ("openssl", "1.1")), two, three]), ["CVE-1"])
        self.assertEqual(self.failed(findings=[row("CVE-1", ("openssl", "1.2"), ("nodejs", "", "nodejs:18")), two, three]), ["CVE-1"])
        self.assertEqual(self.failed(findings=[row("CVE-1", ("openssl", "1.1"), ("nodejs", "", "nodejs:20")), two, three]), ["CVE-1"])
        self.assertEqual(self.failed(findings=[one, row("CVE-2", ("curl", "8")), three]), ["CVE-2"])  # not marked as exploited
        self.assertEqual(self.failed(findings=[one, two]), ["CVE-3"])
        self.assertEqual(self.failed(findings=[one, two, {**three, "verdict": "exposed"}]), ["CVE-3"])
        self.assertEqual(self.failed(findings=[one, two, three, row("CVE-4", ("a", "1"))]), ["CVE-4"])
        self.assertEqual(self.failed(findings=[one, two, three, row("CVE-9", ("a", "1"))]), ["no other finding"])
        self.assertEqual(self.failed(findings=[one, one, two, three]), ["CVE-1"])
        self.assertEqual(self.failed(findings=[{**one, "kind": "detection"}, two, three]), ["CVE-1"])

    def test_counts_and_sentences(self):
        self.assertEqual(self.failed(counts={**self.COUNTS, "not_affected": 1}), ["counts"])
        self.assertEqual(self.failed(counts={**self.COUNTS, "not_affected": 4}), ["counts"])
        self.assertEqual(self.failed(incomplete=[]), ["incomplete"])
        self.assertEqual(self.failed(incomplete=["there is no row data for x", "and something else"]), ["incomplete"])

    def test_packages_that_were_not_checked(self):
        rep = rows_report(self.FINDINGS, self.COUNTS, ("there is no row data for x",))
        rep["targets"][0]["row_data"] = {"not_checked": [{"package": "running kernel", "reason": "it has no package"}]}
        for named, status in (([], e2e.FAIL), (["running kernel"], e2e.PASS), (["running kernel", "linux"], e2e.FAIL)):
            recs = e2e.compare_report(rep, DETS, self.EXP, feed={**self.FEED, "not_checked": named})
            self.assertEqual([r["status"] for r in recs if r["kind"] == "not_checked"], [status], named)

    def test_a_live_scan_does_not_check_the_kernel_of_the_fixture(self):
        live = {"absent": ["CVE-1", "CVE-2", "CVE-3", "CVE-4"], "incomplete": ["no row data", "the kernel"], "not_checked": ["running kernel"]}
        feed = {**self.FEED, "live": live}
        feed["incomplete"] = ["no row data", "it is not known which kernel runs"]
        self.assertEqual(e2e.feed_in("rootfs", feed), feed)
        self.assertIsNone(e2e.feed_in("docker", None))
        for mode in ("docker", "ssh"):
            got = e2e.feed_in(mode, feed)
            self.assertEqual((got["affected"], got["undetermined"], got["not_affected"], got["known_exploited"]), ({}, [], ["CVE-5"], []))
            self.assertEqual((got["incomplete"], got["not_checked"]), (["no row data", "the kernel"], ["running kernel"]))
            # A CVE that is still listed is an error.
            rep = rows_report([self.FINDINGS[0]], {"exposed": 1, "not_affected": 2, "not_applicable": 2}, ("no row data", "the kernel that runs"))
            rep["targets"][0]["row_data"] = {"not_checked": [{"package": "running kernel"}]}
            recs = e2e.compare_report(rep, DETS, self.EXP, feed=got)
            self.assertEqual([r["detection"] for r in recs if r["status"] == e2e.FAIL], ["no other finding"])

    def test_findings_of_other_kinds(self):
        eol = {"id": "PLATFORM-EOL", "kind": "platform", "verdict": "exposed"}
        with_eol = {**self.COUNTS, "exposed": 3}
        self.assertEqual(self.failed(findings=self.FINDINGS + [eol], counts=with_eol), ["no other finding"])
        self.assertEqual(self.failed(findings=self.FINDINGS + [eol], counts=with_eol, other={"PLATFORM-EOL": "exposed"}), [])
        self.assertEqual(self.failed(other={"PLATFORM-EOL": "exposed"}), ["PLATFORM-EOL"])
        # Without rows: a finding nobody expects is shown, an expected one is judged.
        plain = rows_report([eol], {"exposed": 1, "not_affected": 1, "not_applicable": 2})
        self.assertEqual([r["status"] for r in e2e.compare_report(plain, DETS, self.EXP) if r["kind"] == "other"], [e2e.SKIP])
        self.assertEqual([r["status"] for r in e2e.compare_report(plain, DETS, self.EXP, other={"PLATFORM-EOL": "exposed"}) if r["kind"] == "other"], [e2e.PASS])
        self.assertEqual([r["status"] for r in e2e.compare_report(plain, DETS, self.EXP, other={"PLATFORM-EOL": "potential"}) if r["kind"] == "other"], [e2e.FAIL])


class FullDiskTest(unittest.TestCase):
    def test_a_full_disk_is_an_error_message_and_not_a_traceback(self):
        def full(*_):
            raise OSError(28, "No space left on device")

        cleaned = []
        saved = e2e.Lab.preflight, e2e.Lab.cleanup
        e2e.Lab.preflight, e2e.Lab.cleanup = full, lambda self: cleaned.append(True)
        try:
            with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
                self.assertEqual(e2e.main(["--dry-run", "--out", tmp]), 2)
        finally:
            e2e.Lab.preflight, e2e.Lab.cleanup = saved
        self.assertIn("No space left on device", out.getvalue())
        self.assertEqual(cleaned, [True])


class MarkerTest(unittest.TestCase):
    def test_a_secret_in_any_output_is_found(self):
        m = e2e.SECRET_MARKER
        self.assertEqual(e2e.outputs_with_marker({"report": "clean", "facts": "{}"}), [])
        self.assertEqual(e2e.outputs_with_marker({"report": "clean", "facts": f"x{m}y", "table": m.lower()}), ["facts", "table"])


class ConfigFilesTest(unittest.TestCase):
    """The committed fixtures.yaml and expected.yaml are consistent."""

    def setUp(self):
        self.fixtures = e2e.load_fixtures(LAB / "fixtures" / "fixtures.yaml")
        self.expected = e2e.load_expected(LAB / "expected.yaml", self.fixtures)
        self.content = {p.stem: json.loads(p.read_text()) for p in (LAB.parent / "content" / "detections").glob("*.json")}

    def test_every_fixture_has_every_detection(self):
        self.assertEqual(sorted(self.expected["detections"]), sorted(self.content))
        self.assertEqual(len(self.expected["detections"]), 7)
        for fx in self.fixtures:
            verdicts = self.expected["fixtures"][fx["name"]]["verdicts"]
            self.assertEqual(sorted(verdicts), sorted(self.expected["detections"]))
            for det, v in verdicts.items():
                self.assertTrue(v["why"], (fx["name"], det))

    def test_required_states_are_present(self):
        names = {f["name"] for f in self.fixtures}
        for required in (
            "ssh-vuln", "ssh-fixed", "ssh-vuln-lgt0", "ssh-vuln-off",
            "ssh-vuln-other-name", "ssh-vuln-own-socket", "ssh-vuln-lgt0-late", "ssh-vuln-lgt0-own-socket",
            "cups-vuln", "cups-fixed", "cups-vuln-off", "cups-vuln-other-conf", "cups-vuln-systemd",
            "nginx-vuln-on", "nginx-vuln-off", "nginx-fixed-on", "nginx-vuln-second-conf", "nginx-own-unit",
            "alpine", "rpm",
        ):
            self.assertIn(required, names)
        self.assertEqual([f["name"] for f in self.fixtures if f["ssh"]], ["ssh-vuln", "ssh-fixed", "ssh-vuln-lgt0"])

    def test_core_expectations(self):
        fx = self.expected["fixtures"]
        self.assertEqual(fx["ssh-vuln"]["verdicts"]["CVE-2024-6387"]["live"], ["exposed"])
        self.assertEqual(fx["ssh-fixed"]["verdicts"]["CVE-2024-6387"]["live"], ["not_affected"])
        self.assertEqual(fx["ssh-vuln-lgt0"]["verdicts"]["CVE-2024-6387"]["live"], ["affected_not_exposed"])
        # Offline nobody knows which servers run, so a setting proves nothing.
        self.assertEqual(fx["ssh-vuln-lgt0"]["verdicts"]["CVE-2024-6387"]["rootfs"], ["exposed"])
        # A second server, one with another name and one that was not restarted.
        for name in ("ssh-vuln-other-name", "ssh-vuln-own-socket", "ssh-vuln-lgt0-late", "ssh-vuln-lgt0-own-socket"):
            self.assertEqual(fx[name]["verdicts"]["CVE-2024-6387"]["live"], ["exposed"], name)
        for name in ("nginx-vuln-second-conf", "nginx-own-unit"):
            self.assertEqual(fx[name]["verdicts"]["CVE-2021-23017"]["live"], ["exposed"], name)
            self.assertNotIn("affected_not_exposed", fx[name]["verdicts"]["CVE-2021-23017"]["rootfs"], name)
        self.assertEqual(fx["nginx-own-unit"]["verdicts"]["CVE-2022-41741"]["live"], ["exposed"])
        self.assertEqual(fx["ssh-vuln-off"]["verdicts"]["CVE-2024-6387"]["live"], ["affected_not_exposed"])
        self.assertEqual(fx["cups-vuln"]["verdicts"]["CVE-2024-47176"]["rootfs"], ["exposed"])
        self.assertEqual(fx["cups-vuln-off"]["verdicts"]["CVE-2024-47176"]["live"], ["affected_not_exposed"])
        self.assertEqual(fx["cups-vuln-other-conf"]["verdicts"]["CVE-2024-47176"]["live"], ["exposed"])
        self.assertEqual(fx["nginx-vuln-on"]["verdicts"]["CVE-2021-23017"]["live"], ["exposed"])
        self.assertEqual(fx["nginx-backport"]["verdicts"]["CVE-2021-23017"]["live"], ["not_affected"])

    def test_lab_validated_detections_name_the_right_fixtures(self):
        # Tier T1 claims that the lab proved the vulnerable, the fixed and the
        # feature-off state, so the fixtures it names have to be those states.
        for name, det in self.content.items():
            listed = det["validation"]["fixtures"]
            if det["validation"]["tier"] != "T1":
                self.assertEqual(listed, [], name)
                continue
            live = {v for f in listed for v in self.expected["fixtures"][f]["verdicts"][name]["live"]}
            self.assertEqual(live, {"exposed", "not_affected", "affected_not_exposed"}, name)

    def test_http_results_follow_the_probes(self):
        # Exactly the detections with a probe say what an http scan finds, and
        # the result follows from the banner and the probe's range.
        probed = {i for i, det in self.content.items() if det.get("probes")}
        self.assertEqual(probed, {"CVE-2021-23017"})
        servers = {f["name"]: f["http"]["server"] for f in self.fixtures if f["http"]}
        self.assertEqual(
            servers,
            {"nginx-vuln-on": "nginx/1.20.0", "nginx-vuln-off": "nginx/1.20.0", "nginx-fixed-on": "nginx/1.20.1", "nginx-backport": "nginx/1.18.0"},
        )

        def number(version):
            return tuple(int(n) for n in version.split("."))

        for name, entry in self.expected["fixtures"].items():
            with_http = {i for i, v in entry["verdicts"].items() if "http" in v}
            self.assertEqual(with_http, probed if name in servers else set(), name)
            for det in with_http:
                (probe,) = self.content[det]["probes"]
                inside = number(probe["affected"]["introduced"]) <= number(servers[name].split("/")[1]) < number(probe["affected"]["fixed"])
                self.assertEqual(entry["verdicts"][det]["http"], "potential" if inside else "none", name)

    def observed(self, name: str) -> tuple[str, str, dict[str, tuple[str, str]], bool]:
        """os-release id and version, installed packages (version, source) and whether nginx runs, as observed."""
        base = LAB / "observations" / name
        manifest = json.loads((base / "manifest.json").read_text())
        osr = e2e.parse_os_release((base / "cmd" / "os-release.stdout").read_text())
        packages = {}
        for line in (base / "cmd" / "packages.stdout").read_text().splitlines():
            if manifest["family"] == "debian":
                binary, version, source, _, _, status = line.split("\t")
                if status.startswith("ii"):
                    packages[binary.split(":")[0]] = (version, source)
            elif manifest["family"] == "alpine":
                m = re.match(r"^(\S+)-([^-\s]+-r[0-9]+) \S+ \{(\S+)\}", line)
                packages[m.group(1)] = (m.group(2), m.group(3))
            else:
                binary, epoch, version, release, _, source = line.split("\t")
                if binary != "gpg-pubkey":
                    packages[binary] = (f"{epoch}:{version}-{release}" if epoch != "0" else f"{version}-{release}", source.rsplit("-", 2)[0])
        nginx = any(c["name"] == "nginx-v" and c["exit_code"] == 0 for c in manifest["commands"])
        return osr["ID"], osr["VERSION_ID"], packages, nginx

    def test_expected_facts_match_the_observations(self):
        for name, entry in self.expected["fixtures"].items():
            distro, release, packages, _ = self.observed(name)
            self.assertEqual(entry["facts"]["os"], {"id": distro, "version_id": release}, name)
            for pkg, want in entry["facts"]["pkg"].items():
                version, source = packages[pkg]
                accepted = want["version"]["any_of"] if isinstance(want["version"], dict) else [want["version"]]
                self.assertIn(version, accepted, (name, pkg))
                self.assertEqual(want.get("source", source), source, (name, pkg))

    def test_applicability_matches_the_observations(self):
        # Which detections apply, and which have no row for the platform,
        # follows from the rows and the recorded package lists. This finds a
        # row that was added or removed without a change to expected.yaml. It
        # compares no versions, so it cannot tell affected from fixed.
        def row_applies(row, packages, nginx):
            if row["ecosystem"] == "product":
                return row["package"] == "nginx" and nginx
            if row["package_kind"] == "source":
                return any(source == row["package"] for _, source in packages.values())
            return row["package"] in packages

        for name, entry in self.expected["fixtures"].items():
            distro, release, packages, nginx = self.observed(name)
            for det, v in entry["verdicts"].items():
                rows = [r for r in self.content[det]["applicability"]["rows"] if row_applies(r, packages, nginx)]
                here = [
                    r for r in rows
                    if r["ecosystem"] == "product" or (r["distro"] == distro and f"{release}.".startswith(f"{r['release']}."))
                ]
                want = "not_applicable" if not rows else "a verdict" if here else "version_unknown"
                (live,) = v["live"]
                self.assertEqual(live if live in ("not_applicable", "version_unknown") else "a verdict", want, (name, det))

    def test_unknown_exposure_names_its_facts(self):
        for name, entry in self.expected["fixtures"].items():
            for det, v in entry["verdicts"].items():
                unknown = "affected_exposure_unknown" in v["live"] + v["rootfs"]
                self.assertEqual(unknown, "missing_facts" in v, (name, det))

    def test_offline_product_facts_are_decided(self):
        # A host without nginx is not_applicable offline as it is live. A host
        # with an nginx binary that no package row covers is version_unknown.
        for name, entry in self.expected["fixtures"].items():
            v = entry["verdicts"]["CVE-2021-23017"]
            if v["live"] == ["not_applicable"]:
                self.assertEqual(v["rootfs"], ["not_applicable"], name)
        for name in ("nginx-vuln-on", "nginx-vuln-off", "nginx-fixed-on"):
            self.assertEqual(self.expected["fixtures"][name]["verdicts"]["CVE-2021-23017"]["rootfs"], ["version_unknown"], name)

    def test_no_fixture_may_look_clean_when_affected(self):
        # A fixture whose live verdict is an affected one must never accept an
        # unlisted verdict offline: unknown is not the same as clean.
        affected = {"exposed", "affected_not_exposed", "affected_exposure_unknown"}
        for name, entry in self.expected["fixtures"].items():
            for det, v in entry["verdicts"].items():
                if set(v["live"]) & affected:
                    self.assertFalse(set(v["rootfs"]) & set(e2e.UNLISTED), (name, det))

    def test_dockerfiles_pin_their_base(self):
        for fx in self.fixtures + e2e.load_fixtures(LAB / "fixtures" / "coverage.yaml"):
            text = (LAB / "fixtures" / fx["dockerfile"]).read_text()
            from_lines = [line for line in text.splitlines() if line.startswith("FROM ")]
            self.assertEqual(len(from_lines), 1, fx["name"])
            self.assertIn("@sha256:", from_lines[0], fx["name"])
            self.assertNotIn("\u2014", text)


class CoverageFilesTest(ConfigFilesTest):
    """The same checks for the second part of the lab, coverage.yaml, and some of its own."""

    def setUp(self):
        self.fixtures = e2e.load_fixtures(LAB / "fixtures" / "coverage.yaml")
        self.expected = e2e.load_expected(LAB / "coverage.yaml", self.fixtures)
        self.content = {p.stem: json.loads(p.read_text()) for p in (LAB / "content" / "detections").glob("*.json")}
        self.content["CVE-2024-6387"] = json.loads((LAB.parent / "content" / "detections" / "CVE-2024-6387.json").read_text())
        self.lines = {}
        for path in (LAB / "content" / "rows").glob("*.jsonl"):
            header, *lines = [json.loads(line) for line in path.read_text().splitlines()]
            self.lines[(header["distro"], header["release"])] = lines

    def test_every_fixture_has_every_detection(self):
        self.assertEqual(sorted(self.expected["detections"]), sorted(self.content))

    # These are about the sample detections and have no counterpart here.
    test_required_states_are_present = test_core_expectations = test_lab_validated_detections_name_the_right_fixtures = None
    test_http_results_follow_the_probes = test_offline_product_facts_are_decided = None

    def test_unknown_exposure_names_its_facts(self):
        for name, entry in self.expected["fixtures"].items():
            for det, v in entry["verdicts"].items():
                self.assertEqual("affected_exposure_unknown" in v["live"] + v["rootfs"], "missing_facts" in v, (name, det))

    def test_applicability_matches_the_observations(self):
        for name, entry in self.expected["fixtures"].items():
            distro, release, packages, _ = self.observed(name)
            for det, v in entry["verdicts"].items():
                (row, *more) = self.content[det]["applicability"]["rows"]
                if more or row["ecosystem"] == "product":
                    continue  # the sample detection is checked with the first part, Tomcat is no package
                here = any(source == row["package"] for _, source in packages.values())
                self.assertEqual(v["live"] != ["not_applicable"], here, (name, det))

    def test_expected_facts_match_the_observations(self):
        self.expected["fixtures"] = {n: e for n, e in self.expected["fixtures"].items() if e["facts"]}
        self.assertEqual(sorted(self.expected["fixtures"]), ["rhel-minor", "rhel-module", "settings-off", "settings-on"])  # the others have theirs in the first part
        super().test_expected_facts_match_the_observations()

    def test_shared_fixtures_are_the_same_in_both_files(self):
        first = {f["name"]: f for f in e2e.load_fixtures(LAB / "fixtures" / "fixtures.yaml")}
        shared = [f for f in self.fixtures if f["name"] in first]
        self.assertEqual(len(shared), 6)
        for fx in shared:
            self.assertEqual(fx, first[fx["name"]], fx["name"])

    def test_every_new_fact_has_a_fixture_for_both_answers(self):
        asked = {r["fact"] for det in self.content.values() for r in det["requires"]}
        self.assertLessEqual({"kernel", "kmod", "ini", "directives", "httpd", "xmlconf", "php", "jsonconf", "yamlconf", "nginx", "product"}, asked)
        on, off = (self.expected["fixtures"][n]["verdicts"] for n in ("settings-on", "settings-off"))
        for det in on:
            answers = (on[det]["live"], on[det]["rootfs"], off[det]["live"], off[det]["rootfs"])
            self.assertIn(answers, ((["exposed"], ["exposed"], ["affected_not_exposed"], ["affected_not_exposed"]), (["not_applicable"],) * 4), det)

    def rows_for(self, distro, release):
        """The lines for a release, the one for a minor release first."""
        return [
            line for (d, r), lines in sorted(self.lines.items(), key=lambda kv: -len(kv[0][1]))
            if d == distro and f"{release}.".startswith(f"{r}.") for line in lines
        ]

    def test_the_feed_expectations_follow_the_rows(self):
        # Every row for an installed package is expected somewhere, and every
        # expected answer has a row. Versions are not compared here.
        for name, entry in self.expected["fixtures"].items():
            distro, release, packages, _ = self.observed(name)
            modules = {source: "nodejs:18" for _, source in packages.values() if name == "rhel-module" and source.startswith("nodejs")}
            kernels = {"linux" if source.startswith("linux-signed") else source for _, source in packages.values()}
            want: dict[str, dict] = {}
            for line in self.rows_for(distro, release):
                if line["package"] not in kernels or line.get("module", "") != modules.get(line["package"], ""):
                    continue
                for version, ids in line.get("fixed", {}).items():
                    for i in ids:
                        want.setdefault(f"CVE-{i}", {}).setdefault(line["package"], version)
                for key in ("unfixed", "undetermined", "not_affected"):
                    for i in line.get(key, []):
                        want.setdefault(f"CVE-{i}", {}).setdefault(line["package"], None)
            feed = entry["feed"]
            by_detection = {d for d in self.content if d in want}
            self.assertEqual(
                sorted(want), sorted({*feed["affected"], *feed["undetermined"], *feed["not_affected"], *by_detection}), name)
            for cve, listed in feed["affected"].items():
                for package, version in listed.items():
                    self.assertEqual(want[cve][package.split(" ")[0]], version, (name, cve))

    def test_releases_without_support_are_expected(self):
        ends = {(p["distro"], p["release"]): p["end_of_support"] for p in json.loads((LAB.parent / "content" / "platforms.json").read_text())["platforms"]}
        for expected, fixtures in ((self.expected, self.fixtures), (e2e.load_expected(LAB / "expected.yaml", f := e2e.load_fixtures(LAB / "fixtures" / "fixtures.yaml")), f)):
            for fx in fixtures:
                distro, release, _, _ = self.observed(fx["name"])
                end = next((e for (d, r), e in ends.items() if d == distro and f"{release}.".startswith(f"{r}.")), "9999")
                self.assertEqual(expected["fixtures"][fx["name"]]["other"], {"PLATFORM-EOL": "exposed"} if end < "2026-12-25" else {}, fx["name"])

    def test_the_secret_fields_have_the_marker(self):
        for state in ("on", "off"):
            files = [p for p in (LAB / "fixtures" / "settings" / state).rglob("*") if p.is_file()]
            self.assertEqual(sum(e2e.SECRET_MARKER in p.read_text() for p in files), 7, state)
            self.assertTrue(self.expected["fixtures"][f"settings-{state}"]["secrets"])


class DemoTampering(unittest.TestCase):
    """The bytes that lab/demo.sh changes stand in the detections of today."""

    def test_the_changed_detection(self):
        import shlex

        import demo_tools

        lines = [line for line in (LAB / "demo.sh").read_text(encoding="utf-8").splitlines() if " tools flip " in line and "/detections/" in line]
        self.assertEqual(len(lines), 1, "demo.sh changes one detection")
        file, *rest = shlex.split(lines[0].split(" tools flip ", 1)[1])
        source = LAB.parent / "content" / "detections" / Path(file).name
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / source.name
            copy.write_bytes(source.read_bytes())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(demo_tools.main(["flip", str(copy), *rest]), 0)
            before, after = source.read_bytes(), copy.read_bytes()
        self.assertEqual(sum(a != b for a, b in zip(before, after)), 1)
        rows = {r["id"]: r for r in json.loads(before)["applicability"]["rows"]}
        changed = [r for r in json.loads(after)["applicability"]["rows"] if r != rows[r["id"]]]
        # The machine that the demo scans runs Debian 12 with the version that is now called fixed.
        self.assertEqual([(r["release"], r["package_kind"], r["fixed"]) for r in changed], [("12", "source", "1:9.2p1-2+deb12u2")])


if __name__ == "__main__":
    unittest.main()
