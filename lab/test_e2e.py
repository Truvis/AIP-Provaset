#!/usr/bin/env python3
"""Unit tests for the parts of lab/e2e.py that need no Docker.

Run with:  python3 -m unittest -v lab/test_e2e.py   (from the repository root)
"""

from __future__ import annotations

import io
import os
import stat
import sys
import tarfile
import tempfile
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
        self.tmp = Path(tempfile.mkdtemp(prefix="vscan-lab-test-"))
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


class ConfigFilesTest(unittest.TestCase):
    """The committed fixtures.yaml and expected.yaml are consistent."""

    def setUp(self):
        self.fixtures = e2e.load_fixtures(LAB / "fixtures" / "fixtures.yaml")
        self.expected = e2e.load_expected(LAB / "expected.yaml", [f["name"] for f in self.fixtures])

    def test_every_fixture_has_every_detection(self):
        self.assertEqual(self.expected["detections"], ["CVE-2024-6387", "CVE-2024-47176", "CVE-2021-23017"])
        for fx in self.fixtures:
            verdicts = self.expected["fixtures"][fx["name"]]["verdicts"]
            self.assertEqual(sorted(verdicts), sorted(self.expected["detections"]))
            for det, v in verdicts.items():
                self.assertTrue(v["why"], (fx["name"], det))

    def test_required_states_are_present(self):
        names = {f["name"] for f in self.fixtures}
        for required in (
            "ssh-vuln", "ssh-fixed", "ssh-vuln-lgt0",
            "cups-vuln", "cups-fixed", "cups-vuln-off", "cups-vuln-systemd",
            "nginx-vuln-on", "nginx-vuln-off", "nginx-fixed-on",
            "alpine", "rpm",
        ):
            self.assertIn(required, names)
        self.assertEqual([f["name"] for f in self.fixtures if f["ssh"]], ["ssh-vuln", "ssh-fixed", "ssh-vuln-lgt0"])

    def test_core_expectations(self):
        fx = self.expected["fixtures"]
        self.assertEqual(fx["ssh-vuln"]["verdicts"]["CVE-2024-6387"]["live"], ["exposed"])
        self.assertEqual(fx["ssh-fixed"]["verdicts"]["CVE-2024-6387"]["live"], ["not_affected"])
        self.assertEqual(fx["ssh-vuln-lgt0"]["verdicts"]["CVE-2024-6387"]["rootfs"], ["affected_not_exposed"])
        self.assertEqual(fx["cups-vuln"]["verdicts"]["CVE-2024-47176"]["rootfs"], ["exposed"])
        self.assertEqual(fx["cups-vuln-off"]["verdicts"]["CVE-2024-47176"]["live"], ["affected_not_exposed"])
        self.assertEqual(fx["nginx-vuln-on"]["verdicts"]["CVE-2021-23017"]["live"], ["exposed"])
        self.assertEqual(fx["nginx-backport"]["verdicts"]["CVE-2021-23017"]["live"], ["not_affected"])

    def test_no_fixture_may_look_clean_when_affected(self):
        # A fixture whose live verdict is an affected one must never accept an
        # unlisted verdict offline: unknown is not the same as clean.
        affected = {"exposed", "affected_not_exposed", "affected_exposure_unknown"}
        for name, entry in self.expected["fixtures"].items():
            for det, v in entry["verdicts"].items():
                if set(v["live"]) & affected:
                    self.assertFalse(set(v["rootfs"]) & set(e2e.UNLISTED), (name, det))

    def test_dockerfiles_pin_their_base(self):
        for fx in self.fixtures:
            text = (LAB / "fixtures" / fx["dockerfile"]).read_text()
            from_lines = [line for line in text.splitlines() if line.startswith("FROM ")]
            self.assertEqual(len(from_lines), 1, fx["name"])
            self.assertIn("@sha256:", from_lines[0], fx["name"])
            self.assertNotIn("\u2014", text)


if __name__ == "__main__":
    unittest.main()
