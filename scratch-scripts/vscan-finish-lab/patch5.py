import pathlib, sys
p = pathlib.Path("/home/user/vscan/lab/test_e2e.py"); s = p.read_text()
def rep(old, new, count=1):
    global s
    n = s.count(old)
    if n != count:
        sys.exit(f"{p}: expected {count} match(es), found {n}: {old[:110]!r}")
    s = s.replace(old, new)

rep('''import io
import os
import stat
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
''', '''import argparse
import contextlib
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
''')
rep('''class SubsetTest(unittest.TestCase):
''', '''    def test_exposure_unknown_must_name_the_missing_facts(self):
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
        "/docker-entrypoint.sh: Configuration complete; ready for start up\\n"
        '172.18.0.5 - - [25/Dec/2026:00:31:58 +0000] "GET / HTTP/1.1" 200 612 "-" "vscan/0.1.0" "-"\\n'
        '172.18.0.5 - - [25/Dec/2026:00:31:59 +0000] "HEAD /x HTTP/1.0" 404 0 "-" "vscan/0.1.0"\\n'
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
        line = '172.18.0.5 - - [25/Dec/2026:00:31:58 +0000] "\\\\x16\\\\x03\\\\x01" 400 157 "-" "-"\\n'
        requests = e2e.access_log_requests(line)
        self.assertEqual(len(requests), 1)
        self.assertFalse(e2e.judge_requests(requests, 3)[0])


class SubsetTest(unittest.TestCase):
''')
rep('''class ConfigFilesTest(unittest.TestCase):
''', '''class WorkersTest(unittest.TestCase):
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
        self.assertEqual(e2e.run(["sh", "-c", "cat; echo e >&2; exit 3"], input_bytes=b"in"), (3, "in", "e\\n"))
        self.assertEqual(e2e.run(["/no/such/command"])[0], 127)
        # A timeout ends the whole process group, not only the first process.
        t0 = time.monotonic()
        code, out, err = e2e.run(["sh", "-c", "echo started; sleep 30 & wait"], timeout=0.3)
        self.assertEqual((code, out), (124, "started\\n"))
        self.assertIn("timed out", err)
        self.assertLess(time.monotonic() - t0, 10)


class LoadExpectedTest(unittest.TestCase):
    def load(self, verdict: dict, http: bool):
        doc = {"detections": ["CVE-A"], "fixtures": {"f": {"verdicts": {"CVE-A": {"live": "exposed", "rootfs": "exposed", "why": "x", **verdict}}}}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "expected.yaml"
            path.write_text(json.dumps(doc))
            return e2e.load_expected(path, [{"name": "f", "http": {"port": 80} if http else None}])

    def test_http(self):
        self.assertEqual(self.load({"http": "none"}, True)["fixtures"]["f"]["verdicts"]["CVE-A"]["http"], "none")
        for verdict, http in (({"http": "potential"}, False), ({}, True), ({"http": "not_affected"}, True), ({"http": "exposed"}, True)):
            with self.assertRaises(e2e.LabError, msg=(verdict, http)):
                self.load(verdict, http)

    def test_unknown_keys_and_missing_facts(self):
        self.assertEqual(self.load({"missing_facts": ["proc.x"]}, False)["fixtures"]["f"]["verdicts"]["CVE-A"]["missing_facts"], ["proc.x"])
        for verdict in ({"offline": "exposed"}, {"missing_facts": []}, {"missing_facts": "proc.x"}):
            with self.assertRaises(e2e.LabError, msg=verdict):
                self.load(verdict, False)


class ConfigFilesTest(unittest.TestCase):
''')
rep('''        self.expected = e2e.load_expected(LAB / "expected.yaml", [f["name"] for f in self.fixtures])

    def test_every_fixture_has_every_detection(self):
        self.assertEqual(self.expected["detections"], ["CVE-2024-6387", "CVE-2024-47176", "CVE-2021-23017"])
''', '''        self.expected = e2e.load_expected(LAB / "expected.yaml", self.fixtures)
        self.content = {p.stem: json.loads(p.read_text()) for p in (LAB.parent / "content" / "detections").glob("*.json")}

    def test_every_fixture_has_every_detection(self):
        self.assertEqual(sorted(self.expected["detections"]), sorted(self.content))
        self.assertEqual(len(self.expected["detections"]), 7)
''')
rep('''    def test_no_fixture_may_look_clean_when_affected(self):
''', '''    def test_http_results_follow_the_probes(self):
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
''')
p.write_text(s)
print("ok")
