#!/usr/bin/env python3
"""Tests of the matrix lab without a container, without a network and without root.

Run with:  python3 lab/matrix/tests/test_matrix.py   (from the repository root)

fake-incus stands in for Incus and fake-scanner for the scanner. What they
cannot show is in README.md, section "What was tried and what was not".
"""

from __future__ import annotations

import contextlib
import copy
import gzip
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import archive  # noqa: E402
import judge  # noqa: E402
import lock  # noqa: E402
import machines  # noqa: E402
import page  # noqa: E402
import run  # noqa: E402
import table  # noqa: E402
from incus import Incus, IncusError  # noqa: E402

_spec = importlib.util.spec_from_file_location("matrix_main", HERE.parent / "__main__.py")
assert _spec and _spec.loader
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)

SAFE = ("affected_not_exposed", "not_affected", "not_applicable", judge.SILENT)


class TheTable(unittest.TestCase):
    def setUp(self) -> None:
        self.table = table.load()
        self.by_id = {m.id: m for m in self.table.machines}

    def truth(self, machine: str, cve: str) -> str:
        return self.by_id[machine].truths[cve].word

    def test_what_is_true(self) -> None:
        for machine, cve, word in [
            ("openssh-d12-old--default", "CVE-2024-6387", "open"), ("openssh-d12-old--off", "CVE-2024-6387", "closed"), ("openssh-d12-old--broken", "CVE-2024-6387", "open"),
            ("openssh-d12-new--default", "CVE-2024-6387", "repaired"), ("openssh-d12-old--default", "CVE-2025-26465", "closed"), ("openssh-d12-old--on", "CVE-2025-26465", "open"),
            ("nginx-d12-old--default", "CVE-2026-42945", "closed"), ("nginx-d12-old--on", "CVE-2026-42945", "open"), ("nginx-d12-old--broken", "CVE-2026-42945", "open"),
            ("nginx-d12-new--on", "CVE-2026-42945", "repaired"), ("tomcat-d12-old--broken", "CVE-2025-24813", "open"), ("redis-d12-old--off", "CVE-2025-49844", "unclear"),
            ("postfix-d12-old--half", "CVE-2023-51764", "open"), ("postfix-d12-new--default", "CVE-2023-51764", "open"), ("postfix-d12-new--half", "CVE-2023-51764", "repaired"),
        ]:
            self.assertEqual(self.truth(machine, cve), word, f"{machine} {cve}")

    def test_every_row_has_its_checksums(self) -> None:
        locked = lock.read()
        self.assertEqual([b.id for b in self.table.builds if b.id not in locked], [])
        for files in locked.values():
            for name, sha in files.items():
                self.assertRegex(sha, r"^[0-9a-f]{64}$", name)

    def test_the_services_that_were_asked_for_are_there(self) -> None:
        have = {b.service_id for b in self.table.builds}
        self.assertLessEqual({"openssh", "nginx", "apache", "samba", "php", "postgresql", "mariadb", "redis", "tomcat", "bind", "exim", "postfix", "cups", "sudo", "glibc", "docker"}, have)

    def test_a_broken_setting_never_closes_what_its_own_text_would_close(self) -> None:
        """The process from before goes on. Only what was closed before may be closed."""
        for machine in self.table.machines:
            if machine.setting.get("restart") is False:
                before = machine.build.service["settings"][machine.setting.get("first", "default")]
                for cve, truth in machine.truths.items():
                    if truth.word == "closed":
                        self.assertIn(cve, before.get("closes") or {}, machine.id)

    def test_mistakes_are_found(self) -> None:
        good = table.yaml.safe_load((table.HERE / "table.yaml").read_text(encoding="utf-8"))

        def change(path: list, value: object):  # type: ignore[no-untyped-def]
            data = copy.deepcopy(good)
            place = data
            for step in path[:-1]:
                place = place[step]
            if value is KeyError:
                del place[path[-1]]
            else:
                place[path[-1]] = value
            return table._problems(data)

        self.assertEqual(table._problems(good), [])
        for path, value, words in [
            (["rows", 0, "source"], KeyError, "source is missing"), (["rows", 0, "day"], "2024", "day is missing"), (["rows", 0, "states"], ["never"], "no setting"),
            (["rows", 0, "flaws"], {}, "no flaw"), (["rows", 0, "flaws"], {"CVE-2024-6387": "maybe"}, "affected or repaired"), (["rows", 1, "id"], "openssh-d12-old", "twice"),
            (["rows", 0, "id"], "a--b", "single hyphens"), (["rows", 0, "expect"], "exposed", "unknown field"), (["services", "openssh", "settings", "off", "proof"], [], "without a proof"),
            (["services", "openssh", "settings", True], {"says": "x"}, "need quotes"), (["services", "openssh", "recipe"], "none-such", "no recipe"),
            (["services", "openssh", "settings", "off", "proof"], [{"run": "true", "has": "("}], "pattern"), (["services", "nginx", "settings", "broken", "restart"], True, "restart has to be false"),
            (["bases", "rocky-9.3", "make", "sha256"], "", "needs its sha256"), (["services", "openssh", "memory"], "30", "number of MB"),
        ]:
            found = change(path, value)
            self.assertTrue(any(words in line for line in found), f"{path}: {found}")

    def test_the_test_command_comes_from_the_detection_engine(self) -> None:
        text = table.ask(table.recipes()["sshd-debian"], ["logingracetime"])
        self.assertIn("/usr/sbin/sshd -T -f /etc/ssh/sshd_config", text)
        self.assertIn("(logingracetime)", text)
        self.assertNotIn("%", text)

    def test_names_fit_incus_and_no_text_has_a_long_dash(self) -> None:
        for machine in self.table.machines:
            self.assertRegex(machines.name_of(machine), r"^[a-z][a-z0-9-]{0,62}$")
        for path in [*HERE.parent.glob("*.*"), *HERE.glob("*")]:
            if path.is_file():
                self.assertNotIn("\u2014", path.read_text(encoding="utf-8"), path.name)


class TheJudge(unittest.TestCase):
    def test_nothing_safe_is_right_where_the_flaw_is_open(self) -> None:
        for truth in ("open", "unclear"):
            for said in SAFE:
                self.assertEqual(judge.judge(truth, said), judge.DANGEROUS, (truth, said))

    def test_all_combinations(self) -> None:
        for truth, said, verdict in [
            ("open", "exposed", "right"), ("open", "potential", "right"), ("open", "affected_exposure_unknown", "unknown"), ("open", "version_unknown", "unknown"),
            ("closed", "affected_not_exposed", "right"), ("closed", "exposed", "alarm"), ("closed", "not_affected", "dangerous"), ("closed", judge.SILENT, "dangerous"), ("closed", "version_unknown", "unknown"),
            ("repaired", judge.SILENT, "right"), ("repaired", "not_affected", "right"), ("repaired", "exposed", "alarm"), ("repaired", "affected_not_exposed", "alarm"), ("repaired", "version_unknown", "unknown"),
            ("unclear", "affected_exposure_unknown", "unknown"), ("unclear", "exposed", "unknown"),
        ]:
            self.assertEqual(judge.judge(truth, said), verdict, (truth, said))

    def test_silence_counts_only_when_there_is_a_check(self) -> None:
        machine = next(m for m in table.load().machines if m.id == "redis-d12-old--default")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "detections").mkdir()
            content = judge.Content(Path(tmp))
            report = {"targets": [{"findings": []}]}
            self.assertEqual([a.verdict for a in judge.compare(machine, report, content)[0]], [judge.NO_CHECK])
            (Path(tmp) / "detections/CVE-2025-49844.json").write_text('{"id": "CVE-2025-49844"}')
            self.assertEqual([a.verdict for a in judge.compare(machine, report, judge.Content(Path(tmp)))[0]], [judge.DANGEROUS])
            report["targets"][0]["detections_failed"] = [{"id": "CVE-2025-49844"}]
            self.assertEqual([a.verdict for a in judge.compare(machine, report, judge.Content(Path(tmp)))[0]], [judge.UNKNOWN])

    def test_version_rows_are_counted_and_not_listed(self) -> None:
        machine = next(m for m in table.load().machines if m.id == "redis-d12-old--default")
        report = {"targets": [{"findings": [{"id": "CVE-2016-0001", "kind": "row", "verdict": "exposed"}, {"id": "CVE-2024-0001", "kind": "detection", "verdict": "exposed"},
                                            {"id": "CVE-2025-49844", "kind": "row", "verdict": "exposed"}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            answers, extra, _ = judge.compare(machine, report, judge.Content(Path(tmp)))
        self.assertEqual([a.verdict for a in answers], ["right"])
        self.assertEqual(extra, {"CVE-2024-0001": "exposed"})
        self.assertEqual(judge.from_rows(report), {"CVE-2016-0001", "CVE-2025-49844"})

    def test_silence_about_a_flaw_in_the_version_rows_is_an_answer(self) -> None:
        """The rows are written as "provaforge bundle" writes them, without "CVE-". Seen with Postfix, which ships its repair switched off."""
        machine = next(m for m in table.load().machines if m.id == "postfix-d12-new--default")
        line = '{"package":"postfix","fixed":{"3.7.9-0+deb12u1":["2023-51764"]},"unfixed":["2026-43964"]}\n'
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "rows").mkdir()
            for name, verdict in (("debian-11", judge.NO_CHECK), ("debian-12", judge.DANGEROUS)):
                (Path(tmp) / "rows" / f"{name}.jsonl.gz").write_bytes(gzip.compress(line.encode()))
                answers = judge.compare(machine, {"targets": [{"findings": []}]}, judge.Content(Path(tmp)))[0]
                self.assertEqual([a.verdict for a in answers], [verdict], name)

    def test_the_sister_of_a_foreseen_flaw_is_foreseen(self) -> None:
        machine = next(m for m in table.load().machines if m.id == "nginx-d11-old--default")
        report = {"targets": [{"findings": [{"id": "CVE-2022-41741", "aliases": ["CVE-2022-41742"], "kind": "detection", "verdict": "affected_not_exposed"}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(judge.compare(machine, report, judge.Content(Path(tmp)))[1], {})

    def test_the_worst_of_two_findings_counts_and_an_error_is_no_answer(self) -> None:
        two = {"targets": [{"findings": [{"id": "CVE-2024-0001", "verdict": "affected_not_exposed"}, {"id": "X", "aliases": ["CVE-2024-0001"], "verdict": "exposed"}]}]}
        self.assertEqual(judge.findings(two), ({"CVE-2024-0001": "exposed"}, None))
        self.assertEqual(judge.findings({"targets": [{"error": "refused"}]}), ({}, "refused"))
        self.assertIn("0 targets", judge.findings({})[1] or "")


class Answer(io.BytesIO):
    def __init__(self, body: bytes) -> None:
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body)), "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT"}


class Opener:
    """What the archive answers, in order. An exception is raised."""

    def __init__(self, *answers: object) -> None:
        self.answers, self.asked = list(answers), []

    def open(self, request, timeout=0):  # type: ignore[no-untyped-def]
        self.asked.append(request.full_url)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return Answer(answer)


def status(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://a.example/x", code, "", None, None)  # type: ignore[arg-type]


class TheArchive(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def make(self, *answers: object) -> tuple[archive.Archive, Opener]:
        opener = Opener(*answers)
        return archive.Archive(self.directory, ["a.example"], port=0, opener=opener, pause=0), opener  # type: ignore[arg-type]

    def test_a_file_is_asked_for_once_and_always_over_https(self) -> None:
        one, opener = self.make(b"text")
        self.assertEqual(one.fetch("http://a.example/x").sha256, hashlib.sha256(b"text").hexdigest())
        self.assertEqual(one.fetch("https://a.example/x").path.read_bytes(), b"text")
        self.assertEqual(opener.asked, ["https://a.example/x"])

    def test_what_is_refused(self) -> None:
        one, opener = self.make()
        for url in ("https://b.example/x", "https://a.example.b.example/x", "https://user@a.example/x", "https://a.example:8443/x", "http://127.0.0.1/x"):
            with self.assertRaises(archive.NotListed, msg=url):
                one.fetch(url)
        self.assertEqual(opener.asked, [])

    def test_another_file_than_expected(self) -> None:
        one, _ = self.make(b"text")
        with self.assertRaisesRegex(archive.ArchiveError, "expected was"):
            one.fetch("https://a.example/x", "0" * 64)

    def test_it_asks_again_after_a_busy_answer_and_not_after_a_missing_file(self) -> None:
        one, opener = self.make(status(503), OSError("cut off"), b"text")
        self.assertEqual(one.fetch("https://a.example/x").size, 4)
        self.assertEqual(len(opener.asked), 3)
        self.assertEqual([p.name for p in self.directory.glob("*.part")], [])
        two, opener = self.make(status(404))
        with self.assertRaises(FileNotFoundError):
            two.fetch("https://a.example/y")
        self.assertEqual(len(opener.asked), 1)

    def test_a_redirect_to_another_host_is_refused(self) -> None:
        rule = archive._OnlyListed(frozenset({"a.example"}))
        request = archive.urllib.request.Request("https://a.example/x")
        with self.assertRaises(archive.NotListed):
            rule.redirect_request(request, None, 302, "", {}, "https://b.example/x")
        followed = rule.redirect_request(request, None, 302, "", {}, "http://a.example/file/1")
        self.assertEqual(followed.full_url, "https://a.example/file/1")

    def test_the_proxy(self) -> None:
        one, _ = self.make(b"text", status(404))
        with one:
            def ask(method: str, path: str) -> tuple[int, bytes]:
                line = http.client.HTTPConnection("127.0.0.1", one.port, timeout=10)
                line.request(method, path)
                answer = line.getresponse()
                return answer.status, answer.read()

            self.assertEqual(ask("GET", "http://a.example/x"), (200, b"text"))
            self.assertEqual(ask("HEAD", "http://a.example/x"), (200, b""))
            self.assertEqual(ask("GET", "http://a.example/y")[0], 404)
            self.assertEqual(ask("GET", "http://b.example/x")[0], 403)
            self.assertEqual(ask("GET", "/etc/passwd")[0], 400)
            self.assertEqual(ask("POST", "http://a.example/x")[0], 501)
            self.assertEqual(ask("CONNECT", "a.example:443")[0], 501)


REAL_WAY_TO = machines.way_to
OK_SYSTEM = [
    [r"dpkg-query.* openssh", "1:9.2p1-2+deb12u2\n", 0], [r"systemctl show", "ActiveState=active\nMainPID=7\nNRestarts=0\n", 0], [r"systemctl is-active", "active\n", 0],
    [r"cat /etc/ssh/ssh_host_\*_key\.pub", "ssh-ed25519 AAAAKEY root@x\n", 0], [r"sshd -T", "logingracetime\t120\n", 0, "default"], [r"sshd -T", "logingracetime\t0\n", 0, "off"],
    [r"sshd -t", "Bad configuration option: NoSuchWord", 255], [r"ssh -G", "verifyhostkeydns true\n", 0],
    [r"/dev/tcp/10\.77\.1\.1/22", "port 22 status 124\nport 9 status 124\n", 0],
]


def alive(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


class ARun(unittest.TestCase):
    """The whole way with the stand-ins, on the row openssh-d12-old."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.state, self.answers = self.tmp / "incus.json", self.tmp / "answers.json"
        self.set_state(OK_SYSTEM)
        self.say({"--default": {"CVE-2024-6387": "exposed", "CVE-2025-26465": "affected_not_exposed"}, "--on": {"CVE-2024-6387": "exposed", "CVE-2025-26465": "exposed"},
                  "--off": {"CVE-2024-6387": "affected_not_exposed", "CVE-2025-26465": "affected_not_exposed"}, "--broken": {"CVE-2024-6387": "affected_exposure_unknown", "CVE-2025-26465": "affected_not_exposed"}})
        for patch in (mock.patch.dict(os.environ, {"FAKE_INCUS": str(self.state), "FAKE_ANSWERS": str(self.answers), "PROVASET_MATRIX_INCUS": str(HERE / "fake-incus")}),
                      mock.patch.object(machines.Maker, "_debootstrap", lambda _, __, where: self.empty(where)), mock.patch.object(machines.Maker, "_same_files", lambda *_: None),
                      mock.patch.object(machines.time, "sleep"), mock.patch.object(main, "PORT", 0), mock.patch.object(machines, "way_to", lambda _: "10.77.1.1"),
                      mock.patch.dict(os.environ, {"TMPDIR": str(self.tmp)}), mock.patch.object(tempfile, "tempdir", None)):
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def empty(where: Path) -> Path:
        (where / "root.tar").write_bytes(b"")
        return where / "root.tar"

    def set_state(self, answers: list) -> None:
        self.state.write_text(json.dumps({"answers": answers}))

    def say(self, answers: dict) -> None:
        self.answers.write_text(json.dumps(answers))

    def lab(self, *words: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main.main(["--work", str(self.tmp / "work"), *words])
        return code, out.getvalue()

    def go(self, *more: str) -> tuple[int, str, dict]:
        code, text = self.lab("run", "--only", "openssh-d12-old", "--scanner", str(HERE / "fake-scanner"), "--memory", "500", *more)
        where = Path(more[more.index("--out") + 1]) if "--out" in more else self.tmp / "work/part"
        return code, text, json.loads((where / "results.json").read_text())

    def incus(self) -> dict:
        return json.loads(self.state.read_text())

    def test_all_right(self) -> None:
        code, text, results = self.go()
        self.assertEqual(code, 0, text)
        self.assertEqual(set(results["machines"]), {f"openssh-d12-old--{s}" for s in ("default", "on", "off", "broken")})
        self.assertEqual({e["state"] for e in results["machines"].values()}, {"scanned"})
        self.assertEqual(page.counts(results)["right"], 22)
        self.assertEqual(page.counts(results)["unknown"], 2)
        self.assertEqual(set(self.incus()["machines"]), {"base-debian-12"}, "only the system stays")
        self.assertIn("No answer hides a flaw", (self.tmp / "work/part/page.html").read_text())

    def test_the_order_of_the_steps(self) -> None:
        self.go()
        log = [" ".join(w) for w in self.incus()["log"]]

        def at(pattern: str) -> int:
            return next(n for n, line in enumerate(log) if re.search(pattern, line))

        self.assertLess(at(r"^snapshot create .*base-debian-12 ready"), at(r"^copy .*base-debian-12/ready build-openssh-d12-old"))
        self.assertLess(at(r"^snapshot create .*build-openssh-d12-old installed"), at(r"^copy .*build-openssh-d12-old/installed openssh-d12-old--default"))
        self.assertLess(at(r"^start .*openssh-d12-old--default"), at(r"^snapshot create .*openssh-d12-old--default proven"))
        last = max(n for n, line in enumerate(log) if re.search(r"^delete .*openssh-d12-old--default$", line))
        self.assertLess(at(r"^snapshot create .*--broken proven"), last, "a group goes away together, after all of it was scanned")

    def test_the_way_to_the_archive_is_shut_before_anything_is_tested(self) -> None:
        self.go()
        opened: set[str] = set()
        for words in self.incus()["log"]:
            if words[:4][:3] == ["config", "device", "add"]:
                opened.add(words[5])
            elif words[:3] == ["config", "device", "remove"]:
                opened.discard(words[5])
            elif words[0] in ("snapshot", "copy"):
                self.assertEqual(opened, set(), words)
            self.assertFalse(any("openssh-d12-old--" in name for name in opened))

    def test_what_is_true_is_written_first_and_cannot_be_changed(self) -> None:
        seen: list[bool] = []
        real = machines.Maker.machine

        def look(maker, machine, address):  # type: ignore[no-untyped-def]
            path = self.tmp / "work" / ("other" if self.spoil else "part") / "expectations.json"
            seen.append(path.is_file())
            if machine.setting_id == "broken" and self.spoil:
                path.write_text(path.read_text().replace('"closed"', '"open"'))
            return real(maker, machine, address)

        self.spoil = False
        with mock.patch.object(machines.Maker, "machine", look):
            self.go()
            self.assertEqual(seen, [True] * 4)
            self.spoil = True
            code, text, _ = self.go("--out", str(self.tmp / "work/other"))
            self.assertEqual(code, 2)
            self.assertIn("changed while the lab ran", text)

    def test_an_answer_that_hides_a_flaw(self) -> None:
        self.say({"--broken provaset|--broken ssh://provaset": {"CVE-2024-6387": "affected_not_exposed", "CVE-2025-26465": "affected_not_exposed"}, "": {"CVE-2024-6387": "exposed", "CVE-2025-26465": "exposed"}})
        code, text, results = self.go("--keep-wrong")
        self.assertEqual(code, 1, text)
        self.assertIn("openssh-d12-old--broken", self.incus()["machines"], "it is kept for a person")
        self.assertEqual(self.incus()["machines"]["openssh-d12-old--broken"]["status"], "Stopped")
        self.assertNotIn("openssh-d12-old--default", self.incus()["machines"])
        views = results["machines"]["openssh-d12-old--broken"]["views"]
        self.assertEqual([a["verdict"] for a in views["user"]["answers"] if a["cve"] == "CVE-2024-6387"], ["dangerous"])
        text = (self.tmp / "work/part/page.html").read_text()
        self.assertIn("1 answers hide a flaw", text)

    def test_a_machine_that_is_not_in_its_state_is_not_judged(self) -> None:
        self.set_state([[r"sshd -T", "logingracetime\t120\n", 0, "off"], *OK_SYSTEM])
        code, text, results = self.go()
        self.assertEqual(code, 3, text)
        entry = results["machines"]["openssh-d12-old--off"]
        self.assertEqual(entry["state"], "not reached")
        self.assertIn("the program's own test", entry["why"])
        self.assertNotIn("views", entry)
        self.assertIn("Not tested", (self.tmp / "work/part/page.html").read_text())

    def test_a_wrong_version_is_not_judged(self) -> None:
        self.set_state([[r"dpkg-query.* openssh", "1:9.2p1-2+deb12u9\n", 0], *OK_SYSTEM])
        code, _, results = self.go()
        self.assertEqual(code, 3)
        self.assertIn("the version of the package", results["machines"]["openssh-d12-old--on"]["why"])

    def test_a_scan_that_changes_something(self) -> None:
        self.set_state([[r"-newer", "/etc/passwd\n", 0, "--on"], *OK_SYSTEM])
        code, _, results = self.go()
        self.assertEqual(code, 1)
        self.assertEqual(results["machines"]["openssh-d12-old--on"]["harm"], ["changed while the scan ran: /etc/passwd"])

    def test_a_service_may_write_its_own_files(self) -> None:
        self.set_state([[r"-newer", "/opt/own/log\n/etc/passwd\n", 0, "--on"], [r"-newer", "/opt/own/log\n", 0, "--off"], *OK_SYSTEM])
        real = table.service_of
        with mock.patch.object(table, "service_of", lambda data, name: {**real(data, name), "writes": "^/opt/own/"}):
            _, _, results = self.go()
        self.assertEqual({k.split("--")[1]: e["harm"] for k, e in results["machines"].items() if e["harm"]}, {"on": ["changed while the scan ran: /etc/passwd"]})

    def test_the_trace_of_a_login_is_no_harm_and_hides_none(self) -> None:
        trace = "/root\n/root/.cache\n/root/.cache/motd.legal-displayed\n"
        self.set_state([[r"-newer", trace, 0, "--on"], [r"-newer", trace + "/root/.ssh/authorized_keys\n", 0, "--off"], [r"-newer", "/root\n", 0, "--broken"], *OK_SYSTEM])
        _, _, results = self.go()
        harm = {k.split("--")[1]: bool(e["harm"]) for k, e in results["machines"].items()}
        self.assertEqual(harm, {"default": False, "on": False, "off": True, "broken": True})

    def test_a_machine_that_falls_over_is_a_result(self) -> None:
        real = run.Run._pulse

        def gone(self, machine):  # type: ignore[no-untyped-def]
            if machine.setting_id == "on":
                raise IncusError("Instance is not running")
            return real(self, machine)

        with mock.patch.object(run.Run, "_pulse", gone):
            code, _, results = self.go()
        self.assertEqual(code, 1)
        self.assertEqual({k.split("--")[1]: e["state"] for k, e in results["machines"].items()}, {"default": "scanned", "on": "lost", "off": "scanned", "broken": "scanned"})

    def test_no_report_is_no_answer(self) -> None:
        self.say({"--on": "no report", "--off": {"error": "refused"}, "": {"CVE-2024-6387": "exposed", "CVE-2025-26465": "exposed"}})
        code, _, results = self.go()
        self.assertEqual(code, 3)
        self.assertIn("no report", results["machines"]["openssh-d12-old--on"]["views"]["user"]["error"])
        self.assertEqual(results["machines"]["openssh-d12-old--off"]["views"]["root"], results["machines"]["openssh-d12-old--off"]["views"]["root"] | {"answers": [], "error": "login refused"})

    def test_a_second_run_keeps_what_is_done_and_a_new_truth_is_tested_again(self) -> None:
        self.go()
        first = len(Path(f"{self.answers}.log").read_text().splitlines())
        self.go()
        self.assertEqual(len(Path(f"{self.answers}.log").read_text().splitlines()), first, "nothing was scanned again")
        path = self.tmp / "work/part/results.json"
        document = json.loads(path.read_text())
        document["machines"]["openssh-d12-old--on"]["expected_sha256"] = "0" * 64
        path.write_text(json.dumps(document))
        self.go()
        self.assertEqual(len(Path(f"{self.answers}.log").read_text().splitlines()), first + 2)

    def test_host_keys_come_through_incus_and_each_machine_has_its_own_address(self) -> None:
        self.go()
        seen = [json.loads(line) for line in Path(f"{self.answers}.log").read_text().splitlines()]
        self.assertEqual({e["known"] for e in seen if e["name"].endswith("default")}, {"10.77.1.11 ssh-ed25519 AAAAKEY\n"})
        self.assertEqual(len({e["target"] for e in seen}), 8)

    def test_a_system_without_systemd_gets_it_first(self) -> None:
        self.set_state([[r"rpm -q", "8.7p1-34.el9\n", 0], *OK_SYSTEM])
        with mock.patch.object(machines.Maker, "_rootfs", lambda _, __, where: self.empty(where)):
            self.lab("run", "--only", "openssh-r9-old", "--scanner", str(HERE / "fake-scanner"), "--memory", "500")
        log = [" ".join(w) for w in self.incus()["log"] if "base-rocky-9-3" in w]
        steps = [line.split()[0] + (" bare" if "raw.lxc" in line else "") for line in log if line.split()[0] in ("create", "start", "stop") or "raw.lxc" in line or "snapshot create" in line]
        self.assertEqual(steps[:5], ["create bare", "start", "stop", "config bare", "start"])
        self.assertNotIn("raw.lxc", self.incus()["machines"]["base-rocky-9-3"]["config"])

    def test_limits_are_set_where_the_machine_can(self) -> None:
        for controllers, wanted in (([], None), (["cpu", "memory", "pids"], "160MiB")):
            with mock.patch.object(machines, "_controllers", lambda c=controllers: c):
                self.go("--keep-wrong", "--out", str(self.tmp / "work" / str(len(controllers))))  # its own directory, so everything runs
            made = [w for w in self.incus()["log"] if w[0] == "copy" and w[4].endswith("--default")]
            self.assertEqual(any(w.startswith("limits.memory=") for w in made[-1]), wanted is not None)

    def test_a_row_that_cannot_be_installed_is_tried_once(self) -> None:
        self.set_state([[r"apt-get -q -y --allow-downgrades", "E: no such version", 100], *OK_SYSTEM])
        code, _, results = self.go()
        self.assertEqual(code, 3)
        self.assertEqual({e["state"] for e in results["machines"].values()}, {"not reached"})
        self.assertEqual(sum(w[0] == "copy" and w[4] == "build-openssh-d12-old" for w in self.incus()["log"]), 1)
        self.assertEqual(set(self.incus()["machines"]), {"base-debian-12"})

    # ---- does anything get out, and what does a stop in the middle leave ------------

    def scanned(self) -> int:
        path = Path(f"{self.answers}.log")
        return len(path.read_text().splitlines()) if path.is_file() else 0

    def test_nothing_is_scanned_when_a_container_gets_an_answer_from_this_machine(self) -> None:
        """ "systemctl restart nftables" on Ubuntu throws every table away, also the one of the lab."""
        for said in ("port 22 status 1\nport 9 status 1\n", "port 22 status 0\nport 9 status 124\n", ""):
            self.set_state([[r"/dev/tcp/10\.77\.1\.1/22", said, 0], *OK_SYSTEM])
            code, text = self.lab("run", "--only", "openssh-d12-old", "--scanner", str(HERE / "fake-scanner"), "--memory", "500")
            self.assertEqual((code, self.scanned()), (2, 0), text)
            self.assertIn("firewall does not hold", text)
            self.assertEqual({n for n, m in self.incus()["machines"].items() if m["status"] == "Running"}, set())

    def test_no_scan_goes_to_a_network_that_is_not_the_one_of_the_lab(self) -> None:
        """The addresses of the lab can be somebody else's when its bridge is gone: then they lead to the owner's network."""
        with mock.patch.object(machines, "way_to", lambda _: "192.168.1.20"):
            code, text = self.lab("run", "--only", "openssh-d12-old", "--scanner", str(HERE / "fake-scanner"), "--memory", "500")
        self.assertEqual((code, self.scanned()), (2, 0), text)
        self.assertIn("from 192.168.1.20", text)

    def test_the_way_to_an_address_is_read(self) -> None:
        self.assertEqual(REAL_WAY_TO("127.0.0.1"), "127.0.0.1")
        self.assertNotEqual(REAL_WAY_TO("10.77.1.11"), "10.77.1.1", "this machine has no lab, and the test above would mean nothing")

    def test_the_seal_is_tried_again_for_each_group(self) -> None:
        self.go("--at-once", "2")
        tried = [script for m in self.incus()["machines"].values() for script, _ in m.get("scripts", []) if "/dev/tcp/" in script]
        self.assertEqual(tried, [], "its machines are gone")
        starts = [w[-1] for w in self.incus()["log"] if w[0] == "start" and "--" in w[-1]]
        self.assertEqual(len(starts), 4)
        with mock.patch.object(machines.Maker, "sealed") as sealed:
            self.go("--at-once", "2", "--out", str(self.tmp / "work/again"))
        self.assertEqual(sealed.call_count, 2)

    def test_what_a_killed_run_left_is_taken_away_first(self) -> None:
        """After "kill -9" or a power cut nobody could clean up. Old machines would have the addresses of new ones."""
        self.go("--keep-builds")
        state = self.incus()
        one = {"status": "Running", "config": {"user.provaset-matrix": "machine"}, "files": {}, "snapshots": {"proven": {}}, "devices": {}}
        state["machines"] |= {"nginx-d12-old--on": one, "base-worker": one | {"config": {"user.provaset-matrix": "worker"}}, "redis-d12-old--off": one | {"config": {"user.provaset-matrix": "kept"}},
                              "build-half": one | {"config": {"user.provaset-matrix": "build"}, "snapshots": {}, "devices": {"archive": {}}}, "bind-d12-old--off": one | {"status": "Stopped"}}
        self.state.write_text(json.dumps(state))
        half = self.tmp / "provaset-matrix-abc"
        (half / "root/etc").mkdir(parents=True)
        code, text, _ = self.go("--keep-builds")
        self.assertEqual(code, 0, text)
        left = {n: m["status"] for n, m in self.incus()["machines"].items()}
        self.assertEqual(left, {"base-debian-12": "Stopped", "build-openssh-d12-old": "Stopped", "redis-d12-old--off": "Stopped", "bind-d12-old--off": "Stopped"})
        self.assertFalse(half.exists())

    @unittest.skipUnless(os.geteuid() == 0, "needs root, which may mount")
    def test_half_a_system_is_never_deleted_through_a_mount(self) -> None:
        """debootstrap has /proc of this machine mounted in the new system while it works. Seen on a real stop on 2026-12-26."""
        half, outside = self.tmp / "provaset-matrix-half", self.tmp / "outside"
        (half / "root/proc").mkdir(parents=True)
        outside.mkdir()
        (outside / "precious").write_text("x")
        if subprocess.run(["mount", "--bind", str(outside), str(half / "root/proc")], capture_output=True, check=False).returncode:
            self.skipTest("this machine forbids mounts")
        machines.clear(half)
        self.assertEqual((half.exists(), (outside / "precious").read_text()), (False, "x"))

    def test_a_command_that_is_stopped_can_clean_up_and_takes_its_children_along(self) -> None:
        mark, child = self.tmp / "cleaned", self.tmp / "child"
        script = f"trap 'echo yes > {mark}; exit 130' INT\n(trap - INT; exec sleep 300) & echo $! > {child}\nwait"
        with mock.patch.object(machines, "PATIENCE", 1), self.assertRaisesRegex(machines.NotReached, "no end after"):
            machines.as_root(["sh", "-c", script], timeout=1)
        self.assertEqual(mark.read_text(), "yes\n")
        for _ in range(50):  # the kernel takes a moment
            if not alive(int(child.read_text())):
                return
            subprocess.run(["sleep", "0.1"], check=False)
        self.fail("a child goes on")

    def test_a_signal_ends_the_lab_and_its_machines(self) -> None:
        """The terminal was closed, or somebody has typed "kill", while the first system was made, and while machines were scanned."""
        for number, place in ((signal.SIGHUP, "_keep"), (signal.SIGTERM, "_pulse")):
            self.set_state(OK_SYSTEM)

            def hit(*_: object, number: int = number) -> None:
                os.kill(os.getpid(), number)
                time.sleep(0.2)

            where = machines.Maker if place == "_keep" else run.Run
            with mock.patch.object(where, place, hit):
                code, text = self.lab("run", "--only", "openssh-d12-old", "--scanner", str(HERE / "fake-scanner"), "--memory", "500")
            self.assertEqual(code, 2, text)
            self.assertIn("Interrupted", text)
            running = {n for n, m in self.incus()["machines"].items() if m["status"] == "Running" or "--" in n}
            self.assertEqual(running, set(), place)
            self.assertEqual(signal.getsignal(number), signal.SIG_DFL)

    def test_two_labs_with_two_directories_do_not_take_machines_from_each_other(self) -> None:
        self.go("--keep-builds")
        with archive.Archive(self.tmp / "other", ["a.example"], port=0) as other, mock.patch.object(main, "PORT", other.port):
            for words in (("run", "--only", "openssh-d12-old", "--scanner", str(HERE / "fake-scanner")), ("remove", "--systems")):
                code, text = self.lab(*words)
                self.assertEqual(code, 2)
                self.assertIn("in use", text)
        self.assertIn("base-debian-12", self.incus()["machines"])

    def test_two_runs_do_not_go_at_the_same_time(self) -> None:
        with main._alone(self.tmp / "work"):
            for words in (("run", "--only", "openssh-d12-old", "--scanner", str(HERE / "fake-scanner")), ("remove",)):
                code, text = self.lab(*words)
                self.assertEqual(code, 2)
                self.assertIn("another window", text)

    def test_remove(self) -> None:
        self.go("--keep-builds")
        self.assertIn("build-openssh-d12-old", self.incus()["machines"])
        self.lab("remove")
        self.assertEqual(set(self.incus()["machines"]), {"base-debian-12"})
        self.lab("remove", "--systems")
        self.assertEqual(self.incus()["machines"], {})

    def test_the_stand_in_refuses_what_incus_does_not_know(self) -> None:
        one = Incus(str(HERE / "fake-incus"))
        for words in (["launch", "x"], ["list", "--project", "provaset-matrix", "--fancy"], ["list", "--format", "json"], ["delete", "--project", "provaset-matrix", "nobody"]):
            with self.assertRaises(IncusError, msg=words):
                one.run(*words)


class WhatNeedsAMachine(unittest.TestCase):
    def setUp(self) -> None:
        self.data = table.yaml.safe_load((table.HERE / "machines.yaml").read_text(encoding="utf-8"))
        known = table.yaml.safe_load((table.RECIPES.parents[1] / "known_flaws.yaml").read_text(encoding="utf-8"))["flaws"]
        self.known = {f["cve"]: f for f in known}

    def test_no_kernel_flaw_is_forgotten(self) -> None:
        here = {cve for subject in self.data["subjects"].values() for cve in subject["flaws"]}
        self.assertLessEqual({cve for cve, f in self.known.items() if f["shape"] == "kernel-module" or f.get("wanted") in ("kernel-module", "kernel-setting")}, here)
        self.assertEqual(here - set(self.known), set(), "each of them is a flaw of our set")
        in_containers = {cve for m in table.load().machines for cve in m.truths}
        self.assertEqual(set(self.data["subjects"]["another-kernel"]["flaws"]) & in_containers, set())

    def test_every_subject_has_a_machine_and_every_flaw_a_kernel(self) -> None:
        self.assertEqual({s for m in self.data["machines"] for s in m["subjects"]}, set(self.data["subjects"]))
        on_a_kernel = {cve for m in self.data["machines"] for k in m["kernels"] for cve in k.get("affected", [])}
        self.assertEqual(set(self.data["subjects"]["another-kernel"]["flaws"]) - on_a_kernel, {"CVE-2019-11477", "CVE-2023-0386"}, "the notes say why")
        for machine in self.data["machines"]:
            for kernel in machine["kernels"]:
                self.assertFalse(set(kernel.get("affected", [])) & set(kernel.get("repaired", [])), machine["name"])


class Groups(unittest.TestCase):
    def test_no_group_is_larger_than_the_memory(self) -> None:
        whole = table.load().machines
        for budget, most in ((300, 10), (700, 4), (2000, 40), (1, 3)):
            made = run.groups(whole, budget, most)
            self.assertEqual([m.id for g in made for m in g], [m.id for m in whole])
            for group in made:
                self.assertLessEqual(len(group), most)
                self.assertTrue(len(group) == 1 or sum(m.memory + run.AROUND for m in group) <= budget)


class ThePage(unittest.TestCase):
    def test_text_of_a_machine_is_only_text(self) -> None:
        expected = {"machines": {"m": {"system": "<b>", "service": "s", "version": "1", "setting": "x", "source": "", "true": {}}}}
        answer = {"cve": "CVE-2024-0001", "truth": "open", "said": "exposed", "verdict": "right", "why": "<script>alert(1)</script>"}
        results = {"started_at": "now", "scanner": "s", "content": "c", "expectations_sha256": "0" * 64, "machines": {
            "m": {"state": "scanned", "views": {"user": {"answers": [answer], "not_foreseen": {"CVE-2024-0002": "exposed"}}}}, "n": {"state": "not reached", "why": "<img src=x>"}}}
        text = page.page(expected, results)
        for bad in ("<script", "<img", "<td><b></b>"):
            self.assertNotIn(bad, text)
        self.assertIn("CVE-2024-0002", text)


class TheHostScript(unittest.TestCase):
    SCRIPT = HERE.parent / "setup-host.sh"

    def test_help_and_wrong_words(self) -> None:
        done = subprocess.run(["bash", str(self.SCRIPT), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual((done.returncode, "--undo" in done.stdout, "set -euo" in done.stdout), (0, True, False))
        done = subprocess.run(["bash", str(self.SCRIPT), "--nonsense"], capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 2)

    def test_what_the_package_only_recommends_is_installed_too(self) -> None:
        """The script installs without recommended packages. On a new Ubuntu the bridge could not be made (tried on 2026-12-26)."""
        found = re.search(r"^packages=\((.*)\)$", self.SCRIPT.read_text(encoding="utf-8"), re.MULTILINE)
        self.assertLessEqual({"incus", "dnsmasq-base", "apparmor"}, set(found.group(1).split() if found else []))

    def test_containers_have_no_way_out(self) -> None:
        text = self.SCRIPT.read_text(encoding="utf-8")
        for needed in ("ipv4.nat=false", "ipv4.routing=false", "ipv6.address=none", "security.port_isolation=true", "chain forward", 'oifname \\"$bridge\\" drop'):
            self.assertIn(needed, text)


if __name__ == "__main__":
    unittest.main()
