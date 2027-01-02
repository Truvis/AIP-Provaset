#!/usr/bin/env python3
"""Tests of the scripts for the web console and for the version data.

    python3 scripts/tests/test_console.py        (or: make check-scripts)

They work like test_scripts.py: with stand-ins, without Docker and a network.
lab/console_kit runs the same scripts for real.
"""
from __future__ import annotations

import gzip
import json
import pathlib
import re
import shutil
import stat
import sys
import tarfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_scripts as base  # noqa: E402

LOG = ("Provaset 0.2.0 is ready at https://localhost:8443 (listening on 0.0.0.0:8443)\n"
       "The certificate is self-signed. Compare its SHA-256 fingerprint in the browser:\n  AA:BB\n"
       f"This console has no user yet. Open https://localhost:8443/setup and enter this one-time setup token:\n  {base.SETUP_TOKEN}\n"
       'time=x level=INFO msg="new content is in use" version=1\n')


class ConsoleTest(base.ScriptTest):
    def setUp(self) -> None:
        super().setUp()
        self.box.installed()
        self.dir = self.box.data / "console"
        (self.box.fake / "console-log").write_text(LOG)

    def made(self, *more: str) -> None:
        result = self.box.run("start-console.sh", "--yes", *more)
        self.assertEqual(result.returncode, 0, result.stdout)

    def config(self) -> str:
        return (self.dir / "console.yaml").read_text()

    def early(self) -> list[str]:
        """How often the setting was written with which an open console comes back after a restart."""
        return [c for c in self.box.calls() if re.match(r"(sudo )?install -m 0644 .* /etc/sysctl.d/60-provaset-console.conf$", c)]

    def ups(self) -> list[str]:
        return [c for c in self.box.calls() if c.startswith("docker compose") and " up " in c]


class DailyChecks(ConsoleTest):
    ADDRESS = "https://raw.githubusercontent.com/an-owner/a-repo/content-live/content/added"

    def setUp(self) -> None:
        super().setUp()
        self.made()
        self.key = self.box.project / "content/keys/only-add/add-2027-01.json"
        self.key.parent.mkdir(exist_ok=True)
        self.key.write_text('{"key_id": "add-2027-01"}\n')
        (self.box.fake / "calls").write_text("")
        self.came()

    def came(self, line: str = 'status=current reason="" detections=16 skipped=3 key=add-2027-01') -> None:
        """What the console says about the daily checks after its start."""
        (self.box.fake / "console").write_text(LOG + f'time=x level=INFO msg="automatic detections" {line}\n' * bool(line))

    def test_it_says_what_came(self) -> None:
        """An address that gives nothing and a certificate that nobody trusts looked like a success."""
        result = self.box.run("take-daily-checks.sh", "--source", self.ADDRESS)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("16 of them are in use.", result.stdout)
        self.came('status=current reason="" detections=0 skipped=19 key=add-2027-01')
        self.assertIn("None of them is in use now. 19 are left out", self.box.run("take-daily-checks.sh", "--source", self.ADDRESS).stdout)
        self.came('status=missing reason="there is no added part at the source: cannot fetch \\"index.json\\": HTTP 404" detections=0 skipped=0 key=""')
        self.assertRefused(self.box.run("take-daily-checks.sh", "--source", self.ADDRESS), "HTTP 404")
        (self.box.fake / "console").write_text(LOG + 'time=x level=ERROR msg="the content pull failed" error="no answer"\n')
        self.assertRefused(self.box.run("take-daily-checks.sh", "--source", self.ADDRESS), "The console could not get its content")
        self.assertEqual(self.config().count("\n  added_source: "), 1)

    def test_on_and_off(self) -> None:
        before = self.config()
        result = self.box.run("take-daily-checks.sh", "--source", self.ADDRESS)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.config(), before.replace("  source: /content\n", f"  source: /content\n  added_source: {self.ADDRESS}\n"))
        trusted = self.box.data / "trust/only-add/add-2027-01.json"
        self.assertEqual(trusted.read_text(), self.key.read_text())
        self.assertFalse((self.box.data / "trust/add-2027-01.json").exists())
        self.assertTrue([c for c in self.box.calls() if "check-config" in c] and [c for c in self.box.calls() if c.endswith(" restart")])
        again = self.box.run("take-daily-checks.sh", "--source", self.ADDRESS + "2")
        self.assertEqual((again.returncode, self.config().count("\n  added_source: ")), (0, 1), again.stdout)
        self.assertEqual(self.box.run("take-daily-checks.sh", "--off").returncode, 0)
        self.assertEqual(self.config(), before)
        self.assertFalse(trusted.exists())

    def test_a_key_that_was_taken_out_is_not_trusted_any_more(self) -> None:
        """After a theft: the public half goes out of the repository, a new key comes, and the script runs again."""
        trusted = self.box.data / "trust/only-add"
        names = lambda: sorted(p.name for p in trusted.iterdir())  # noqa: E731
        self.assertEqual(self.box.run("take-daily-checks.sh", "--source", self.ADDRESS).returncode, 0)
        self.assertEqual(names(), ["add-2027-01.json"])
        (self.box.data / "trust/release-2027-01.json").write_text('{"key_id": "release-2027-01"}\n')
        self.key.unlink()
        self.key.with_name("add-2027-02.json").write_text('{"key_id": "add-2027-02"}\n')
        result = self.box.run("take-daily-checks.sh", "--source", self.ADDRESS)
        self.assertEqual((result.returncode, names()), (0, ["add-2027-02.json"]), result.stdout)
        self.assertIn("The key add-2027-01.json is not in this project directory any more", result.stdout)
        self.assertTrue((self.box.data / "trust/release-2027-01.json").exists())

    def test_what_is_refused(self) -> None:
        before = self.config()
        self.assertRefused(self.box.run("take-daily-checks.sh"), "not known where this project directory came from")
        for address in ("http://example.org/added", "https://example.org/a b", "https://example.org/a\n  trust_dir: /tmp"):
            self.assertRefused(self.box.run("take-daily-checks.sh", "--source", address), "address")
        self.key.unlink()
        self.assertRefused(self.box.run("take-daily-checks.sh", "--source", self.ADDRESS), "no key in content/keys/only-add")
        self.assertEqual(self.config(), before)
        self.assertEqual(self.box.run("take-daily-checks.sh", "--source", self.ADDRESS, "--dry-run").returncode, 2)


class Start(ConsoleTest):
    def test_the_first_start(self) -> None:
        self.assertRefused(self.box.run("start-console.sh"), "nobody can type one here")
        self.assertFalse(self.dir.exists())
        result = self.box.run("start-console.sh", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout)
        for text in ("AA:BB", "ssh -L 8443:127.0.0.1:8443", "@192.0.2.7", "KEEP A COPY OF THE MASTER KEY", "master.key"):
            self.assertIn(text, result.stdout)
        self.assertEqual(result.stdout.count(base.SETUP_TOKEN), 1)
        config = self.config()
        for text in ("  source: /content\n", "  listen: 0.0.0.0:8443\n", '  allowed_networks:\n    - "192.0.2.0/24"\n\n', "  notification_networks: []\n"):
            self.assertIn(text, config)
        self.assertNotIn("- 10.0.0.0/8\n", config)
        self.assertEqual(stat.S_IMODE((self.dir / "master.key").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.dir.stat().st_mode), 0o700)
        self.assertFalse((self.dir / "trust").exists())
        for call in self.box.calls():
            if " console " in call and call.startswith("docker run"):
                for option in ("--read-only", "--cap-drop ALL", "no-new-privileges:true", "--network none"):
                    self.assertIn(option, call)
        self.assertNotIn("docker-compose.open.yml", self.ups()[0])
        self.assertNotIn(base.SETUP_TOKEN, (self.box.data / "logs/history.log").read_text())

    def test_a_second_start_shows_the_way_and_no_old_token(self) -> None:
        self.made()
        key = (self.dir / "master.key").read_bytes()
        again = self.box.run("start-console.sh")
        self.assertIn("runs already", again.stdout)
        self.assertIn(base.SETUP_TOKEN, again.stdout)
        (self.box.fake / "setup").write_text("404")  # the first user is there
        again = self.box.run("start-console.sh")
        self.assertIn("runs already", again.stdout)
        self.assertNotIn(base.SETUP_TOKEN, again.stdout)
        self.assertEqual(len(self.ups()), 1)
        asked = [c for c in self.box.calls() if c.startswith("curl")]
        self.assertTrue(asked and all("--cacert" in c for c in asked), asked)
        self.assertIn("is stopped", self.box.run("stop-console.sh").stdout)
        self.assertIn("does not run", self.box.run("stop-console.sh").stdout)
        self.assertEqual(self.box.run("start-console.sh").returncode, 0)
        self.assertEqual((self.dir / "master.key").read_bytes(), key)

    def test_options_count_at_the_first_start(self) -> None:
        self.made("--port", "9443", "--networks", "10.0.0.0/8", "--find-in", "10.0.4.0/22")
        for text in ("  public_url: https://localhost:9443\n", '  allowed_networks:\n    - "10.0.0.0/8"\n\n', '  discovery_networks:\n    - "10.0.4.0/22"\n'):
            self.assertIn(text, self.config())
        self.assertIn("PROVASET_CONSOLE_PORT=9443\n", (self.dir / "compose.env").read_text())

    def test_a_dry_run_changes_nothing(self) -> None:
        before = self.tree()
        result = self.box.run("start-console.sh", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("would allow scans in: 192.0.2.0/24", result.stdout)
        result = self.box.run("start-console.sh", "--dry-run", "--open", "192.0.2.7")
        self.assertIn("WARNING", result.stdout)
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.ups(), [])

    def test_a_person_names_the_networks(self) -> None:
        code, text = self.box.answer("10.1.0.0/16 192.0.2.44", "start-console.sh", prompt=b"]: ")
        self.assertEqual(code, 0, text)
        self.assertIn("[Enter: 192.0.2.0/24]", text)
        self.assertIn('  allowed_networks:\n    - "10.1.0.0/16"\n    - "192.0.2.44"\n\n', self.config())

    def test_the_test_targets_are_suggested(self) -> None:
        (self.box.fake / "network").write_text("")
        self.made()
        self.assertIn('    - "192.0.2.0/24"\n    - "172.30.77.0/24"\n', self.config())
        self.assertIn("docker network connect provaset-test-targets provaset-console", self.box.calls())

    def test_a_machine_with_two_adapters(self) -> None:
        # The first one leads to the internet, and only the second one to the
        # machines to scan and to the computer of the person.
        (self.box.fake / "neighbours").write_text("")
        result = self.box.run("start-console.sh", "--dry-run")
        self.assertIn("would allow scans in: 192.0.2.0/24 198.51.100.0/24\n", result.stdout)
        result = self.box.run("start-console.sh", "--yes", SSH_CONNECTION="198.51.100.1 50000 198.51.100.7 22")
        self.assertIn('  allowed_networks:\n    - "198.51.100.0/24"\n    - "192.0.2.0/24"\n\n', self.config())
        self.assertIn("@198.51.100.7\n", result.stdout)
        self.assertNotIn("more than one address", result.stdout)
        # On the screen of the machine itself nobody knows which one is reached.
        for connection in ("", "10.9.9.9 50000 10.9.9.8 22", "garbage"):
            result = self.box.run("start-console.sh", SSH_CONNECTION=connection)
            self.assertIn("@192.0.2.7\n", result.stdout)
            self.assertIn("more than one address. When that one does not answer, take: 198.51.100.7\n", result.stdout)

    def test_the_key_as_the_console_shows_it(self) -> None:
        known = self.box.data / "test-targets/console-key.pub"
        (self.box.fake / "network").write_text("true\n")  # it has no way out
        for line in (base.PUBLIC_KEY, base.PUBLIC_KEY + " provaset-fleet", "restrict " + base.PUBLIC_KEY + " provaset-fleet"):
            result = self.box.run("start-test-targets.sh", "--console-key", line)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(known.read_text(), line.removeprefix("restrict ") + "\n")
        for line in ("restrict", "restrict restrict " + base.PUBLIC_KEY, 'command="id" ' + base.PUBLIC_KEY, base.PUBLIC_KEY + "\nssh-ed25519 x"):
            self.assertRefused(self.box.run("start-test-targets.sh", "--console-key", line), "not a public key")

    def test_networks_that_are_none(self) -> None:
        for value in ("everything", "10.0.0.0/8;id", "$(id)", '10.0.0.0/8"', "/8", "a.b/c/d", "10.0.0.0/8,10.1.0.0/16"):
            with self.subTest(value=value):
                self.assertRefused(self.box.run("start-console.sh", "--networks", value), "not a network")
        self.assertEqual(self.box.run("start-console.sh", "--networks", "").returncode, 2)
        self.assertFalse(self.dir.exists())

    def test_changes_and_taking_them_back(self) -> None:
        self.made()
        result = self.box.run("start-console.sh", "--networks", "10.0.0.0/8 fd00:1::/32", "--mail-networks", "192.0.2.25", "--find-in", "10.0.4.0/22", "--port", "9443")
        self.assertEqual(result.returncode, 0, result.stdout)
        config = self.config()
        for text in ('  allowed_networks:\n    - "10.0.0.0/8"\n    - "fd00:1::/32"\n\n', '  notification_networks:\n    - "192.0.2.25"\n\n', '  discovery_networks:\n    - "10.0.4.0/22"\n',
                     "  public_url: https://localhost:9443\n", "  aliases: []\n", "  listen: 0.0.0.0:8443\n"):
            self.assertIn(text, config)
        self.assertIn("PROVASET_CONSOLE_PORT=9443\n", (self.dir / "compose.env").read_text())
        self.assertIn("ssh -L 9443:127.0.0.1:9443", result.stdout)
        # The comments are as they were.
        remarks = [[line for line in text.splitlines() if line.lstrip().startswith("#")] for text in (config, (self.box.fake / "console.yaml").read_text())]
        self.assertEqual(*remarks)
        self.box.run("start-console.sh", "--mail-networks", "")
        self.assertIn("  notification_networks: []\n", self.config())

        # The program does not accept a change, or does not start with it.
        before = self.config()
        (self.box.fake / "check").write_text("provaset console: network.allowed_networks[0]: 10.0.0.1/8 has bits behind the mask\n")
        self.assertRefused(self.box.run("start-console.sh", "--networks", "10.0.0.1/8"), "bits behind the mask")
        (self.box.fake / "check").write_text("")
        (self.box.fake / "up-error").write_text("Error: driver failed: Bind for 127.0.0.1:80 failed: port is already allocated\n")
        self.assertRefused(self.box.run("start-console.sh", "--port", "80"), "Port 80 is in use on this machine")
        self.assertEqual(self.config(), before)
        self.assertIn("PROVASET_CONSOLE_PORT=9443\n", (self.dir / "compose.env").read_text())

    def test_the_port_is_opened_only_on_request(self) -> None:
        self.made()
        for value in ("0.0.0.0", "::", "example.com", "192.0.2.7;id"):
            self.assertEqual(self.box.run("start-console.sh", "--open", value).returncode, 2, value)
        self.assertRefused(self.box.run("start-console.sh", "--open", "192.0.2.99"), "does not have the address")
        self.assertRefused(self.box.run("start-console.sh", "--open", "192.0.2.7"), "nobody can type one here")
        code, text = self.box.answer("n", "start-console.sh", "--open", "192.0.2.7")
        self.assertEqual(code, 2, text)
        self.assertIn("ufw does NOT block it", text)
        self.assertEqual(len(self.ups()), 1)
        # root needs no sudo, and a test writes nothing into the machine.
        self.box.command("install", '#!/bin/sh\nprintf "%s\\n" "install $*" >>"$FAKE/calls"\n')
        code, text = self.box.answer("y", "start-console.sh", "--open", "192.0.2.7")
        self.assertEqual(code, 0, text)
        self.assertIn("https://192.0.2.7:8443", text)
        self.assertIn("  public_url: https://192.0.2.7:8443\n", self.config())
        self.assertIn('  aliases:\n    - "localhost:8443"\n', self.config())
        self.assertIn("docker-compose.open.yml", self.ups()[-1])
        # A machine that starts again has no address yet when Docker opens the port.
        early = "/etc/sysctl.d/60-provaset-console.conf"
        self.assertIn(early, text)
        self.assertEqual(len(self.early()), 1)
        # A console that was opened before the scripts knew of this gets it while it runs, and with the update.
        for number, script, said in ((2, ("start-console.sh",), "The console runs already"), (3, ("update-console.sh", "--no-build"), "runs with the new version")):
            (self.box.fake / "image").write_text(f"layer-{number}\n")
            result = self.box.run(*script)
            self.assertEqual((result.returncode, len(self.early())), (0, number), result.stdout)
            self.assertIn(said, result.stdout)
            self.assertIn("comes back after a restart", result.stdout)
        result = self.box.run("start-console.sh", "--close")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("docker-compose.open.yml", self.ups()[-1])
        self.assertIn("  public_url: https://localhost:8443\n", self.config())
        self.assertIn("  aliases: []\n", self.config())
        # One that only this machine reaches does not need it, and nobody is asked for a password.
        for script in (("update-console.sh", "--no-build"), ("start-console.sh",)):
            self.assertEqual((self.box.run(*script).returncode, len(self.early())), (0, 3))

    def test_open_finds_the_address_that_the_person_reaches(self) -> None:
        # The only one of the machine, and other options beside it.
        result = self.box.run("start-console.sh", "--dry-run", "--open", "--port", "9443")
        self.assertIn("would listen on: 127.0.0.1:9443 and 192.0.2.7:9443\n", result.stdout)
        for more in (("--open",), ("--open", "--yes")):
            self.assertIn("and 192.0.2.7:8443\n", self.box.run("start-console.sh", "--dry-run", *more).stdout)
        # Two of them, and the first one is the way to the internet: the one that was typed for SSH.
        (self.box.fake / "neighbours").write_text("")
        result = self.box.run("start-console.sh", "--dry-run", "--open", SSH_CONNECTION="198.51.100.1 50000 198.51.100.7 22")
        self.assertIn("and 198.51.100.7:8443\n", result.stdout)
        # On the screen of the machine itself nobody knows it, and the script does not guess.
        for more in ((), ("--yes",), ("--dry-run",)):
            result = self.box.run("start-console.sh", "--open", *more)
            self.assertRefused(result, "does not choose one of them")
            self.assertIn("    192.0.2.7\n    198.51.100.7\n", result.stdout)
        self.assertFalse(self.dir.exists())
        for answer in ("192.0.2.99", "", "-v"):
            code, text = self.box.answer(answer, "start-console.sh", "--open", prompt=b"Address: ")
            self.assertEqual(code, 2, text)
            self.assertIn("does not have the address", text)
        self.assertFalse(self.dir.exists())
        self.assertRefused(self.box.run("start-console.sh", "--open", "--close"), "do not go together")

    def test_an_address_that_a_person_has_set_stays(self) -> None:
        self.made()
        text = self.config().replace("public_url: https://localhost:8443", "public_url: https://console.example.com")
        (self.dir / "console.yaml").write_text(text)
        result = self.box.run("start-console.sh", "--port", "9443")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("was not changed", result.stdout)
        self.assertIn("In the browser: https://console.example.com, ", result.stdout)
        self.assertNotIn("ssh -L", result.stdout)
        self.assertEqual(self.config(), text)

    def test_a_console_that_does_not_start_says_why(self) -> None:
        self.made()
        self.box.run("stop-console.sh")
        (self.box.fake / "console-log").write_text("time=x level=INFO msg=nothing\n" + 2 * "provaset console: this is not the master key of this console\n")
        (self.box.fake / "bad-image").write_text("layer-one\n")
        result = self.box.run("start-console.sh")
        self.assertRefused(result, "The console did not start")
        self.assertEqual(result.stdout.count("this is not the master key"), 1)
        self.assertNotIn("nothing", result.stdout.split("The console said:")[1].split("STOPPED")[0])
        self.assertFalse((self.box.fake / "console").exists(), "a console that cannot start is left to start again and again")

    def test_a_console_without_content_says_so(self) -> None:
        (self.box.data / "content/index.json").write_text("{}\n")
        self.made()
        self.assertNotIn("no detection content", self.box.run("stop-console.sh").stdout)
        (self.box.fake / "console-log").write_text('time=x level=ERROR msg="the content pull failed" error="signed by a key that is not trusted"\n')
        result = self.box.run("start-console.sh")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('so it cannot scan. "signed by a key that is not trusted"', result.stdout)

    def test_a_password_reset(self) -> None:
        self.assertRefused(self.box.run("reset-admin.sh", "anna"), "There is no console")
        self.made()
        self.assertEqual(self.box.run("reset-admin.sh").returncode, 2)
        result = self.box.run("reset-admin.sh", "anna", "--phone")
        self.assertIn("one-time-password", result.stdout)
        call = next(c for c in self.box.calls() if "reset-password" in c)
        self.assertTrue(call.endswith("--user anna --reset-one-time-codes"), call)
        self.assertNotIn("one-time-password", (self.box.data / "logs/history.log").read_text())


class Backups(ConsoleTest):
    def setUp(self) -> None:
        super().setUp()
        self.made()
        (self.dir / "data/console.db").write_text("the database of now\n")

    def backup(self, *args: str) -> pathlib.Path:
        result = self.box.run("backup-console.sh", *args)
        self.assertEqual(result.returncode, 0, result.stdout)
        return pathlib.Path(re.search(r"The backup is in (\S+)", result.stdout)[1])

    def test_what_is_in_a_backup(self) -> None:
        file = self.backup()
        self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        with tarfile.open(file) as tar:
            names = [m.name for m in tar.getmembers()]
            everything = b"".join(tar.extractfile(m).read() for m in tar.getmembers() if m.isfile())
        for name in ("console/console.db", "console/console.yaml", "signing/dev-x.private.json", "trust/dev-x.json", "SHA256SUMS", "about.txt"):
            self.assertIn(f"provaset-console/{name}", names)
        self.assertFalse([n for n in names if "master" in n or "id_ed25519" in n or "known_hosts" in n])
        self.assertNotIn(b"a-master-key", everything)
        self.assertIn("--network none", next(c for c in self.box.calls() if " console backup " in c))

    def test_only_old_backups_are_deleted(self) -> None:
        to = self.box.home / "elsewhere"
        to.mkdir()
        for name in ("provaset-console-20200101T000000Z.tar.gz", "provaset-console-20210101T000000Z.tar.gz", "holiday.tar.gz", "provaset-console-notes.txt"):
            (to / name).write_text("x")
        self.backup("--to", str(to), "--keep", "2")
        left = sorted(p.name for p in to.iterdir())
        self.assertEqual(len(left), 4, left)
        self.assertNotIn("provaset-console-20200101T000000Z.tar.gz", left)
        self.assertIn("holiday.tar.gz", left)
        self.assertEqual(self.box.run("backup-console.sh", "--keep", "0").returncode, 2)

    def test_a_restore(self) -> None:
        file = self.backup()
        (self.dir / "master.key").write_text("another-key\n")
        self.assertRefused(self.box.run("restore-console.sh", "--yes", str(file)), "This is not the master key of this backup")
        self.assertEqual((self.dir / "data/console.db").read_text(), "the database of now\n")
        copy = self.box.home / "key-from-a-password-manager.txt"
        copy.write_text("  a-master-key")  # without the end of the line
        self.assertRefused(self.box.run("restore-console.sh", "--master-key", str(copy), str(file)), "nobody can type one here")
        result = self.box.run("restore-console.sh", "--yes", "--master-key", str(copy), str(file))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.dir / "data/console.db").read_text(), "database\n")
        self.assertEqual((self.dir / "master.key").read_text(), "a-master-key\n")
        self.assertEqual(stat.S_IMODE((self.dir / "master.key").stat().st_mode), 0o600)
        aside = next(self.box.data.glob("before-restore-*"))
        self.assertEqual((aside / "console/data/console.db").read_text(), "the database of now\n")
        # The key that signs content is the same here, so the content stays.
        self.assertEqual([p.name for p in aside.iterdir()], ["console"])
        self.assertIn("The daily checks are off, as in the backup", result.stdout)

    def test_a_restore_says_that_an_old_key_can_be_back(self) -> None:
        config = self.dir / "console.yaml"
        config.write_text(config.read_text().replace("  source: /content\n", "  source: /content\n  added_source: https://example.org/added\n"))
        file = self.backup()
        copy = self.box.home / "key"
        copy.write_text("a-master-key\n")
        result = self.box.run("restore-console.sh", "--yes", "--master-key", str(copy), str(file))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("The daily checks are on, as in the backup. Run scripts/take-daily-checks.sh once more", result.stdout)

    def test_a_restore_on_a_new_machine_brings_the_content(self) -> None:
        (self.box.data / "content/index.json").write_text("signed on the old machine\n")
        file = self.backup()
        shutil.rmtree(self.dir)
        (self.box.fake / "console").unlink()
        shutil.move(self.box.data / "signing/dev-x.private.json", self.box.data / "signing/dev-y.private.json")
        (self.box.data / "content/index.json").write_text("signed on the new machine\n")
        self.assertRefused(self.box.run("restore-console.sh", str(file)), "The master key is needed")
        copy = self.box.home / "key"
        copy.write_text("a-master-key\n")
        result = self.box.run("restore-console.sh", "--master-key", str(copy), str(file))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.box.data / "content/index.json").read_text(), "signed on the old machine\n")
        self.assertTrue((self.box.data / "signing/dev-x.private.json").exists())
        self.assertFalse((self.box.data / "signing/dev-y.private.json").exists())
        aside = next(self.box.data.glob("before-restore-*"))
        self.assertEqual((aside / "content/index.json").read_text(), "signed on the new machine\n")

    def test_a_restore_that_fails_changes_nothing(self) -> None:
        file = self.backup()
        before = {p: p.read_bytes() for p in self.dir.rglob("*") if p.is_file()}
        (self.box.fake / "check").write_text("provaset console: version must be 1\n")
        self.assertRefused(self.box.run("restore-console.sh", "--yes", str(file)), "Everything is as it was before")
        self.assertEqual({p: p.read_bytes() for p in self.dir.rglob("*") if p.is_file()}, before)
        self.assertEqual(list(self.box.data.glob("before-restore-*")), [])
        self.assertTrue((self.box.fake / "console").exists(), "the old console does not run again")

    def pack(self, name: str, entry: str, kind: bytes = tarfile.REGTYPE, link: str = "") -> str:
        path = self.box.home / name
        with tarfile.open(path, "w:gz") as tar:
            member = tarfile.TarInfo(entry)
            member.type, member.linkname = kind, link
            tar.addfile(member)
        return str(path)

    def test_files_that_are_no_backup(self) -> None:
        text = self.box.home / "text.tar.gz"
        text.write_text("hello")
        good, work = self.backup(), self.box.home / "damaged"
        with tarfile.open(good) as tar:
            tar.extractall(work, filter="data")
        (work / "provaset-console/console/console.db").write_text("changed\n")
        changed = self.box.home / "changed.tar.gz"
        with tarfile.open(changed, "w:gz") as tar:
            tar.add(work / "provaset-console", "provaset-console")
        for file, said in ((str(text), "not a backup"), (self.pack("up.tar.gz", "provaset-console/../../x"), "It was not unpacked"),
                           (self.pack("link.tar.gz", "provaset-console/x", tarfile.SYMTYPE, "/etc"), "It was not unpacked"),
                           (self.pack("absolute.tar.gz", "/etc/x"), "It was not unpacked"), (self.pack("empty.tar.gz", "provaset-console/a"), "not complete"),
                           (str(changed), "damaged")):
            with self.subTest(file=file):
                self.assertRefused(self.box.run("restore-console.sh", "--yes", file), said)
        self.assertTrue((self.box.fake / "console").exists())


class MasterKey(ConsoleTest):
    def test_a_new_key(self) -> None:
        self.assertRefused(self.box.run("change-master-key.sh"), "There is no console")
        self.made()
        old = (self.dir / "master.key").read_text()
        self.assertRefused(self.box.run("change-master-key.sh"), "nobody can type one here")
        result = self.box.run("change-master-key.sh", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout)
        new = self.dir / "master.key"
        self.assertNotEqual(new.read_text(), old)
        self.assertRegex(new.read_text(), r"^[A-Za-z0-9+/]{43}=\n$")
        self.assertEqual(stat.S_IMODE(new.stat().st_mode), 0o600)
        self.assertEqual([p.read_text() for p in self.dir.glob("master.key.until-*")], [old])
        calls = self.box.calls()
        stop, rotate = (next(i for i, c in enumerate(calls) if text in c) for text in ("docker stop", " rotate-master-key "))
        self.assertLess(stop, rotate)
        for file in (new, *self.dir.glob("master.key.until-*")):
            self.assertNotIn(file.read_text().strip(), result.stdout)

    def test_a_key_that_is_not_accepted(self) -> None:
        self.made()
        old = (self.dir / "master.key").read_text()
        (self.box.fake / "rotate-code").write_text("2")
        self.assertRefused(self.box.run("change-master-key.sh", "--yes"), "The old one is still right")
        self.assertEqual((self.dir / "master.key").read_text(), old)
        self.assertEqual(len(list(self.dir.glob("master.key*"))), 1)
        self.assertTrue((self.box.fake / "console").exists())


class Updates(ConsoleTest):
    def setUp(self) -> None:
        super().setUp()
        self.made()
        (self.dir / "data/console.db").write_text("the database of now\n")

    def new_program(self) -> None:
        (self.box.fake / "image").write_text("layer-two\n")

    def test_a_new_program_is_not_started_without_a_backup(self) -> None:
        self.box.run("stop-console.sh")
        self.assertEqual(self.box.run("start-console.sh").returncode, 0)
        self.box.run("stop-console.sh")
        self.new_program()
        self.assertRefused(self.box.run("start-console.sh"), "scripts/update-console.sh --no-build")

    def test_an_update(self) -> None:
        self.new_program()
        result = self.box.run("update-console.sh", "--no-build")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("runs with the new version", result.stdout)
        self.assertEqual(len(list((self.box.data / "backups").iterdir())), 1)
        self.assertFalse((self.box.data / "console-before-update").exists())
        calls = self.box.calls()
        stop, backup = (next(i for i, c in enumerate(calls) if text in c) for text in ("docker stop", " console backup "))
        self.assertLess(backup, stop)
        self.assertIn("docker tag sha256:one provaset:last-console", calls)

    def test_an_update_says_when_the_version_data_is_too_old_for_it(self) -> None:
        """Since 0.7.0 no answer about the kernel counts without the builds that were read, and the signing step takes the old file along."""
        (self.box.fake / "signs").touch()
        files = {name: self.box.data / "signing/content/applies" / name for name in ("debian-13.jsonl.gz", "debian-12.jsonl.gz")}
        files["debian-13.jsonl.gz"].parent.mkdir(parents=True)

        def write(name: str, version: str, package: str) -> None:
            head, line = {"kind": "applies", "schema_version": version}, {"package": package, "versions": ["6.12.122-1"], "ids": ["2099-0001"]}
            files[name].write_bytes(gzip.compress("".join(json.dumps(one, separators=(",", ":")) + "\n" for one in (head, {"condition": "x"}, line, line)).encode()))

        more = "ONE MORE STEP: new version data, once."
        # Version 0.4.0 had rows and no such file. Every flaw of a Debian 13 was "Not checked", and nobody said why.
        rows = self.box.data / "signing/content/rows"
        rows.mkdir()
        for release, said in (("debian-12", False), ("debian-13", True)):
            with self.subTest(rows=release):
                (rows / f"{release}.jsonl.gz").write_bytes(b"")
                self.new_program()
                result = self.box.run("update-console.sh", "--no-build")
                self.assertEqual((result.returncode, result.stdout.count(more)), (0, int(said)), result.stdout)
                self.assertEqual("all flaws of a Debian 13 stay" in result.stdout and result.stdout.rstrip().endswith("scripts/get-version-data.sh --for debian"), said)
                self.assertEqual(self.box.run("update-content.sh").stdout.count(more), int(said))
        for version, package, said in (("1.0", "linux", True), ("1.1", "linux", False), ("1.0", "openssh", False)):
            with self.subTest(version=version, package=package):
                write("debian-12.jsonl.gz", "1.0", "glibc")
                write("debian-13.jsonl.gz", version, package)
                self.new_program()
                result = self.box.run("update-console.sh", "--no-build")
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout.count(more), int(said), result.stdout)
                if said:  # as the last word, and with the command
                    self.assertGreater(result.stdout.index(more), result.stdout.index("Done. The backup from before the update"))
                    self.assertTrue(result.stdout.rstrip().endswith("scripts/get-version-data.sh --for debian"), result.stdout)
                alone = self.box.run("update-content.sh")
                self.assertEqual((alone.returncode, alone.stdout.count(more)), (0, int(said)), alone.stdout)

    def test_a_program_that_does_not_start_is_taken_back(self) -> None:
        self.new_program()
        shutil.copy2(self.box.fake / "image", self.box.fake / "bad-image")
        result = self.box.run("update-console.sh", "--no-build")
        self.assertRefused(result, "The update is taken back")
        self.assertIn("The old version runs again", result.stdout)
        self.assertEqual((self.dir / "data/console.db").read_text(), "the database of now\n")
        self.assertFalse((self.box.data / "console-before-update").exists())
        self.assertTrue((self.box.fake / "console").exists())

    def test_a_configuration_that_the_new_program_refuses(self) -> None:
        self.new_program()
        (self.box.fake / "check").write_text("provaset console: line 3: there is no setting x here\n")
        self.assertRefused(self.box.run("update-console.sh", "--no-build"), "The old one goes on")
        self.assertFalse([c for c in self.box.calls() if c.startswith("docker stop")])


class VersionData(base.ScriptTest):
    def setUp(self) -> None:
        super().setUp()
        self.box.installed()

    def bundle(self) -> str:
        return [c for c in self.box.calls() if "provaforge.cli bundle" in c][-1]

    def signed(self) -> list[str]:
        return [c for c in self.box.calls() if "provaforge.cli release" in c]

    def gathered(self) -> list[str]:
        return [c for c in self.box.calls() if "provaforge.cli gather" in c]

    def test_the_containers_with_a_network_see_no_key(self) -> None:
        # The stand-in signs nothing, so the script stops after the lists.
        result = self.box.run("get-version-data.sh")
        self.assertIn("Debian 12: 5 statements", result.stdout)
        self.assertIn("This is the first time, and it takes one to two hours", " ".join(result.stdout.split()))
        self.assertIn("--only programs --only windows --only network", self.gathered()[0])
        self.assertRegex(self.bundle(), "--hold-back --accept-move new --gathered /work --only kev$")  # part two of the first run
        for call in (self.gathered()[0], self.bundle()):
            self.assertIn("signing/content,target=/in-use,readonly", call)
            for option in ("--read-only", "--cap-drop ALL", "no-new-privileges:true"):
                self.assertIn(option, call)
            for secret in ("private", "id_ed25519", f"source={self.box.data / 'signing'},", "reports"):
                self.assertNotIn(secret, call)
        self.assertIn("--bundles /bundles", self.signed()[0])
        self.assertIn("--network none", self.signed()[0])
        self.box.makers_asked()
        (self.box.data / "version-data/part-two").unlink()  # as after a first run that got to its end
        self.box.run("get-version-data.sh")
        self.assertRegex(self.bundle(), "--hold-back --accept-move new --gathered /work$")  # every later run is one

    def test_a_part_of_the_systems(self) -> None:
        self.box.run("get-version-data.sh", "--for", "debian")
        self.assertIn("--only debian --only kev --meta-from debian", self.bundle())
        self.assertEqual(self.gathered(), [])
        self.assertNotIn("--gathered", self.bundle())
        self.box.run("get-version-data.sh", "--for", "alpine")
        self.assertIn("--only alpine --only kev --only debian --meta-from debian", self.bundle())
        # A list of titles that is asked for and not read keeps the old titles, without a severity.
        for names, options in (("debian redhat", "--only debian --only redhat --only kev --meta-from redhat,debian"), ("redhat", "--only redhat --only kev --meta-from redhat"),
                               ("suse", "--only suse --only kev --only debian --meta-from debian,suse"), ("suse alpine redhat", "--only kev --meta-from redhat,suse")):
            self.box.run("get-version-data.sh", "--for", names)
            self.assertIn(options, self.bundle())
        self.box.run("get-version-data.sh", "--for", "linux")
        self.assertNotIn("--meta-from", self.bundle())

    def test_a_kind_alone(self) -> None:
        self.box.run("get-version-data.sh", "--for", "windows")
        self.assertRegex(self.gathered()[0], "gather --work /work --only windows$")
        self.assertRegex(self.bundle(), "--hold-back --accept-move new --gathered /work --only kev$")
        self.box.run("get-version-data.sh", "--for", "debian network")
        self.assertRegex(self.gathered()[1], "--only network$")
        self.assertIn("--gathered /work --only debian --only kev --meta-from debian", self.bundle())
        before = len(self.box.calls())
        for wrong in ("plan9", "debian;id"):
            self.assertEqual(self.box.run("get-version-data.sh", "--for", wrong).returncode, 2)
        self.assertEqual(len(self.box.calls()), before)

    def test_makers_that_cannot_be_asked_do_not_stop_the_rest(self) -> None:
        (self.box.fake / "gather-code").write_text("137")
        self.box.makers_asked()
        result = self.box.run("get-version-data.sh")
        self.assertIn("The makers could not be asked (exit code 137). What they said before stays in use.", result.stdout)
        self.assertIn("a message about a maker", result.stdout)
        self.assertIn("--gathered /work", self.bundle())
        self.assertEqual(len(self.signed()), 1)

    def test_what_was_held_back_waits_for_a_person_and_the_rest_goes_on(self) -> None:
        self.assertRefused(self.box.run("get-version-data.sh", "--accept"), "No data was held back")
        (self.box.fake / "signs").write_text("")
        (self.box.fake / "batch").write_text("  HELD BACK, BECAUSE TOO MUCH CHANGED AT ONCE.\n  - rows/debian-12.jsonl.gz: 30%\nHELD-BACK rows/debian-12.jsonl.gz\n")
        result = self.box.run("get-version-data.sh", "--for", "debian windows")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("A PART WAS HELD BACK", result.stdout)
        self.assertNotIn("HELD-BACK", result.stdout)
        self.assertEqual(len(self.signed()), 1)
        (self.box.fake / "batch").write_text("Debian 12: 5 statements\n")
        result = self.box.run("get-version-data.sh", "--accept")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("--gathered /work --offline --accept-move rows/debian-12.jsonl.gz --only debian", self.bundle())
        self.assertEqual(len(self.gathered()), 1)  # the same data that was looked at, and nothing newer
        self.assertRefused(self.box.run("get-version-data.sh", "--accept"), "No data was held back")
        # The list of a maker is read again from the disk, and what is no name of a list never becomes a part of a command.
        (self.box.fake / "batch").write_text("HELD-BACK maker-tomcat\nHELD-BACK maker-x;id\n")
        self.box.run("get-version-data.sh", "--for", "programs")
        self.box.run("get-version-data.sh", "--accept")
        self.assertRegex(self.gathered()[-1], "--only programs --offline --accept-move maker-tomcat$")
        self.assertIn("--accept-move maker-tomcat --accept-move rows/maker-tomcat-all --accept-move maker-x;id", self.bundle())

    def test_nothing_changes_when_no_list_can_be_read(self) -> None:
        (self.box.fake / "bundle-code").write_text("2")
        result = self.box.run("get-version-data.sh")
        self.assertRefused(result, "What was in use stays in use")
        self.assertIn("a message about a list", result.stdout)
        self.assertEqual(self.signed(), [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
