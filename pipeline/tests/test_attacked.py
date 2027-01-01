"""python -m provaforge.attacked: every flaw has one state, and only what a scanner can report counts as found."""

from __future__ import annotations

import gzip
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from provaforge import attacked, proof
from provaforge.bundles import files
from provaforge.bundles.model import FeedError
from provaforge.signing import SigningKey, signature_document
from provaforge.util import PipelineError

REPO = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
BATCH = {"approved_by": "Jane Example", "report_sha256": "ab" * 32}


def rows(directory: Path, distro: str, release: str, *lines: dict, ecosystem: str = "deb", schema: str = "1.0", **header) -> dict:
    head = {
        "kind": "rows", "schema_version": schema, "distro": distro, "release": release, "ecosystem": ecosystem, "package_kind": "source",
        "feed": "test-feed", "feed_time": "2026-12-24T18:00:00Z", "url": "https://feed.example/{id}", "licence": "CC0-1.0", **header,
    }  # fmt: skip
    raw = b"\n".join(files.dump(line) for line in (head, *lines)) + b"\n"
    return files.write(directory, f"rows/{distro}-{release}.jsonl.gz", raw, len(lines), head, complete=True, batch=BATCH)


class World:
    """A content directory, CISA's list and a plan, all with invented flaws."""

    def __init__(self, base: Path) -> None:
        self.base, self.content, self.plan, self.names, self.kev = base, base / "content", base / "plan", base / "names.yaml", base / "kev.json"
        self.index = {
            "schema_version": "1.2", "content_version": 1, "generated_at": "2026-12-25T00:00:00Z", "expires_at": "2027-01-08T00:00:00Z",
            "min_engine": "0.3.0", "entries": [], "bundles": [], "revoked": [], "withdrawn": [],
        }  # fmt: skip
        self.flaws: list[dict] = []
        self.key: SigningKey | None = None
        self.content.mkdir()
        self.plan.mkdir()
        self.names.write_text("same_program: []\n")
        self.step("2099-9999", "none")

    def flaw(self, short: str, product: str = "Example Server", vendor: str = "Example", added: str = "2026-12-01", ransomware: bool = False) -> None:
        self.flaws.append({
            "cveID": f"CVE-{short}", "vendorProject": vendor, "product": product, "vulnerabilityName": "x", "dateAdded": added, "shortDescription": "x",
            "requiredAction": "x", "dueDate": "2026-12-22", "knownRansomwareCampaignUse": "Known" if ransomware else "Unknown", "notes": "", "cwes": [],
        })  # fmt: skip

    def step(self, short: str, step: str) -> None:
        path = self.plan / "steps.json"
        entries = json.loads(path.read_text()) if path.exists() else []
        path.write_text(json.dumps([*entries, {"cve": f"CVE-{short}", "product": "x", "step": step}]))

    def rows(self, *args, **kwargs) -> None:
        self.index["bundles"].append(rows(self.content, *args, **kwargs))

    def save(self) -> None:
        index = {key: value for key, value in self.index.items() if value != [] or key in ("entries", "revoked")}
        raw = json.dumps(index).encode()
        (self.content / "index.json").write_bytes(raw)
        if self.key is not None:
            (self.content / "keys").mkdir(exist_ok=True)
            (self.content / "keys" / "dev-test.json").write_text(json.dumps(self.key.public_document()))
            (self.content / "index.json.sig").write_text(json.dumps(signature_document(self.key, raw)))
        self.kev.write_text(json.dumps({"dateReleased": "2026-12-24T12:00:00Z", "count": len(self.flaws), "vulnerabilities": self.flaws}))

    def count(self, **kwargs) -> attacked.Count:
        self.save()
        return attacked.count(self.kev, self.content, plan=self.plan, names=self.names, least=1, **kwargs)

    def states(self, **kwargs) -> dict[str, str]:
        return {cve: flaw.state for cve, flaw in self.count(**kwargs).flaws.items()}

    def main(self, *args: str, least: int = 1) -> int:
        self.save()
        return attacked.main(["--kev", str(self.kev), "--content", str(self.content), "--plan", str(self.plan), "--names", str(self.names), *args], now=NOW, least=least)


@pytest.fixture
def world(tmp_path) -> World:
    return World(tmp_path)


def test_each_flaw_has_the_best_state_that_fits(world):
    for number, state in enumerate(["found", "found", "found", "never affected", "never affected", "unknown", "found", "open", "never", "found"], 1):
        world.flaw(f"2099-000{number % 10}" if number < 10 else "2099-0010", vendor="Example" if state != "never" else "Phone", product="Server Suite Example" if state != "never" else "System")
    world.names.write_text("never:\n  - {product: Phone System, why: no login on a phone}\n")
    world.rows(
        "debian", "12",
        {"package": "example", "fixed": {"1.2-3": ["2099-0001"]}, "not_affected": ["2099-0004"], "undetermined": ["2099-0006"], "unfixed": ["2099-0002"]},
    )  # fmt: skip
    world.rows("rhel", "9", {"package": "example", "fixed_subscription": {"1.2-3.el9": ["2099-0010"]}}, ecosystem="rpm", subscription="Extended support")
    # Only the line that Debian develops on has 0005, and no host runs it. Beside a repair elsewhere "nobody knows" does not matter.
    world.rows("debian", "sid", {"package": "example", "fixed": {"2.0-1": ["2099-0003", "2099-0005"]}})
    world.rows("ubuntu", "24.04", {"package": "example", "undetermined": ["2099-0007"]})
    world.rows("alpine", "3.23", {"package": "example", "fixed": {"1.4-r2": ["2099-0003", "2099-0007"]}}, ecosystem="apk")
    result = world.count()
    assert {cve: flaw.state for cve, flaw in result.flaws.items()} == {
        "2099-0001": "found", "2099-0002": "found", "2099-0003": "found", "2099-0004": "never affected", "2099-0005": "never affected",
        "2099-0006": "unknown", "2099-0007": "found", "2099-0008": "open", "2099-0009": "never", "2099-0010": "found",
    }  # fmt: skip
    assert result.flaws["2099-0009"].why == "no login on a phone"
    assert sum(n for n, _, _ in result.totals().values()) == 10 and result.totals()["found"] == (5, 0, 5)


def test_the_same_number_at_another_program_waits_for_somebody(world):
    world.flaw("2099-0001", vendor="RARLAB", product="WinRAR")
    world.rows("debian", "12", {"package": "clamav", "fixed": {"1.2-3": ["2099-0001"]}})
    result = world.count()
    assert result.flaws["2099-0001"].state == "look at this pair" and result.pairs == [("2099-0001", "clamav", "RARLAB WinRAR")] and result.status == 1
    assert "CVE-2099-0001: the package clamav, and CISA means RARLAB WinRAR" in attacked.as_text(result)
    world.step("2099-0001", "win-4")
    for entry, state in (
        ('other_program:\n  - {id: "2099-0001", package: clamav, why: CISA means WinRAR}\n', "other program"),
        ('other_program:\n  - {id: "2099-0001", package: "*", why: CISA means WinRAR}\n', "other program"),
        ("other_program:\n  - {package: clamav, why: never the program}\n", "other program"),
        ("same_program:\n  - {product: RARLAB WinRAR, packages: [clamav], why: the same code}\n", "found"),
    ):
        world.names.write_text(entry)
        result = world.count()
        assert (result.flaws["2099-0001"].state, result.status) == (state, 0), entry


def test_a_star_leaves_the_program_itself_and_two_do_not(world):
    world.flaw("2099-0001", vendor="PHP Group", product="PHP")
    world.step("2099-0001", "x")
    world.rows("debian", "12", {"package": "libother", "fixed": {"1.2-3": ["2099-0001"]}}, {"package": "php8.2", "fixed": {"8.2.7-1": ["2099-0001"]}})
    for star, state in (("*", "found"), ("**", "other program")):
        world.names.write_text(f'other_program:\n  - {{id: "2099-0001", package: "{star}", why: only on Windows}}\n')
        assert world.states() == {"2099-0001": state}


@pytest.mark.parametrize("package, vendor, product, same", [
    ("apache2", "Apache", "Tomcat", False),  # one house, two programs
    ("tomcat9", "Apache", "Tomcat", True),
    ("apache2", "Apache", "Apache", True),
    ("MozillaFirefox", "Mozilla", "Multiple Products", True),
    ("firefox-esr", "Mozilla", "Firefox and Thunderbird", True),
    ("PackageKit", "WebKitGTK", "WebKitGTK", False),
    ("libwebp7", "Google", "Chromium WebP", True),
    ("chromium", "Google", "Android", False),
    ("linux", "Linux", "Kernel", True),
    ("linuxptp", "Linux", "Kernel", False),
    ("kernel-rt", "Linux", "Kernel", True),
    ("selinux-policy", "Red Hat", "Enterprise Linux", False),
])  # fmt: skip
def test_names(package, vendor, product, same):
    assert attacked.alike(package, vendor, product) is same


def test_what_the_index_takes_back_does_not_count(world):
    for number in range(1, 5):
        world.flaw(f"2099-000{number}", product="Openssl", vendor="Openssl")
    world.rows("debian", "12", {"package": "openssl", "fixed": {"3.0-2": ["2099-0001", "2099-0002", "2099-0003"]}})
    world.index["withdrawn"] = [{"id": "CVE-2099-0001", "reason": "rejected"}]
    world.index["revoked_rows"] = [{"id": "CVE-2099-0002", "distro": "debian", "release": "12", "package": "openssl"}]
    # A file that lies in the directory and is not in the index is no content.
    rows(world.content, "debian", "13", {"package": "openssl", "unfixed": ["2099-0004"]})
    assert world.states() == {"2099-0001": "open", "2099-0002": "open", "2099-0003": "found", "2099-0004": "open"}


def test_a_file_that_was_changed_ends_the_count(world):
    world.flaw("2099-0001")
    world.rows("debian", "12", {"package": "example", "unfixed": ["2099-0001"]})
    rows(world.content, "debian", "12", {"package": "example", "unfixed": ["2099-0001", "2099-0002"]})
    with pytest.raises(FeedError, match="is not the file that its entry describes"):
        world.count()
    assert world.main() == 2


def test_a_single_detection_answers_for_its_aliases(world):
    document = {
        "id": "CVE-2099-0100", "aliases": ["CVE-2099-0001", "GHSA-xxxx"],
        "applicability": {"rows": [{"ecosystem": "deb", "distro": "debian", "release": "12", "package": "openssh", "package_kind": "source", "status": "fixed", "fixed": "1:9.2p1-2"}]},
    }  # fmt: skip
    said = attacked.detection_file(document, "detections/CVE-2099-0100.json")
    assert [(one.package, one.where, one.version) for one in said] == [("", "CVE-2099-0100", ""), ("openssh", "debian 12", "1:9.2p1-2")]
    raw = json.dumps(document).encode()
    (world.content / "detections").mkdir()
    (world.content / "detections" / "CVE-2099-0100.json").write_bytes(raw)
    world.index["entries"] = [{"id": "CVE-2099-0100", "path": "detections/CVE-2099-0100.json", "sha256": files.sha256_hex(raw), "size": len(raw), "tier": "T1"}]
    world.flaw("2099-0001", product="something else")
    assert world.states() == {"2099-0001": "found"}
    (world.content / "detections" / "CVE-2099-0100.json").write_bytes(raw + b" ")
    with pytest.raises(PipelineError, match="is not the file that its entry describes"):
        world.count()
    world.index["revoked"] = ["CVE-2099-0100"]
    assert world.states() == {"2099-0001": "open"}


def test_a_platform_without_a_way_in_is_not_found(world):
    """A row for a firewall does not become "found" by being loaded, and a prepared file never enters the first number."""
    world.flaw("2099-0001", vendor="Fortinet", product="FortiProxy")
    world.flaw("2099-0002", vendor="Microsoft", product="Windows")
    world.flaw("2099-0003", vendor="OpenSSL", product="OpenSSL")
    prepared = world.base / "prepared"
    rows(prepared, "fortiproxy", "all", {"package": "fortiproxy", "ranges": [{"introduced": "7.0", "fixed": "7.0.12", "ids": ["2099-0001", "2099-0003"]}]}, ecosystem="device", schema="1.3")
    rows(prepared, "windows", "10.0.20348", {"package": "windows", "fixed": {"10.0.20348.1": ["2099-0002"]}}, ecosystem="windows", schema="1.3")
    result = world.count(rows=[prepared])
    assert {cve: (flaw.state, flaw.prepared) for cve, flaw in result.flaws.items()} == {
        "2099-0001": ("open", "no way in"), "2099-0002": ("open", "no way in"),
        "2099-0003": ("open", "open"),  # a library in a firewall is not the library on a server
    }  # fmt: skip
    text = attacked.as_text(result)
    assert "with prepared files, not released" in text and re.search(r"^no way in +0 +0 +0 +2 +0$", text, re.M), text
    world.index["bundles"].append(rows(world.content, "fortiproxy", "all", {"package": "fortiproxy", "unfixed": ["2099-0001"]}, ecosystem="device", schema="1.3"))
    said = attacked.rows_file(gzip.decompress((world.content / "rows/fortiproxy-all.jsonl.gz").read_bytes()), "x")
    assert [one.readable for _, one in said] == [False]


def test_lists_count_as_prepared(world, tmp_path):
    world.flaw("2099-0001", vendor="Oracle", product="WebLogic Server")
    world.flaw("2099-0002", vendor="Siemens", product="Example")
    folder = tmp_path / "lists"
    folder.mkdir()
    head = {"kind": "list", "schema_version": "1.0"}
    write = lambda name, *lines: (folder / f"{name}.jsonl.gz").write_bytes(gzip.compress(b"\n".join(files.dump(x) for x in ({**head, "list": name}, *lines)) + b"\n"))  # noqa: E731
    write("oracle-patches", {"id": "2099-0001", "advisories": [{"products": ["Oracle WebLogic Server"]}]})
    write("maker-example", {"id": "x", "name": "Siemens Example", "flaws": [{"cve": ["CVE-2099-0002", "2099-0002"]}]})
    write("epss", {"id": "2099-0002", "score": 1})
    assert {cve: flaw.prepared for cve, flaw in world.count(rows=[folder]).flaws.items()} == {"2099-0001": "no way in", "2099-0002": "no way in"}
    (folder / "bad.jsonl.gz").write_bytes(b"not packed")
    with pytest.raises(PipelineError, match="bad.jsonl.gz cannot be read"):
        world.count(rows=[folder])
    with pytest.raises(PipelineError, match="holds no file"):
        world.count(rows=[world.plan])


def test_what_was_lost_and_what_is_new(world, capsys, tmp_path):
    for short in ("2099-0001", "2099-0002", "2099-0003"):
        world.flaw(short, product="Openssl", vendor="Openssl")
    world.rows("debian", "12", {"package": "openssl", "fixed": {"3.0-2": ["2099-0001", "2099-0002"]}})
    world.step("2099-0003", "pkg-1")
    assert world.main("--format", "json") == 0
    before = tmp_path / "before.json"
    before.write_text(capsys.readouterr().out)
    assert world.main("--before", str(before)) == 0
    # The next week: one is lost, CISA took one back, and one is new.
    world.flaws = [entry for entry in world.flaws if entry["cveID"] != "CVE-2099-0002"]
    world.flaw("2099-0004", product="Newcomer", ransomware=True)
    world.index["withdrawn"] = [{"id": "CVE-2099-0001", "reason": "rejected"}]
    assert world.main("--before", str(before)) == 1
    text = capsys.readouterr().out
    assert "lost since the last run: 1\n  CVE-2099-0001, Openssl Openssl: now open" in text
    assert "taken back by CISA: 1\n  CVE-2099-0002" in text
    assert "without a line in the plan: 2" in text and "CVE-2099-0004, Example Newcomer, added on 2026-12-01" in text
    result = json.loads((world.main("--before", str(before), "--format", "json"), capsys.readouterr().out)[1])
    assert result["lost"] == ["2099-0001"] and result["taken_back_by_cisa"] == ["2099-0002"] and result["without_a_step"] == ["2099-0001", "2099-0004"]


def test_a_list_that_shrank_by_half_is_refused(world, capsys, tmp_path):
    for number in range(1, 6):
        world.flaw(f"2099-000{number}")
        world.step(f"2099-000{number}", "x")
    world.rows("debian", "12", {"package": "other", "unfixed": ["2098-0001"]})
    assert world.main("--format", "json") == 0
    before = tmp_path / "before.json"
    before.write_text(capsys.readouterr().out)
    world.flaws = world.flaws[:2]
    assert world.main("--before", str(before)) == 2
    assert "lost half of its entries" in capsys.readouterr().err
    assert world.main(least=1000) == 2


def test_an_old_or_broken_input_is_no_number(world, capsys):
    world.flaw("2099-0001")
    world.step("2099-0001", "x")
    world.rows("debian", "12", {"package": "example", "unfixed": ["2099-0001"]})
    assert world.main("--max-age", "12h") == 2 and "older than --max-age allows" in capsys.readouterr().err
    assert world.main("--max-age", "13h") == 2  # the list of CISA is from the day before
    assert world.main("--max-age", "2d") == 0
    for names in ("other: []\n", "never:\n  - {why: both missing}\n", "other_program:\n  - {id: CVE-2099-0001, package: x, why: y}\n", 'other_program:\n  - {package: "*", why: y}\n', "- 1\n"):
        world.names.write_text(names)
        assert world.main() == 2, names
    world.names.write_text("never: []\n")
    world.step("2099-0001", "another step")
    assert world.main() == 2 and "it has two steps" in capsys.readouterr().err


def test_the_text_is_the_one_of_the_plan(world, capsys):
    world.flaw("2099-0001", ransomware=True)
    world.flaw("2099-0002", added="2021-11-03")
    world.step("2099-0002", "pkg-1")
    world.rows("debian", "12", {"package": "example", "unfixed": ["2099-0001"]})
    assert world.main() == 0
    assert capsys.readouterr().out == """\
CISA list of 2026-12-24: 2 flaws, 1 with ransomware
content of 2026-12-25, not signed

       flaws  ransomware  added in 2026
found      1           1              1
open       1           0              0

new on CISA's list without a line in the plan: 0
lost since the last run: 0
"""
    assert world.main("--format", "md") == 0 and "| found | 1 | 1 | 1 |" in capsys.readouterr().out
    assert world.main("--list", "open") == 0 and capsys.readouterr().out == "CVE-2099-0002\tExample Example Server\tpkg-1\n"


def test_each_way_in_has_its_test():
    for way in attacked.WAYS:
        path, name = way.test.split()
        assert f"func {name}(t *testing.T)" in (REPO / path).read_text(encoding="utf-8"), way


def test_the_real_plan_and_the_real_names_can_be_read():
    steps, names = attacked.read_plan(attacked.PLAN), attacked.read_names(attacked.NAMES)
    assert len(steps) > 1500 and names.same and names.other
    assert "confirmed" in attacked.NAMES.read_text(encoding="utf-8")  # who looked at them is said


def test_the_number_in_a_document_comes_from_the_command(world, tmp_path):
    world.flaw("2099-0001", ransomware=True)
    world.rows("debian", "12", {"package": "example", "unfixed": ["2099-0001"]})
    page = tmp_path / "page.md"
    page.write_text("We find <!-- attacked -->nobody knows how many\n<!-- /attacked -->. More text.\n")
    assert world.main("--fill", str(page)) == 0
    said = "1 of 1 attacked flaws (1 of 1 that ransomware groups use), with the content of 2026-12-25 and CISA's list of 2026-12-24"
    assert page.read_text() == f"We find <!-- attacked -->{said}<!-- /attacked -->. More text.\n"
    assert world.main("--fill", str(page)) == 0 and page.read_text().count(said) == 1
    page.write_text("It stands between `<!-- attacked -->` and `<!-- /attacked -->`.")
    assert world.main("--fill", str(page)) == 2


def test_no_document_has_a_number_that_somebody_typed():
    """"M of N attacked flaws" stands between the marks, or in the plan and in the research, which say how they were measured."""
    typed = re.compile(r"\b[0-9][0-9,]* of (?:the |all )?[0-9][0-9,]* attacked flaws")
    for path in sorted([*REPO.glob("*.md"), *(REPO / "docs").glob("*.md"), *(REPO / "pipeline").glob("*.md")]):
        if path.name != "ATTACKED_FIRST.md":
            assert not typed.search(attacked.MARK.sub("", path.read_text(encoding="utf-8")).replace("\n", " ")), f"{path.name}: a number without <!-- attacked -->"


def test_a_release_says_what_it_changes(world):
    world.flaw("2099-0001")
    world.flaw("2099-0002", product="Other", vendor="Other")
    world.rows("debian", "12", {"package": "example", "unfixed": ["2099-0001"]})
    before = world.count()
    world.index["bundles"].clear()
    world.rows("debian", "12", {"package": "other", "unfixed": ["2099-0002"]})
    after = attacked.change(before, world.count())
    assert after == {"kev": "2026-12-24T12:00:00Z", "flaws": 2, "found": 1, "found_with_ransomware": 0, "found_before": 1, "lost": ["2099-0001"], "look_at": []}
    assert "found_before" not in attacked.change(None, before)


# --- --prove --------------------------------------------------------------------------------


def test_just_below():
    assert proof.just_below("deb", "1.2-3", ["1.2-1", "1.2-2", "1.2-3", "1.2-10", "bad version"]) == ["1.2-2", "1.2-3~0"]
    assert proof.just_below("apk", "1.2-r3", []) == ["1.2_alpha-r3"]


def test_the_scanner_itself_is_asked(world, scanner, capsys):
    """The real program judges machines in the three package formats. A row that it cannot place is not proven."""
    flaws = {"2099-0001": "openssl", "2099-0002": "openssl", "2099-0003": "bash", "2099-0004": "busybox", "2099-0005": "nodejs", "2099-0006": "libssh", "2099-0007": "curl"}
    for short, package in flaws.items():
        world.flaw(short, vendor=package, product=package)
    world.rows("debian", "12", {"package": "curl", "unfixed": ["2099-0007"]}, {"package": "openssl", "fixed": {"3.0.11-1~deb12u2": ["2099-0002"], "3.0.9-1": ["2099-0001"]}})
    world.rows(
        "rhel", "9",
        {"package": "bash", "fixed": {"0:5.1.8-6.el9_1": ["2099-0003"]}},
        {"package": "nodejs", "module": "nodejs:18", "fixed": {"1:18.9.1-1.module+el9.1.0+16866+0fab0697": ["2099-0005"]}},
        ecosystem="rpm",
    )  # fmt: skip
    world.rows("alpine", "3.23", {"package": "busybox", "fixed": {"1.36.1-r2": ["2099-0004"]}}, ecosystem="apk")
    (world.content / "detections").mkdir()
    assert world.main("--prove", scanner) == 2 and "a scanner loads no rows from it" in capsys.readouterr().err
    world.key = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
    assert world.main("--prove", scanner) == 1  # 0006 has no step and is open
    assert "reported by the scanner itself: 6 of 6 found flaws" in capsys.readouterr().out
    world.step("2099-0006", "x")
    # The count reads this file. The scanner refuses it, because its packages are not in order, and nothing in it is reported.
    world.rows("debian", "13", {"package": "libssh", "fixed": {"0.9-1": ["2099-0006"]}}, {"package": "aaa", "unfixed": ["2098-0001"]})
    assert world.main("--prove", scanner) == 1
    assert "reported by the scanner itself: 6 of 7 found flaws\n  not reported: CVE-2099-0006, libssh libssh" in capsys.readouterr().out


def test_a_scanner_that_fails_is_no_proof(world, capsys, tmp_path):
    world.flaw("2099-0001")
    world.rows("debian", "12", {"package": "example", "unfixed": ["2099-0001"]})
    world.key = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
    broken = tmp_path / "provaset"
    broken.write_text("#!/bin/sh\necho out of order >&2\nexit 2\n")
    broken.chmod(0o755)
    assert world.main("--prove", str(broken)) == 2
    assert "ended with 2: out of order" in capsys.readouterr().err
    assert world.main("--prove", str(tmp_path / "missing")) == 2


# --- what is no package of a distribution -----------------------------------------------------

SERVER = {"schema": "1.3", "ecosystem": "windows", "package_kind": "binary", "line": "10.0.26100", "months": {"10.0.26100.33650": "2026-10", "10.0.26100.33822": "2026-11"}, "updates": [33650, 33822, 34029], "days": {"10.0.26100.33650": "2026-10-13", "10.0.26100.33822": "2026-11-10", "10.0.26100.34029": "2026-12-08"}}
MAKERS = {"schema": "1.3", "package_kind": "binary"}


def newer(world, **tables) -> None:
    world.index.update(schema_version="1.4", min_engine="0.5.0", **tables)


def test_windows_counts_and_what_has_no_way_in_does_not(world):
    newer(world)
    for short, vendor, product in (
        ("2099-0001", "Microsoft", "Windows"), ("2099-0002", "Microsoft", "Windows"), ("2099-0003", "Adobe", "Flash Player"), ("2099-0004", "Microsoft", "Exchange Server"),
        ("2099-0005", "Fortinet", "FortiProxy"), ("2099-0010", "Fortinet", "FortiOS"), ("2099-0006", "Atlassian", "Confluence Data Center"), ("2099-0007", "Google", "Chromium WebP"), ("2099-0008", "Microsoft", "Windows"), ("2099-0009", "Apple", "Multiple Products"),
    ):  # fmt: skip
        world.flaw(short, vendor=vendor, product=product)
    world.rows("windows-server", "2025", {"package": "windows-x64", "fixed": {"10.0.26100.33822": ["2099-0001", "2099-0003"]}, "day": {"2026-11-10": ["2099-0008"]}, "undetermined": ["2099-0002", "2099-0008"]}, **SERVER)
    world.rows("exchange-15.2", "all", {"package": "15.2.1748", "line": "15.2.1748", "fixed": {"15.2.1748.24": ["2099-0004"]}}, ecosystem="program", scheme="numbers", name="Exchange Server 2019", **MAKERS)
    world.rows("fortiproxy", "all", {"package": "fortiproxy", "ranges": [{"introduced": "7.4.0", "fixed": "7.4.5", "ids": ["2099-0005"]}]}, ecosystem="device", scheme="fortios", **MAKERS)
    world.rows("fortios", "all", {"package": "fortios", "ranges": [{"introduced": "7.4.0", "fixed": "7.4.5", "ids": ["2099-0010"]}]}, ecosystem="device", scheme="fortios", **MAKERS)
    world.rows("macos", "all", {"package": "macos", "ranges": [{"introduced": "0", "fixed": "15.2", "ids": ["2099-0009"]}]}, ecosystem="device", scheme="dotted", **MAKERS)
    # Firefox repairs a flaw of a library inside of it. That is no answer for the flaw of the library, and no pair for somebody to look at.
    world.rows(
        "maker-x", "all", {"package": "confluence", "name": "Confluence", "ranges": [{"introduced": "0", "fixed": "8.5", "ids": ["2099-0006"]}]},
        {"package": "firefox", "name": "Firefox", "ranges": [{"introduced": "0", "fixed": "131.0", "ids": ["2099-0007"]}]}, ecosystem="program", scheme="early2", **MAKERS,
    )  # fmt: skip
    assert world.states() == {
        "2099-0001": "found", "2099-0002": "unknown", "2099-0003": "open", "2099-0004": "found", "2099-0005": "no way in", "2099-0006": "no way in", "2099-0007": "open", "2099-0008": "found",
        "2099-0009": "no way in", "2099-0010": "found",
    }  # fmt: skip


def test_a_program_counts_when_a_way_in_names_it(world, monkeypatch):
    newer(world)
    world.flaw("2099-0006", vendor="Atlassian", product="Confluence Data Center")
    world.flaw("2099-0007", vendor="Atlassian", product="Jira")
    lines = [{"package": name, "name": name.title(), "ranges": [{"introduced": "0", "fixed": "8.5", "ids": [short]}]} for name, short in (("confluence", "2099-0006"), ("jira", "2099-0007"))]
    world.rows("maker-x", "all", *lines, ecosystem="program", scheme="early2", **MAKERS)
    monkeypatch.setattr(attacked, "READABLE", attacked.READABLE | {("program", "confluence")})
    assert world.states() == {"2099-0006": "found", "2099-0007": "no way in"}


def test_a_program_of_two_systems_counts_where_somebody_looks_for_it(world):
    """Two files can have one name for a program, and each of them speaks about one system only."""
    newer(world)
    for number, product in enumerate(("WinRAR", "TeamCity", "Google Chrome", "Google Chrome"), 1):
        world.flaw(f"2099-000{number}", vendor="Maker", product=product)
    line = lambda name, *ids: {"package": name, "name": name.replace("google-", "").title(), "ranges": [{"introduced": "0", "fixed": "8.5", "ids": list(ids)}]}  # noqa: E731
    world.rows("programs", "all", line("google-chrome", "2099-0003"), line("winrar", "2099-0001"), ecosystem="program", scheme="dotted", **MAKERS)
    world.rows("windows-programs", "all", line("google-chrome", "2099-0004"), line("teamcity", "2099-0002"), ecosystem="program", scheme="dotted", **MAKERS)
    # Nobody looks for WinRAR on Linux, nor for TeamCity on Windows.
    assert world.states() == {"2099-0001": "no way in", "2099-0002": "no way in", "2099-0003": "found", "2099-0004": "found"}
    assert attacked.on("programs all", "google-chrome Google Chrome", "linux") and not attacked.on("programs all", "google-chrome Google Chrome", "windows")
    assert attacked.on("maker-x all", "google-chrome", "windows") and attacked.on("maker-x all", "google-chrome", "linux") and not attacked.on("maker-x all", "winrar", "linux")


def test_what_has_no_support_is_a_line_and_not_found(world, monkeypatch):
    for number in range(1, 5):
        world.flaw(f"2099-000{number}", vendor="Maker", product="Thing")
    newer(
        world,
        platforms=[{"distro": distro, "release": "1", "end_of_support": "2020-01-14", "url": "https://example.org/end", "attacked": [short]} for distro, short in (("windows-server", "2099-0001"), ("fortiproxy", "2099-0002"))],
        retired=[
            {"id": "example-router-1", "kind": "model", "name": "Example Router 1", "matches": ["ER-1"], "url": "https://example.org/end", "attacked": ["2099-0003"]},
            {"id": "example-player", "kind": "program", "name": "Example Player", "matches": ["example-player"], "url": "https://example.org/end", "attacked": ["2099-0004"]},
        ],
    )  # fmt: skip
    assert world.states() == {"2099-0001": "line", "2099-0002": "no way in", "2099-0003": "line", "2099-0004": "no way in"}
    monkeypatch.setattr(attacked, "READABLE", attacked.READABLE - {("model", "*")} | {("program", "example-player")})
    assert world.states() == {"2099-0001": "line", "2099-0002": "no way in", "2099-0003": "no way in", "2099-0004": "line"}
    monkeypatch.setattr(attacked, "READABLE", attacked.READABLE | {("model", "*")})
    result = world.count()
    assert [f.state for f in result.flaws.values()] == ["line", "no way in", "line", "line"] and result.totals()["found"][0] == 0


def test_the_last_update_before_a_repair():
    release = proof.Release("10.0.26100", [33650, 33822, 34029], {33650: "2026-10-13", 33822: "2026-11-10", 34029: "2026-12-08"})
    one = attacked.Statement("affected", "windows-x64", "windows-server 2025", True, status="fixed", version="10.0.26100.34029", ecosystem="windows")
    assert proof.last_with_the_flaw(release, one) == 33822
    assert proof.last_with_the_flaw(release, attacked.Statement("affected", "windows-x64", "x", True, status="fixed", version="10.0.26100.33650")) == 33649  # nobody has seen an older one
    assert proof.last_with_the_flaw(release, attacked.Statement("affected", "windows-x64", "x", True, status="day", version="2026-11-10")) == 33650


def test_the_scanner_names_the_flaws_of_windows(world, scanner, capsys):
    newer(world)
    for short in ("2099-0001", "2099-0002", "2099-0003", "2099-0004"):
        world.flaw(short, vendor="Microsoft", product="Windows")
    world.rows(
        "windows-server", "2025", {"package": "windows-core-x64", "fixed": {"10.0.26100.33822": ["2099-0001"]}},
        {"package": "windows-x64", "fixed": {"10.0.26100.33822": ["2099-0001"], "10.0.26100.34029": ["2099-0002"]}, "day": {"2026-11-10": ["2099-0003"]}, "undetermined": ["2099-0003"]}, **SERVER,
    )  # fmt: skip
    client = {**SERVER, "line": "10.0.17763", "months": {"10.0.17763.6293": "2026-10"}, "updates": [6293], "days": {"10.0.17763.6293": "2026-10-13"}}
    world.rows("windows-client", "10-1809", {"package": "windows-x86", "fixed": {"10.0.17763.6293": ["2099-0004"]}}, **client)
    world.key = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
    world.main("--prove", scanner)
    assert "reported by the scanner itself: 4 of 4 found flaws" in capsys.readouterr().out


def test_the_scanner_names_the_flaws_of_programs_on_their_own_system(world, scanner, capsys):
    """Chrome stands in the rows about Linux and in those about Windows, with a flaw that only the one or the other has."""
    newer(world)
    flaws = {"2099-0001": "Google Chrome", "2099-0002": "Google Chrome", "2099-0003": "TeamCity", "2099-0004": "WinRAR", "2099-0005": "Apache Struts"}
    for short, product in flaws.items():
        world.flaw(short, vendor="Maker", product=product)
    line = lambda name, title, end, cve: {"package": name, "name": title, "ranges": [{"introduced": "0", "fixed": end, "ids": [cve]}], "repaired": [{"from": end, "ids": [cve]}]}  # noqa: E731
    world.rows("programs", "all", line("google-chrome", "Google Chrome", "134.0.6998.177", "2099-0001"), line("teamcity", "TeamCity", "2023.11.4", "2099-0003"), ecosystem="program", scheme="dotted", **MAKERS)
    world.rows("windows-programs", "all", line("google-chrome", "Google Chrome", "134.0.6998.177", "2099-0002"), line("winrar", "WinRAR", "7.13", "2099-0004"), ecosystem="program", scheme="dotted", **MAKERS)
    world.rows("maven", "all", line("org.apache.struts:struts2-core", "Apache Struts", "2.5.33", "2099-0005"), ecosystem="lib", scheme="early2", **MAKERS)
    world.key = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
    world.main("--prove", scanner)
    assert "reported by the scanner itself: 5 of 5 found flaws" in capsys.readouterr().out
