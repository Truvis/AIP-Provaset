"""The lists of public facts, on excerpts of the real sources."""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
import zipfile
from datetime import date, datetime, timezone

import pytest
from conftest import REPO_ROOT, FixtureFetcher
from feedsite import NEW
from listsite import GUEST, HMI, LISTS, LOCAL, NODES, OSCONFIG, PLC, RULES, STIGS, SUPPORT, VULNRICH, files_below, osv, pages, site, tarred, zipped

from provaforge import cli, config, register, schemas
from provaforge.advisories.publishers import PUBLISHERS
from provaforge.bundles import readers
from provaforge.bundles.model import FeedError
from provaforge.lists import attacked, build, flaws, industrial, numbers, settings, support, use, windows
from provaforge.lists.model import Made, day, text, version, web
from provaforge.research import research
from provaforge.scope import load_scope
from provaforge.util import PipelineError, host_of, read_json

NOW = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def small(monkeypatch):
    """The excerpts are far below the sizes that the real sources have."""
    monkeypatch.setattr(readers, "LEAST_KEV", 1)
    monkeypatch.setattr(windows, "LEAST", {windows.GUEST: 1, windows.NODES: 1, windows.LOCAL: 1})
    monkeypatch.setattr(build, "LISTS", {n: build.Spec(s.about, s.sources, 1, s.make) for n, s in build.LISTS.items()})


@pytest.fixture
def put(tmp_path):
    def write(name: str, body: bytes):
        path = tmp_path / name
        path.write_bytes(body)
        return path

    return write


@pytest.fixture(scope="module")
def web_pages():
    return pages()


def made_all(tmp_path, where=None, **options):
    where = where or site()
    downloads = where.downloads(tmp_path / "feeds")
    return where, build.build(tmp_path / "out", downloads=downloads, now=NOW, **options)


# --- controllers, buildings, medical devices ----------------------------------------------


def test_industrial(tmp_path):
    where, summary = made_all(tmp_path, only=("industrial",))
    assert summary["failed"] == [] and summary["lists"]["industrial"].startswith("new")
    lists = use.Lists(tmp_path / "out")
    lines = lists.lines("industrial")
    assert len(lines) == 6 + len(PUBLISHERS["certvde"].lists)
    plc = lines[industrial.key_of("Siemens", PLC)]
    assert plc["models"] == ["6ES7515-2AM02-0AB0"]
    # CISA still says "every version". The maker has a repair, and only the maker stands in the list.
    assert [(f["cve"], f["affected"], f["repair"], f["by"]) for f in plc["flaws"]] == [
        (["2099-1001"], [{"below": "3.0.1"}], ["update"], "siemens"), (["2099-1002"], [{"all": True}], ["none planned"], "siemens"),
    ]  # fmt: skip
    assert lines["tiny pumps / pump 5"]["flaws"][0]["by"] == "cisaot" and lines["abb / acs5000"]["flaws"][0]["affected"] == [{"from": "4.03.0", "to": "5.06.1"}]
    assert "CISA and the maker name other versions" in (tmp_path / "out" / "report.md").read_text()
    assert {s["id"] for s in lists.sources("industrial")} == {"cisaot", "siemens", "schneider", "abb", "certvde", "sick"}

    def flawed(words, version):
        return [(p["product"], [c for f in p["affected"] for c in f["cve"]], [c for f in p["unknown"] for c in f["cve"]]) for p in use.device(lists, words, version)["products"]]

    assert flawed("s7-1500 1515", "V3.0.0") == [(PLC, ["2099-1001", "2099-1002"], [])] and flawed("6ES7515-2AM02-0AB0", "V3.0.1") == [(PLC, ["2099-1002"], [])]
    assert flawed("simatic hmi", "V7.1 SP1 Upd 9") == [(HMI, ["2099-1001"], [])] and flawed("simatic hmi", "V7.1 SP2") == [(HMI, [], [])]
    assert flawed("lector", "1.0") == [("Lector", [], ["2099-1004"])], "a condition that is no version is unknown and never good"
    assert flawed("simatic hmi", "red") == [(HMI, [], ["2099-1001"])] and flawed("", "1") == [] and flawed("toaster", "1") == []
    assert lists.about("CVE-2099-1003")["industrial"]["says"][0]["package"] == "abb / acs5000"

    # A second run asks for the lists of documents only, and for the archive.
    where.log.clear()
    made_all(tmp_path, where, only=("industrial",))
    assert where.log and not [str(r.url) for r in where.log if re.search(r"(ssa|sevd|sca|vde|a)-[0-9]+\.json$", str(r.url))]


def test_a_publisher_that_refuses_keeps_the_list(tmp_path):
    where, _ = made_all(tmp_path, only=("industrial",))
    address = PUBLISHERS["siemens"].lists[0]
    where.put(address, json.dumps({"feed": {"entry": []}}).encode())  # an empty list of documents is no reason to forget them
    _, summary = made_all(tmp_path, where, only=("industrial",))
    assert summary["lists"]["industrial"].startswith(("kept", "same"))


@pytest.mark.parametrize("smaller, larger", [
    ("V7.1", "V7.1 SP1"), ("V7.1 SP1", "V7.1 SP2"), ("V7.1 SP2 Upd 4", "V7.1 SP2 Upd 11"), ("V7.1 SP2 Upd 11", "V7.1 SP3"), ("V7.1_SP3_Update_1", "V7.2"), ("3.01.012", "3.1.13"),
    ("V13_SP1_Update_9", "V13 SP2"), ("1.9", "1.10"), ("V4.8", "V4.8 HF6"), ("2.0", "2.0.0.1"), ("V20.04.19.00", "V20.04.20.00"), ("FW05", "FW14"), ("V15", "V15 Update 2"),
])
def test_the_order_of_versions_in_plants(smaller, larger):
    a, b = industrial.order(smaller), industrial.order(larger)
    assert a is not None and b is not None and a < b
    assert [industrial.inside({"below": larger}, v) for v in (smaller, larger)] == [True, False] and industrial.inside({"to": smaller}, smaller) is True and not industrial.inside({"to": smaller}, larger)
    assert not industrial.inside({"from": larger}, smaller) and industrial.inside({"from": larger}, larger) is True and [industrial.inside({"after": smaller}, v) for v in (smaller, larger)] == [False, True]


def test_versions_that_cannot_be_compared():
    assert industrial.order("V7.0") == industrial.order("7") == industrial.order("v7.0.0") and industrial.order("Rev.6") is None
    for strange in ("2.420.HW01.33", "CPCI85 V05", "3.X.17", "June2023", "", "1.2.3.4.5.6.7", "V1.0.212N"):
        assert industrial.order(strange) is None and industrial.inside({"below": strange}, "1.0") is None
    assert industrial.inside({"only": "A_0"}, "A_0") is True and industrial.inside({"only": "V3"}, "3.0") is True and industrial.inside({"only": "3.0"}, "3.1") is False


def test_a_coarse_or_impossible_bound_is_unknown_and_not_good():
    def of(span, *versions):
        return "".join({True: "a", False: "n", None: "u"}[industrial.inside(span, v)] for v in versions)

    # "Up to 3.1": is 3.1.5 meant? 3.2 is not.
    assert of({"to": "3.1"}, "3.0.9", "3.1", "3.1.0", "3.1.5", "3.1 SP2", "3.2", "3.10") == "aaauunn"
    assert of({"to": "3.1.5"}, "3.1", "3.1.5", "3.1.6", "3.1.5.1") == "aanu"
    assert of({"below": "3.1"}, "3.0.9", "3.1", "3.1.5") == "ann", "below 3.1 says that 3.1 is good"
    assert of({"only": "3.1"}, "3.1", "3.1.0", "3.1.5", "3", "3.2", "2.9") == "aauunn"
    assert of({"only": "A_0"}, "A_0", "A_1", "3.1") == "auu"
    # An operator who names "3.1" does not say which 3.1.
    assert of({"from": "3.1.2", "below": "3.4"}, "3.1", "3.1.1", "3.1.2", "3.4") == "unan"
    # CVE-2024-8419: from 4.04 below 4.3.17. No version is in it, and that must not look like "good".
    assert of({"from": "4.04", "below": "4.3.17"}, "4.04", "4.2", "5.0") == "uuu" and of({"from": "3.1", "below": "3.1"}, "3.1", "3.2") == "uu"
    assert of({"from": "3.1", "to": "3.1"}, "3.1", "3.2") == "an"


def test_a_product_is_found_by_its_own_name():
    line = {"id": industrial.key_of("ABB", "Ability\u2122 OPTIMAX\u00ae"), "vendor": "ABB", "product": "Ability\u2122 OPTIMAX\u00ae", "flaws": []}
    for words in ("Ability\u2122 OPTIMAX\u00ae", "ability optimax", "Optimax(R)"):
        assert [found["product"] for found in industrial.about({line["id"]: line}, words, "1.0")] == [line["product"]], words


# --- the readers ------------------------------------------------------------------------


def test_end_of_support(put):
    made = support.read(LISTS / "endoflife.json")
    assert sorted(made.lines) == ["debian", "fortios", "postgresql", "ubuntu", "windows-server"] and made.time == "2026-12-25T16:53:57Z"
    bookworm = next(r for r in made.lines["debian"]["releases"] if r["name"] == "12")
    assert (bookworm["active_until"], bookworm["end"], bookworm["paid_until"], bookworm["ended"]) == ("2026-07-11", "2028-06-30", "2033-06-30", False)
    assert made.lines["postgresql"]["cpe"] == ["cpe:2.3:a:postgresql:postgresql"] and made.lines["fortios"]["releases"][0].get("latest") is None
    for body in (b"[]", b'{"result": []}', b'{"result": [], "total": 3, "generated_at": "2026-12-25T00:00:00Z"}', b"<html>"):
        with pytest.raises(FeedError):
            support.read(put("x.json", body))


def test_every_field_of_the_catalogue(web_pages, put):
    made = attacked.read_kev(put("kev.json", web_pages[config.KEV_URL]))
    signals, _, _ = readers.read_kev(put("kev.json", web_pages[config.KEV_URL]))
    assert [{"id": l["id"], "added": l["added"], "due": l["due"], "ransomware": l["ransomware"]} for l in made.lines.values()] == signals
    first = made.lines["2026-156442"]
    assert (first["vendor"], first["product"]) == ("Quantum", "CatDV") and first["action"].startswith("Apply mitigations") and all(u.startswith("https://") for u in first["references"])


def test_decisions(web_pages, put):
    made = attacked.read_decisions(put("v.zip", web_pages[VULNRICH]))
    assert made.lines["2024-3400"] == {"id": "2024-3400", "exploitation": "active", "automatable": True, "impact": "total", "on": "2024-04-17"}
    assert made.lines["2021-44228"]["score"] == 10.0 and made.entries == 3
    record = json.loads((LISTS / "vulnrichment/2024/3xxx/CVE-2024-3400.json").read_text())
    options = next(m["other"]["content"]["options"] for m in record["containers"]["adp"][0]["metrics"] if "other" in m and m["other"]["type"] == "ssvc")
    options[0]["Exploitation"] = "perhaps"  # a new word is no "none"
    with pytest.raises(ValueError, match="unknown answers"):
        attacked.decision(record)
    record["containers"]["adp"][0]["title"] = "Somebody else"
    assert attacked.decision(record) is None
    with pytest.raises(FeedError):
        attacked.read_decisions(put("v.zip", zipped({"other/CVE-2024-3400.json": b"{}"})))


def windows_made(put, **changed):
    all_pages = pages() | changed
    return windows.read(put("g", all_pages[GUEST]), put("n.tar.gz", all_pages[NODES]), put("l", all_pages[LOCAL]))


def test_updates_of_windows(put):
    made = windows_made(put)
    february = made.lines["5075906"]
    assert february == {
        "id": "5075906", "kind": "cumulative", "url": "https://support.microsoft.com/help/5075906",
        "systems": [{"release": "2022", "released": "2026-02-10", "build": "20348.4773", "from": ["aks-windows-vhd", "azure-guestos-kb"]}],
    }
    assert made.lines["5134635"]["systems"] == [{"release": "2025", "released": "2026-12-08", "build": "26100.34029", "from": ["azure-local-updates"]}]
    # No image has this one, so its build is not guessed.
    assert made.lines["5143584"]["systems"] == [{"release": "2022", "released": "2026-12-10", "extra": True, "from": ["azure-guestos-kb"]}]
    # The package of the month brings its servicing stack, and the table names its number for both.
    assert made.lines["5058392"]["kind"] == "cumulative"
    # .NET and the servicing stack never get a build of the system.
    assert not [s for l in made.lines.values() if l["kind"] != "cumulative" for s in l["systems"] if "build" in s]
    assert windows.newest(made.lines, "2022")["id"] == "5078766" and windows.newest(made.lines, "2016") is None


def test_builds_that_do_not_agree_are_not_given(put):
    notes = files_below("nodes")
    february = next(n for n in notes if "4773" in n)
    other = notes[february].replace(b"20348.4773", b"20348.4999")
    archive = tarred({f"vhd-notes/AKSWindows/{k}": v for k, v in {**notes, "2022/20348.4999.260212.txt": other}.items()})
    made = windows_made(put, **{NODES: archive})
    assert "build" not in made.lines["5075906"]["systems"][0] and "the builds of an update do not agree, none is given" in made.notes.counts
    # Two updates in one image say nothing about which of them the build belongs to.
    both = notes[february] + b"\n\tKB5078766 : Security Update : x"
    made = windows_made(put, **{NODES: tarred({f"vhd-notes/AKSWindows/{k}": v for k, v in {**notes, february: both}.items()})})
    assert "build" not in made.lines["5075906"]["systems"][0]
    # The build is believed and not the name of the file.
    wrong = notes[february].replace(b"20348.4773", b"20348.1111")
    made = windows_made(put, **{NODES: tarred({f"vhd-notes/AKSWindows/{k}": v for k, v in {**notes, february: wrong}.items()})})
    assert "image note whose name and build do not fit together" in made.notes.counts


def test_a_day_that_cannot_be_right_is_left_out(put):
    more = (
        b"| Rel 25-12 | [5071547] | Latest Cumulative Update (LCU) | [7.60] | 11-Nov-25 |\n| Rel 25-11 | [5068787] | Latest Cumulative Update (LCU) | [7.59] | 11-Nov-25 |\n"
        b"| Rel 25-08 | [5063880] | Latest Cumulative Update (LCU) | [7.55] | 6-Sep-25 |\n| Rel 25-07 | [5062572] | Latest Cumulative Update (LCU) | [7.54] | 8-Jul-25 |\n"
    )
    lines = windows_made(put, **{GUEST: (LISTS / "guestos.md").read_bytes() + more}).lines
    # Two monthly updates on one day, and one that is not from a second Tuesday.
    assert not [kb for kb in ("5071547", "5068787", "5063880") if "released" in lines[kb]["systems"][0]]
    assert lines["5062572"]["systems"][0]["released"] == "2025-07-08"
    # An update outside of the cycle comes on any day.
    assert lines["5143584"]["systems"][0]["released"] == "2026-12-10"


def test_a_new_family_of_windows_is_not_passed_over(put):
    text = (LISTS / "guestos.md").read_bytes() + b"| Rel 27-01 | [5150000] | Latest Cumulative Update (LCU) | [8.1] | 12-Jan-27 |\n"
    assert windows_made(put, **{GUEST: text}).unusable.counts


def test_server_software_and_libraries(put, web_pages):
    made = flaws.read([put("b.zip", zipped(osv("bitnami")))], flaws.BITNAMI)
    assert made.lines["kibana"]["flaws"][0] == {
        "id": "BIT-kibana-2025-68422", "cve": ["2025-68422"], "severity": "medium",
        "ranges": [{"introduced": "0", "fixed": "8.19.7"}, {"introduced": "9.0.0", "fixed": "9.1.7"}, {"introduced": "9.2.0", "fixed": "9.2.1"}],
    }
    assert "apache" not in made.lines and made.unusable.examples["record that does not have the known form"][0].startswith("BIT-apache-2025-3891")
    zips = [put(f"{e}.zip", zipped(osv(e))) for e in ("Maven", "npm", "PyPI", "NuGet")]
    made = flaws.read(zips, flaws.GITHUB)
    assert "npm/@haxtheweb/open-apis" in made.lines and made.lines["npm/@haxtheweb/open-apis"]["flaws"][0]["ranges"] == [{"introduced": "0", "last_affected": "10.0.1"}]
    log4j = made.lines["Maven/org.apache.logging.log4j:log4j-core"]["flaws"][0]
    assert log4j["cve"] == ["2021-44228"] and log4j["severity"] == "critical" and len(log4j["ranges"]) > 1
    assert made.notes.counts["record that its publisher took back"] == 1
    assert not [f for l in made.lines.values() for f in l["flaws"] if not f["id"].startswith("GHSA-")]


def test_malicious_packages(put):
    made = flaws.read([put(f"{e}.zip", zipped(osv(e))) for e in ("Maven", "npm", "NuGet")], flaws.MALWARE)
    assert made.lines["npm/async-eta-try-balance-java"] == {"id": "npm/async-eta-try-balance-java", "notices": ["MAL-2025-185618"], "every_version": True}
    # OSV lists the one version it knew. The range says that every version is meant.
    assert made.lines["Maven/io.github.leetcrunch:scribejava-core"]["every_version"] is True
    foreign = next(k for k in made.lines if not k.isascii())  # letters of another alphabet that look like the known name
    assert made.lines[foreign]["notices"] == ["MAL-2024-11508"]
    record = json.loads(osv("npm")["MAL-2025-185618.json"])
    record["affected"][0].update(ranges=[], versions=["1.2.4", "1.2.3"])
    made = flaws.read([put("one.zip", zipped({"MAL-2025-185618.json": json.dumps(record).encode()}))], flaws.MALWARE)
    assert made.lines["npm/async-eta-try-balance-java"]["versions"] == ["1.2.3", "1.2.4"]


@pytest.mark.parametrize("events", [
    [{"fixed": "1.0"}],  # closed and never opened
    [{"introduced": "0"}, {"introduced": "1.0"}],
    [{"introduced": "0"}, {"fixed": "1.0 beta"}],
    [{"introduced": "0"}, {"repaired": "1.0"}],
    [{"introduced": "0", "fixed": "1.0"}],
    [{"introduced": "0"}, {"fixed": 1}],
])
def test_a_range_that_cannot_be_read_gives_no_statement(events, put):
    record = {"id": "GHSA-aaaa-bbbb-cccc", "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "ranges": [{"type": "SEMVER", "events": events}]}]}
    made = flaws.read([put("x.zip", zipped({"GHSA-aaaa-bbbb-cccc.json": json.dumps(record).encode()}))], flaws.GITHUB)
    assert not made.lines and len(made.unusable) == 1


def test_names_of_iana_without_any_person(put):
    ports = numbers.read_ports(LISTS / "ports.csv")
    assert ports.lines["443/tcp"]["names"] == ["https"] and ports.lines["631/tcp"]["names"] == ["ipp", "ipps"] and ports.lines["6010/tcp"]["names"] == ["x11"]
    assert ports.lines["_airplay._tcp"]["about"].startswith("Protocol for streaming") and "0/tcp" not in ports.lines and ports.lines["66/tcp"]["names"] == ["sql*net"]
    makers = numbers.read_enterprises(LISTS / "enterprise-numbers.txt")
    assert makers.lines["9"] == {"id": "9", "name": "ciscoSystems"} and makers.lines["12356"]["name"].startswith("Fortinet") and "0" not in makers.lines
    assert makers.time == "2026-12-25T00:00:00Z" and "Some Person" not in json.dumps(makers.lines) and "example.org" not in json.dumps(makers.lines)
    with pytest.raises(FeedError):
        numbers.read_ports(put("p.csv", b"Port,Name\n1,x\n"))
    with pytest.raises(FeedError):
        numbers.read_enterprises(put("e.txt", b"<html>"))


def test_what_the_ietf_says_about_an_algorithm(put):
    made = numbers.read_algorithms(LISTS / "tls.xml", LISTS / "ssh.xml")
    assert made.lines["tls-cipher/TLS_RSA_WITH_NULL_MD5"] == {"id": "tls-cipher/TLS_RSA_WITH_NULL_MD5", "code": "0x00,0x01", "judged": "discouraged", "said": "D"}
    judged = {k: l.get("judged") for k, l in made.lines.items()}
    assert judged["tls-cipher/TLS_AES_128_GCM_SHA256"] == judged["ssh-kex/curve25519-sha256"] == "recommended"
    assert (judged["ssh-kex/diffie-hellman-group1-sha1"], judged["ssh-kex/rsa1024-sha1"], judged["ssh-cipher/3des-cbc"]) == ("discouraged", "forbidden", None)
    raw = (LISTS / "ssh.xml").read_text()
    odd = numbers.read_algorithms(LISTS / "tls.xml", put("s.xml", raw.replace("SHOULD NOT", "RATHER NOT").encode()))
    assert odd.unusable.counts and "ssh-kex/diffie-hellman-group1-sha1" not in odd.lines
    for bad in (raw.replace("ssh-parameters-18", "other"), '<!DOCTYPE x [<!ENTITY a "b">]>' + raw, raw[:200]):
        with pytest.raises(FeedError):
            numbers.read_algorithms(LISTS / "tls.xml", put("s.xml", bad.encode()))


# --- settings ---------------------------------------------------------------------------


@pytest.mark.parametrize("words, meaning", [
    ("Equals(1)", {"one_of": [1]}), ("Equals('')", {"one_of": [""]}), ("OneOf(Equals(0), Equals(null))", {"one_of": [0, None]}),
    ("Range(0, 3)", {"from": 0, "to": 3}), ("Range(32768, )", {"from": 32768}), ("Range(, 5)", {"to": 5}),
    ("ContainsAtMost('*S-1-5-32-544', '*S-1-5-83-0')", {"at_most": ["*S-1-5-32-544", "*S-1-5-83-0"]}), ("Not(OneOf(Equals(''), Equals(null)))", {"none_of": ["", None]}),
    (r"Equals('a\\b')", {"one_of": ["a\\b"]}),
])
def test_the_words_for_a_wanted_value(words, meaning):
    assert settings.wanted(words) == meaning


@pytest.mark.parametrize("words", ["", "1", "Equals()", "Equals(1", "Equals(1))", "Equals(1) or 2", "OneOf()", "OneOf(1)", "Range( , )", "Pattern('x')", "AllOf(Pattern('x'))", "OneOf(Range(1, 2))", "Not(" * 50 + "Equals(1)" + ")" * 50])
def test_words_that_nobody_knows_are_left_to_a_person(words):
    with pytest.raises(ValueError):
        settings.wanted(words)


def test_settings_of_windows(web_pages, put):
    made = settings.read_windows(put("o.tar.gz", web_pages[OSCONFIG]), put("s.tar.gz", web_pages[STIGS]))
    key = "windows-server-2025/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0\\AllowNullSessionFallback"
    line = made.lines[key]
    assert line["where"] == {"key": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", "value": "AllowNullSessionFallback"} and line["stig"] == ["WN25-SO-000270"]
    assert [(a["source"], a["want"], a["roles"], a.get("rule")) for a in line["asks"]] == [
        ("osconfig-windows", {"one_of": [0, None]}, ["dc", "member", "workgroup"], None),
        ("powerstig", {"one_of": [0]}, ["dc"], "V-278221"), ("powerstig", {"one_of": [0]}, ["member"], "V-278221"),
    ]
    # The two sources ask for the opposite. The list says so and takes no side.
    transcripts = made.lines["windows-server-2022/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription\\EnableTranscripting"]
    assert transcripts["differs"] is True and {json.dumps(a["want"]) for a in transcripts["asks"]} == {'{"one_of": [0]}', '{"one_of": [1]}'}
    assert "differs" not in line
    # One name for an audit policy in every source.
    assert {a["source"] for a in made.lines["windows-server-2025/audit-policy/Audit Account Lockout"]["asks"]} == {"osconfig-windows", "powerstig"}
    # The newest edition of a table and of a STIG is the one that counts.
    assert not [a for l in made.lines.values() for a in l["asks"] if a.get("edition", "").endswith(" 2.9")]
    assert "OSConfig: a wanted value with a pattern, left to a person" in made.notes.counts


def test_settings_of_linux(web_pages, put):
    made = settings.read_linux(put("c.tar.gz", web_pages[RULES]))
    root = made.lines["linux/sshd_disable_root_login"]
    assert (root["kind"], root["where"]["parameter"], root["where"]["value"]) == ("sshd_lineinfile", "PermitRootLogin", "no") and "OL08-00-010550" in root["stig"]
    assert made.lines["linux/package_telnet_removed"]["kind"] == "package_removed"
    # A template whose values depend on the product is not guessed.
    assert "linux/audit_rules_dac_modification_fchmodat" not in made.lines and made.notes.counts["rule whose template depends on the product"] >= 1


def test_nothing_of_the_cis_benchmarks_gets_into_a_list(web_pages, put):
    raw = files_below("osconfig")["security/SecurityBaseline_WindowsServer_2025-2606.csv"].decode()
    assert "99.99.9" in raw  # the excerpt has the columns, with an invented number
    windows_lines = settings.read_windows(put("o.tar.gz", web_pages[OSCONFIG]), put("s.tar.gz", web_pages[STIGS])).lines
    linux_lines = settings.read_linux(put("c.tar.gz", web_pages[RULES])).lines
    text = json.dumps([windows_lines, linux_lines])
    assert "99.99.9" not in text and not re.search(r"(?<![A-Za-z])CIS(?![A-Za-z])", text, re.IGNORECASE) and "linux/banner_etc_issue_cis" not in linux_lines
    # Also when a text of the source names them.
    rows = list(csv.DictReader(io.StringIO(raw)))
    rows[0]["Security Impact"] = "As the CIS Benchmark says"
    out = io.StringIO()
    writer = csv.DictWriter(out, list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    changed = tarred(files_below("osconfig") | {"security/SecurityBaseline_WindowsServer_2025-2606.csv": out.getvalue().encode()})
    made = settings.read_windows(put("o.tar.gz", changed), put("s.tar.gz", web_pages[STIGS]))
    assert len(made.lines) == len(windows_lines) - 1 and made.notes.counts["line that names the CIS Benchmarks"] == 1


# --- text from the web --------------------------------------------------------------------


def test_text_from_the_web_is_made_harmless():
    assert text("a\n\tb\u202e\u200bc\x1b[31m") == "a bc[31m" and text(None) == "" and len(text("word " * 1000)) <= 303
    assert web("https://example.org/a?b=1") and not any(web(u) for u in ("http://example.org/", "https://user:pw@example.org/", "https://example.org/<x>", "javascript:alert(1)", "https://www.tenable.com/x", "https://exa mple.org/", None))
    assert day("2026-12-25T10:00:00Z") == "2026-12-25" and day("2026-02-30") is None and version("1.0 beta") is None


def test_archives_have_limits(put):
    big = zipped({"GHSA-aaaa-bbbb-cccc.json": b" " * (config.MAX_OSV_RECORD_BYTES + 1)})
    with pytest.raises(FeedError, match="more than"):
        flaws.read([put("big.zip", big)], flaws.GITHUB)
    with pytest.raises(FeedError, match="damaged"):
        flaws.read([put("cut.zip", big[: len(big) // 2])], flaws.GITHUB)
    with pytest.raises(FeedError, match="damaged"):
        settings.read_linux(put("cut.tar.gz", pages()[RULES][:2000]))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("../../GHSA-aaaa-bbbb-cccc.json", b"{}")
    with pytest.raises(FeedError, match="no record"):
        flaws.read([put("up.zip", out.getvalue())], flaws.GITHUB)


# --- all lists together ---------------------------------------------------------------------


def test_every_list_with_its_sources_and_licences(tmp_path):
    where, summary = made_all(tmp_path)
    assert summary["failed"] == [] and set(summary["lists"]) == set(build.LISTS)
    entries = build.load_manifest(tmp_path / "out")
    known = register.load()
    for name, entry in entries.items():
        head, lines = build.read(tmp_path / "out", entry)
        assert schemas.schema_errors(schemas.LIST_REF + "#/$defs/header", head) == []
        for line in lines.values():
            assert schemas.schema_errors(schemas.LIST_REF + f"#/$defs/{name}", line) == [], (name, line)
        for source in head["sources"]:
            entry_of = known.get(source["id"])
            assert source["licence"] == entry_of.licence and entry_of.data["publisher"] in source["attribution"]
            assert f"list {name}" in entry_of.data["used_by"]
            # MIT, BSD and Apache ask to keep their text, so it lies beside the data.
            assert ("keep the notice" in entry_of.data["duties"]) == (tmp_path / "out" / "notices" / f"{source['id']}.txt").is_file()
    # Every request went to an address of the register, and the terms of every source were read.
    asked = {str(r.url) for r in where.log}
    assert all(known.of_url(url) for url in asked)
    terms = {known.get(s).data["licence"]["address"] for spec in build.LISTS.values() for s in spec.sources}
    assert {url for url in terms if config.HostPolicy().allows_feed(host_of(url))} <= asked and len(terms & asked) > 12


def test_the_same_downloads_give_the_same_bytes(tmp_path):
    where, _ = made_all(tmp_path)
    before = {p.name: p.read_bytes() for p in (tmp_path / "out" / "lists").iterdir()}
    _, summary = made_all(tmp_path, where)
    assert {p.name: p.read_bytes() for p in (tmp_path / "out" / "lists").iterdir()} == before
    assert all(text.startswith("same") for text in summary["lists"].values())


def test_changed_terms_are_named_and_stop_nothing(tmp_path):
    where, _ = made_all(tmp_path)
    before = (tmp_path / "out" / build.path_of("end-of-support")).read_bytes()
    notice, terms = tmp_path / "out" / "notices" / "endoflife-date.txt", register.load().get("endoflife-date").data["licence"]["address"]
    where.put(terms, b"All rights reserved.")
    where.put(SUPPORT, (LISTS / "endoflife.json").read_bytes().replace(b"2028-06-30", b"2029-06-30"))
    _, summary = made_all(tmp_path, where)
    assert summary["failed"] == [] and (tmp_path / "out" / build.path_of("end-of-support")).read_bytes() != before
    assert "About the terms:" in (report := (tmp_path / "out" / "report.md").read_text()) and "no longer says" in report and notice.read_bytes() == b"All rights reserved."
    # A page that does not answer leaves the notice of the last run where it is.
    where.status.update({terms: 404})
    _, summary = made_all(tmp_path, where)
    assert summary["failed"] == [] and "could not be read" in (tmp_path / "out" / "report.md").read_text() and notice.read_bytes() == b"All rights reserved."


@pytest.mark.parametrize("spoil, reason", [
    (lambda w: w.status.update({SUPPORT: 403}), "HTTP 403"),
    (lambda w: w.put(SUPPORT, b"<html>please log in</html>"), "known form"),
    (lambda w: w.put(SUPPORT, json.dumps({**json.loads((LISTS / "endoflife.json").read_text()), "generated_at": "2026-12-01T00:00:00+00:00"}).encode()), "must not go back"),
    (lambda w: w.put(SUPPORT, json.dumps({**json.loads((LISTS / "endoflife.json").read_text()), "generated_at": "2027-06-01T00:00:00+00:00"}).encode()), "in the future"),
    (lambda w: w.put(SUPPORT, json.dumps({**(d := json.loads((LISTS / "endoflife.json").read_text())), "total": 1, "result": d["result"][:1]}).encode()), "would shrink"),
])
def test_a_source_that_went_wrong_keeps_the_old_list(tmp_path, spoil, reason):
    where, _ = made_all(tmp_path)
    before = (tmp_path / "out" / build.path_of("end-of-support")).read_bytes()
    spoil(where)
    _, summary = made_all(tmp_path, where)
    assert summary["failed"] == ["end-of-support"] and reason in summary["lists"]["end-of-support"]
    assert (tmp_path / "out" / build.path_of("end-of-support")).read_bytes() == before
    # Without an older list there is none, and the others are there.
    where, summary = made_all(tmp_path / "fresh", where) if reason in ("HTTP 403", "known form") else (where, None)
    assert summary is None or summary["lists"]["end-of-support"].startswith("missing")


def test_a_person_can_accept_a_smaller_list(tmp_path):
    where, _ = made_all(tmp_path)
    document = json.loads((LISTS / "endoflife.json").read_text())
    where.put(SUPPORT, json.dumps({**document, "total": 1, "result": document["result"][:1]}).encode(), NEW)
    _, summary = made_all(tmp_path, where, accept_moves=("end-of-support",))
    assert summary["lists"]["end-of-support"] == "new, 1 lines" and "Gone:" in (tmp_path / "out" / "report.md").read_text()


def test_only_one_list(tmp_path):
    where, summary = made_all(tmp_path, only=("ports",))
    assert summary["failed"] == [] and list(build.load_manifest(tmp_path / "out")) == ["ports"]
    assert {httpx_host for r in where.log if (httpx_host := r.url.host)} == {"www.iana.org"}
    with pytest.raises(PipelineError, match="unknown list"):
        made_all(tmp_path, only=("everything",))


def test_a_list_takes_nothing_from_a_closed_source(tmp_path):
    document = {"schema_version": "2.0", "groups": list(register.load().groups), "sources": [json.loads(json.dumps(s.data)) for s in register.load().sources]}
    ports = next(s for s in document["sources"] if s["id"] == "iana-ports")
    ports.update(state="not public", reason="A test", fetch={"how": "not used"})
    del ports["used_by"]
    _, summary = made_all(tmp_path, known=register.Register(document, "test"))
    assert summary["failed"] == ["ports"] and "not public" in summary["lists"]["ports"]


def test_a_damaged_list_is_not_read(tmp_path):
    made_all(tmp_path, only=("ports",))
    entry = build.load_manifest(tmp_path / "out")["ports"]
    path = tmp_path / "out" / entry["path"]
    good = path.read_bytes()
    path.write_bytes(good[:-1] + b"x")
    with pytest.raises(FeedError, match="not the file"):
        build.read(tmp_path / "out", entry)
    path.write_bytes(gzip.compress(b"{}\n"))
    with pytest.raises(FeedError):
        build.read(tmp_path / "out", {**entry, "size": path.stat().st_size})
    path.write_bytes(good)
    with pytest.raises(FeedError, match="header"):
        build.read(tmp_path / "out", {**entry, "sources": []})
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "a.txt").write_text("mine")
    with pytest.raises(PipelineError, match="not overwritten"):
        build.build(tmp_path / "other", downloads=site().downloads(tmp_path / "f"), now=NOW)


def test_too_many_entries_of_another_form():
    made = Made(lines={str(i): {"id": str(i)} for i in range(100)}, entries=100)
    made.check("x", 100)
    for i in range(6):
        made.unusable.add("odd", str(i))
    with pytest.raises(FeedError, match="known form"):
        made.check("x", 100)


# --- what the lists are used for ------------------------------------------------------------


def test_what_the_lists_say_about_a_flaw(tmp_path):
    made_all(tmp_path)
    lists = use.Lists(tmp_path / "out")
    log4j = lists.about("CVE-2021-44228")
    assert log4j["decisions"]["says"]["exploitation"] == "active" and log4j["decisions"]["sources"][0]["licence"] == "CC0-1.0"
    assert {f["package"] for f in log4j["libraries"]["says"]} >= {"Maven/org.apache.logging.log4j:log4j-core"}
    assert lists.about("CVE-1999-0001") == {"id": "CVE-1999-0001"}
    with pytest.raises(PipelineError):
        use.Lists(tmp_path / "nothing")


def test_the_order_of_work(tmp_path):
    made_all(tmp_path)
    lists = use.Lists(tmp_path / "out")
    listed = lists.lines("attacked")
    every = use.next_work(lists, [])
    assert {w["id"] for w in every} == {f"CVE-{c}" for c in listed}
    assert [w["ransomware"] for w in every] == sorted((w["ransomware"] for w in every), reverse=True)
    first = every[0]["id"].removeprefix("CVE-")
    assert first not in {w["id"].removeprefix("CVE-") for w in use.next_work(lists, [first])}
    assert use.next_work(lists, [], 1) == every[:1]
    assert {"2024-6387", "2022-41742"} <= use.covered(REPO_ROOT / "content")


def test_a_second_look_at_the_table_of_platforms(tmp_path):
    made_all(tmp_path)
    content = tmp_path / "content"
    content.mkdir()
    page = "https://www.debian.org/releases/"
    table = [("debian", "12", "2028-06-30"), ("debian", "11", "2026-12-31"), ("debian", "2", "1999-01-01"), ("mariner", "2", "2026-07-31")]
    (content / "platforms.json").write_text(json.dumps({"platforms": [{"distro": d, "release": r, "end_of_support": e, "url": page} for d, r, e in table]}))
    found = {(f["distro"], f["release"]): f for f in use.compare_platforms(use.Lists(tmp_path / "out"), content, date(2026, 12, 25))}
    assert ("debian", "12") not in found and ("mariner", "2") not in found
    assert found[("debian", "11")]["what"] == "another day, and today one of them says that support has ended"
    assert found[("debian", "2")]["what"] == "the list does not know this release" and found[("debian", "13")]["what"] == "the table does not know this release"


def test_the_lists_beside_the_evidence(tmp_path):
    made_all(tmp_path)
    scope = load_scope(REPO_ROOT / "pipeline" / "tests" / "fixtures" / "scope.yaml")
    fetcher = FixtureFetcher(config.HostPolicy(extra_advisory_hosts=scope.advisory_hosts))
    plain = research(tmp_path / "a", "CVE-2024-6387", fetcher=fetcher, scope=scope, now=NOW)
    more = research(tmp_path / "b", "CVE-2024-6387", fetcher=fetcher, scope=scope, now=NOW, lists=tmp_path / "out")
    added = more["items"][len(plain["items"]):]
    # The items before keep their numbers, and nothing new is a text for the model.
    assert more["items"][: len(plain["items"])] == plain["items"] and [i["kind"] for i in added] == ["list"] and not [i for i in added if "text_file" in i]
    data = read_json(next((tmp_path / "b").rglob(added[0]["data_file"])))
    assert data["list"] == "decisions" and data["says"]["exploitation"] == "poc"


def test_the_commands(tmp_path, monkeypatch, capsys):
    where = site()
    monkeypatch.setattr("provaforge.bundles.download.Downloads", lambda directory, **options: where.downloads(directory, **options))
    out, feeds = str(tmp_path / "out"), str(tmp_path / "feeds")
    assert cli.main(["lists", "build", "--out", out, "--downloads", feeds]) == 0
    capsys.readouterr()
    assert cli.main(["lists", "about", "cve-2021-44228", "--lists", out]) == 0
    assert json.loads(capsys.readouterr().out)[0]["decisions"]["says"]["score"] == 10.0
    assert cli.main(["lists", "next", "--lists", out, "--content", str(REPO_ROOT / "content"), "--ids", "--limit", "2"]) == 0
    assert len(capsys.readouterr().out.split()) == 2
    assert cli.main(["lists", "platforms", "--lists", out, "--content", str(REPO_ROOT / "content")]) == 0
    assert json.loads(capsys.readouterr().out)
    assert cli.main(["lists", "next", "--lists", str(tmp_path / "none")]) == 2
    where.status[SUPPORT] = 500
    assert cli.main(["lists", "build", "--out", out, "--downloads", feeds, "--only", "end-of-support"]) == 1
    capsys.readouterr()
