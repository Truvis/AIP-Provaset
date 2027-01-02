"""The readers of the bulk feeds, on excerpts of the real files. The cases of docs/research/coverage.md section A6 are here."""

from __future__ import annotations

import copy
import json

import pytest
from feedsite import FEEDS, load, redhat_files, tar, ubuntu_files

from provaforge import config
from provaforge.bundles import meta, readers
from provaforge.bundles.model import FeedError, ReleaseRows, short_id
from provaforge.cvss import base_score
from provaforge.feeds import osv, redhat_vex


def says(rows: ReleaseRows, package: str, cve: str, module: str = ""):
    return rows.packages.get((package, module), {}).get(cve.removeprefix("CVE-"))


def reasons(data) -> dict[str, int]:
    return dict(data.notes.counts)


def write(tmp_path, document, name="feed.json"):
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


# --- identifiers -----------------------------------------------------------------------


def test_ids_the_scanner_would_refuse_are_no_ids():
    assert short_id("CVE-2023-5363") == "2023-5363" and short_id("CVE-2026-123158") == "2026-123158" and short_id("CVE-2099-0001") == "2099-0001"
    for bad in ("CVE-2023-05363", "CVE-2023-123", "TEMP-0000000-1E0E6D", "cve-2023-5363", "CVE-2023-5363 ", "CVE-٢٠٢٣-5363", None, 7):
        assert short_id(bad) is None


# --- Debian: defects 1 to 3 --------------------------------------------------------------


@pytest.fixture(scope="module")
def debian():
    return readers.read_debian(FEEDS / "debian-tracker.json", ["12", "13"], least=1)


def test_an_unimportant_entry_never_becomes_a_finding(debian):
    """CVE-2026-123158 is in KEV and concerns OpenSSH on musl. The tracker keeps it open and unimportant for Debian 12 and 13."""
    entry = load("debian-tracker.json")["openssh"]["CVE-2026-123158"]["releases"]["bookworm"]
    assert entry["status"] == "open" and entry["urgency"] == "unimportant"
    for rows in debian.rows:
        assert says(rows, "openssh", "CVE-2026-123158") == ("not_affected", "")
        assert says(rows, "nodejs", "CVE-2026-111497") == ("not_affected", "")
    # The word stands per release: CVE-2023-44487 in nginx counts in Debian 12 and not in 13, where the version is newer.
    twelve, thirteen = debian.rows
    assert says(twelve, "nginx", "CVE-2023-44487") == ("fixed", "1.22.1-9+deb12u11")
    assert says(thirteen, "nginx", "CVE-2023-44487") == ("not_affected", "")
    assert reasons(debian)["Debian calls it unimportant, so it is written as not affected"] >= 5


def test_one_cve_in_two_packages_gives_two_statements(debian):
    """CVE-2025-27221 on Debian 12: rubygems is fixed and ruby3.1 is not. Each package has its own line, so neither can hide the other."""
    twelve = debian.rows[0]
    assert says(twelve, "rubygems", "CVE-2025-27221") == ("fixed", "3.3.15-2+deb12u1")
    assert says(twelve, "ruby3.1", "CVE-2025-27221") == ("unfixed", "")


def test_the_other_states_of_the_tracker(debian):
    twelve, thirteen = debian.rows
    assert (twelve.release, thirteen.release) == ("12", "13")
    assert says(twelve, "openssh", "CVE-2024-6387") == ("fixed", "1:9.2p1-2+deb12u3")
    assert says(twelve, "389-ds-base", "CVE-2012-0833") == ("not_affected", "")
    assert says(twelve, "dnsdist", "CVE-2023-44487") == ("unfixed", "")  # end-of-life: nobody fixes it, so it is not fixed
    assert says(twelve, "adplug", "CVE-2026-110875") == ("undetermined", "")  # Debian does not know yet, and a host has to hear that
    assert says(twelve, "linux", "CVE-2024-1086")[0] == "fixed"  # under the name of the feed, the scanner maps signed kernels to it
    assert reasons(debian)["the feed has not decided yet, so it is written as undetermined"] == 2 and reasons(debian)["no CVE id yet"] == 1


def test_a_version_the_scanner_cannot_read_does_not_cost_the_package(debian):
    """golang-golang-x-net, CVE-2023-45288: the tracker says 1:0.23.0+dfsg-, a version that ends in a dash. One such version would make the scanner skip the whole line."""
    thirteen = debian.rows[1]
    assert load("debian-tracker.json")["golang-golang-x-net"]["CVE-2023-45288"]["releases"]["trixie"]["fixed_version"] == "1:0.23.0+dfsg-"
    # The host is told that nothing is known, and never that nothing is wrong.
    assert says(thirteen, "golang-golang-x-net", "CVE-2023-45288") == ("undetermined", "")
    assert says(thirteen, "golang-golang-x-net", "CVE-2022-27664")[0] == "fixed"
    assert any("without a usable fixed version" in reason for reason in debian.unusable.counts)


@pytest.mark.parametrize("change, message", [
    (lambda t: [], "not a JSON object"),
    (lambda t: {"openssh": t["openssh"]}, "only 3 entries"),
    (lambda t: {p: {c: {**e, "releases": list(e["releases"])} for c, e in es.items()} for p, es in t.items()}, "structure of the feed has changed"),
    (lambda t: {p: {c: {**e, "releases": {r: {**x, "status": "solved"} for r, x in e["releases"].items()}} for c, e in es.items()} for p, es in t.items()}, "'solved' is not known"),
])
def test_another_structure_stops_the_feed(tmp_path, change, message):
    path = write(tmp_path, change(load("debian-tracker.json")))
    with pytest.raises(FeedError, match=message):
        readers.read_debian(path, ["12", "13"], least=5)


def test_a_cut_off_file_stops_the_feed(tmp_path):
    raw = (FEEDS / "debian-tracker.json").read_bytes()
    (tmp_path / "cut.json").write_bytes(raw[: len(raw) // 2])
    with pytest.raises(FeedError, match="not readable JSON"):
        readers.read_debian(tmp_path / "cut.json", ["12"], least=1)


# --- Ubuntu -------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def ubuntu(tmp_path_factory):
    path = tmp_path_factory.mktemp("ubuntu") / "osv.tar.xz"
    path.write_bytes(tar(ubuntu_files(), "xz"))
    return readers.read_ubuntu(path, ["22.04", "24.04"], least=1)


def test_ubuntu_statements(ubuntu):
    jammy, noble = ubuntu.rows
    assert says(jammy, "openssh", "CVE-2024-6387") == ("fixed", "1:8.9p1-3ubuntu0.10")
    assert says(noble, "openssh", "CVE-2024-6387") == ("fixed", "1:9.6p1-3ubuntu13.3")
    assert says(jammy, "dotnet7", "CVE-2026-111497") == ("unfixed", "")
    assert says(jammy, "nodejs", "CVE-2026-111497") is None  # listed for 20.04 only: no statement about 22.04
    # The excerpt has no record about the three builds that a person looked up.
    assert reasons(ubuntu) == {"withdrawn": 1, "the record says something else now, so the entry in data/ubuntu_corrections.json can go": 3}
    assert ubuntu.entries == 6  # the USN next to them is not a record of a CVE


def test_a_fix_for_subscribers_is_not_a_fix_for_everybody(ubuntu):
    """twitter-bootstrap4 in 22.04: affected in the standard archive, fixed with Pro. libxmltok: listed with Pro only."""
    jammy = ubuntu.rows[0]
    assert says(jammy, "twitter-bootstrap4", "CVE-2024-6531") == ("fixed_subscription", "4.6.0+dfsg1-4ubuntu0.1~esm1")
    assert says(jammy, "libxmltok", "CVE-2015-1283") == ("fixed_subscription", "1.2-4ubuntu0.22.04.1~esm4")
    # Both archives have a fix: the standard one counts.
    assert says(jammy, "ruby-rack", "CVE-2022-30123") == ("fixed", "2.1.4-5ubuntu1.1")


def _affected(events, ecosystem="Ubuntu:22.04:LTS", name="pkg"):
    return {"affected": [{"package": {"ecosystem": ecosystem, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


@pytest.mark.parametrize("events, expected, left_out", [
    ([{"introduced": "1.2-1"}, {"fixed": "1.4-3"}], {("22.04", "pkg"): ("range", "1.2-1 1.4-3")}, 0),
    ([{"introduced": "1.2-1"}], {("22.04", "pkg"): ("range", "1.2-1 ")}, 0),
    ([{"introduced": "1.4-3"}, {"fixed": "1.2-1"}], {("22.04", "pkg"): ("undetermined", None)}, 1),
    ([{"introduced": "0"}, {"last_affected": "1.0-1"}], {("22.04", "pkg"): ("undetermined", None)}, 1),
    ([{"introduced": "0"}, {"fixed": "1.0-"}], {("22.04", "pkg"): ("undetermined", None)}, 1),
])
def test_ranges_and_unusable_entries(events, expected, left_out):
    got, skipped = osv.statements(_affected(events), ("22.04",))
    assert got == expected and len(skipped) == left_out


def test_an_unusable_entry_does_not_replace_a_usable_one():
    """The standard archive has a range nobody can read, and Pro has a fix: the fix counts."""
    document = _affected([{"introduced": "0"}, {"last_affected": "1.0-1"}])
    document["affected"] += _affected([{"introduced": "0"}, {"fixed": "1.0-2"}], "Ubuntu:Pro:22.04:LTS")["affected"]
    for order in (document["affected"], document["affected"][::-1]):
        got, skipped = osv.statements({"affected": order}, ("22.04",))
        assert got == {("22.04", "pkg"): ("fixed_subscription", "1.0-2")} and len(skipped) == 1


def test_other_streams_and_releases_are_not_read():
    for ecosystem in ("Ubuntu:Pro:FIPS-updates:22.04:LTS", "Ubuntu:18.04:LTS", "Ubuntu:Nvidia-BlueField:22.04:LTS", "Debian:12"):
        assert osv.statements(_affected([{"introduced": "0"}], ecosystem), ("22.04",)) == ({}, [])


# --- Red Hat: defect 6 ----------------------------------------------------------------------


def vex(cve):
    return redhat_vex.statements(load(f"redhat/{cve.lower()}.json"), ("8", "9", "10"))


def test_module_streams_have_statements_of_their_own_and_siblings_do_not():
    """CVE-2019-11043 is a flaw in php. RHEL 8 has it in module streams only, and the advisories list libzip and three more packages of the module."""
    fixed = load("redhat/cve-2019-11043.json")["vulnerabilities"][0]["product_status"]["fixed"]
    assert any(":libzip-0:1.5.1-2.module+el8.1.0+3202+" in p and p.endswith("::php:7.2") for p in fixed)
    got, left_out = vex("CVE-2019-11043")
    assert got == {
        ("8", "php", "php:7.2"): ("fixed", "0:7.2.11-4.module+el8.1.0+4555+f5cb8e18"),
        ("8", "php", "php:7.3"): ("fixed", "0:7.3.5-5.module+el8.1.0+4560+e0eee7d6"),
        ("8.0", "php", "php:7.2"): ("fixed", "0:7.2.11-1.1.module+el8.0.0+4664+17bd8d65"),
    }
    assert {item.split(":")[1].split(" ")[0] for reason, item in left_out if reason.startswith("sibling")} == {"libzip", "php-pear", "php-pecl-apcu", "php-pecl-zip"}


def test_a_list_without_sources_is_about_binary_packages():
    """CVE-2021-46823: python3-ldap has the flaw and no document says that it is built from python-ldap."""
    assert vex("CVE-2021-46823") == ({(major, "binary:python3-ldap", ""): ("unfixed", None) for major in ("8", "9")}, [])


def test_an_advisory_without_sources_is_about_binary_packages():
    """CVE-2019-17631: Red Hat does not publish the sources of java-1.8.0-ibm."""
    got, left_out = vex("CVE-2019-17631")
    assert set(got.values()) == {("fixed", "1:1.8.0.6.0-3.el8_1")} and left_out == []
    assert {("8", "binary:java-1.8.0-ibm", ""), ("8", "binary:java-1.8.0-ibm-headless", "")} <= set(got) and len(got) == 8
    rows, _ = redhat_vex.rows_from("CVE-2019-17631", load("redhat/cve-2019-17631.json"), "https://example.org", ("8",))
    assert {(r["package"], r["package_kind"]) for r in rows} >= {("java-1.8.0-ibm", "binary")} and all(":" not in r["package"] for r in rows)


def _flaw(status, fixes=()):
    """A document about RHEL 8 with these statements. fixes are the product ids of each advisory."""
    names = {"AppStream-8.10.0.Z.MAIN.EUS": "cpe:/a:redhat:enterprise_linux:8::appstream", "red_hat_enterprise_linux_8": "cpe:/o:redhat:enterprise_linux:8"}
    return {
        "document": {"tracking": {"id": "CVE-2099-0001"}},
        "product_tree": {"branches": [{"product": {"product_id": i, "product_identification_helper": {"cpe": cpe}}} for i, cpe in names.items()]},
        "vulnerabilities": [{"cve": "CVE-2099-0001", "product_status": status,
                             "remediations": [{"category": "vendor_fix", "url": f"https://example.org/{n}", "product_ids": ids} for n, ids in enumerate(fixes)]}],
    }


def test_a_binary_package_next_to_its_source_gets_no_statement_of_its_own():
    fix, plain = "AppStream-8.10.0.Z.MAIN.EUS:", "red_hat_enterprise_linux_8:"
    with_source = [fix + "openssl-1:1.1-2.el8.src", fix + "openssl-libs-1:1.1-2.el8.x86_64"]
    alone = [fix + "java-ibm-1:8-3.el8.x86_64", fix + "java-ibm-1:8-3.el8.s390x", fix + "java-ibm-debuginfo-1:8-3.el8.x86_64"]
    document = _flaw({"fixed": with_source + alone, "known_affected": [plain + "tool", plain + "tool-container", plain + "x/tool"],
                      "under_investigation": [plain + "python3-x"]}, [with_source, alone])
    got, left_out = redhat_vex.statements(document, ("8",))
    assert got == {("8", "openssl", ""): ("fixed", "1:1.1-2.el8"), ("8", "binary:java-ibm", ""): ("fixed", "1:8-3.el8"),
                   ("8", "binary:tool", ""): ("unfixed", None), ("8", "binary:python3-x", ""): ("undetermined", None)}
    assert (("package inside a flatpak or a container", plain + "tool-container") in left_out)
    document = _flaw({"fixed": with_source, "known_affected": [plain + "tool.src", plain + "tool-libs"]}, [with_source])
    assert set(redhat_vex.statements(document, ("8",))[0]) == {("8", "openssl", ""), ("8", "tool", "")}
    # Fixed builds that no advisory lists count as one list for each product.
    assert set(redhat_vex.statements(_flaw({"fixed": alone}), ("8",))[0]) == {("8", "binary:java-ibm", "")}
    assert set(redhat_vex.statements(_flaw({"fixed": with_source}), ("8",))[0]) == {("8", "openssl", "")}
    broken = [fix + "java-ibm-8.x86_64"]
    assert redhat_vex.statements(_flaw({"fixed": broken}, [broken]), ("8",)) == ({}, [("fixed build of a binary package with an unusable name or version", broken[0])])


def test_every_stream_has_its_own_state():
    got, _ = vex("CVE-2021-23017")
    assert got[("8", "nginx", "nginx:1.14")] == ("unfixed", None)
    assert got[("8", "nginx", "nginx:1.18")] == ("fixed", "1:1.18.0-3.module+el8.4.0+11152+f736ed63.1")
    assert got[("9", "nginx", "")] == ("not_affected", None)
    assert ("8", "nginx", "") not in got  # there is no nginx outside the modules


def test_minor_releases_have_a_row_where_their_build_differs():
    """CVE-2024-6387: a host held on 9.2 has the fix in a build that sorts below the one of the main line."""
    got, _ = vex("CVE-2024-6387")
    assert got[("9", "openssh", "")] == ("fixed", "0:8.7p1-38.el9_4.1")
    assert got[("9.0", "openssh", "")] == ("fixed", "0:8.7p1-12.el9_0.1")
    assert got[("9.2", "openssh", "")] == ("fixed", "0:8.7p1-30.el9_2.4")
    assert ("9.4", "openssh", "") not in got  # the same as the major release
    assert got[("8", "openssh", "")] == ("not_affected", None)


def test_rhel_10_names_the_minor_release_in_another_place():
    got, _ = vex("CVE-2026-111497")
    assert got[("10", "brotli", "")] == ("fixed", "0:1.1.0-8.el10_2.1")
    assert got[("10.0", "brotli", "")] == ("fixed", "0:1.1.0-6.el10_0.3")
    assert got[("8", "nodejs", "nodejs:24")][0] == "fixed" and got[("8", "nodejs", "nodejs:22")] == ("not_affected", None)


def test_builds_that_differ_in_the_context_hash_only_are_equally_fixed():
    """CVE-2017-20285: perl-YAML is built from one module source for two versions of perl. rpm sorts the two by their hash."""
    listed = [p for p in load("redhat/cve-2017-20285.json")["vulnerabilities"][0]["product_status"]["fixed"] if ":perl-YAML-0:1.24-4.module" in p]
    assert {p.rpartition(".src")[0].rpartition("+")[2] for p in listed} == {"42d87e53", "d1062575"}
    got, _ = vex("CVE-2017-20285")
    assert got[("8", "perl-YAML", "perl-YAML:1.24")] == ("fixed", "0:1.24-4.module+el8.10.0+25073+d1062575")
    # Two sources are two fixes: the higher one counts, and of its builds the one that sorts first.
    builds = {"0:1.24-4.module+el8.10.0+25073+42d87e53", "0:1.24-4.module+el8.10.0+25073+d1062575", "0:1.24-3.module+el8.10.0+24000+aaaa"}
    assert redhat_vex._choose(builds) == "0:1.24-4.module+el8.10.0+25073+d1062575"
    assert redhat_vex._choose({"0:1.0.6-27.el8_10", "0:1.0.6-28.el8_10"}) == "0:1.0.6-28.el8_10"


def changed(cve, change):
    """The statements of a real document after a change."""
    document = load(f"redhat/{cve.lower()}.json")
    change(document["vulnerabilities"][0])
    return redhat_vex.statements(document, ("8", "9", "10"))


def test_a_fix_in_extended_support_says_nothing_about_the_main_line():
    def without_main(flaw):
        flaw["product_status"]["fixed"] = [p for p in flaw["product_status"]["fixed"] if ".MAIN" not in p]

    got, _ = changed("CVE-2024-6387", without_main)
    assert ("9", "openssh", "") not in got and got[("9.2", "openssh", "")][0] == "fixed"


@pytest.mark.parametrize("cpe, used", [
    ("cpe:/a:redhat:jboss_enterprise_application_platform:8.0::el9", False), ("cpe:/a:redhat:enterprise_linux_nvidia:9.4", False),
    ("cpe:/a:redhat:rhel_software_collections:9::el9", False), ("cpe:/a:redhat:rhel_eus:9.4::appstream", True), ("cpe:/a:redhat:enterprise_linux:9::crb", True),
])
def test_only_the_product_lines_of_enterprise_linux_count(cpe, used):
    """Other products have builds of the same packages for the same major release, with versions of their own."""
    document = load("redhat/cve-2024-6387.json")
    document["product_tree"]["branches"].append({"product": {"product_id": "Other-9.4.0.Z", "product_identification_helper": {"cpe": cpe}}})
    document["vulnerabilities"][0]["product_status"]["fixed"].append("Other-9.4.0.Z:jbcs-httpd24-0:2.4.57-1.el9.src")
    got, _ = redhat_vex.statements(document, ("8", "9", "10"))
    assert any(package == "jbcs-httpd24" for _, package, _ in got) is used


def test_affected_wins_over_not_affected():
    got, _ = changed("CVE-2024-6387", lambda flaw: flaw["product_status"].update(known_affected=["red_hat_enterprise_linux_8:openssh.src"]))
    assert "red_hat_enterprise_linux_8:openssh.src" in load("redhat/cve-2024-6387.json")["vulnerabilities"][0]["product_status"]["known_not_affected"]
    assert got[("8", "openssh", "")] == ("unfixed", None)


def test_under_investigation_is_said_and_never_hides_an_affected_package():
    """Red Hat has not decided about RHEL 8. That is neither "not affected" nor nothing."""
    eight = "red_hat_enterprise_linux_8:openssh.src"

    def looking_into(also):
        def change(flaw):
            status = flaw["product_status"]
            status["known_not_affected"] = [p for p in status["known_not_affected"] if p != eight]
            status["under_investigation"] = [eight]
            for key in also:
                status.setdefault(key, []).append(eight)
        return change

    got, left_out = changed("CVE-2024-6387", looking_into([]))
    assert got[("8", "openssh", "")] == ("undetermined", None) and ("under investigation", eight) in left_out
    assert changed("CVE-2024-6387", looking_into(["known_not_affected"]))[0][("8", "openssh", "")] == ("undetermined", None)
    assert changed("CVE-2024-6387", looking_into(["known_affected"]))[0][("8", "openssh", "")] == ("unfixed", None)
    # A single detection has no word for it: no row, and the reviewer reads why.
    document = load("redhat/cve-2024-6387.json")
    looking_into([])(document["vulnerabilities"][0])
    rows, skipped = redhat_vex.rows_from("CVE-2024-6387", document, "https://example.org", ("8", "9", "10"))
    assert rows and not any(row["release"] == "8" for row in rows) and any("under investigation" in item["reason"] for item in skipped)


def test_a_module_build_that_names_no_advisory_still_counts():
    got, _ = changed("CVE-2019-11043", lambda flaw: flaw.update(remediations=[]))
    assert got[("8", "php", "php:7.2")][0] == "fixed" and ("8", "libzip", "php:7.2") in got  # nothing tells the siblings apart then


def test_entries_that_do_not_fit_are_named_and_not_guessed():
    def change(flaw):
        flaw["product_status"]["fixed"] += [
            "BaseOS-9.4.0.Z.MAIN.EUS:kernel-0:5.14.0-1.module+el9.4.0+1+aa.src",  # a module build without its stream
            "BaseOS-9.4.0.Z.MAIN.EUS:kernel-0:5.14.0-1.el9.src::virt:rhel",  # and a stream on a plain build
            "BaseOS-9.4.0.Z.MAIN.EUS:kernel-5.14.0-1.el9.src",
        ]
        flaw["product_status"]["known_not_affected"] += ["BaseOS-9.4.0.Z.MAIN.EUS:bash-0:5.1-1.el9.src", "red_hat_enterprise_linux_8:libreoffice:flatpak/libzip.src"]

    got, left_out = changed("CVE-2024-6387", change)
    assert not any(package in ("kernel", "bash") for _, package, _ in got)
    counted = [reason for reason, _ in left_out]
    assert counted == ["module build without a stream, or the other way round"] * 2 + ["fixed build with an unusable name or version"] + [
        "single build that is not affected", "package inside a flatpak or a container"]


def test_fixed_and_affected_at_the_same_time_stays_affected():
    """CVE-2026-119776: frr is fixed in 9.9 and RHEL 9 is still called affected. 9.9 gets its row, the rest of RHEL 9 stays open."""
    got, left_out = vex("CVE-2026-119776")
    assert got[("9", "frr", "")] == ("unfixed", None)
    assert got[("9.9", "frr", "")] == ("fixed", "0:8.5.3-16.el9_9.1") and got[("9.8", "frr", "")] == ("fixed", "0:8.5.3-15.el9_8.2")
    assert ("called fixed and affected", "9 frr ") in left_out


def test_a_sibling_stays_when_nothing_tells_it_apart():
    builds = {"httpd": {"0:2.4.37-1.module+el8.9.0+24281+aa"}, "mod_http2": {"0:1.15-1.module+el8.9.0+24368+aa"}, "mod_md": {"0:2.0-1.module+el8.5.0+13000+aa"}}
    assert redhat_vex.packages_of_advisory(builds, "AppStream-8.9.0.Z.MAIN", "httpd: HTTP/2 stream flaw") == {"httpd", "mod_http2"}
    assert redhat_vex.packages_of_advisory(builds, "AppStream-8.9.0.Z.MAIN", "httpd: mod_md: a flaw") == set(builds)
    assert redhat_vex.packages_of_advisory(builds, "AppStream-8.9.0.GA", "httpd: HTTP/2 stream flaw") == set(builds)
    # Built a few weeks before the newest one, and not named: it may well hold the fix.
    assert redhat_vex.packages_of_advisory(builds, "AppStream-8.9.0.Z.MAIN", "HTTP/2: a flaw") == {"httpd", "mod_http2"}
    unknown = {**builds, "mod_md": {"0:2.0-1.el8"}}
    assert redhat_vex.packages_of_advisory(unknown, "AppStream-8.9.0.Z.MAIN", "") == set(builds)


def test_an_affected_module_names_the_flawed_package_only_when_the_title_does():
    document = load("redhat/cve-2019-11043.json")
    flaw = document["vulnerabilities"][0]
    listed = [f"red_hat_enterprise_linux_8:{p}.src::php:7.2" for p in ("php", "libzip")]
    document["product_tree"]["branches"].append({"product": {"product_id": "red_hat_enterprise_linux_8", "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:8"}}})
    flaw["product_status"] = {"known_affected": listed}
    assert set(redhat_vex.statements(document, ("8",))[0]) == {("8", "php", "php:7.2")}
    flaw["title"] = "a flaw that names no package"
    assert set(redhat_vex.statements(document, ("8",))[0]) == {("8", "php", "php:7.2"), ("8", "libzip", "php:7.2")}


def test_an_excerpt_says_the_same_as_the_document():
    for path in sorted((FEEDS / "redhat").glob("*.json")):
        document = json.loads(path.read_text())
        cut = redhat_vex.trim(document, ("8", "9"))
        assert redhat_vex.statements(cut, ("8", "9")) == redhat_vex.statements(document, ("8", "9"))
        assert redhat_vex.summary(cut) == redhat_vex.summary(document)


def test_the_archive_gives_a_file_per_minor_release(tmp_path):
    path = tmp_path / "vex.tar.zst"
    path.write_bytes(tar(redhat_files(), "zst"))
    one, two = (readers.read_redhat(path, ["8", "9", "10"], jobs=jobs, least=1) for jobs in (1, 2))
    releases = [rows.release for rows in one.rows]
    assert releases[:2] == ["8", "8.0"] and releases.index("9") < releases.index("9.0") < releases.index("9.9") < releases.index("10") < releases.index("10.0")
    assert [(r.path, list(r)) for r in one.rows] == [(r.path, list(r)) for r in two.rows]  # the number of processes changes nothing
    assert one.meta["2019-11043"]["severity"] == "critical" and one.entries == len(redhat_files())


def test_documents_of_another_form_stop_the_feed(tmp_path):
    files = {name: data.replace(b'"product_status"', b'"products"').replace(b'"vulnerabilities"', b'"flaws"') for name, data in redhat_files().items()}
    (tmp_path / "vex.tar.zst").write_bytes(tar(files, "zst"))
    with pytest.raises(FeedError, match="no row for rhel 8"):
        readers.read_redhat(tmp_path / "vex.tar.zst", ["8"], least=1)
    files = {name: b"[]" for name in redhat_files()}
    (tmp_path / "vex.tar.zst").write_bytes(tar(files, "zst"))
    with pytest.raises(FeedError, match="structure of the feed has changed"):
        readers.read_redhat(tmp_path / "vex.tar.zst", ["8"], least=1)


# --- archives ----------------------------------------------------------------------------------


@pytest.mark.parametrize("packing", ["xz", "zst"])
def test_an_archive_that_ends_early_is_refused(tmp_path, packing):
    files = ubuntu_files() if packing == "xz" else redhat_files()
    whole = tar(files, packing)
    path = tmp_path / f"a.tar.{packing}"
    path.write_bytes(whole[: len(whole) * 2 // 3])
    with pytest.raises(FeedError, match="damaged or cut off"):
        (readers.read_ubuntu if packing == "xz" else readers.read_redhat)(path, ["22.04" if packing == "xz" else "8"], least=1)
    path.write_bytes(b"<html>moved</html>")
    with pytest.raises(FeedError, match="damaged or cut off"):
        (readers.read_ubuntu if packing == "xz" else readers.read_redhat)(path, ["22.04" if packing == "xz" else "8"], least=1)


@pytest.mark.parametrize("packing", ["xz", "zst"])
def test_an_archive_cannot_fill_the_memory(tmp_path, monkeypatch, packing):
    """Forty megabytes of zeros in a few kilobytes: the unpacked size is counted while it is read."""
    from provaforge.bundles import archive

    path = tmp_path / f"a.tar.{packing}"
    path.write_bytes(tar({"osv/cve/x.json": bytes(40 << 20)}, packing))
    assert path.stat().st_size < 100_000
    with pytest.raises(FeedError, match="unpacks to more than"):
        list(archive.members(path, 5 << 20, wanted=lambda name: True))
    monkeypatch.setattr(config, "MAX_ARCHIVE_MEMBER_BYTES", 1 << 20)
    with pytest.raises(FeedError, match="has 41943040 bytes"):
        list(archive.members(path, 1 << 30, wanted=lambda name: True))


def _block(name: bytes, kind: bytes, size: int) -> bytes:
    """A tar header as somebody would make it by hand."""
    head = bytearray(512)
    head[:len(name)] = name
    head[100:108], head[108:116], head[116:124] = b"0000644\0", b"0000000\0", b"0000000\0"
    head[124:136] = b"%011o\0" % size if size >= 0 else (size + (1 << 96)).to_bytes(12, "big")
    head[136:148], head[148:156], head[156:157], head[257:265] = b"%011o\0" % 0, b" " * 8, kind, b"ustar\x0000"
    head[148:156] = b"%06o\0 " % sum(head)
    return bytes(head)


@pytest.mark.parametrize("kind", [b"x", b"g", b"X", b"L", b"K"])
def test_the_headers_of_an_archive_cannot_fill_the_memory(tmp_path, kind):
    """A header can be as long as a file, and tarfile reads it in one piece before a member is seen."""
    import tracemalloc

    import zstandard

    from provaforge.bundles import archive

    path = tmp_path / "a.tar.zst"
    path.write_bytes(zstandard.ZstdCompressor().compress(_block(b"././@Header", kind, 60 << 20) + bytes(61 << 20)))
    tracemalloc.start()
    try:
        with pytest.raises(FeedError, match="a header in the archive has 62914560 bytes"):
            list(archive.members(path, 1 << 30, wanted=lambda name: True))
        assert tracemalloc.get_traced_memory()[1] < 10 << 20
    finally:
        tracemalloc.stop()


def test_an_archive_with_long_names_is_read_and_a_sparse_one_is_not(tmp_path):
    import io
    import tarfile

    from provaforge.bundles import archive

    name = "osv/cve/" + "d/" * 200 + "x.json"
    for form in (tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:xz", format=form) as made:
            member = tarfile.TarInfo(name)
            member.size = 2
            made.addfile(member, io.BytesIO(b"{}"))
        (tmp_path / "a.tar.xz").write_bytes(out.getvalue())
        assert list(archive.members(tmp_path / "a.tar.xz", 1 << 20, wanted=lambda n: True)) == [(name, b"{}")]
    (tmp_path / "a.tar.xz").write_bytes(__import__("lzma").compress(_block(b"osv/cve/s.json", b"S", 512) + bytes(2048)))
    with pytest.raises(FeedError, match="sparse"):
        list(archive.members(tmp_path / "a.tar.xz", 1 << 20, wanted=lambda n: True))
    (tmp_path / "a.tar.xz").write_bytes(__import__("lzma").compress(_block(b"osv/cve/s.json", b"0", -512) + bytes(2048)))
    with pytest.raises(FeedError, match="negative size|damaged"):
        list(archive.members(tmp_path / "a.tar.xz", 1 << 20, wanted=lambda n: True))


def test_lack_of_memory_is_an_error_of_the_feed(tmp_path, monkeypatch):
    """Not the end of the run: the bundles of the feed stay as they are."""
    from provaforge.bundles import archive

    (tmp_path / "a.tar.xz").write_bytes(tar({"osv/cve/x.json": b"{}"}, "xz"))

    def full(self, size=-1):
        raise MemoryError

    monkeypatch.setattr(archive._XzReader, "readinto", full)
    with pytest.raises(FeedError, match="cannot be read with the memory of this machine"):
        list(archive.members(tmp_path / "a.tar.xz", 1 << 20, wanted=lambda n: True))


def test_only_plain_files_with_a_wanted_name_are_read(tmp_path):
    import io
    import tarfile

    from provaforge.bundles import archive

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:xz") as made:
        link = tarfile.TarInfo("osv/cve/link.json")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        made.addfile(link)
        for name in ("../../osv/cve/up.json", "osv/other.json"):
            member = tarfile.TarInfo(name)
            member.size = 2
            made.addfile(member, io.BytesIO(b"{}"))
    (tmp_path / "a.tar.xz").write_bytes(out.getvalue())
    before = sorted(tmp_path.rglob("*"))
    assert [n for n, _ in archive.members(tmp_path / "a.tar.xz", 1 << 20, wanted=lambda n: "/cve/" in n)] == ["../../osv/cve/up.json"]
    assert sorted(tmp_path.rglob("*")) == before  # nothing is unpacked to disk


# --- Alpine --------------------------------------------------------------------------------------


def alpine(release):
    return readers.read_alpine({repo: FEEDS / "alpine" / f"v{release}-{repo}.json" for repo in ("main", "community")}, release, least=1)


def test_alpine_versions_that_are_none_are_named():
    """Two of the nine real ones: cacti 1.2.31-0 and opensmtpd 6.6.2p1-r0."""
    data = alpine("3.24")
    assert data.notes.examples["fixed version that is not an Alpine version"] == ["cacti 1.2.31-0", "opensmtpd 6.6.2p1-r0"]
    rows = data.rows[0]
    assert says(rows, "cacti", "CVE-2026-39894") == ("undetermined", "") and says(alpine("3.25").rows[0], "cacti", "CVE-2026-39894") == ("fixed", "1.2.31-r0")
    assert says(rows, "openjdk8", "CVE-2019-2422") == ("fixed", "8.201.08-r0")


def test_one_cve_under_two_alpine_versions_takes_the_higher_one(tmp_path):
    listed = {name: {v: ids for v, ids in i["pkg"]["secfixes"].items() if any("CVE-2024-43362" in e for e in ids)}
              for i in load("alpine/v3.24-community.json")["packages"] if (name := i["pkg"]["name"]) == "cacti"}["cacti"]
    assert len(listed) == 2  # the real file lists it twice
    assert says(alpine("3.24").rows[0], "cacti", "CVE-2024-43362") == ("fixed", sorted(listed)[-1])
    document = {"distroversion": "v3.24", "reponame": "main", "packages": [{"pkg": {"name": "a", "secfixes": {"1.2-r0": ["CVE-2099-0001"], "0": ["CVE-2099-0001", "CVE-2099-0002"]}}}]}
    document["packages"].append({"pkg": {"name": "b", "secfixes": {"1.2-0": ["CVE-2099-0001", "CVE-2099-0002"], "1.1-r0": ["CVE-2099-0001"], "0": ["CVE-2099-0002"]}}})
    rows = readers.read_alpine({"main": write(tmp_path, document)}, "3.24", least=1).rows[0]
    # A version nobody can read may be the higher one: the lower one then proves nothing.
    assert says(rows, "b", "CVE-2099-0001") == ("undetermined", "") and says(rows, "b", "CVE-2099-0002") == ("undetermined", "")
    assert says(rows, "a", "CVE-2099-0001") == ("fixed", "1.2-r0") and says(rows, "a", "CVE-2099-0002") == ("not_affected", "")


def test_an_alpine_file_of_another_release_is_refused(tmp_path):
    with pytest.raises(FeedError, match="names 'v3.24' and 'main'"):
        readers.read_alpine({"main": FEEDS / "alpine" / "v3.24-main.json"}, "3.25", least=1)
    with pytest.raises(FeedError, match="names 'v3.24' and 'main'"):
        readers.read_alpine({"community": FEEDS / "alpine" / "v3.24-main.json"}, "3.24", least=1)


# --- KEV ------------------------------------------------------------------------------------------


def test_kev(tmp_path):
    listed, released, _ = readers.read_kev(FEEDS / "kev.json", least=1)
    by_id = {item["id"]: item for item in listed}
    assert by_id["2026-123158"] == {"id": "2026-123158", "added": "2026-11-09", "due": by_id["2026-123158"]["due"], "ransomware": False}
    assert list(by_id) == sorted(by_id) and released.startswith("2026-12-23T")
    document = load("kev.json")
    for change, message in (
        ({"count": 99}, "count is not the number"), ({"vulnerabilities": {}}, "known form"),
        ({"vulnerabilities": [{**v, "dateAdded": "soon"} for v in document["vulnerabilities"]]}, "unusable entries"),
    ):
        with pytest.raises(FeedError, match=message):
            readers.read_kev(write(tmp_path, {**document, **change}), least=1)
    with pytest.raises(FeedError, match="at least 500"):
        readers.read_kev(FEEDS / "kev.json")


# --- titles and severities ---------------------------------------------------------------------------


@pytest.mark.parametrize("vector, score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 8.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0), ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", None), ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H", None), ("9.8", None),
])
def test_cvss_base_score(vector, score):
    assert base_score(vector) == score


def test_a_title_is_one_line_that_hides_nothing():
    assert meta.title_of("a\n b\t c\x00\u202ed") == "a b cd"
    long = "The first sentence says it all, in v1.2.3 of the thing. " + "More text. " * 40
    assert meta.title_of(long) == "The first sentence says it all, in v1.2.3 of the thing."
    assert len(meta.title_of("word " * 200)) <= 200 and meta.title_of("\u200b \x07") == ""


def test_meta_lines_come_from_the_first_source_that_has_the_field():
    redhat = {"2019-11043": redhat_vex.summary(load("redhat/cve-2019-11043.json"))}
    debian = {"2019-11043": {"title": "another text"}, "2099-0001": {"title": "Only Debian knows it."}, "2099-0002": {"title": "nobody asked"}}
    lines = meta.merge({"2019-11043", "2099-0001", "2099-0003"}, [redhat, debian])
    assert lines["2019-11043"]["title"] == "php: underflow in env_path_info in fpm_main.c"
    assert (lines["2019-11043"]["severity"], lines["2019-11043"]["cvss_v3"]) == ("critical", 8.1)  # the vendor's own rating goes first
    assert lines["2099-0001"] == {"id": "2099-0001", "title": "Only Debian knows it."}
    assert set(lines) == {"2019-11043", "2099-0001"}


def test_a_list_behind_does_not_rate_what_has_a_score():
    """SUSE's word is that of a whole update. With it the first run after an update made 1,500 flaws of Chromium with a score below 7
    critical and 780 others milder, and held all titles back."""
    vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
    redhat = {"2099-0001": {"title": "a", "cvss_v3": 3.1, "vector": vector}, "2099-0002": {"title": "b", "cvss_v3": 9.6, "vector": vector},
              "2099-0003": {"title": "c", "severity": "low", "cvss_v3": 9.6, "vector": vector}, "2099-0004": {"title": "d", "cvss_v3": 9.6, "vector": "none"}}
    suse = {f"2099-000{n}": {"title": "x", "severity": word} for n, word in enumerate(("critical", "medium", "critical", "medium", "high"), 1)}
    lines = meta.merge(set(suse), [redhat, suse])
    assert [lines[cve]["severity"] for cve in sorted(lines)] == ["low", "critical", "low", "medium", "high"]


def test_references_follow_the_host_policy():
    urls = ["https://www.qualys.com/2024/x.txt", "https://www.tenable.com/cve/x", "http://nginx.org/en/security_advisories.html", "https://example.org/poc",
            "https://nginx.org/en/security_advisories.html", "https://nginx.org/en/security_advisories.html", "https://httpd.apache.org/security/x y", "https://[x"]
    lines = meta.merge({"2099-0001"}, [{"2099-0001": {"title": "t", "references": urls}}])
    assert lines["2099-0001"]["references"] == [{"url": "https://nginx.org/en/security_advisories.html", "kind": "advisory"}]


def test_ubuntu_severities_only_when_asked_for(tmp_path):
    path = tmp_path / "osv.tar.xz"
    path.write_bytes(tar(ubuntu_files(), "xz"))
    assert readers.read_ubuntu(path, ["22.04"], least=1).meta == {}
    asked = readers.read_ubuntu(path, ["22.04"], least=1, with_meta=True).meta
    assert asked["2024-6387"]["cvss_v3"] == 8.1 and asked["2024-6387"]["severity"] == "high"


def test_reading_does_not_change_the_input():
    document = load("redhat/cve-2026-111497.json")
    before = copy.deepcopy(document)
    redhat_vex.statements(document, ("8", "9", "10"))
    redhat_vex.trim(document, ("8",))
    assert document == before
