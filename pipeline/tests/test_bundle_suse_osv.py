"""SUSE and openSUSE from two sources: what the reader makes of the records of updates, and how they complete the OVAL files.

The forms are those of real records.
"""

from __future__ import annotations

import bz2
import json
from datetime import timedelta

import pytest
from feedsite import NEW, OLD, Site
from test_bundle_more_linux import B, SP7, Oval, archive, reasons, said

from provaforge import config
from provaforge.bundles import files, suse, suse_osv
from provaforge.bundles.build import FIXES_ONLY, HEADERS, MANIFEST, SECOND, SUSE, build
from provaforge.bundles.model import FeedData, FeedError, ReleaseRows
from provaforge.util import PipelineError, parse_json, parse_rfc3339

BASE7, WEB7 = "SUSE:Linux Enterprise Module for Basesystem 15 SP7", "SUSE:Linux Enterprise Module for Web and Scripting 15 SP7"


def update(identifier, cves, *products, details="", **more):
    """products: (ecosystem, source, fixed version, {binary package: version})."""
    affected = [{
        "package": {"ecosystem": eco, "name": source, "purl": f"pkg:rpm/suse/{source}"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
        "ecosystem_specific": {"binaries": [binaries]},
    } for eco, source, fixed, binaries in products]
    return {"id": identifier, "upstream": cves, "related": cves, "summary": "Security update for x", "details": details, "affected": affected, **more}


def read(tmp_path, *records, hosts=(("sles", "15.7"),), name="SUSE"):
    return suse_osv.read_suse_osv(archive(tmp_path, *records), name, hosts, least=0)


def test_every_package_of_an_update_gets_its_version(tmp_path):
    data = read(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-1111", "CVE-2026-2222"], (BASE7, "openssl-3", "3.2.3-150700.5.9.1", {"libopenssl3": "3.2.3-150700.5.9.1", "openssl-3": "3.2.3-150700.5.9.1"})))
    for name in ("libopenssl3", "openssl-3"):
        assert said(data, "sles", "15.7", B + name) == {"2026-1111": ("fixed", "3.2.3-150700.5.9.1"), "2026-2222": ("fixed", "3.2.3-150700.5.9.1")}
    assert said(data, "sles", "15.7", "openssl-3") == {}  # what the package is built from is said nowhere for sure


def test_a_record_calls_nothing_not_affected_or_open(tmp_path):
    """The records name updates. "No update yet" and "not affected" are both silence there."""
    data = read(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (BASE7, "vim", "9-150700.1", {"vim": "9-150700.1"}), (BASE7, "wireshark", "3-150000.1", {})))
    assert {s[0] for rows in data.rows for cves in rows.packages.values() for s in cves.values()} == {"fixed"}
    assert suse_osv.SOURCE_NAME in FIXES_ONLY and "suse-oval" not in FIXES_ONLY


def test_the_highest_of_several_updates_stands(tmp_path):
    records = [update(f"SUSE-SU-2026:{n}-1", ["CVE-2026-1111"], (BASE7, "vim", v, {"vim": v})) for n, v in ((1, "9.1-150700.3.9.1"), (2, "9.1-150700.3.12.1"), (3, "9.1-150700.3.3.1"))]
    assert said(read(tmp_path, *records), "sles", "15.7", B + "vim") == {"2026-1111": ("fixed", "9.1-150700.3.12.1")}


def test_products_modules_and_service_packs(tmp_path):
    v = {"vim": "9-150700.1"}
    hosts = (("sles", "15.7"), ("sles", "15.6"), ("sles_sap", "15.7"), ("sled", "15.7"), ("sles", "12.5"), ("sles", "16.0"), ("sles_sap", "16.0"), ("sl-micro", "6.2"), ("sle-micro", "5.5"))

    def get(eco):
        data = read(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (eco, "vim", "9-150700.1", v), (BASE7, "z", "1-1", {"z": "1-1"}), *[(e, "z", "1-1", {"z": "1-1"}) for e in (
            "SUSE:Linux Enterprise Server 15 SP6", "SUSE:Linux Enterprise Server 12 SP5", "SUSE:Linux Enterprise Server 16.0", "SUSE:Linux Enterprise Server for SAP applications 16.0",
            "SUSE:Linux Micro 6.2", "SUSE:Linux Enterprise Micro 5.5")]), hosts=hosts)
        return {f"{r.distro} {r.release}" for r in data.rows if (B + "vim", "") in r.packages}

    sp7 = {"sles 15.7", "sles_sap 15.7", "sled 15.7"}
    assert get(BASE7) == get(WEB7) == get("SUSE:Linux Enterprise Module for Package Hub 15 SP7") == get("SUSE:Package Hub 15 SP7") == get("SUSE:Real Time Module 15 SP7") == sp7
    assert get("SUSE:Linux Enterprise Server 15 SP7") == {"sles 15.7"}
    assert get("SUSE:Linux Enterprise Server for SAP Applications 15 SP7") == {"sles_sap 15.7"}
    assert get("SUSE:Linux Enterprise Module for Web and Scripting 12") == {"sles 12.5"}
    assert get("SUSE:Linux Enterprise Software Development Kit 12 SP5") == {"sles 12.5"}
    # The maker writes "applications" and "Applications".
    assert get("SUSE:Linux Enterprise Server for SAP applications 16.0") == {"sles_sap 16.0"}
    assert get("SUSE:Linux Micro 6.2") == get("SUSE:Linux Micro Extras 6.2") == {"sl-micro 6.2"}
    assert get("SUSE:Linux Enterprise Micro 5.5") == {"sle-micro 5.5"}
    for other in ("SUSE:Linux Enterprise Live Patching 15 SP7", "SUSE:Linux Enterprise High Performance Computing 15 SP6-LTSS", "SUSE:Linux Enterprise Module for Basesystem 15 SP5",
                  "SUSE:Manager Server 4.3", "SUSE:Linux Enterprise Server for NVIDIA 16.1", "Debian:12", "SUSE:", ""):
        assert get(other) == set(), other


def test_openSUSE(tmp_path):
    data = read(tmp_path, update("openSUSE-SU-2026:1-1", ["CVE-2026-1111"], ("openSUSE:Leap 16.0", "vim", "9-160000.1", {"vim": "9-160000.1"}), ("openSUSE:Tumbleweed", "vim", "9.2-1.1", {"vim": "9.2-1.1"})),
                hosts=(("opensuse-leap", "16.0"), ("opensuse-tumbleweed", "all")), name="openSUSE")
    assert said(data, "opensuse-leap", "16.0", B + "vim") == {"2026-1111": ("fixed", "9-160000.1")}
    assert said(data, "opensuse-tumbleweed", "all", B + "vim") == {"2026-1111": ("fixed", "9.2-1.1")}


def test_what_stands_apart_counts_when_the_server_says_nothing(tmp_path):
    hub = "SUSE:Linux Enterprise Module for Package Hub 15 SP7"
    data = read(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (BASE7, "vim", "9-150700.1", {"vim": "9-150700.1"}), (hub, "vim", "10-bp157.1", {"vim": "10-bp157.1", "chromium": "1-bp157.1"})))
    assert said(data, "sles", "15.7", B + "vim") == {"2026-1111": ("fixed", "9-150700.1")}
    assert said(data, "sles", "15.7", B + "chromium") == {"2026-1111": ("fixed", "1-bp157.1")}


def test_sles_16_gets_what_only_the_records_of_leap_name(tmp_path):
    server, leap = "SUSE:Linux Enterprise Server 16.0", "openSUSE:Leap 16.0"
    hosts = (("sles", "16.0"), ("sles", "15.7"))
    data = read(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (server, "curl", "8.14-160000.3.1", {"curl": "8.14-160000.3.1"}), (BASE7, "curl", "8-1", {"curl": "8-1"}), details="- CVE-2026-1111: the words of SLES"), hosts=hosts)
    assert suse_osv.siblings(hosts) == [("opensuse-leap", "16.0")] and suse_osv.siblings((("sles", "15.7"),)) == []
    more = read(tmp_path, update("openSUSE-SU-2026:1-1", ["CVE-2026-1111", "CVE-2026-2222"], (leap, "curl", "8.22-160000.1.1", {"curl": "8.22-160000.1.1", "kernel-default": "6.12-160000.42.1"}),
                                 (leap, "redis", "8-bp160.1.1", {"redis": "8-bp160.1.1"}), details="- CVE-2026-1111: the words of Leap\n- CVE-2026-2222: use after free in curl"), hosts=(("opensuse-leap", "16.0"),), name="openSUSE")
    suse_osv.fill(data, more)
    # What the records of SLES say stands, and redis is built by the community.
    assert said(data, "sles", "16.0", B + "curl") == {"2026-1111": ("fixed", "8.14-160000.3.1"), "2026-2222": ("fixed", "8.22-160000.1.1")}
    assert said(data, "sles", "16.0", B + "kernel-default") == {"2026-1111": ("fixed", "6.12-160000.42.1"), "2026-2222": ("fixed", "6.12-160000.42.1")}
    assert said(data, "sles", "16.0", B + "redis") == {} and said(data, "sles", "15.7", B + "curl") == {"2026-1111": ("fixed", "8-1")}
    assert data.meta["2026-1111"]["title"] == "The words of SLES" and data.meta["2026-2222"]["title"] == "Use after free in curl"
    assert reasons(data.notes) == {"release that also has what only the records of Leap name": 1}


def test_the_step_that_writes_the_files(tmp_path, monkeypatch):
    """SLES 16 has the word of its own file, then that of its records, then that of the records of Leap 16."""
    monkeypatch.setattr(suse_osv, "LEAST_RECORDS", {"SUSE": 1, "openSUSE": 1})
    monkeypatch.setattr(suse, "LEAST_DEFINITIONS", 1)
    server, leap = "SUSE:Linux Enterprise Server 16.0", "openSUSE:Leap 16.0"
    (tmp_path / "zip").mkdir()

    def packed(*records):
        return archive(tmp_path / "zip", *records).read_bytes()

    first, second = (config.SUSE_OSV_URL.format(archive=name) for name in ("SUSE", "openSUSE"))
    site = Site({
        first: packed(update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (server, "curl", "8-160000.1.1", {"curl": "8-160000.1.1"}))),
        second: packed(update("openSUSE-SU-2026:1-1", ["CVE-2026-2222", "CVE-2026-3333"], (leap, "curl", "8-160000.2.1", {"curl": "8-160000.2.1"}))),
    })
    releases = {"sles": ("16.0",), "opensuse-leap": ("16.0",)}
    (tmp_path / "content").mkdir()

    def run(out):
        build(tmp_path / out, downloads=site.downloads(tmp_path / f"feeds-{out}"), content=tmp_path / "content", only=(SUSE,), releases=releases, meta_from=("suse",), now=parse_rfc3339("2026-12-26T00:00:00Z"))
        manifest = json.loads((tmp_path / out / "manifest.json").read_text())
        return {e["path"]: e for e in manifest["bundles"] if e["kind"] == "rows"}

    entries = run("one")
    ovals = {config.SUSE_OVAL_URL.format(file=file) for file in ("suse.linux.enterprise.server.16", "opensuse.leap.16.0")}
    assert {str(r.url) for r in site.log} == {first, second} | ovals  # the two files are not there, so the records stand alone
    assert set(entries) == {"rows/sles-16.0.jsonl.gz", "rows/opensuse-leap-16.0.jsonl.gz"} and not any(e["complete"] for e in entries.values())
    assert {e["feed"] for e in entries.values()} == {"suse-osv"}
    rows = files.read_rows(tmp_path / "one", entries["rows/sles-16.0.jsonl.gz"])
    assert rows.packages[(B + "curl", "")] == {"2026-1111": ("fixed", "8-160000.1.1"), "2026-2222": ("fixed", "8-160000.2.1"), "2026-3333": ("fixed", "8-160000.2.1")}

    # What SUSE says about SLES itself stands, also when Leap has an update that SLES does not have yet.
    o = Oval()
    o.cve("CVE-2026-3333", o.group(("SUSE Linux Enterprise Server 16.0",), [("curl", "affected")]))
    site.put(config.SUSE_OVAL_URL.format(file="suse.linux.enterprise.server.16"), bz2.compress(o.text().encode()))
    entries = run("three")
    assert {e["path"]: (e["feed"], e["complete"]) for e in entries.values()} == {"rows/sles-16.0.jsonl.gz": ("suse-oval", True), "rows/opensuse-leap-16.0.jsonl.gz": ("suse-osv", False)}
    assert files.read_rows(tmp_path / "three", entries["rows/sles-16.0.jsonl.gz"]).packages[(B + "curl", "")] == {
        "2026-1111": ("fixed", "8-160000.1.1"), "2026-2222": ("fixed", "8-160000.2.1"), "2026-3333": ("unfixed", "")}
    del site.bodies[config.SUSE_OVAL_URL.format(file="suse.linux.enterprise.server.16")]

    site.status[second] = 404
    with pytest.raises(PipelineError, match="no feed could be read"):  # and not SLES 16 with holes
        run("two")


def test_updates_for_subscribers(tmp_path):
    ltss = "SUSE:Linux Enterprise Server 15 SP5-LTSS"
    five = "SUSE:Linux Enterprise Module for Basesystem 15 SP5"
    records = [
        update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (ltss, "vim", "9-150500.9", {"vim": "9-150500.9"})),
        update("SUSE-SU-2026:2-1", ["CVE-2026-2222"], (five, "vim", "9-150500.1", {"vim": "9-150500.1"}), (ltss, "vim", "9-150500.2", {"vim": "9-150500.2"})),
        update("SUSE-SU-2026:3-1", ["CVE-2026-3333"], (five, "vim", "9-150500.2", {"vim": "9-150500.2"}), (ltss, "vim", "9-150500.2", {"vim": "9-150500.2"})),
        update("SUSE-SU-2026:4-1", ["CVE-2026-4444"], ("SUSE:Linux Enterprise Server 15 SP5-TERADATA", "vim", "9-150500.9", {"vim": "9-150500.9"})),
        # For the variant for SAP it is a normal update.
        update("SUSE-SU-2026:5-1", ["CVE-2026-1111"], ("SUSE:Linux Enterprise Server for SAP Applications 15 SP5", "vim", "9-150500.9", {"vim": "9-150500.9"})),
    ]
    data = read(tmp_path, *records, hosts=(("sles", "15.5"), ("sles_sap", "15.5")))
    assert said(data, "sles", "15.5", B + "vim") == {
        "2026-1111": ("fixed_subscription", "9-150500.9"), "2026-2222": ("fixed_subscription", "9-150500.2"), "2026-3333": ("fixed", "9-150500.2"), "2026-4444": ("fixed_subscription", "9-150500.9"),
    }
    assert said(data, "sles_sap", "15.5", B + "vim")["2026-1111"] == ("fixed", "9-150500.9")
    extended = update("SUSE-SU-2026:6-1", ["CVE-2026-1111"], ("SUSE:Linux Enterprise Server LTSS Extended Security 12 SP5", "vim", "9-122.1", {"vim": "9-122.1"}))
    assert said(read(tmp_path, extended, hosts=(("sles", "12.5"),)), "sles", "12.5", B + "vim") == {"2026-1111": ("fixed_subscription", "9-122.1")}


def test_kernels(tmp_path):
    """The list of binary packages stands at every source of an update. What only comes with a kernel gets no line."""
    version = "6.4.0-150700.53.97.1"
    binaries = {n: version for n in ("kernel-64kb", "kernel-default", "kernel-default-devel", "kernel-macros", "kernel-zfcpdump")} | {"kernel-default-base": version + ".150700.17.53.3"}
    data = read(tmp_path, update(
        "SUSE-SU-2026:5762-1", ["CVE-2026-1111"], *[(BASE7, source, version, binaries) for source in ("kernel-64kb", "kernel-default", "kernel-source")],
        ("SUSE:Linux Enterprise Module for Legacy 15 SP7", "cephfs", "1.0-150700.15.9.1", {"cephfs-kmp-default": "1.0_k6.4.0-150700.15.9.1", "reiserfs-kmp-default": version}),
        ("SUSE:Linux Enterprise Module for Development Tools 15 SP7", "kernel-azure", version, {"kernel-azure-devel": version, "kernel-docs": version}),
        ("SUSE:Linux Enterprise Module for Public Cloud 15 SP7", "kernel-azure", version, {}),
    ))
    assert {k[0] for k in data.rows[0].packages} == {B + n for n in ("kernel-64kb", "kernel-default", "kernel-default-base", "kernel-zfcpdump")}
    assert said(data, "sles", "15.7", B + "kernel-default-base") == {"2026-1111": ("fixed", version + ".150700.17.53.3")}


def test_a_record_that_forgot_the_binary_packages_is_about_the_source(tmp_path):
    data = read(tmp_path, update("SUSE-SU-2025:02272-1", ["CVE-2025-5601"], (BASE7, "wireshark", "3.6.24-150000.3.121.1", {})))
    assert said(data, "sles", "15.7", "wireshark") == {"2025-5601": ("fixed", "3.6.24-150000.3.121.1")}
    assert reasons(data.notes) == {"update that names no binary package, so the row is about the source package": 1}


def test_records_that_give_no_row(tmp_path):
    vim = (BASE7, "vim", "9-1", {"vim": "9-1"})
    data = read(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], vim), update("SUSE-SU-2026:2-1", ["CVE-2026-2222"], vim, withdrawn="2026-02-17T14:06:49Z"),
                update("SUSE-RU-2026:3-1", [], vim),
                # A list of flaws in other programs names all of them as if they were its own.
                update("SUSE-SU-2026:4-1", ["CVE-2026-4444"], (BASE7, "govulncheck-vulndb", "0.0-1", {"govulncheck-vulndb": "0.0-1"})))
    assert {k[0] for k in data.rows[0].packages} == {B + "vim"} and list(said(data, "sles", "15.7", B + "vim")) == ["2026-1111"]
    assert reasons(data.notes) == {"withdrawn": 1, "update without a CVE": 1, "list of flaws in programs of others": 1}


@pytest.mark.parametrize("change", [
    lambda a: a["ranges"][0]["events"].pop(),
    lambda a: a["ranges"][0]["events"].append({"last_affected": "1-1"}),
    lambda a: a["ranges"][0]["events"][0].update(introduced="5-1"),
    lambda a: a["ranges"][0].update(type="GIT"),
    lambda a: a.pop("ecosystem_specific"),
    lambda a: a["ecosystem_specific"].update(binaries={"bash": "5-1"}),
    lambda a: a["ecosystem_specific"]["binaries"][0].update(bash="5 1"),
    lambda a: a["ecosystem_specific"]["binaries"][0].update({"bash": 5}),
    lambda a: a["ecosystem_specific"].update(binaries=[{"../bash": "5-1"}]),
    lambda a: a["package"].update(name="ba sh"),
])
def test_an_unknown_form_is_told_and_not_guessed(tmp_path, change):
    bad = update("SUSE-SU-2026:2-1", ["CVE-2026-2222"], (BASE7, "bash", "5-1", {"bash": "5-1"}))
    change(bad["affected"][0])
    data = read(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (BASE7, "vim", "9-1", {"vim": "9-1"})), bad)
    assert len(data.unusable) == 1 and {k[0] for k in data.rows[0].packages} == {B + "vim"}


def test_an_archive_that_lost_a_product_or_most_of_its_records_is_refused(tmp_path):
    vim = update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (BASE7, "vim", "9-1", {"vim": "9-1"}))
    with pytest.raises(FeedError, match="no row for sles 16.0"):
        read(tmp_path, vim, hosts=(("sles", "15.7"), ("sles", "16.0")))
    with pytest.raises(FeedError, match="only 1 entries"):
        suse_osv.read_suse_osv(archive(tmp_path, vim), "SUSE", (("sles", "15.7"),))
    with pytest.raises(FeedError, match="do not have the known form"):
        read(tmp_path, *[json.dumps({"id": "x"})] * 9, vim)


@pytest.mark.parametrize("text, title", [
    ("- CVE-2026-1111: Fixed a buffer overflow in getLogicalLines (bsc#1295565)\n", "Buffer overflow in getLogicalLines"),
    ("  * CVE-2026-1111: linear-time parsing of quoted-printable soft line\n    breaks in vobject (bsc#1295565, jsc#PED-1).\n- CVE-2026-2222: other", "Linear-time parsing of quoted-printable soft line breaks in vobject"),
    ("- CVE-2026-1111: ipv6: icmp: clear skb2->cb in ip6_err_gen_icmpv6_unreach() (bsc#1264097).\n", "ipv6: icmp: clear skb2->cb in ip6_err_gen_icmpv6_unreach()"),
    ("- CVE-2026-1111: use after free in Blink.\n", "Use after free in Blink"),
    ("- CVE-2026-1111: fixed an issue where kube play could overwrite host files (bsc#1249154)\n", "Kube play could overwrite host files"),
    ("- update to 1.2 (CVE-2026-1111)\n- Fix CVE-2026-1111\n- CVE-2026-1111: (bsc#1)", None),
    ("- Not XCVE-2026-1111: or CVE-2026-11112: another flaw in it", None),
])
def test_the_text_about_a_flaw_becomes_its_title(tmp_path, text, title):
    data = read(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-1111"], (BASE7, "vim", "9-1", {"vim": "9-1"}), details=text))
    assert data.meta.get("2026-1111") == ({"title": title} if title else None)


def test_every_release_of_the_configuration_has_a_file_an_archive_and_a_title():
    distros = [distro for names in config.SUSE_OSV_ARCHIVES.values() for distro in names]
    assert sorted(distros) == sorted(suse._TITLES) and all(config.BUNDLE_RELEASES[distro] for distro in distros)
    for archive_name, names in config.SUSE_OSV_ARCHIVES.items():
        assert archive_name in suse_osv.LEAST_RECORDS and config.HostPolicy().allows_feed(config.SUSE_OSV_URL.format(archive=archive_name).split("/")[2])
        assert all(suse.Host.of(distro, release).base.startswith(archive_name.lower() + " ") for distro in names for release in config.BUNDLE_RELEASES[distro])
    listed = [(distro, release) for holds in config.SUSE_OVAL_FILES.values() for distro, major in holds for release in config.BUNDLE_RELEASES[distro] if release == major or release.startswith(major + ".")]
    assert sorted(listed) == sorted((distro, release) for distro in distros for release in config.BUNDLE_RELEASES[distro])  # each in one file
    for holds in config.SUSE_OVAL_FILES.values():  # one file needs one archive, beside Leap for SLES 16
        assert len({name for name, names in config.SUSE_OSV_ARCHIVES.items() for distro, _ in holds if distro in names}) == 1
    assert suse.Host.of("sles", "15.7").base == "suse linux enterprise server 15 sp7" and suse.Host.of("sles", "16.0").base == "suse linux enterprise server 16.0"
    assert suse.Host.of("opensuse-tumbleweed", "all").base == "opensuse tumbleweed"
    assert (HEADERS[SUSE]["feed"], SECOND[SUSE]["feed"]) == ("suse-oval", "suse-osv") and set(files.COMPLETED_FROM) == {"suse-oval", "suse-oval-updates"}


# --- both together ------------------------------------------------------------------------


def rows_of(**packages):
    """{"b_vim": {"2026-1111": ("fixed", "1-1")}} as the rows of SLES 15 SP7. b_ is for a binary package."""
    rows = ReleaseRows("sles", "15.7")
    for name, cves in packages.items():
        for cve, statement in cves.items():
            rows.add(B + name[2:] if name.startswith("b_") else name, cve, statement)
    return FeedData(rows=[rows])


def test_what_the_records_add_to_the_oval_files():
    fixed, open_, never, paid = ("fixed", "9-150700.2"), ("unfixed", ""), ("not_affected", ""), ("fixed_subscription", "9-150700.2")
    data = rows_of(b_vim={"2026-1001": fixed, "2026-1002": fixed, "2026-1003": open_, "2026-1004": never, "2026-1005": paid, "2026-1006": fixed, "2026-1007": open_, "2026-1008": never}, vim={"2026-1003": open_, "2026-1004": never})
    higher, lower = ("fixed", "9-150700.10"), ("fixed", "9-150700.1")
    updates = rows_of(b_vim={"2026-1001": lower, "2026-1002": higher, "2026-1003": lower, "2026-1004": lower, "2026-1005": fixed, "2026-1006": paid, "2026-1009": lower}, b_nss={"2026-1009": lower})
    updates.meta["2026-1009"] = {"title": "From a record"}
    suse_osv.add_updates(data, updates)
    assert said(data, "sles", "15.7", B + "vim") == {
        "2026-1001": fixed, "2026-1002": higher,  # of two versions the higher one
        "2026-1003": lower, "2026-1004": lower,  # an update that is out goes before "none yet" and "never affected"
        "2026-1005": fixed, "2026-1006": fixed,  # one version, and one of them says that everybody gets it
        "2026-1007": open_, "2026-1008": never, "2026-1009": lower,
    }
    assert said(data, "sles", "15.7", B + "nss") == {"2026-1009": lower} and data.meta["2026-1009"] == {"title": "From a record"}
    assert said(data, "sles", "15.7", "vim") == {"2026-1003": open_, "2026-1004": never}  # the source answers for packages without a line of their own
    assert [(n["reason"].rpartition(" files ")[2], n["examples"]) for n in data.notes.as_list()] == [
        ("call the package not affected", ["sles 15.7: 1 rows"]), ("have a lower version", ["sles 15.7: 1 rows"]), ("have another update for subscribers", ["sles 15.7: 1 rows"]),
        ("know no update", ["sles 15.7: 1 rows"]), ("say nothing", ["sles 15.7: 2 rows"]),
    ]


OVAL = config.SUSE_OVAL_URL.format(file="suse.linux.enterprise.server.15")
RECORDS = config.SUSE_OSV_URL.format(archive="SUSE")


class Suse:
    """A web with the two sources of SLES 15 SP7, and a clock."""

    def __init__(self, tmp_path, monkeypatch):
        monkeypatch.setattr(suse, "LEAST_DEFINITIONS", 0)
        monkeypatch.setitem(suse_osv.LEAST_RECORDS, "SUSE", 0)
        self.dir, self.now = tmp_path, parse_rfc3339("2026-12-26T06:00:00Z")
        self.site = Site({OVAL: self.oval("vim", "affected"), RECORDS: archive(tmp_path, update("SUSE-SU-2026:1-1", ["CVE-2026-2222"], (BASE7, "nss", "3-1", {"nss": "3-1"}))).read_bytes()})

    @staticmethod
    def oval(*package):
        o = Oval()
        return bz2.compress(o.cve("CVE-2026-1111", o.group(SP7, [package])).text().encode())

    def run(self, content="none"):
        """(entry of the rows, its statements, what happened to the feed)."""
        out = self.dir / "out"
        build(out, downloads=self.site.downloads(self.dir / "feeds", clock=lambda: self.now), content=self.dir / content, only=(SUSE,), releases={"sles": ("15.7",)}, meta_from=(SUSE,), now=self.now)
        manifest = parse_json((out / MANIFEST).read_bytes())
        entry = next(e for e in manifest["bundles"] if e["kind"] == "rows")
        return entry, {k[0]: v for k, v in files.read_rows(out, entry).packages.items()}, next(f for f in manifest["feeds"] if f["name"] == SUSE)

    def release(self):
        """Make the last output the release in use."""
        manifest = parse_json((self.dir / "out" / MANIFEST).read_bytes())
        index = {"schema_version": "1.1", "content_version": 1, "generated_at": "2026-12-26T06:00:00Z", "expires_at": "2027-01-09T06:00:00Z", "min_engine": "0.2.0", "entries": [], "revoked": [], "bundles": manifest["bundles"]}
        (self.dir / "out").rename(self.dir / "content")
        (self.dir / "content" / "index.json").write_text(json.dumps(index), encoding="utf-8")

    def asked(self, url):
        return [r for r in self.site.log if str(r.url) == url]


def test_a_file_has_the_open_flaws_of_one_source_and_the_updates_of_both(tmp_path, monkeypatch):
    entry, rows, feed = Suse(tmp_path, monkeypatch).run()
    assert (entry["feed"], entry["complete"], entry["feed_time"]) == ("suse-oval", True, "2026-12-20T10:00:00Z") and all(word in entry["licence"] for word in ("CC-BY-4.0, attribution: SUSE LLC", "https://www.suse.com/support/security/oval/", "https://osv.dev"))
    assert rows == {"vim": {"2026-1111": ("unfixed", "")}, B + "vim": {"2026-1111": ("unfixed", "")}, B + "nss": {"2026-2222": ("fixed", "3-1")}}
    assert [f["url"] for f in feed["files"]] == [OVAL, RECORDS]


def test_a_release_without_any_open_flaw_is_not_called_complete(tmp_path, monkeypatch):
    """The OVAL file of Tumbleweed says "fixed in" and nothing else. No row there means nothing, and the scanner has to say so."""
    web = Suse(tmp_path, monkeypatch)
    web.site.put(OVAL, web.oval("vim", "9-1"))
    entry, rows, feed = web.run()
    assert (entry["feed"], entry["complete"], entry["feed"] in FIXES_ONLY) == ("suse-oval-updates", False, True) and set(rows) == {B + "vim", B + "nss"}
    # It is the same feed: the rows stay when the file is gone, and an older file is refused.
    web.release()
    web.site.status[OVAL] = 403
    web.now += timedelta(days=2)
    assert web.run("content")[0] == entry
    del web.site.status[OVAL]
    web.site.put(OVAL, web.oval("vim", "9-2"), OLD)
    kept, _, feed = web.run("content")
    assert kept == entry and "must not go back" in feed["message"]
    web.site.put(OVAL, web.oval("vim", "affected"), "Fri, 25 Dec 2026 10:00:00 GMT")
    web.now += timedelta(days=2)
    assert (new := web.run("content")[0])["feed"] == "suse-oval" and new["complete"]


def test_suse_is_asked_once_a_day_and_only_for_what_is_new(tmp_path, monkeypatch):
    web = Suse(tmp_path, monkeypatch)
    web.run()
    web.now += timedelta(hours=3)
    web.run()
    assert len(web.asked(OVAL)) == len(web.asked(RECORDS)) == 1
    web.now += timedelta(hours=20)
    web.run()
    assert len(web.asked(OVAL)) == 2 and web.asked(OVAL)[1].headers["if-none-match"]
    web.now += timedelta(hours=1)  # "nothing new" counts as an answer
    web.run()
    assert len(web.asked(OVAL)) == 2
    web.now += timedelta(hours=24)
    web.site.put(OVAL, web.oval("vim", "9-1"), NEW)
    assert web.run()[1][B + "vim"] == {"2026-1111": ("fixed", "9-1")} and len(web.asked(OVAL)) == 3


def test_the_records_stand_alone_when_there_is_nothing_else(tmp_path, monkeypatch, capsys):
    web = Suse(tmp_path, monkeypatch)
    web.site.status[OVAL] = 403
    entry, rows, feed = web.run()
    assert (entry["feed"], entry["complete"], entry["licence"]) == ("suse-osv", False, suse_osv.LICENCE) and list(rows) == [B + "nss"] and feed["feed"] == "suse-osv"
    assert "name no flaw without an update" in capsys.readouterr().err
    # The next run finds the files again, and nothing of the stand-in is left.
    web.release()
    del web.site.status[OVAL]
    entry, rows, _ = web.run("content")
    assert (entry["feed"], entry["complete"]) == ("suse-oval", True) and len(rows) == 3


@pytest.mark.parametrize("gone", [OVAL, RECORDS])
def test_the_old_rows_stay_when_one_of_the_two_sources_is_gone(tmp_path, monkeypatch, gone):
    web = Suse(tmp_path, monkeypatch)
    before, rows, _ = web.run()
    web.release()
    web.site.status[gone] = 403
    web.now += timedelta(days=2)
    entry, kept, feed = web.run("content")
    assert entry == before and kept == rows and feed["status"] == "kept" and "HTTP 403" in feed["message"]


def test_without_the_records_and_older_rows_the_file_is_not_called_complete(tmp_path, monkeypatch):
    web = Suse(tmp_path, monkeypatch)
    web.site.status[RECORDS] = 403
    entry, rows, _ = web.run()
    assert (entry["feed"], entry["complete"]) == ("suse-oval", False) and set(rows) == {"vim", B + "vim"}


def test_rows_of_the_second_source_are_not_lost_when_nobody_asks_for_suse(tmp_path, monkeypatch):
    web = Suse(tmp_path, monkeypatch)
    web.site.status[OVAL] = 403
    web.run()
    web.release()
    build(tmp_path / "out", downloads=web.site.downloads(tmp_path / "feeds"), content=tmp_path / "content", only=(), releases={"sles": ("15.7",)}, meta_from=(SUSE,), now=web.now)
    assert [e["feed"] for e in parse_json((tmp_path / "out" / MANIFEST).read_bytes())["bundles"] if e["kind"] == "rows"] == ["suse-osv"]
