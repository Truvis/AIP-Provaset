"""AlmaLinux, Rocky Linux, Azure Linux and SUSE: what the readers make of the forms that their feeds have."""

from __future__ import annotations

import bz2
import io
import json
import zipfile
from pathlib import Path

import pytest

from provaforge import config
from provaforge.bundles import files, rebuilds, suse
from provaforge.bundles.model import FeedError
from provaforge.feeds import suse_oval

B = "binary:"


def said(data, distro, release, package, module=""):
    rows = next(r for r in data.rows if (r.distro, r.release) == (distro, release))
    return rows.packages.get((package, module), {})


def reasons(notes):
    return {n["reason"]: n["count"] for n in notes.as_list()}


# --- AlmaLinux --------------------------------------------------------------------------


def package(name, version, release, src, epoch="0", module=None):
    out = {"name": name, "epoch": epoch, "version": version, "release": release, "arch": "x86_64", "src": f"{src}.src.rpm"}
    return out | ({"module": module} if module else {})


def advisory(identifier, cves, packages, title="Important: x security update", **more):
    refs = [{"id": c, "type": "cve", "href": "https://example.com"} for c in cves] + [{"id": identifier, "type": "self", "href": "https://example.com"}]
    return {"id": identifier, "type": "security", "title": title, "packages": packages, "references": refs, **more}


def alma(tmp_path, *advisories, release="9"):
    path = tmp_path / "errata.json"
    path.write_text(json.dumps({"schema_version": "1.0", "data": list(advisories)}))
    return rebuilds.read_almalinux(path, release, least=0)


def test_almalinux_names_the_source_with_the_epoch_of_its_packages(tmp_path):
    data = alma(tmp_path, advisory("ALSA-1", ["CVE-2024-1111"], [
        package("perl-libs", "5.32.1", "481.el9", "perl-5.32.1-481.el9", epoch="4"),
        package("perl-IO", "1.43", "481.el9", "perl-5.32.1-481.el9"),
        package("perl-debuginfo", "5.32.1", "481.el9", "perl-5.32.1-481.el9", epoch="4"),
    ]))
    assert said(data, "almalinux", "9", "perl") == {"2024-1111": ("fixed", "4:5.32.1-481.el9")}
    assert said(data, "almalinux", "9", B + "perl-IO") == {}


def test_almalinux_source_without_a_package_of_its_version_keeps_the_packages(tmp_path):
    """Nobody says which epoch the source has. A guess of 0 would call every build fixed."""
    data = alma(tmp_path, advisory("ALSA-1", ["CVE-2024-1111"], [package("perl-IO", "1.43", "481.el9", "perl-5.32.1-481.el9")]))
    assert said(data, "almalinux", "9", "perl") == {}
    assert said(data, "almalinux", "9", B + "perl-IO") == {"2024-1111": ("fixed", "1.43-481.el9")}


def test_almalinux_the_highest_version_stands_whatever_comes_first(tmp_path):
    low = advisory("ALSA-1", ["CVE-2024-1111"], [package("vim", "9.1", "2.el9_4", "vim-9.1-2.el9_4")])
    high = advisory("ALSA-2", ["CVE-2024-1111"], [package("vim", "9.1", "10.el9_5", "vim-9.1-10.el9_5")])
    for order in ((low, high), (high, low)):
        assert said(alma(tmp_path, *order), "almalinux", "9", "vim") == {"2024-1111": ("fixed", "9.1-10.el9_5")}


def test_almalinux_module_streams(tmp_path):
    build = "1.module_el9.1.0+16+91bc168f"
    node = package("nodejs", "18.12.1", build, f"nodejs-18.12.1-{build}", epoch="1", module="nodejs:18:9010020221207131845:8cf767d6:aarch64")
    bare = package("nodejs-packaging", "2021", build, f"nodejs-packaging-2021-{build}")
    data = alma(tmp_path, advisory("ALSA-1", ["CVE-2024-1111"], [node, bare], modules=[{"name": "nodejs", "stream": "18"}]))
    assert said(data, "almalinux", "9", "nodejs", "nodejs:18") == {"2024-1111": ("fixed", f"1:18.12.1-{build}")}
    assert "2024-1111" in said(data, "almalinux", "9", "nodejs-packaging", "nodejs:18")
    assert said(data, "almalinux", "9", "nodejs") == {}
    # The title tells it as well. Without any of the two the build is not used.
    titled = alma(tmp_path, advisory("ALSA-1", ["CVE-2024-1111"], [bare], title="Moderate: nodejs:18 security update"))
    assert "2024-1111" in said(titled, "almalinux", "9", "nodejs-packaging", "nodejs:18")
    lost = [advisory(f"ALSA-{n}", ["CVE-2024-1111"], [bare]) for n in range(3)] + [advisory("ALSA-9", ["CVE-2024-1111"], [package("vim", "9.1", "2.el9_4", "vim-9.1-2.el9_4")])]
    data = alma(tmp_path, *lost)
    assert reasons(data.unusable) == {"module build without a stream": 3}


def test_almalinux_refuses_what_it_does_not_know(tmp_path):
    for text in ("{", "[]", '{"data": {}}'):
        (tmp_path / "x").write_text(text)
        with pytest.raises(FeedError):
            rebuilds.read_almalinux(tmp_path / "x", "9", least=0)
    good = advisory("ALSA-1", ["cve-2024-1111", "CVE-20-1"], [package("vim", "9.1", "2.el9_4", "vim-9.1-2.el9_4")])
    data = alma(tmp_path, good, {"id": 5}, advisory("ALSA-3", ["CVE-2024-2"], [package("vim", "9.1", "2.el8", "vim-9.1-2.el8")]))
    assert said(data, "almalinux", "9", "vim") == {"2024-1111": ("fixed", "9.1-2.el9_4")}
    assert reasons(data.unusable) == {"not an advisory of the known form": 1}
    data = alma(tmp_path, good, advisory("ALSA-3", ["CVE-2024-2222"], [package("vim", "9.1", "2.el8", "vim-9.1-2.el8")]))
    assert reasons(data.unusable) == {"build of another release": 1}
    with pytest.raises(FeedError, match="at least"):
        rebuilds.read_almalinux(tmp_path / "errata.json", "9")
    assert data.meta["2024-1111"] == {"title": "x security update", "severity": "high"}


# --- OSV ---------------------------------------------------------------------------------


def osv(identifier, cves, entries, **more):
    affected = [{"package": {"ecosystem": eco, "name": name, "purl": purl}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"} | {}, *events]}]} for eco, name, purl, events in entries]
    return {"id": identifier, "upstream": cves, "summary": "Important: x security update", "affected": affected, **more}


def archive(tmp_path, *records):
    path = tmp_path / "all.zip"
    with zipfile.ZipFile(path, "w") as out:
        for n, record in enumerate(records):
            out.writestr(f"{n}.json", record if isinstance(record, str) else json.dumps(record))
    return path


def fixed(name, version, release="9", purl=""):
    return (f"Rocky Linux:{release}", name, purl, [{"fixed": version}])


def rocky(tmp_path, *records, releases=("9",)):
    return rebuilds.read_rocky(archive(tmp_path, *records), releases, least=0)


def test_rocky_a_name_alone_can_be_a_source_or_a_binary_package(tmp_path):
    data = rocky(tmp_path, osv("RLSA-1", ["CVE-2024-1111"], [fixed("openssh", "0:8.7p1-38.el9_4.4"), fixed("vim", "0:8.0-1.el8", "8")]), releases=("8", "9"))
    for name in ("openssh", B + "openssh"):
        assert said(data, "rocky", "9", name) == {"2024-1111": ("fixed", "8.7p1-38.el9_4.4")}
    assert said(data, "rocky", "8", "openssh") == {}


def test_rocky_a_list_with_debug_packages_is_about_binary_ones(tmp_path):
    data = rocky(tmp_path, osv("RLSA-1", ["CVE-2024-1111"], [fixed("curl", "0:7.76.1-44.el9_9.1"), fixed("libcurl", "0:7.76.1-44.el9_9.1"), fixed("curl-debugsource", "0:7.76.1-44.el9_9.1")]))
    assert {k[0] for k in data.rows[0].packages} == {B + "curl", B + "libcurl"}


def test_rocky_module_streams(tmp_path):
    build = "1:18.12.1-1.module+el9.1.0+1+aaaaaaaa"
    purl = osv("RLSA-1", ["CVE-2024-1111"], [fixed("nodejs", build, purl="pkg:rpm/rocky-linux/nodejs?distro=rocky-linux-9&epoch=1&rpmmod=nodejs:18")])
    title = osv("RLSA-2", ["CVE-2024-2222"], [fixed("nodejs", build)], summary="Important: nodejs:20 security update")
    nobody = osv("RLSA-3", ["CVE-2024-3333"], [fixed("nodejs", build)])
    plain = osv("RLSA-4", ["CVE-2024-4444"], [fixed("pam", "1.5.1-22.el9_5")], summary="Important: pam:1.5.1 security update")
    data = rocky(tmp_path, nobody, purl, title, plain)
    assert said(data, "rocky", "9", "nodejs", "nodejs:18") == {"2024-1111": ("fixed", build)}
    assert said(data, "rocky", "9", B + "nodejs", "nodejs:20") == {"2024-2222": ("fixed", build), "2024-3333": ("undetermined", "")}
    assert said(data, "rocky", "9", B + "nodejs", "nodejs:18")["2024-3333"] == ("undetermined", "")
    assert said(data, "rocky", "9", "pam") == {"2024-4444": ("fixed", "1.5.1-22.el9_5")}


def test_rocky_leaves_out_what_is_not_about_its_packages(tmp_path):
    sig = osv("RXSA-1", ["CVE-2024-1111"], [fixed("kernel", "0:5.14.0-1.el9.cloud.0.1")])
    gone = osv("RLSA-2", ["CVE-2024-2222"], [fixed("vim", "9.1-1.el9")], withdrawn="2024-01-01T00:00:00Z")
    good = osv("RLSA-4", ["CVE-2024-4444"], [fixed("vim", "9.1-1.el9")])
    data = rocky(tmp_path, sig, gone, osv("RLSA-3", [], [fixed("vim", "9.1-1.el9")]), good)
    assert said(data, "rocky", "9", "kernel") == {} and set(said(data, "rocky", "9", "vim")) == {"2024-4444"}
    assert len(data.notes) == 3


@pytest.mark.parametrize("events, reason", [
    ([{"fixed": "1-1"}, {"fixed": "2-1"}], "range that is not one introduced and one end"),
    ([{"limit": "1-1"}], "range that is not one introduced and one end"),
    ([{"fixed": "1 1"}], "version that is no rpm version"),
])
def test_osv_ranges_that_cannot_be_used(tmp_path, events, reason):
    good = [osv(f"RLSA-{n}", ["CVE-2024-1111"], [fixed("vim", "9.1-1.el9")]) for n in range(3)]
    data = rocky(tmp_path, *good, osv("RLSA-9", ["CVE-2024-2222"], [("Rocky Linux:9", "bash", "", events)]))
    assert reasons(data.unusable) == {reason: 1} and said(data, "rocky", "9", "bash") == {}


def test_an_archive_that_is_none(tmp_path, monkeypatch):
    (tmp_path / "x").write_bytes(b"PK\x03\x04 cut off")
    with pytest.raises(FeedError, match="no readable zip"):
        rebuilds.read_rocky(tmp_path / "x", ("9",), least=0)
    path = archive(tmp_path, osv("RLSA-1", ["CVE-2024-1111"], [fixed("vim", "9.1-1.el9")]))
    monkeypatch.setattr(config, "MAX_OSV_UNPACKED_BYTES", 10)
    with pytest.raises(FeedError, match="more than the cap"):
        rebuilds.read_rocky(path, ("9",), least=0)


def azure(tmp_path, *entries):
    records = [osv(f"AZL-{n}", [cve], [("Azure Linux:3", name, "", events)]) for n, (cve, name, events) in enumerate(entries)]
    for record, (_, _, events) in zip(records, entries):
        if "introduced" in events[0]:
            record["affected"][0]["ranges"][0]["events"] = events
    return rebuilds.read_azurelinux(archive(tmp_path, *records), [("azurelinux", "3")], least=0)


def test_azure_linux_open_flaws(tmp_path):
    data = azure(tmp_path,
                 ("CVE-2026-1111", "kernel", [{"last_affected": "6.6.163.2-1"}]),
                 ("CVE-2026-2222", "kernel", [{"last_affected": "6.6.150.1-1"}]),
                 ("CVE-2026-3333", "kernel", [{"fixed": "6.6.161.1-1"}]))
    assert said(data, "azurelinux", "3", "kernel") == {
        "2026-1111": ("unfixed", ""),
        # The package has moved on and the record has not: nobody says whether the newer kernel has the flaw.
        "2026-2222": ("undetermined", ""),
        "2026-3333": ("fixed", "6.6.161.1-1"),
    }


def test_azure_linux_ranges_and_several_records(tmp_path):
    data = azure(tmp_path,
                 ("CVE-2026-1111", "rust", [{"introduced": "1.85.0"}, {"fixed": "1.96.0-1"}]),
                 ("CVE-2026-2222", "rust", [{"introduced": "1.85.0"}, {"last_affected": "1.98.1-1"}]),
                 ("CVE-2026-3333", "golang", [{"fixed": "1.22.7-1"}]), ("CVE-2026-3333", "golang", [{"last_affected": "1.22.8-1"}]),
                 ("CVE-2026-4444", "golang", [{"fixed": "1.18.8-9"}]), ("CVE-2026-4444", "golang", [{"fixed": "1.22.7-1"}]))
    assert said(data, "azurelinux", "3", "rust") == {"2026-1111": ("range", "1.85.0 1.96.0-1"), "2026-2222": ("range", "1.85.0 ")}
    assert said(data, "azurelinux", "3", "golang") == {"2026-3333": ("unfixed", ""), "2026-4444": ("fixed", "1.22.7-1")}


# --- SUSE ---------------------------------------------------------------------------------

PRODUCTS = {
    "SUSE Linux Enterprise Server 15 SP7": ("sles-release", "15.7"), "SUSE Linux Enterprise Module for Basesystem 15 SP7": ("sle-module-basesystem-release", "15.7"),
    "SUSE Linux Enterprise Module for Public Cloud 15 SP7": ("sle-module-public-cloud-release", "15.7"), "SUSE Real Time Module 15 SP7": ("sle-module-rt-release", "15.7"),
    "SUSE Linux Enterprise Server 15 SP5": ("sles-release", "15.5"), "SUSE Linux Enterprise Server 15 SP5-LTSS": ("sles-ltss-release", "15.5"),
    "SUSE Linux Enterprise Server 15 SP5-TERADATA": ("sles-teradata-release", "15.5"),
    "SUSE Linux Enterprise Module for Basesystem 15 SP5": ("sle-module-basesystem-release", "15.5"), "SUSE Linux Enterprise Live Patching 15 SP7": ("sle-live-patching-release", "15.7"),
    "SUSE Linux Enterprise Server for SAP Applications 15 SP7": ("SLES_SAP-release", "15.7"), "openSUSE Leap 16.0": ("Leap-release", "16.0+leap"),
}
SP7, SP5 = ("SUSE Linux Enterprise Server 15 SP7", "SUSE Linux Enterprise Module for Basesystem 15 SP7"), ("SUSE Linux Enterprise Server 15 SP5", "SUSE Linux Enterprise Module for Basesystem 15 SP5")
LTSS = ("SUSE Linux Enterprise Server 15 SP5", "SUSE Linux Enterprise Server 15 SP5-LTSS")


class Oval:
    """An OVAL file with the elements in the order and the form that SUSE uses."""

    def __init__(self):
        self.definitions, self.tests, self.objects, self.states, self.ids = [], [], [], [], {}

    def _test(self, comment, name, state, check="at least one"):
        key = (comment, name, state)
        if key not in self.ids:
            n = self.ids[key] = f"oval:org.opensuse.security:tst:{len(self.ids)}"
            self.tests.append(f'<rpminfo_test id="{n}" version="1" comment="x" check="{check}" xmlns="urn:l"><object object_ref="{n}o"/><state state_ref="{n}s"/></rpminfo_test>')
            self.objects.append(f'<rpminfo_object id="{n}o" version="1" xmlns="urn:l"><name>{name}</name></rpminfo_object>')
            self.states.append(f'<rpminfo_state id="{n}s" version="1" xmlns="urn:l">{state}</rpminfo_state>')
        return f'<criterion test_ref="{self.ids[key]}" comment="{comment}"/>'

    def product(self, title):
        name, version = PRODUCTS[title]
        return self._test(f"{title} is installed", name, f'<version operation="equals">{version}</version>')

    def package(self, name, status):
        if status == "affected":
            return self._test(f"{name} is affected", name, '<version operation="greater than">0</version>')
        if status == "not affected":
            return self._test(f"{name} is not affected", name, '<version operation="equals">0</version>')
        test = self._test(f"{name}-{status} is installed", name, f'<arch datatype="string" operation="pattern match">(x86_64)</arch><evr datatype="evr_string" operation="less than">0:{status}</evr>')
        return f'<criteria operator="AND">{test}{self._test(f"{name} is signed with openSUSE key", name, "<signature_keyid operation=&quot;equals&quot;>b88b</signature_keyid>".replace("&quot;", chr(34)))}</criteria>'

    def group(self, products, packages, extra=""):
        return f'<criteria operator="AND"><criteria operator="OR">{"".join(map(self.product, products))}</criteria><criteria operator="OR">{"".join(self.package(*p) for p in packages)}{extra}</criteria></criteria>'

    def live(self, name, version):
        """The part about live patches, with its two kinds of tests."""
        exact = self._test(f"{name} {version} is installed", name, f'<evr datatype="evr_string" operation="equals">0:{version}</evr>')
        none = self._test("no kernel-livepatch is greater or equal than 2-1", "kernel-livepatch", '<evr datatype="evr_string" operation="greater than or equal">0:2-1</evr>', "none satisfy")
        return f'<criteria operator="OR"><criteria operator="AND">{exact}{none}</criteria>{self._test(f"{name} is less than {version}", name, f"""<evr datatype="evr_string" operation="less than">0:{version}</evr>""")}</criteria>'

    def cve(self, identifier, *groups, wrap=True):
        body = f'<criteria operator="OR">{"".join(groups)}</criteria>' if wrap and groups else "".join(groups)
        self.definitions.append(
            f'<definition id="oval:org.opensuse.security:def:{len(self.definitions)}" version="1" class="vulnerability"><metadata><title>{identifier}</title>'
            f'<description>\n A flaw in <![CDATA[<b>]]> something.\n</description><advisory from="security@suse.de"><severity>Important</severity>'
            f'<cve impact="high" cvss3="8.1/CVSS:3.1/AV:N/AC:H" href="https://www.suse.com/security/cve/{identifier}/">x</cve></advisory></metadata>{body}</definition>')
        return self

    def text(self, before=""):
        return (f'<?xml version="1.0" encoding="UTF-8"?>{before}<oval_definitions xmlns="urn:d" xmlns:oval="urn:c"><generator><oval:timestamp>2026-12-25T05:43:19</oval:timestamp></generator>'
                f'<definitions>{"".join(self.definitions)}</definitions><tests>{"".join(self.tests)}</tests><objects>{"".join(self.objects)}</objects><states>{"".join(self.states)}</states></oval_definitions>')

    def read(self, tmp_path, hosts=(("sles", "15.7"),), **more):
        path = tmp_path / "x.xml.bz2"
        path.write_bytes(bz2.compress(self.text(**more).encode()))
        return suse.read_suse(path, hosts, least=0)


def test_suse_fixed_versions_are_about_binary_packages(tmp_path):
    o = Oval()
    data = o.cve("CVE-2024-1111", o.group(SP7, [("openssh-server", "9.6p1-150600.6.3.1")])).read(tmp_path)
    assert said(data, "sles", "15.7", B + "openssh-server") == {"2024-1111": ("fixed", "9.6p1-150600.6.3.1")}
    assert said(data, "sles", "15.7", "openssh-server") == {}
    assert data.meta["2024-1111"] == {"title": "A flaw in <b> something.", "severity": "high"}


def test_suse_a_statement_without_a_version_can_name_a_source_package(tmp_path):
    o = Oval()
    o.cve("CVE-2024-1111", o.group(SP7, [("libexif", "affected"), ("curl", "not affected")]))
    data = o.read(tmp_path)
    for name in ("libexif", B + "libexif"):
        assert said(data, "sles", "15.7", name) == {"2024-1111": ("unfixed", "")}
    for name in ("curl", B + "curl"):
        assert said(data, "sles", "15.7", name) == {"2024-1111": ("not_affected", "")}


def test_suse_contradictions(tmp_path):
    """The status of the source is repeated for modules that do not hold the package. The fixed version goes first, and of two the higher one."""
    o = Oval()
    cloud = ("SUSE Linux Enterprise Server 15 SP7", "SUSE Linux Enterprise Module for Public Cloud 15 SP7")
    o.cve("CVE-2024-1111", o.group(SP7, [("dpkg", "1-9.1")]), o.group(cloud, [("dpkg", "affected")]))
    o.cve("CVE-2024-2222", o.group(cloud, [("dpkg", "not affected")]), o.group(SP7, [("dpkg", "affected")]))
    o.cve("CVE-2024-3333", o.group(SP7, [("dpkg", "1-10.1")]), o.group(cloud, [("dpkg", "1-9.1")]))
    data = o.read(tmp_path)
    assert said(data, "sles", "15.7", B + "dpkg") == {"2024-1111": ("fixed", "1-9.1"), "2024-2222": ("unfixed", ""), "2024-3333": ("fixed", "1-10.1")}
    assert said(data, "sles", "15.7", "dpkg") == {"2024-2222": ("unfixed", "")}


def test_suse_each_host_hears_what_is_said_about_its_product(tmp_path):
    o = Oval()
    o.cve("CVE-2024-1111", o.group(SP7, [("vim", "9-150700.1")]), o.group(SP5, [("vim", "9-150500.1")]))
    o.cve("CVE-2024-2222", o.group(("SUSE Linux Enterprise Server for SAP Applications 15 SP7",), [("hana", "1-1")]), wrap=False)
    data = o.read(tmp_path, (("sles", "15.7"), ("sles", "15.5"), ("sles_sap", "15.7")))
    assert said(data, "sles", "15.7", B + "vim") == {"2024-1111": ("fixed", "9-150700.1")}
    assert said(data, "sles", "15.5", B + "vim") == {"2024-1111": ("fixed", "9-150500.1")}
    assert said(data, "sles_sap", "15.7", B + "hana") and not said(data, "sles", "15.7", B + "hana")


def test_suse_updates_for_subscribers(tmp_path):
    o = Oval()
    o.cve("CVE-2024-1111", o.group(LTSS, [("vim", "9-150500.9")]))
    o.cve("CVE-2024-2222", o.group(SP5, [("vim", "9-150500.1")]), o.group(LTSS, [("vim", "9-150500.2")]))
    o.cve("CVE-2024-3333", o.group(SP5, [("vim", "9-150500.2")]), o.group(LTSS, [("vim", "9-150500.2")]))
    o.cve("CVE-2024-4444", o.group(LTSS[:1] + ("SUSE Linux Enterprise Server 15 SP5-TERADATA",), [("vim", "9-150500.9")]))
    o.cve("CVE-2024-5555", o.group(LTSS[1:], [("vim", "9-150500.9")]))
    data = o.read(tmp_path, (("sles", "15.5"),))
    assert said(data, "sles", "15.5", B + "vim") == {
        "2024-1111": ("fixed_subscription", "9-150500.9"), "2024-2222": ("fixed_subscription", "9-150500.2"), "2024-3333": ("fixed", "9-150500.2"),
        "2024-4444": ("fixed_subscription", "9-150500.9"), "2024-5555": ("fixed_subscription", "9-150500.9"),
    }


def test_suse_a_module_that_stands_alone_counts_when_the_product_says_nothing(tmp_path):
    o = Oval()
    alone = ("SUSE Real Time Module 15 SP7",)
    o.cve("CVE-2024-1111", o.group(alone, [("rt-tools", "1-1"), ("curl", "affected")]), o.group(SP7, [("curl", "8-1")]))
    data = o.read(tmp_path)
    assert said(data, "sles", "15.7", B + "rt-tools") == {"2024-1111": ("fixed", "1-1")}
    assert said(data, "sles", "15.7", B + "curl") == {"2024-1111": ("fixed", "8-1")}


def test_suse_kernels(tmp_path):
    """Open flaws stand under kernel-source, which no host has. What only comes with a kernel gets no line."""
    o = Oval()
    o.cve("CVE-2024-1111", o.group(SP7, [("kernel-source", "affected"), ("kernel-devel", "affected")]))
    o.cve("CVE-2024-2222", o.group(SP7, [("kernel-default", "6.4.0-150700.53.3.1"), ("kernel-source", "6.4.0-150700.53.3.1"), ("dlm-kmp-default", "6.4.0-150700.53.3.1")]))
    o.cve("CVE-2024-3333", o.group(SP7, [("kernel-source", "not affected"), ("kernel-source-azure", "affected"), ("kernel-azure", "affected")]))
    data = o.read(tmp_path)
    assert {k[0] for k in data.rows[0].packages} == {B + n for n in ("kernel-default", "kernel-default-base", "kernel-64kb", "kernel-zfcpdump", "kernel-azure")}
    assert said(data, "sles", "15.7", B + "kernel-default") == {"2024-1111": ("unfixed", ""), "2024-2222": ("fixed", "6.4.0-150700.53.3.1"), "2024-3333": ("not_affected", "")}
    assert said(data, "sles", "15.7", B + "kernel-default-base")["2024-1111"] == ("unfixed", "")
    # The feed has a source of its own for this kernel, and says nothing about it for the first two flaws.
    assert said(data, "sles", "15.7", B + "kernel-azure") == {"2024-3333": ("unfixed", "")}


def test_suse_the_part_about_live_patches_is_left_out(tmp_path):
    o = Oval()
    o.cve("CVE-2024-1111", o.group(SP7, [("kernel-default-base", "6.4.0-150700.53.9.1")], o.live("kernel-default", "6.4.0-150700.53.3.1")), o.group(SP7, [("kernel-default", "6.4.0-150700.53.9.1")]))
    data = o.read(tmp_path)
    assert said(data, "sles", "15.7", B + "kernel-default") == {"2024-1111": ("fixed", "6.4.0-150700.53.9.1")} and not len(data.unusable)


def test_suse_definitions_that_say_nothing(tmp_path):
    o = Oval()
    o.cve("CVE-2024-1111").cve("CVE-2018-67", o.group(SP7, [("vim", "1-1")])).cve("CVE-2024-2222", o.group(SP7, [("vim", "1-1")]))
    data = o.read(tmp_path)
    assert said(data, "sles", "15.7", B + "vim") == {"2024-2222": ("fixed", "1-1")} and reasons(data.notes) == {"no CVE id": 1}


@pytest.mark.parametrize("change", [
    lambda t: t.replace("less than", "somewhere near"),  # a new operation
    lambda t: t.replace('operator="OR"', 'operator="XOR"'),
])
def test_suse_an_unknown_form_is_told_and_not_guessed(tmp_path, change):
    o = Oval()
    o.cve("CVE-2024-1111", o.group(SP7, [("vim", "1-1")]))
    path = tmp_path / "x.xml.bz2"
    path.write_bytes(bz2.compress(change(o.text()).encode()))
    with pytest.raises(FeedError, match="no row for sles 15.7"):
        suse.read_suse(path, (("sles", "15.7"),), least=0)


@pytest.mark.parametrize("raw, message", [
    (b"no bz2", "Invalid data stream"),
    (bz2.compress(b"<a><b></a>"), "not well-formed"),
    (bz2.compress(b'<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>'), "declares a document type"),
    (bz2.compress(Oval().text().encode())[:-9], "."),
])
def test_suse_files_that_are_none(tmp_path, raw, message):
    (tmp_path / "x").write_bytes(raw)
    with pytest.raises(FeedError, match=message):
        suse.read_suse(tmp_path / "x", (("sles", "15.7"),), least=0)


def test_suse_a_bomb_stops_at_the_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MAX_SUSE_OVAL_UNPACKED_BYTES", 1000)
    (tmp_path / "x").write_bytes(bz2.compress(b"<a>" + b" " * 100_000))
    with pytest.raises(FeedError, match="more than the cap"):
        suse.read_suse(tmp_path / "x", (("sles", "15.7"),), least=0)


def test_suse_criteria_that_are_turned_round_stop_the_file():
    for text in ("<d><definition><criteria negate='true'/></definition></d>", "<d><definition><criterion test_ref='x'/></definition></d>", "<d><definition>" + "<criteria>" * 40):
        with pytest.raises(suse_oval.OvalError):
            suse_oval.read(io.BytesIO(text.encode()))


def test_the_lines_of_all_readers_can_be_read_back(tmp_path):
    o = Oval()
    o.cve("CVE-2024-1111", o.group(SP7, [("libexif", "affected"), ("vim", "1-1"), ("curl", "not affected")]))
    rows = o.read(tmp_path).rows[0]
    header = {"kind": "rows", "schema_version": files.FORMAT, "distro": "sles", "release": "15.7", "ecosystem": "rpm", "package_kind": "source",
              "feed": "suse-oval", "feed_time": "2026-12-25T05:43:19Z", "url": "https://www.suse.com/security/cve/{id}/", "licence": suse_oval.LICENCE}
    raw, records = files.rows_raw(rows, header)
    entry = files.write(tmp_path, rows.path, raw, records, header, complete=True)
    assert files.read_rows(Path(tmp_path), entry).packages == rows.packages


def test_every_release_of_the_configuration_has_a_file_and_a_title():
    listed = {(distro, release) for file, holds in config.SUSE_OVAL_FILES.items() for distro, major in holds
              for release in config.BUNDLE_RELEASES[distro] if release == major or release.startswith(major + ".")}
    distros = {distro for holds in config.SUSE_OVAL_FILES.values() for distro, _ in holds}
    assert listed == {(distro, release) for distro in distros for release in config.BUNDLE_RELEASES[distro]}
    assert suse.Host.of("sles", "15.7").base == "suse linux enterprise server 15 sp7" and suse.Host.of("sles", "16.0").base == "suse linux enterprise server 16.0"
    assert suse.Host.of("opensuse-tumbleweed", "all").base == "opensuse tumbleweed"
