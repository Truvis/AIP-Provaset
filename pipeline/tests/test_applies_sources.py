"""The source of a package with its patches in it, its repairs, and which of its files are in a program."""

from __future__ import annotations

import hashlib
import gzip
import io
import json
import lzma
import struct
import tarfile
from datetime import datetime, timezone

import httpx
import pytest

from provaforge import config
from provaforge.applies import built, by_code, cases, choice, make, packets, pages, repairs, sources
from provaforge.bundles.download import Downloads
from provaforge.bundles.model import FeedError

CODE = """\
#include <stdio.h>
/* what listens */
static int parse(const char *text)
{
\treturn text[9];
}

int relp_take(const char *text)
{
\tif (!relp_on)
\t\treturn 0;
\treturn parse(text);
}
"""
REPAIR = """\
Description: look at the length first (CVE-2099-0007)
--- a/relp.c
+++ b/relp.c
@@ -2,5 +2,7 @@
 /* what listens */
 static int parse(const char *text)
 {
+\tif (strlen(text) < 10)
+\t\treturn -1;
 \treturn text[9];
 }
"""


def tar(files: dict[str, str], mode: str) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as archive:
        for name, text in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(text.encode())
            archive.addfile(member, io.BytesIO(text.encode()))
    return out.getvalue()


class Archive:
    """The part of an archive that holds one source package."""

    def __init__(self, version: str, files: dict[str, str], patches: dict[str, str] | None = None, *, packages: str = "relpd deb net optional arch=any", system: str = "debian-12") -> None:
        debian = {"debian/control": "Source: relpd\n", "debian/rules": "#!/usr/bin/make -f\n%:\n\tdh $@\n"}
        if patches:
            debian |= {"debian/patches/series": "".join(f"{name}\n" for name in patches), **{f"debian/patches/{name}": text for name, text in patches.items()}}
        parts = {"relpd_1.orig.tar.xz": tar({f"relpd-1/{name}": text for name, text in files.items()}, "w:xz"), f"relpd_{version}.debian.tar.xz": tar(debian, "w:xz")}
        self.files = {f"https://deb.debian.org/debian/pool/main/r/relpd/{name}": raw for name, raw in parts.items()}
        sums = "".join(f" {hashlib.sha256(raw).hexdigest()} {len(raw)} {name}\n" for name, raw in parts.items())
        entry = f"Package: relpd\nBinary: relpd, relpd-doc\nVersion: {version}\nPackage-List:\n {packages}\n relpd-doc deb doc optional arch=all\nChecksums-Sha256:\n{sums}Directory: pool/main/r/relpd\n"
        for number, where in enumerate(sources.system(system).lists()):
            self.files[where[1]] = lzma.compress((entry if number == 0 else "").encode())

    def downloads(self, path) -> Downloads:
        answer = lambda request: httpx.Response(200, stream=httpx.ByteStream(self.files[str(request.url)])) if str(request.url) in self.files else httpx.Response(404)  # noqa: E731
        return Downloads(path, transport=httpx.MockTransport(answer), sleep=lambda _: None)

    def tree(self, path) -> sources.Tree:
        downloads = self.downloads(path / "feeds")
        entry = sources.newest(sources.index(downloads, sources.system("debian-12"), {"relpd"})["relpd"])
        return sources.read(downloads, entry)


def test_a_source_has_its_patches_in_it(tmp_path):
    tree = Archive("1-1", {"relp.c": CODE, "README": "x\n"}, {"CVE-2099-0007.patch": REPAIR}).tree(tmp_path)
    assert "strlen(text) < 10" in tree.text("relp.c") and list(tree.patches) == ["CVE-2099-0007.patch"] and not tree.broken
    assert tree.digests["relp.c"] == hashlib.sha256(tree.raw["relp.c"]).hexdigest() and tree.with_code == ("relpd",)
    assert not list((tmp_path / "feeds").glob("*.xz")), "the archives go when they were read"


def test_a_patch_that_does_not_fit_is_named_and_never_guessed(tmp_path):
    other = REPAIR.replace("\n {\n", "\n [\n")
    tree = Archive("1-1", {"relp.c": CODE}, {"one.patch": other}).tree(tmp_path)
    assert "strlen" not in tree.text("relp.c") and "does not fit" in tree.broken["relp.c"]


@pytest.mark.parametrize(("old", "patch", "new"), [
    (None, "--- /dev/null\n+++ b/x\n@@ -0,0 +1,2 @@\n+one\n+two\n", "one\ntwo\n"),
    (None, "--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+one\n\\ No newline at end of file\n", "one"),
    ("one", "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-one\n\\ No newline at end of file\n+one\n", "one\n"),
    ("a\nb\nc\nd\ne\nf\n", "--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n d\n-e\n+E\n f\n", "a\nb\nc\nd\nE\nf\n"),  # it stands three lines further down
    ("a\nb\nc\nd\n", "--- a/x\n+++ b/x\n@@ -1,4 +1,4 @@\n other\n b\n-c\n+C\n d\n", "a\nb\nC\nd\n"),  # one line around it is another one
])
def test_what_a_patch_does(old, patch, new):
    (change,) = sources.changes(patch)
    assert sources.apply(old, change) == new


def test_a_patch_that_is_cut_off():
    with pytest.raises(ValueError, match="ends in the middle"):
        sources.changes("--- a/x\n+++ b/x\n@@ -1,4 +1,4 @@\n a\n")


# --- repairs -------------------------------------------------------------------------------------


def test_the_repair_of_a_distribution_counts_for_the_others(tmp_path):
    tree = Archive("1-1", {"relp.c": CODE}, {"CVE-2099-0007.patch": REPAIR, "other.patch": "Description: see CVE-2099-00071\n--- a/n\n+++ b/n\n@@ -0,0 +1 @@\n+x\n"}).tree(tmp_path)
    (one,) = repairs.of_patches("2099-0007", [tree])
    assert one.how == repairs.GIVEN and "CVE-2099-0007.patch of relpd 1-1" in one.where
    assert not repairs.of_patches("2099-000", [tree]) and not repairs.of_patches("2099-0008", [tree])


def test_a_commit_that_brought_the_flaw_in_is_no_repair():
    brought, mended = "https://github.com/a/b/commit/" + "1" * 40, "https://github.com/a/b/commit/" + "2" * 40
    page = pages.Page("2099-0007", notes=[f"Introduced by: {brought}", f"Fixed by: {mended}"], addresses=[brought, mended])
    assert repairs.commits_of(page) == [("https://github.com/a/b", "2" * 40)]


@pytest.mark.parametrize(("address", "told"), [
    ("https://git.busybox.net/busybox/commit/archival?id=3fb6b31c7166", ("https://git.busybox.net/busybox", "3fb6b31c7166")),
    ("https://git.savannah.nongnu.org/cgit/dmidecode.git/commit/?id=d8cfbc808f38", ("https://git.savannah.gnu.org/git/dmidecode.git", "d8cfbc808f38")),
    ("https://sourceware.org/git/?p=glibc.git;a=commit;h=0123456789ab", ("https://sourceware.org/git/glibc.git", "0123456789ab")),
    ("https://gitlab.com/gnutls/gnutls/-/commit/0123456789abcdef", ("https://gitlab.com/gnutls/gnutls", "0123456789abcdef")),
    ("https://example.com/a/b/commit/0123456789abcdef", None),
])
def test_the_address_of_a_commit(address, told):
    assert repairs.commits_of(pages.Page("2099-0007", addresses=[address])) == ([told] if told else [])


@pytest.mark.parametrize(("file", "text", "home"), [
    ("debian/upstream/metadata", "Bug-Database: https://github.com/x/wrong/issues\nRepository: https://gitlab.freedesktop.org/xorg/lib/libX11.git\n", "https://gitlab.freedesktop.org/xorg/lib/libX11"),
    ("debian/watch", "version=4\nhttps://github.com/fail2ban/fail2ban/tags .*/v?(\\d\\S+)\\.tar\\.gz\n", "https://github.com/fail2ban/fail2ban"),
    ("debian/control", "Homepage: https://example.com/\n", ""),
])
def test_where_the_makers_keep_their_source(file, text, home):
    tree = sources.Tree("1", package="x", raw={file: text.encode()})
    assert repairs.home(tree, {}) == home and repairs.home(tree, {"x": "https://github.com/a/b"}) == "https://github.com/a/b"


def test_what_changes_no_code_is_left_out():
    diff = "diff --git a/tests/a.c b/tests/a.c\n--- a/tests/a.c\n+++ b/tests/a.c\n@@ -1 +1 @@\n-a\n+b\n" + REPAIR.partition("\n")[2].replace("--- a", "diff --git a/relp.c b/relp.c\n--- a", 1)
    assert "tests/a.c" not in repairs.code_only(diff) and "relp.c" in repairs.code_only(diff)
    remark = "--- a/relp.c\n+++ b/relp.c\n@@ -1,2 +1,2 @@\n-/* $Id: 1 $ */\n+/* $Id: 2 $ */\n int a;\n"
    assert repairs.without_remarks(remark).strip() == "" and "strlen" in repairs.without_remarks(remark + REPAIR.partition("\n")[2])


# --- what code can say ------------------------------------------------------------------------------


def case_of(tree: sources.Tree, how: str = repairs.GIVEN, diff: str = REPAIR) -> tuple[cases.Case, object]:
    sight = cases.code_of(tree)
    case = cases.Case("relpd", "2099-0007", {"debian-12": "relpd"}, pages.Page("2099-0007"), [repairs.Repair(how, "x", diff)])
    cases.find(case, {"debian-12": sight})
    return case, sight


def test_where_a_flaw_is_and_what_leads_there(tmp_path):
    case, _ = case_of(Archive("1-1", {"relp.c": CODE, "main.c": "int relp_take(const char *);\nint main(void)\n{\n\treturn relp_take(\"\");\n}\n"}).tree(tmp_path))
    place = case.places["debian-12"]
    assert [s.block.name for s in case.spots["debian-12"]] == ["parse"] and [(n, b.name) for n, b in place.way] == [(1, "relp_take"), (2, "main")] and place.whole


def test_the_same_file_under_another_directory():
    paths = ["cpan/libnet/lib/Net/Cmd.pm", "cpan/CPAN/lib/CPAN/Cmd.pm", "engine/pkg/a.go", "cli/pkg/a.go"]
    assert cases.elsewhere("lib/Net/Cmd.pm", paths) == "cpan/libnet/lib/Net/Cmd.pm"
    assert cases.elsewhere("pkg/a.go", paths) is None and cases.elsewhere("lib/b.pm", paths) is None


def test_a_place_that_is_in_no_function(tmp_path):
    lines = [f"failregex{n} = ^bad {n}$" for n in range(60)]
    tree = Archive("1-1", {"filter.conf": "\n".join(lines) + "\n"}).tree(tmp_path)
    diff = "--- a/filter.conf\n+++ b/filter.conf\n@@ -30,3 +30,3 @@\n failregex29 = ^bad 29$\n-failregex30 = ^bad 30$\n+failregex30 = ^worse 30$\n failregex31 = ^bad 31$\n"
    case, sight = case_of(tree, diff=diff)
    (spot,) = case.spots["debian-12"]
    assert 31 in spot.lines and spot.block.first <= 31 <= spot.block.last and "failregex30" in cases.excerpt(sight.file("filter.conf"), spot.block, spot.lines)


def test_code_that_is_not_in_the_source(tmp_path):
    tree = Archive("1-1", {"other.c": "int main(void)\n{\n\treturn 0;\n}\n"}).tree(tmp_path)
    long = REPAIR.replace("int parse(", "int relp_parse_it(")
    case, sight = case_of(tree, diff=long)
    said = by_code.not_here(case, "debian-12", tree, sight, None)
    assert said.why == by_code.NO_SOURCE and said.takes == [[by_code.NOT_BUILT]]
    assert by_code.not_here(case_of(tree)[0], "debian-12", tree, sight, None) is None, "a name as short as parse proves nothing"
    guess, _ = case_of(tree, repairs.GUESSED, long)
    assert by_code.not_here(guess, "debian-12", tree, sight, None) is None, "a guess proves nothing"


def test_code_that_moved_to_another_file_is_in_the_source(tmp_path):
    for files in ({"lib/relp.c": "int other;\n"}, {"other.c": CODE + "int relp_take_more;\n"}):
        tree = Archive("1-1", files).tree(tmp_path)
        more = REPAIR.replace("static int parse(const char *text)", "static int relp_parse_it(const char *text)")
        case, sight = case_of(tree, diff=more)
        if "other.c" in files:
            tree.raw["other.c"] = tree.raw["other.c"].replace(b"int parse", b"int relp_parse_it")
            sight = cases.code_of(tree)
        assert by_code.not_here(case, "debian-12", tree, sight, None) is None


LONG_CODE, LONG_REPAIR = CODE.replace("parse(", "relp_parse_it("), REPAIR.replace("int parse(", "int relp_parse_it(")


@pytest.mark.parametrize(("where", "whole", "strings", "says"), [
    ({"main.c": {"relpd"}}, True, b"main\0other\0", True),
    ({"main.c": {"relpd"}, "relp.c": {"relpd"}}, True, b"main\0", False),
    ({"main.c": {"relpd"}}, False, b"main\0", False),  # the symbols of one package were not there
    ({"all.c": {"relpd"}}, True, b"main\0relp_parse_it\0", False),  # compiled from one file that is made of all others, as sqlite3 is
])
def test_code_that_is_in_no_program(tmp_path, where, whole, strings, says):
    tree = Archive("1-1", {"relp.c": LONG_CODE}).tree(tmp_path)
    case, sight = case_of(tree, diff=LONG_REPAIR)
    said = by_code.not_here(case, "debian-12", tree, sight, built.Built(where, whole, [strings]))
    assert (said is not None) is says and (not says or said.why == by_code.NO_PROGRAM)


def test_a_file_that_another_one_takes_in_is_not_called_absent(tmp_path):
    tree = Archive("1-1", {"relp.c": CODE, "all.c": '#include "relp.c"\n'}).tree(tmp_path)
    names = ["relp_take_it"]
    assert not built.Built({"all.c": {"relpd"}}, True).not_in("relp.c", tree, names)
    assert not built.Built({"all.c": {"relpd"}}, True).not_in("relp.h", tree, names), "a header is in no program by its name"
    alone = Archive("1-1", {"relp.c": CODE}).tree(tmp_path / "b")
    assert built.Built({"all.c": {"relpd"}}, True).not_in("relp.c", alone, names) and not built.Built({"all.c": {"relpd"}}, True).not_in("relp.c", alone, ["take"])


def test_a_program_in_go_can_have_code_of_another_source(tmp_path):
    tree = Archive("1-1", {"main.go": "package main\n"}).tree(tmp_path)
    diff = "--- a/ssh/gss.go\n+++ b/ssh/gss.go\n@@ -1,2 +1,2 @@ func parseGSSAPIPayload(b []byte) {\n-\ta()\n+\tb()\n \tc()\n"
    case, sight = case_of(tree, diff=diff)
    assert by_code.not_here(case, "debian-12", tree, sight, None) is None


def test_the_package_with_the_file_has_to_be_installed(tmp_path):
    tree = Archive("1-1", {"relp.c": CODE}).tree(tmp_path)
    case, _ = case_of(tree)
    all_ = {"relp.c": {"relpd-relp"}, "main.c": {"relpd"}}
    assert by_code.packages_with(case, "debian-12", tree, built.Built(all_, True)) == ["relpd-relp"]
    assert by_code.packages_with(case, "debian-12", tree, built.Built({"relp.c": {"relpd"}}, True)) == [], "it is every package"
    assert by_code.packages_with(case, "debian-12", tree, built.Built(all_, False)) == []


# --- debug symbols ------------------------------------------------------------------------------------


def program(name: str = "relp.c", form: int = 0x0E) -> bytes:
    """An ELF file with one compile unit."""
    text = b"gcc\0" + name.encode() + b"\0"
    wide = [form] if form < 0x80 else [form & 0x7F | 0x80, form >> 7]
    abbreviations = bytes([1, 0x11, 1, 0x25, 0x0E, 0x13, 0x0B, 0x03, *wide, 0, 0, 0])
    body = struct.pack("<HIB", 4, 0, 8) + bytes([1]) + struct.pack("<IBI", 0, 12, 4)
    parts = {".debug_info": struct.pack("<I", len(body)) + body, ".debug_abbrev": abbreviations, ".debug_str": text}
    names = b"\0" + b"".join(n.encode() + b"\0" for n in (*parts, ".shstrtab"))
    parts[".shstrtab"] = names
    at, heads, data = 64, [bytes(64)], b""
    for title, raw in parts.items():
        heads.append(struct.pack("<IIQQQQIIQQ", names.index(title.encode() + b"\0"), 1, 0, 0, at + len(data), len(raw), 0, 0, 1, 0))
        data += raw
    return b"\x7fELF\x02\x01\x01" + bytes(33) + struct.pack("<Q", at + len(data)) + bytes(10) + struct.pack("<HHH", 64, len(heads), len(heads) - 1) + data + b"".join(heads)


def test_the_names_of_files_come_out_of_the_symbols():
    assert built.units(program("../plugins/relp.c"), None) == {"../plugins/relp.c"}


def test_symbols_that_cannot_be_read_are_an_error_and_no_absence():
    with pytest.raises(ValueError, match="form"):
        built.units(program(form=0x42), None)
    with pytest.raises(ValueError, match="not here"):
        built.units(program(form=0x1F21), None)


def test_rules_that_switch_the_symbols_off(tmp_path):
    tree = Archive("1-1", {"relp.c": CODE}).tree(tmp_path)
    tree.raw["debian/rules"] = b"override_dh_strip:\n\tdh_strip --no-automatic-dbgsym\n"
    symbols = built.Symbols.__new__(built.Symbols)
    symbols._entries = {}
    assert not symbols.of(tree).whole


@pytest.mark.parametrize(("other", "whole"), [
    (None, False),  # krb5: the library has its symbols in a package with another name, and nobody knows it
    (b"\x7fELF\x02\x01 a program", False),
    (b"#!/bin/sh\n", True),
])
def test_a_package_without_symbols_must_have_no_program(tmp_path, monkeypatch, other, whole):
    """A source with two packages, and symbols for one of them."""
    site = Archive("1-1", {"relp.c": CODE}, packages="relpd deb net optional arch=any\n librelp3 deb libs optional arch=any")

    def deb(name: str, raw: bytes) -> bytes:
        data = tar({}, "w:xz") if not raw else None
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:xz") as archive:
            member = tarfile.TarInfo(f"./{name}")
            member.size = len(raw)
            archive.addfile(member, io.BytesIO(raw))
        data = data or out.getvalue()
        return b"!<arch>\n" + b"data.tar.xz".ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) + str(len(data)).encode().ljust(10) + b"`\n" + data

    symbols = deb("usr/lib/debug/.build-id/ab/cd.debug", program("main.c"))
    lists = built._lists(sources.system("debian-12"))
    entry = f"Package: relpd-dbgsym\nSource: relpd\nVersion: 1-1\nFilename: pool/main/r/relpd/relpd-dbgsym_1-1_amd64.deb\nSize: {len(symbols)}\nSHA256: {hashlib.sha256(symbols).hexdigest()}\n"
    site.files |= {url: lzma.compress(entry.encode() if n == 0 else b"") for n, (_, url) in enumerate(lists)}
    site.files[f"{lists[0][0]}/pool/main/r/relpd/relpd-dbgsym_1-1_amd64.deb"] = symbols
    if other is not None:
        site.files["https://deb.debian.org/debian/pool/main/r/relpd/librelp3_1-1_amd64.deb"] = deb("usr/lib/librelp.so.3", other)
    found = built.Symbols(site.downloads(tmp_path / "symbols"), sources.system("debian-12")).of(site.tree(tmp_path))
    assert found.whole is whole and found.packages("main.c") == ["relpd"] and any(b"main.c" in text for text in found.strings)


# --- what is open -------------------------------------------------------------------------------------


def test_every_kind_of_open():
    row = {"published": ["1-1", "1-2"], "unfixed": ["2099-1000"], "undetermined": ["2099-1001"], "fixed_subscription": {"1-2+esm1": ["2099-1002"]}, "fixed": {"1-2": ["2099-1003"], "1-3": ["2099-1004"]}}
    assert choice.open_in(row) == {"2099-1000": "unfixed", "2099-1001": "undetermined", "2099-1002": "subscription", "2099-1004": "not published"}


def test_one_flaw_in_several_systems_is_one():
    data = {"debian-12": {"python3.11": {"unfixed": ["2099-1000"]}, "linux": {"unfixed": ["2099-2000"]}}, "ubuntu-24.04": {"python3.12": {"unfixed": ["2099-1000"]}, "tar": {"unfixed": ["2099-1001"]}}}
    there = {"debian-12": {"python3.11", "linux"}, "ubuntu-24.04": {"python3.12", "tar"}}
    fresh, known = choice.unread(data, there, {("tar", "2099-1001")})
    assert list(fresh) == ["python3"] and fresh["python3"][0].at == {"debian-12": "python3.11", "ubuntu-24.04": "python3.12"} and list(known) == ["tar"]


def test_the_order_of_programs():
    flaw = lambda p, n: [choice.Flaw(p, f"2099-{i}") for i in range(1000, 1000 + n)]  # noqa: E731
    fresh = {"openssh": flaw("openssh", 5), "big": flaw("big", 9), "small": flaw("small", 1), "intel-microcode": flaw("intel-microcode", 1)}
    assert choice.choose(fresh, ["openssh"], 7) == ["openssh", "small", "big"], "firmware has no source that somebody could read"


def test_the_sentences_of_a_mail_and_none_of_its_code():
    page = "<pre>\nSubject: relpd reads too far\n\nrelpd reads one byte behind the end of a message when RELP is on.\n\n#include &lt;x.h&gt;\nint main() { char b[9]; send(s, b, 9, 0); return 0; }\n\nThe input has to be configured, and it is off by default.\n</pre>"
    assert pages.prose(page) == "relpd reads too far relpd reads one byte behind the end of a message when RELP is on. The input has to be configured, and it is off by default."


def test_an_archive_with_a_source_of_another_form(tmp_path):
    site = Archive("1-1", {"relp.c": CODE})
    name = next(url for url in site.files if url.endswith("bookworm/main/source/Sources.xz"))
    site.files[name] = lzma.compress(lzma.decompress(site.files[name]).replace(b"Directory: pool/", b"Directory: ../pool/"))
    with pytest.raises(FeedError, match="another form"):
        site.tree(tmp_path)


# --- from "what is open" to the folders ------------------------------------------------------------------


PAGE = """<table><tr><td><b>Description</b></td><td>relpd reads too far when it takes a message.</td></tr></table><h2>Vulnerable and fixed packages</h2><p>x</p><table><tr><th>Source Package</th></tr>
<tr><td><a href="x">relpd</a> (<a href="y">PTS</a>)</td><td>bookworm</td><td>1-1</td><td>vulnerable</td></tr><tr><td></td><td>trixie</td><td>1-2</td><td>fixed</td></tr></table>"""


def test_one_flaw_from_the_version_data_to_the_folders_of_two_readers(tmp_path, monkeypatch):
    main = "int relp_take(const char *);\nint main(void)\n{\n\treturn relp_take(\"\");\n}\n"
    old, new = Archive("1-1", {"relp.c": LONG_CODE, "main.c": main}), Archive("1-2", {"relp.c": LONG_CODE, "main.c": main}, {"CVE-2099-0007.patch": LONG_REPAIR}, system="debian-13")
    old.files = new.files | old.files
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:xz"):
        pass
    old.files |= {"https://security-tracker.debian.org/tracker/CVE-2099-0007": PAGE.encode(), "https://security-tracker.debian.org/tracker/CVE-2099-0008": PAGE.replace("relpd reads too far when it takes a message.", "").encode(), config.UBUNTU_OSV_ARCHIVE_URL: packed.getvalue()}
    for system in ("debian-12", "debian-13"):
        old.files |= {url: lzma.compress(b"") for _, url in built._lists(sources.system(system))}
    for system, version, row in (("debian-12", "1-1", {"unfixed": ["2099-0007", "2099-0008"]}), ("debian-13", "1-2", {"fixed": {"1-2": ["2099-0007"]}})):
        (tmp_path / "rows").mkdir(exist_ok=True)
        (tmp_path / "servers").mkdir(exist_ok=True)
        (tmp_path / "rows" / f"{system}.jsonl.gz").write_bytes(gzip.compress(b"{}\n" + json.dumps({"package": "relpd", "published": [version], **row}).encode() + b"\n"))
        (tmp_path / "servers" / f"{system}.txt").write_text("relpd relpd\n")
    monkeypatch.setattr(make, "Downloads", lambda path, **_: old.downloads(path))
    what = make.plan(tmp_path / "rows", tmp_path / "servers", tmp_path / "work", ["relpd"], 10, ("debian-12", "debian-13"))
    said: list[str] = []
    make.run(what, datetime(2099, 1, 2, tzinfo=timezone.utc), say=said.append)
    assert said == ["relpd: 2 flaws, 0 not open today, 0 findings by code, 1 for readers, 0 whose code nobody finds"]
    (one,) = make.pack(what)
    assert one["name"] == "many-1" and one["guarded"] is False, "without known answers it is made, and goes into no lot"
    first, second = (tmp_path / "work" / "packets" / "many-1" / who for who in packets.READERS)
    assert sorted(p.name for p in first.iterdir()) == ["README.md", "part-1.md"] == sorted(p.name for p in second.iterdir())
    part = (first / "part-1.md").read_text()
    for text in ("### CVE-2099-0007 (relpd), in A", "relpd reads too far when it takes a message.", "Its repair, CVE-2099-0007.patch of relpd 1-2", "+\tif (strlen(text) < 10)", "`relp_parse_it` in `relp.c`", "What leads there: relp_take; before that: main.", "if (!relp_on)"):
        assert text in part, text
    assert "strlen" not in part.partition("## The code")[2], "the code is that of the version with the flaw"
    counted = make.count(what)
    assert (counted["flaws"], counted["flaws_left"], counted["nothing_to_read"], counted["readings"], counted["dollars_for_two"]) == (2, 1, 1, 2, 0.24)
    assert make.code_packet(what, datetime(2099, 1, 2, tzinfo=timezone.utc)) is None


def test_one_flaw_of_two_programs_never_stands_twice_in_a_packet(monkeypatch):
    part = lambda *flaws: {"flaws": list(flaws), "text": "x" * 100}  # noqa: E731
    some = [part("2099-1", "2099-2"), part("2099-3"), part("2099-2", "2099-4"), part("2099-5")]
    groups = make._groups(some)
    assert groups == [[some[0], some[1], some[3]], [some[2]]]
    monkeypatch.setattr(packets, "MOST_PACKET", 150)
    assert make._groups(some) == [[one] for one in some]
