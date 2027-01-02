"""The parts of the kernel: build rules, source trees, records, real builds, and the file."""

from __future__ import annotations

import gzip
import io
import json
import lzma
import os
import re
import struct
import subprocess
import tarfile
from pathlib import Path

import httpx
import pytest
from conftest import NOW, fake_provaset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from provaforge import approval, schemas
from provaforge.bundles import archive, files
from provaforge.bundles.build import build
from provaforge.bundles.download import Downloads
from provaforge.bundles.model import FeedError
from provaforge.kernelparts import builds, packages, records, tree, write
from provaforge.kernelparts.kbuild import UNSURE, Reader, Rule
from provaforge.kernelparts.parts import NOBODY_KNOWS, nearest, place
from provaforge.kernelparts.tree import ALWAYS, Tree
from provaforge.release import release
from provaforge.signing import SigningKey
from provaforge.util import read_json, sha256_hex

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))

MAKES = {
    "net/Makefile": "obj-y += core/\nobj-$(CONFIG_NETFILTER) += netfilter/\nobj-$(CONFIG_INET)\t\t+= ipv4/\n",
    "net/core/Makefile": "obj-y := sock.o dev.o\nobj-$(CONFIG_BPF_SYSCALL) += filter.o\n",
    "net/ipv4/Makefile": "obj-y := tcp.o\n",
    "net/netfilter/Makefile": (
        "nf_conntrack-y := nf_conntrack_core.o \\\n\tnf_conntrack_proto.o # a remark\n"
        "nf_conntrack-$(subst m,y,$(CONFIG_IPV6)) += nf_conntrack_v6.o\n"
        "nf_tables-objs := nf_tables_api.o nft_rbtree.o\n"
        "ifeq ($(CONFIG_NF_CONNTRACK),m)\nnf_conntrack-$(CONFIG_BTF_MODULES) += nf_conntrack_bpf.o\nelse ifeq ($(CONFIG_NF_CONNTRACK),y)\nnf_conntrack-$(CONFIG_BTF) += nf_conntrack_bpf.o\nendif\n"
        "obj-$(CONFIG_NF_CONNTRACK) += nf_conntrack.o\nobj-$(CONFIG_NF_TABLES) += nf_tables.o\nobj-$(CONFIG_NFT_CT) += nft-ct.o\n"
    ),
    "drivers/Makefile": "obj-y += gpu/ usb/\n",
    "drivers/gpu/Makefile": "obj-$(CONFIG_DRM_AMD) += amd/\n",
    "drivers/gpu/amd/Makefile": (
        "FULL := $(src)\ninclude $(FULL)/display/Makefile\namdgpu-y := amdgpu_drv.o ../common/shared.o\n"
        "amdgpu-$(CONFIG_DEBUG_FS) += amdgpu_debugfs.o\namdgpu-y += $(AMD_DISPLAY)\nobj-$(CONFIG_DRM_AMD) += amdgpu.o\n"
    ),
    "drivers/gpu/amd/display/Makefile": "DM = dm.o dm_irq.o\nifdef CONFIG_DISPLAY_FP\nDM += dml.o\nendif\nAMD_DISPLAY = $(addprefix ./display/,$(DM))\n",
    "drivers/usb/Makefile": "obj-$(CONFIG_DWC3) += dwc3.o\n\ndwc3-y := core.o\n\nifneq ($(CONFIG_DWC3_GADGET),)\n\tdwc3-y += gadget.o\nendif\nifneq ($(filter y,$(CONFIG_A) $(CONFIG_B)),)\n\tdwc3-y += host.o\nendif\n",
    "arch/x86/Kbuild": "obj-$(CONFIG_KVM) += kvm/\nobj-y += kernel/\n",
    "arch/x86/kernel/Makefile": "obj-y += cpu.o\n",
    "arch/x86/kvm/Makefile": "KVM ?= ../../../virt/kvm\nkvm-y := $(KVM)/kvm_main.o x86.o\nobj-$(CONFIG_KVM) += kvm.o\n",
    "arch/arm64/Makefile": "core-y += arch/arm64/kernel/\nlibs-$(CONFIG_LIB) += arch/arm64/lib/\n",
    "arch/arm64/kernel/Makefile": "obj-y := entry.o\n",
}
INCLUDES = {
    "net/core/sock.c": ["net/sock.h"], "net/core/dev.c": [], "net/core/filter.c": [], "net/ipv4/tcp.c": ["net/sock.h"],
    "net/netfilter/nf_conntrack_core.c": ["net/netfilter/nf_conntrack.h", '"private.h'], "net/netfilter/nf_tables_api.c": ["net/netfilter/nf_tables.h"], "net/netfilter/nf_conntrack_proto.c": [],
    "net/netfilter/nf_conntrack_v6.c": [], "net/netfilter/nf_conntrack_bpf.c": [], "net/netfilter/nft_rbtree.c": ['"rbtree_piece.c'], "net/netfilter/rbtree_piece.c": [],
    "net/netfilter/private.h": [], "net/netfilter/nft-ct.c": ["net/netfilter/nf_conntrack.h"],
    "include/net/sock.h": [], "include/net/netfilter/nf_conntrack.h": [], "include/net/netfilter/nf_tables.h": ["net/netfilter/nf_conntrack.h"], "include/net/nobody.h": [],
    "drivers/gpu/amd/amdgpu_drv.c": [], "drivers/gpu/amd/amdgpu_debugfs.c": [], "drivers/gpu/amd/display/dm.c": [], "drivers/gpu/amd/display/dml.c": [], "drivers/gpu/common/shared.c": [],
    "drivers/usb/core.c": [], "drivers/usb/gadget.c": [], "drivers/usb/host.c": [], "virt/kvm/kvm_main.c": [], "arch/x86/kvm/x86.c": [], "arch/x86/kernel/cpu.c": [], "arch/arm64/kernel/entry.S": [],
    "arch/arm64/kernel/other.c": [],
}


def rule(module: str, needs: str = "", piece: str = "") -> Rule:
    return Rule(module, frozenset(needs.split()), frozenset(piece.split()))


def test_build_rules():
    rules = Reader(MAKES, INCLUDES).read()
    for path, want in {
        "net/core/sock": {rule("", "NET")},
        "net/core/filter": {rule("filter", "NET BPF_SYSCALL")},
        "net/ipv4/tcp": {rule("", "NET INET")},
        "net/netfilter/nf_conntrack_core": {rule("nf_conntrack", "NET NETFILTER NF_CONNTRACK")},
        "net/netfilter/nf_conntrack_v6": {rule("nf_conntrack", "NET NETFILTER NF_CONNTRACK", "IPV6")},
        "net/netfilter/nf_tables_api": {rule("nf_tables", "NET NETFILTER NF_TABLES")},
        "net/netfilter/nft-ct": {rule("nft_ct", "NET NETFILTER NFT_CT")},
        "drivers/gpu/amd/amdgpu_debugfs": {rule("amdgpu", "DRM_AMD", "DEBUG_FS")},
        "drivers/gpu/amd/display/dm": {rule("amdgpu", "DRM_AMD")},
        "drivers/gpu/amd/display/dml": {rule("amdgpu", "DRM_AMD", "DISPLAY_FP")},
        "drivers/gpu/common/shared": {rule("amdgpu", "DRM_AMD")},
        "drivers/usb/gadget": {rule("dwc3", "DWC3", "DWC3_GADGET")},
        "virt/kvm/kvm_main": {rule("kvm", "X86 KVM")},
        "arch/x86/kernel/cpu": {rule("", "X86")},
        "arch/arm64/kernel/entry": {rule("", "ARM64")},
    }.items():
        assert rules[path] == want, path
    # A condition that nobody reads is never a condition that is off.
    assert rules["drivers/usb/host"] == {rule("dwc3", "DWC3", UNSURE)}
    assert all(UNSURE in r.piece or r.piece == {"BTF_MODULES"} | (r.piece - {"BTF_MODULES"}) for r in rules["net/netfilter/nf_conntrack_bpf"])


def small_tree(name: str = "6.12", makes: dict | None = None, includes: dict | None = None) -> Tree:
    return Tree(name, {"makes": makes or MAKES, "includes": includes or INCLUDES})


def test_headers_are_where_their_users_are():
    t = small_tree()
    assert t.of("net/netfilter/private.h") == {rule("nf_conntrack", "NET NETFILTER NF_CONNTRACK")}
    assert {r.module for r in t.of("include/net/netfilter/nf_conntrack.h")} == {"nf_conntrack", "nf_tables", "nft_ct"}, "through another header too"
    assert {r.module for r in t.of("net/netfilter/rbtree_piece.c")} == {"nf_tables"}, "a source that another one takes in"
    assert t.of("include/net/sock.h") == {rule("", "NET")}, "what is there with NET alone says all"
    assert t.of("include/net/nobody.h") is None
    assert t.of("net/netfilter/not_there.c") is None
    assert t.of("arch/arm64/kernel/other.c") == {rule("", f"ARM64 {UNSURE}")}, "without a rule it is of its architecture all the same"


def test_places():
    t = small_tree()
    newer = small_tree("7.4", {**MAKES, "fs/Makefile": "obj-$(CONFIG_CIFS) += smb/client/\n", "fs/smb/client/Makefile": "obj-$(CONFIG_CIFS) += cifs.o\ncifs-y := smb2ops.o\n"}, {**INCLUDES, "fs/smb/client/smb2ops.c": []})
    others = nearest("6.12", [t, newer])
    assert others == [newer]
    both = place(["net/netfilter/nf_tables_api.c", "include/net/netfilter/nf_tables.h", "Documentation/x.rst"], t, others)
    assert both == {rule("nf_tables", "NET NETFILTER NF_TABLES")}
    # The file has a new name since. The part is found by its name, and nothing is proven by the settings.
    assert place(["fs/smb/client/smb2ops.c"], t, others) == {rule("cifs", f"CIFS {UNSURE}")}
    assert place(["fs/gone.c", "net/core/dev.c"], t, others) == {NOBODY_KNOWS, rule("", "NET")}
    assert place(["tools/perf/builtin.c", "scripts/x.py"], t, others) == frozenset(), "never a part of a kernel"
    assert place(["Documentation/x.rst"], t, others) == {NOBODY_KNOWS}
    assert place(["net/Kconfig"], t, others) == {NOBODY_KNOWS}


def test_a_header_that_everybody_takes_in_belongs_to_no_part():
    makes = {"drivers/Makefile": "".join(f"obj-$(CONFIG_D{i}) += d{i}.o\n" for i in range(80))}
    t = small_tree("6.12", makes, {"include/linux/wide.h": [], **{f"drivers/d{i}.c": ["linux/wide.h"] for i in range(80)}})
    assert place(["include/linux/wide.h"], t, []) == {NOBODY_KNOWS}
    assert tree.shorter({ALWAYS, rule("x", "X")}) == {ALWAYS}


def tar_of(entries: dict[str, bytes], mtime: int = 1766588953) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, body in entries.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(body), mtime
            tar.addfile(info, io.BytesIO(body))
    return out.getvalue()


def test_extract_keeps_little(tmp_path):
    entries = {f"linux-6.12/d{i}/Makefile": b"obj-y += a.o\n" for i in range(600)}
    entries |= {f"linux-6.12/d{i % 600}/f{i}.c": b'#include <linux/a.h>\n #  include "b.h"\n/* #include <c.h> */\nint x;\n' for i in range(10_100)}
    entries["linux-6.12/tools/Makefile"] = b"x"
    path = tmp_path / "linux-6.12.1.tar.xz"
    # As kernel.org writes some of its archives: several streams in one file.
    whole = tar_of(entries)
    path.write_bytes(lzma.compress(whole[:100_000]) + b"\0" * 4 + lzma.compress(whole[100_000:]))
    kept = tree.extract(path)
    assert "tools/Makefile" not in kept["makes"] and kept["includes"]["d1/f1.c"] == ['"b.h', "linux/a.h"]
    tree.save(tmp_path / "x.json.gz", kept)
    assert tree.load(tmp_path / "x.json.gz") == kept
    (tmp_path / "x.json.gz").write_bytes(b"damaged")
    assert tree.load(tmp_path / "x.json.gz") is None
    path.write_bytes(lzma.compress(tar_of({"linux-6.12/Makefile": b""})))
    with pytest.raises(FeedError, match="no source tree"):
        tree.extract(path)


def test_xz_that_ends_early():
    data = lzma.compress(os.urandom(200_000)) + lzma.compress(b"second")
    assert io.BufferedReader(archive._XzReader(io.BytesIO(data))).read().endswith(b"second")
    with pytest.raises(EOFError):
        io.BufferedReader(archive._XzReader(io.BytesIO(data[:-20]))).read()


# --- records ------------------------------------------------------------------------


COMMIT = "e4c0ecd483e8866ed1f82e9bd7e5e3dc6aeec649"


def record(*names: str) -> bytes:
    return json.dumps({"containers": {"cna": {"affected": [{"programFiles": list(names)}, {"programFiles": list(names)}]}}}).encode()


def site(answers: dict[str, bytes], asked: list[str]) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        body = answers.get(str(request.url))
        return httpx.Response(404) if body is None else httpx.Response(200, stream=httpx.ByteStream(body), headers={"etag": '"1"'})

    return httpx.MockTransport(answer)


def test_records(tmp_path):
    base = f"{records.BASE}/snapshot/vulns-{COMMIT}.tar.gz"
    body = gzip.compress(tar_of({
        "vulns-1/cve/published/2099/CVE-2099-0001.json": record("net/core/sock.c", "net/core/sock.c", "../../etc/passwd", "a b.c"),
        "vulns-1/cve/published/2099/CVE-2099-0002.json": record("fs/xattr.c"),
        "vulns-1/cve/published/2099/CVE-2099-0002.mbox": b"x", "vulns-1/cve/rejected/2099/CVE-2099-0003.json": record("fs/no.c"),
    }))
    asked: list[str] = []
    # The cache in front of the site has an empty file for the first address.
    answers = {f"{records.BASE}/info/refs": f"{'0' * 40}\trefs/heads/x\n{COMMIT}\trefs/heads/master\n".encode(), base: b"", f"{base}?again=.tar.gz": body}
    downloads = Downloads(tmp_path / "feeds", transport=site(answers, asked), sleep=lambda s: None)
    kept = tmp_path / "records.json.gz"
    got = records.fetch(downloads, kept, least=2)
    assert got == {"commit": COMMIT, "time": "2025-12-24T15:09:13Z", "files": {"2099-0001": ["net/core/sock.c"], "2099-0002": ["fs/xattr.c"]}}
    assert not list((tmp_path / "feeds").glob("*snapshot*")), "the archive is thrown away"
    asked.clear()
    assert records.fetch(downloads, kept, least=2) == got
    assert asked == [f"{records.BASE}/info/refs"], "nothing new, nothing fetched"
    kept.unlink()
    with pytest.raises(FeedError, match="cut off"):
        records.fetch(downloads, kept, least=100)


def test_records_by_git(tmp_path, monkeypatch):
    """The site refuses its archives to some networks, and names git as the way."""
    there = tmp_path / "theirs"
    for name, text in {"cve/published/2099/CVE-2099-0001.json": record("net/core/sock.c"), "cve/published/2099/CVE-2099-0001.sha1": b"x", "cve/rejected/2099/CVE-2099-0003.json": record("fs/no.c")}.items():
        (there / name).parent.mkdir(parents=True, exist_ok=True)
        (there / name).write_bytes(text)
    as_somebody = ["-c", "user.name=x", "-c", "user.email=x@example.com", "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "."], [*as_somebody, "commit", "-q", "-m", "x", "--date", "2099-01-01T00:00:00Z"]):
        subprocess.run(["git", "-C", str(there), *args], check=True, env={**os.environ, "GIT_COMMITTER_DATE": "2099-01-01T00:00:00Z"})
    monkeypatch.setattr(records, "GIT", there.as_uri())
    downloads = Downloads(tmp_path / "feeds", transport=site({f"{records.BASE}/info/refs": f"{COMMIT}\trefs/heads/master\n".encode()}, []), sleep=lambda s: None)
    kept = tmp_path / "kept" / "records.json.gz"
    got = records.fetch(downloads, kept, least=1)
    assert got["files"] == {"2099-0001": ["net/core/sock.c"]} and got["time"] == "2099-01-01T00:00:00Z" and re.fullmatch(r"[0-9a-f]{40}", got["commit"])
    assert [p.name for p in kept.parent.iterdir()] == ["records.json.gz"], "the clone is thrown away"
    kept.unlink()
    with pytest.raises(FeedError, match="cut off"):
        records.fetch(downloads, kept, least=2)
    monkeypatch.setattr(records, "GIT", (tmp_path / "nowhere").as_uri())
    with pytest.raises(FeedError, match="git clone"):
        records.fetch(downloads, kept, least=1)


# --- packages and builds ----------------------------------------------------------------


def deb(entries: dict[str, bytes]) -> bytes:
    data = lzma.compress(tar_of({f"./{n}": b for n, b in entries.items()}))
    out = b"!<arch>\n"
    for name, body in (("debian-binary", b"2.0\n"), ("control.tar.xz", b"abc"), ("data.tar.xz", data)):
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(body):<10}`\n".encode() + body + (b"\n" if len(body) % 2 else b"")
    return out


def rpm(entries: dict[str, bytes]) -> bytes:
    directories = sorted({n.rpartition("/")[0] + "/" for n in entries})
    names = [n.rpartition("/")[2] for n in entries]
    index = [directories.index(n.rpartition("/")[0] + "/") for n in entries]
    blobs = [(1116, 4, len(index), struct.pack(f">{len(index)}I", *index)), (1117, 8, len(names), b"".join(n.encode() + b"\0" for n in names)), (1118, 8, len(directories), b"".join(d.encode() + b"\0" for d in directories))]

    def header(parts: list) -> bytes:
        entries_, store = b"", b""
        for tag, kind, count, body in parts:
            entries_ += struct.pack(">IIII", tag, kind, len(store), count)
            store += body
        return b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", len(parts), len(store)) + entries_ + store

    cpio = b""
    for name, body in [*((f".{n}", b) for n, b in entries.items()), ("TRAILER!!!", b"")]:
        encoded = name.encode() + b"\0"
        fields = [0, 0o100644, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(encoded), 0]
        cpio += b"070701" + b"".join(f"{f:08X}".encode() for f in fields) + encoded
        cpio += b"\0" * (-len(cpio) % 4) + body
        cpio += b"\0" * (-len(cpio) % 4)
    signature = header([(1000, 7, 3, b"abc")])
    return b"\xed\xab\xee\xdb".ljust(96, b"\0") + signature + b"\0" * (-len(signature) % 8) + header(blobs) + lzma.compress(cpio)


def test_packages(tmp_path):
    entries = {"usr/lib/linux/6.8/config": b"CONFIG_A=y\n", "usr/lib/linux/6.8/modules": b"nf_tables\n", "usr/share/doc/x": b""}
    path = tmp_path / "x.deb"
    path.write_bytes(deb(entries))
    assert dict(packages.deb_files(path, lambda n: n.startswith("usr/lib/"))) == {k: v for k, v in entries.items() if k.startswith("usr/lib/")}
    entries = {"/lib/modules/5.14/kernel/net/sctp/sctp.ko.xz": b"abc", "/lib/modules/5.14/config": b"CONFIG_A=y\n", "/usr/src/kernels/5.14/Makefile": b"x" * 5}
    raw = rpm(entries)
    path = tmp_path / "x.rpm"
    path.write_bytes(raw)
    assert packages.rpm_names(raw) == list(entries)
    assert builds.modules_in(packages.rpm_names(raw)) == {"sctp"}
    assert dict(packages.rpm_files(path, lambda n: "config" in n or "Makefile" in n)) == {"lib/modules/5.14/config": b"CONFIG_A=y\n", "usr/src/kernels/5.14/Makefile": b"x" * 5}
    for bad in (b"", b"no package", raw[:150], raw[:300]):
        path.write_bytes(bad)
        with pytest.raises(FeedError):
            list(packages.rpm_files(path, lambda n: True))
        with pytest.raises(FeedError):
            packages.rpm_names(bad)
    for bad in (b"!<arch>\n", b"no", deb(entries)[:200]):
        (tmp_path / "x.deb").write_bytes(bad)
        with pytest.raises(FeedError):
            list(packages.deb_files(tmp_path / "x.deb", lambda n: True))


def test_check_against_a_real_build():
    makes = {"drivers/Makefile": "".join(f"obj-$(CONFIG_D{i}) += drv-{i}.o\n" for i in range(300))}
    t = small_tree("6.12", makes, {f"drivers/drv-{i}.c": [] for i in range(300)})
    config = "".join(f"CONFIG_D{i}=m\n" for i in range(290)) + "".join(f"CONFIG_X{i}=y\n" for i in range(400)) + '# CONFIG_D299 is not set\nCONFIG_NAME="y"\n'
    real = {f"drv_{i}" for i in range(290)}
    good = builds.check(t, "debian", "13", "1", config, real)
    assert (good.parts, good.named, good.denied, good.passed) == (290, 290, 0, True)
    assert not builds.check(t, "debian", "13", "1", config, real | {f"drv_{i}" for i in range(290, 300)}).passed, "parts that the rules deny"
    assert not builds.check(t, "debian", "13", "1", config, real | {f"other_{i}" for i in range(20)}).passed, "parts that no rule names"
    assert not builds.check(t, "debian", "13", "1", config, {"drv_1"}).passed, "too few to show anything"
    with pytest.raises(FeedError):
        builds.check(t, "debian", "13", "1", "CONFIG_A=y\n", real)
    assert builds.state(frozenset({"A", UNSURE}), {}) == "n" and builds.state(frozenset({"A", UNSURE}), {"A": "y"}) == "?" and builds.state(frozenset({"A", "B"}), {"A": "y", "B": "m"}) == "m"


# --- the file ---------------------------------------------------------------------------------


def test_the_file(tmp_path):
    found = {"2099-0001": ["net/netfilter/nf_tables_api.c"], "2099-0004": ["net/netfilter/nf_tables_api.c"], "2099-0002": ["net/core/dev.c"], "2099-0003": ["tools/perf/x.c"], "2099-0005": ["drivers/usb/new.c"]}
    old = small_tree("6.12")
    new = small_tree("7.4", {**MAKES, "drivers/usb/Makefile": MAKES["drivers/usb/Makefile"] + "obj-$(CONFIG_NEW) += new.o\n"}, {**INCLUDES, "drivers/usb/new.c": []})
    passed = builds.Check("6.12", "debian", "13", "6.12.117-1", 4230, 4226, 0, 6702)
    failed = builds.Check("7.4", "debian", "14", "7.4-1", 4230, 100, 90, 6702)
    text, count, header = write.raw(found, [old, new], {"6.12": "6.12.123", "7.4": "7.4"}, [passed, failed], "2026-12-24T00:00:00Z")
    assert text == write.raw(dict(reversed(found.items())), [old, new], {"6.12": "6.12.123", "7.4": "7.4"}, [passed, failed], "2026-12-24T00:00:00Z")[0], "the same data gives the same file"
    lines = [json.loads(line) for line in text.splitlines()]
    assert len(lines) == count + 1
    refs = ["#/$defs/kernel_header"] + ["#/$defs/kernel_rule"] * header["rules"] + ["#/$defs/kernel_place"] * (count - header["rules"])
    for ref, line in zip(refs, lines, strict=True):
        assert not schemas.schema_errors(schemas.BUNDLE_REF + ref, line), line
    assert [len(t["checked"]) for t in lines[0]["trees"]] == [1, 0], "a check that did not pass gives no right to say that something is not there"
    rules, places = lines[1 : 1 + header["rules"]], {i: p for p in lines[1 + header["rules"] :] for i in p["ids"]}
    assert places["2099-0001"]["ids"] == ["2099-0001", "2099-0004"] and [rules[n] for n in places["2099-0001"]["rules"]] == [{"needs": ["NET", "NETFILTER", "NF_TABLES"], "part": "nf_tables"}]
    assert places["2099-0003"]["rules"] == [] and "else" not in places["2099-0003"]
    both = [places["2099-0005"]["rules"], places["2099-0005"]["else"][0]["rules"]]
    assert sorted(json.dumps(rules[r[0]], sort_keys=True) for r in both) == ['{"needs": ["NEW"], "part": "new", "unsure": true}', '{"needs": ["NEW"], "part": "new"}']
    entry = files.write(tmp_path, write.PATH, text, count, header)
    assert entry["path"] == "kernel.jsonl.gz" and entry["kind"] == "kernel" and entry["records"] == count
    assert files.raw_of(tmp_path, entry) == text


def test_a_new_release_is_compared_without_making_the_file_again(tmp_path, monkeypatch):
    """Ubuntu 20.04 got version data, and the rules for its kernel were in the file already. To fetch twenty source trees again only to compare two builds would change every flaw too."""
    text, count, header = write.raw({"2099-0001": ["net/core/dev.c"]}, [small_tree("5.4"), small_tree("6.12")], {"5.4": "5.4.302", "6.12": "6.12.123"}, [builds.Check("6.12", "debian", "13", "6.12.117-1", 4230, 4226, 0, 6702)], "2026-12-24T00:00:00Z")
    files.write(tmp_path, write.PATH, text, count, header)
    path, asked = tmp_path / write.PATH, []
    came = {"version": "5.4.302", "named": 5464}
    monkeypatch.setattr(builds, "source_tree", lambda downloads, kept, name: (small_tree(name), came["version"]))
    monkeypatch.setattr(builds, "ubuntu_build", lambda downloads, tree, release, suite: asked.append((tree.name, release, suite)) or builds.Check(tree.name, "ubuntu", release, "5.4.0-216.236", 5494, came["named"], 1, 7854))
    came["named"] = 100
    assert write.check_again(path, tmp_path / "work", ["5.4"])["checked"][0]["named"] == 100 and files.unpack_file(path) == text, "a build that the rules do not fit gives no right"
    came["named"] = 5464
    write.check_again(path, tmp_path / "work", ["5.4"])
    first, rest = files.unpack_file(path).split(b"\n", 1)
    trees = {t["name"]: t["checked"] for t in json.loads(first)["trees"]}
    assert trees["5.4"] == [{"distro": "ubuntu", "release": "20.04", "build": "5.4.0-216.236", "parts": 5494, "named": 5464, "denied": 1}] and len(trees["6.12"]) == 1
    assert rest == text.split(b"\n", 1)[1], "no flaw and no rule changes"
    assert write.check_again(path, tmp_path / "work", ["5.4"])["checked"] == [] and asked == [("5.4", "20.04", "focal-updates")] * 2, "what was compared is not asked again"
    came["version"] = "5.4.303"
    files.write(tmp_path, write.PATH, text, count, header)
    with pytest.raises(FeedError, match="Make the whole file again"):
        write.check_again(path, tmp_path / "work", ["5.4"])


def test_first_bytes(tmp_path):
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.headers["range"])
        return httpx.Response(200, stream=httpx.ByteStream(b"x" * 5000))  # a server that does not know ranges

    downloads = Downloads(tmp_path, transport=httpx.MockTransport(answer), sleep=lambda s: None)
    assert downloads.first("https://dl.rockylinux.org/pub/rocky/9/x.rpm", 100) == b"x" * 100
    assert asked == ["bytes=0-99"]
    with pytest.raises(FeedError):
        downloads.first("https://example.com/x", 100)
    with pytest.raises(FeedError, match="offline"):
        Downloads(tmp_path, offline=True).first("https://dl.rockylinux.org/pub/rocky/9/x.rpm", 100)
    assert not list(Path(tmp_path).iterdir())


# --- into the content -------------------------------------------------------------------------


def test_into_a_signed_index(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    content, work = tmp_path / "content", tmp_path / "work"
    content.mkdir()
    trees, versions = [small_tree("6.12")], {"6.12": "6.12.123"}
    found = {f"2099-{n:04}": ["net/netfilter/nf_tables_api.c"] for n in range(1, 41)}
    check = builds.Check("6.12", "debian", "13", "6.12.117-1", 4230, 4226, 0, 6702)

    def put(files_of: dict, time: str) -> None:
        work.mkdir(exist_ok=True)
        text, count, header = write.raw(files_of, trees, versions, [check], time)
        files.write(work, write.PATH, text, count, header)

    def bundle(**options):
        downloads = Downloads(tmp_path / "downloads", offline=True)
        try:
            return build(tmp_path / "bundles", downloads=downloads, content=content, only=(), prepared=[work], now=NOW, **options)
        finally:
            downloads.close()

    def sign(summary):
        report = (tmp_path / "bundles" / "report.md").read_bytes()
        assert sha256_hex(report) == summary["report_sha256"]
        approval.record(content, report, "Jane Example", NOW.date(), [], approval.version_in_use(content))
        return release(content, key=DEV, bundles=tmp_path / "bundles", now=NOW)

    put(found, "2026-12-22T00:00:00Z")
    first = bundle()
    assert first["gate"] == "passed" and first["bundles"] == 1
    report = (tmp_path / "bundles" / "report.md").read_text(encoding="utf-8")
    assert "| 6.12 | 6.12.123 | debian 13, 6.12.117-1 | 4230 | 4226 | 0 |" in report and "40 flaws. There is no earlier file." in report
    sign(first)
    index = read_json(content / "index.json")
    assert (index["schema_version"], index["min_engine"]) == ("1.5", "0.5.0") and [b["path"] for b in index["bundles"]] == ["kernel.jsonl.gz"]
    assert (content / "kernel.jsonl.gz").is_file()

    # A flaw more, and one in another place.
    put({**found, "2099-0001": ["net/core/dev.c"], "2099-0100": ["net/core/dev.c"]}, "2026-12-23T00:00:00Z")
    second = bundle()
    report = (tmp_path / "bundles" / "report.md").read_text(encoding="utf-8")
    assert "41 flaws, 1 of them new. 0 are gone, 1 are in another place." in report and "- in another place: CVE-2099-0001" in report
    sign(second)

    # A file that lost much, and one that is older, do not replace it.
    for files_of, time, why in (({"2099-0001": ["net/core/dev.c"]}, "2026-12-23T12:00:00Z", "shrink from 41 to 1"), (found, "2026-12-20T00:00:00Z", "from 2026-12-20")):
        put(files_of, time)
        assert why in bundle()["feeds"]["kernel"]
        assert len(write.read(gzip.decompress((tmp_path / "bundles" / write.PATH).read_bytes()))) == 41
    put({"2099-0001": ["net/core/dev.c"]}, "2026-12-23T12:00:00Z")
    assert bundle(accept_moves=[write.PATH])["feeds"]["kernel"] == "new"


@pytest.mark.parametrize("change", [
    lambda s: s[:-1], lambda s: s.replace(b'"rules":[0]', b'"rules":[9]'), lambda s: s.replace(b'"part":"nf_tables"', b'"part":"a b"'), lambda s: s.replace(b'"1.0"', b'"2.0"'),
    lambda s: s + s.splitlines()[-1] + b"\n", lambda s: b"", lambda s: s.splitlines()[0] + b"\n",
])
def test_read_refuses(change):
    text, _, _ = write.raw({"2099-0001": ["net/netfilter/nf_tables_api.c"]}, [small_tree()], {"6.12": "6.12.123"}, [], "2026-12-24T00:00:00Z")
    assert len(write.read(text)) == 1
    with pytest.raises(FeedError):
        write.read(change(text))


def test_the_file_that_comes_with_the_pipeline():
    """Machines that make their version data themselves get the parts of the kernel from here: reading all source trees is work for a release."""
    path = Path(write.__file__).parents[1] / "data" / "kernel" / write.PATH
    contents = write.read(files.unpack_file(path))
    checked = {(c["distro"], c["release"]): c for t in contents.header["trees"] for c in t["checked"]}
    assert len(contents) > 20_000
    assert {("debian", "11"), ("debian", "12"), ("debian", "13"), ("ubuntu", "20.04"), ("ubuntu", "22.04"), ("ubuntu", "24.04"), ("ubuntu", "26.04"), ("rhel", "8"), ("rhel", "9"), ("rhel", "10")} <= set(checked)
    assert all(c["named"] >= 0.97 * c["parts"] and c["denied"] <= 0.005 * c["parts"] for c in checked.values())
