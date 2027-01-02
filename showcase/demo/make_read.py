#!/usr/bin/env python3
"""Makes demo/read.json: what the sample machine log-01 answers to "Does it apply here?".

    python3 make_read.py REPORT.json SAMPLE/one.json read.json

REPORT.json is a real scan of a Debian 13 that we started ourselves (kernel 6.12.122-1). A flaw of the sample that
is in it gets the answer of that scan. The other flaws of the sample kernel are ones that 6.12.122-1 repairs, and
nobody has read them. They get the answer of a flaw of the same kind in the report, by the words their title begins
with (a graphics card that is not there, a network of its own), and "Not checked" when no kind fits.
"""
import json, re, sys

report, one, out = sys.argv[1:]
target = json.load(open(report))["targets"][0]
sample = json.load(open(one))
conditions = {c["id"]: c for c in target["conditions"]}
real = {f["id"]: f for f in target["findings"]}


def like(cve):
    f = real[cve]
    return {"applies": {k: v for k, v in f["applies"].items() if k != "needs"}, "in_use": f["in_use"]}


def first(condition):
    """The first flaw of the report whose answer comes from this condition."""
    for cve, f in real.items():
        a = f.get("applies") or {}
        if a.get("takes") and condition in a["takes"][0] and a["answer"] != "not_checked" and f.get("in_use"):
            return like(cve)
    raise SystemExit(f"no flaw with {condition}")


NOT_READ = {"applies": {"answer": "not_checked", "why": "Nobody has read this flaw yet", "takes": [["not-read-yet"]]}, "in_use": {"state": "in_use", "how": "built_in"}}
NETWORK = {"applies": {"answer": "yes", "why": "unprivileged_userns_clone 1", "takes": [["account-here"], ["own-networks-for-accounts"]]}, "in_use": {"state": "in_use", "how": "loaded"}}
KINDS = [  # the first that fits counts
    (r"KVM: (arm64|PPC|s390)|s390|arm64|ARM:|LoongArch|MIPS|irqchip|powerpc|riscv|sunvdc|net/iucv|drm/(v3d|vc4|msm|etnaviv|loongson|rockchip|imagination|bridge)|crypto: (atmel|amlogic|qce|omap|keembay)|soc:|remoteproc|net: (bcm4908|stmmac|ravb|fec|ixp4xx|mvpp2|lan966x|ethernet: mtk|bcmgenet|marvell)", first("another-processor")),
    (r"wifi:", first("wifi-card")), (r"Bluetooth:", first("bluetooth")), (r"ALSA:|ASoC:", first("sound")),
    (r"drm/i915", first("graphics-card-i915")), (r"drm/nouveau", first("graphics-card-nouveau")), (r"drm/vmwgfx", first("graphics-card-vmwgfx")), (r"drm/xe", first("graphics-card-xe")),
    (r"drm/(amd|radeon)", first("graphics-card-amdgpu")),
    (r"ksmbd:", first("servers-in-the-kernel-smb")), (r"nfsd:|NFSD:", first("servers-in-the-kernel-nfs")), (r"nvmet", first("servers-in-the-kernel-nvme")), (r"scsi: target", first("servers-in-the-kernel-iscsi")),
    (r"btrfs:", first("rare-file-systems-btrfs")), (r"f2fs:", first("rare-file-systems-f2fs")), (r"ocfs2:", first("rare-file-systems-ocfs2")), (r"xfs:", first("rare-file-systems-xfs")), (r"jfs:", first("rare-file-systems-jfs")),
    (r"KVM:", first("host-of-virtual-machines")), (r"net/mlx5", first("special-network-cards-mlx5-core")), (r"scsi: qla2xxx", first("special-network-cards-qla2xxx")),
    (r"bpf[:,]", like("CVE-2026-98816")), (r"perf[/:]", like("CVE-2026-146295")), (r"tracing:|ring-buffer:|ftrace:", like("CVE-2026-146244")),
    (r"io_uring", like("CVE-2026-157692")),
    (r"netfilter:|net/sched:|net: sched:|xfrm:|vxlan:|bridge:|net: (bridge|team|openvswitch|ip_gre|ip6_gre|gue):|hsr:|vlan:|wireguard:|ipvs:|batman-adv:", NETWORK),
]
flaws = {}
for cve, title, *_ in sample["kernel"]:
    flaws[cve] = like(cve) if cve in real else next((a for p, a in KINDS if re.match(p, title)), NOT_READ)
for x in sample["other"].values():
    for cve, *_ in x["flaws"]:
        if (real.get(cve) or {}).get("applies") and real[cve].get("in_use"):
            flaws[cve] = like(cve)
used = {i for f in flaws.values() for group in f["applies"]["takes"] for i in group}
missing = used - set(conditions)
if missing:
    raise SystemExit(f"conditions without a reading: {missing}")
json.dump({"conditions": [conditions[i] for i in sorted(used)], "flaws": flaws}, open(out, "w"), indent=0, ensure_ascii=False)
count = {}
for cve, *_ in sample["kernel"]:
    a = flaws[cve]["applies"]["answer"]
    count[a] = count.get(a, 0) + 1
print(len(flaws), "flaws,", len(used), "conditions, kernel:", count, "from the scan itself:", sum(c in real for c, *_ in sample["kernel"]))
