# The machine as it comes, no setting touched. Nothing in this part loads a kernel part, but for the last block.
fact "for f in kernel/unprivileged_bpf_disabled kernel/unprivileged_userns_clone kernel/apparmor_restrict_unprivileged_userns user/max_user_namespaces kernel/perf_event_paranoid kernel/io_uring_disabled kernel/modules_disabled net/core/bpf_jit_harden vm/nr_hugepages vm/nr_overcommit_hugepages kernel/kptr_restrict kernel/yama/ptrace_scope net/mptcp/enabled dev/tty/ldisc_autoload; do echo \$f=\$(cat /proc/sys/\$f 2>/dev/null || echo none); done"
fact "cut -d' ' -f1 /proc/modules | sort"
fact "id plain; id lab"

st bpf-for-accounts default shut "nothing changed"
fact "cat /proc/sys/kernel/unprivileged_bpf_disabled"
as plain bpfprog + bpfprog cgroup_skb + bpfmap array + bpfmap hash + bpfmap sockmap + bpfids prog + cbpf + seccomp
as plain --ns bpfprog + bpfmap array + bpfmap sockmap + bpftoken
as box bpfprog + bpfmap array + bpfmap sockmap
as boxall bpfprog + bpfmap sockmap

st perf-for-accounts default shut "nothing changed"
fact "cat /proc/sys/kernel/perf_event_paranoid"
as plain perf own + perf own-kernel + perf hardware + perf breakpoint + perf tracepoint + perf cpu + perf uprobe + hwbp
as plain --ns perf own + perf breakpoint
as box perf own + perf breakpoint + hwbp
as boxall perf own

st tracing-files default shut "nothing changed"
fact "stat -c '%a %U %G %n' /sys/kernel/tracing /sys/kernel/debug; grep -E ' (tracefs|debugfs) ' /proc/mounts"
as plain ls /sys/kernel/tracing + ls /sys/kernel/debug/tracing + open /sys/kernel/tracing/trace_marker w + open /sys/kernel/tracing/uprobe_events w
as plain --ns mount tracefs + mount debugfs + ls /sys/kernel/tracing
as lab ls /sys/kernel/tracing

st selinux-on default shut "nothing changed"
fact "cat /sys/kernel/security/lsm; echo; ls -d /sys/fs/selinux; cat /proc/self/attr/current"
as plain sock 16 3 7 + there /sys/fs/selinux/policy + read /proc/self/attr/current

st kernel-has-the-part default shut "nothing changed: calls into parts that the config leaves out"
fact "grep -cE '^CONFIG_' /boot/config-\$(uname -r) 2>/dev/null; zcat /proc/config.gz 2>/dev/null | wc -l"
as plain policy 7 + coresched + corecreate + sock 9 5 + sock 45 2
as plain --ns newlink amt
as root run modprobe amt + run modprobe x25 + run modprobe netdevsim + run modprobe virt_wifi + policy 7 + coresched + corecreate + newlink amt ap1 + there /sys/kernel/sched_ext

st kvm-host default shut "a guest without nested virtualisation"
fact "ls -l /dev/kvm; grep -E '^kvm' /proc/modules; grep -owE 'vmx|svm' /proc/cpuinfo | sort -u; systemd-detect-virt"
as plain kvm
as root run modprobe kvm + there /dev/kvm + run modprobe kvm_amd + run modprobe kvm_intel + there /dev/kvm
rmmod kvm_amd kvm_intel kvm 2>/dev/null

st gpio-chip default shut "nothing changed"
fact "ls -l /dev/gpiochip*; ls /sys/class/gpio /sys/bus/gpio/devices"
as plain there '/dev/gpiochip*'

st hugepages default shut "nothing changed"
fact "grep -E '^(HugePages_Total|HugePages_Surp|Hugetlb)' /proc/meminfo; cat /proc/sys/vm/nr_overcommit_hugepages"
as plain fork_huge

st dax-disk default shut "nothing changed"
fact "ls -l /dev/pmem* /dev/dax*; grep -wE 'dax(=[a-z]+)?' /proc/mounts"
as plain there '/dev/pmem*' + there '/dev/dax*'

st graphics-card default shut "the standard screen of a virtual machine"
fact "ls -l /dev/dri; grep -wE '^(amdgpu|i915|xe|nouveau|vmwgfx|radeon|gpu_sched)' /proc/modules; for c in /sys/class/drm/card?; do basename \$(readlink \$c/device/driver); done"
as plain drm /dev/dri/card0 + there '/dev/dri/renderD*'
as lab drm /dev/dri/card0
as plain ifname amdgpu + ifname i915 + ifname vmwgfx + module vmwgfx + module amdgpu

st wifi-card default shut "nothing changed"
fact "ls /sys/class/ieee80211; grep -E '^(cfg80211|mac80211) ' /proc/modules"
as plain there '/sys/class/ieee80211/*'

st bluetooth-adapter default shut "nothing changed"
fact "ls /sys/class/bluetooth; grep -E '^bluetooth ' /proc/modules; ls -l /dev/vhci /dev/rfkill"
as plain there '/sys/class/bluetooth/*' + open /dev/vhci
as lab open /dev/vhci

st sound-card default shut "no sound card"
fact "cat /proc/asound/cards; ls -l /dev/snd; getent group audio | cut -d: -f1,3; grep -E '^snd' /proc/modules | cut -d' ' -f1"
as plain open /dev/snd/seq + open /dev/snd/timer + there '/dev/snd/pcm*' + there '/dev/snd/controlC*' + open /dev/dsp

st usb-gadget default shut "nothing changed"
fact "ls /sys/class/udc; grep -E '^(libcomposite|udc_core|usb_f_)' /proc/modules"
as plain there '/sys/class/udc/*'

st wpan-card default shut "nothing changed"
fact "ls /sys/class/ieee802154 /sys/class/net/wpan*; grep -E '^(mac802154|ieee802154)' /proc/modules"
as plain sock 36 2 + sock 36 3

st network-disk default shut "nothing mounted"
fact "awk '{print \$3}' /proc/mounts | sort | uniq -c; ls /sys/class/nvme /sys/class/nvme-fabrics; ls -l /dev/nvme*"
st disk-type-mounted default shut "nothing mounted"
fact "awk '{print \$3}' /proc/mounts | sort -u"
as plain mount btrfs + mount xfs + open /dev/vda r + open /dev/btrfs-control + open /dev/loop-control + open /dev/loop0

st storage-server default shut "nothing set up"
fact "grep -E '^(ksmbd|nfsd|target_core_mod|iscsi_target_mod|nvmet|rtrs_server|tipc|rds) ' /proc/modules; ls -l /dev/vhost-scsi /dev/nvme-fabrics; ls /sys/kernel/config; ss -Hltun | awk '{print \$1,\$5}'"
as plain sock 30 4 + sock 21 5 + sockdiag 30 + genl TIPCv2 + genl TIPC + genl nfsd + genl KSMBD_GENL + genl SMBD_GENL + subsys 1 16 + module tipc + module rds + module ksmbd + module target_core_mod + module nvmet

st xen-or-hyperv default shut "KVM or plain emulation"
fact "systemd-detect-virt; ls /sys/hypervisor /sys/bus/xen /sys/bus/vmbus; cat /sys/hypervisor/type"
as plain there '/sys/bus/vmbus/devices/*' + there '/sys/bus/xen/devices/*'

st md-raid default shut "nothing set up"
fact "cat /proc/mdstat; grep -E '^(md_mod|raid|dm_raid)' /proc/modules; ls -l /dev/md*"
as plain there '/dev/md*' + open /dev/mapper/control
as lab open /dev/mapper/control

st driver-of-a-device default shut "virtio network and disk only"
fact "for n in /sys/class/net/*; do echo \$(basename \$n) \$(basename \$(readlink \$n/device/driver) 2>/dev/null); done; ls /sys/class/nvme /sys/class/infiniband /sys/class/tee /sys/class/ipmi /sys/class/scsi_host /sys/class/video4linux /sys/class/iommu /sys/kernel/iommu_groups"
as plain there '/sys/class/nvme/*' + there '/sys/class/infiniband/*' + there '/dev/tee*' + there '/dev/ipmi*' + there '/dev/video*' + there '/dev/mmcblk*'

echo "NOTE|from here on parts get loaded by the account"
mods > $D/m0
as plain genl nl80211; as plain module cfg80211 + there '/sys/class/ieee80211/*'
as plain bt hci + bt l2cap + bt sco + bt rfcomm + bt iso + module bluetooth + there '/sys/class/bluetooth/*'
as lab bt hci
as plain rdmaclient uverbs; as plain module ib_uverbs + module ib_core + there '/dev/infiniband/*' + rdmanew rxe lo + rdmanew siw lo
as plain ldisc 15 + module hci_uart + module btrtl
as plain sockdiag 40 + module vsock
as lab open /dev/snd/seq + sndseq + open /dev/snd/timer + module snd_seq + module snd_pcm + there '/dev/snd/pcm*'
as plain open /dev/snd/seq
as plain --ns mount nfsd + mount cifs none /mnt username=x + mount smb3 + mount nfs + mount 9p + mount afs none /mnt source=x + mount ceph + mount functionfs + mount btrfs /dev/vda + mount f2fs /dev/vda + mount xfs /dev/vda + mount ocfs2 /dev/vda + mount jfs /dev/vda + mount hfs /dev/vda + mount zonefs /dev/vda + mount ipathfs + mount udf /dev/vda + mount selinuxfs + mount bpf + mount rpc_pipefs + mount ext4 /dev/vda
as plain genl nfsd + genlcmd nfsd 1 1 dump + genlcmd nfsd 2 + genlcmd nfsd 3 + genlcmd nfsd 6
as plain --ns genlcmd nfsd 2 + genlcmd nfsd 6
echo "F|parts that an ordinary account had loaded in this block|$(mods | comm -13 $D/m0 - | tr '\n' ' ')"
