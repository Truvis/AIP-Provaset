# The doors opened by root, one after the other, and shut again where that is possible.
NEW() { mods | comm -13 $D/m0 - | tr '\n' ' '; }
img() { rm -f /var/tmp/$1.img; truncate -s ${2:-64}M /var/tmp/$1.img; }
mods > $D/m0; mkdir -p /mnt/a /mnt/b /mnt/c; cd /

st bpf-for-accounts value-0 open "sysctl kernel.unprivileged_bpf_disabled=0"
sysctl -w kernel.unprivileged_bpf_disabled=0; fact "cat /proc/sys/kernel/unprivileged_bpf_disabled"
as plain bpfprog + bpfprog cgroup_skb + bpfprog xdp + bpfprog sched_cls + bpfprog kprobe + bpfprog tracing + bpfprog sk_skb + bpfprog sk_msg + bpfprog struct_ops + bpfprog lsm + bpfmap array + bpfmap hash + bpfmap sockmap + bpfmap sk_storage + bpfmap array_of_maps + bpfmap arena + bpfmap ringbuf + bpfids prog
as box bpfprog
st bpf-for-accounts value-2-again shut "sysctl kernel.unprivileged_bpf_disabled=2"
sysctl -w kernel.unprivileged_bpf_disabled=2; as plain bpfprog + bpfmap array
st bpf-for-accounts capability open "value 2, but a container or a service got the right CAP_BPF"
fact "cat /proc/sys/kernel/unprivileged_bpf_disabled"
B0=$BOX; BOX=$BOX,bpf; as box bpfprog + bpfmap array + bpfmap sockmap + bpfprog xdp; BOX=$B0,bpf,perfmon,net_admin; as box bpfprog xdp + bpfprog sk_skb + bpfprog kprobe + bpfmap sockmap; BOX=$B0,sys_admin; as box bpfprog kprobe; BOX=$B0
st bpf-for-accounts value-1 shut "sysctl kernel.unprivileged_bpf_disabled=1"
sysctl -w kernel.unprivileged_bpf_disabled=1; as plain bpfprog + bpfmap array
as root write /proc/sys/kernel/unprivileged_bpf_disabled 0

for v in 2 1 3; do
[ $v = 3 ] && s=shut || s=open
st perf-for-accounts value-$v $s "sysctl kernel.perf_event_paranoid=$v"
sysctl -w kernel.perf_event_paranoid=$v; fact "cat /proc/sys/kernel/perf_event_paranoid"
as plain perf own + perf own-kernel + perf breakpoint + perf tracepoint + perf cpu + perf uprobe
done
st perf-for-accounts capability open "value 3, but a container or a program got the right CAP_PERFMON"
BOX=$B0,perfmon; as box perf own + perf own-kernel + perf cpu; BOX=$B0

st tracing-files group open "tracefs mounted again with gid= and mode=0750, as for a group of people who trace"
groupadd -f aptrace; usermod -aG aptrace lab; mount -o remount,gid=$(getent group aptrace | cut -d: -f3),mode=0750 /sys/kernel/tracing
fact "stat -c '%a %U %G %n' /sys/kernel/tracing; grep -E ' tracefs ' /proc/mounts"
as lab ls /sys/kernel/tracing; as plain ls /sys/kernel/tracing
st tracing-files other-file open "the folder shut for others, one file of an instance given to an account"
mkdir -p /sys/kernel/tracing/instances/ap; fact "stat -c '%a %U %G %n' /sys/kernel/tracing /sys/kernel/tracing/instances/ap"; chown -R lab /sys/kernel/tracing/instances/ap 2>/dev/null; as lab ls /sys/kernel/tracing/instances/ap + read /sys/kernel/tracing/instances/ap/current_tracer
rmdir /sys/kernel/tracing/instances/ap; mount -o remount,gid=0,mode=0700 /sys/kernel/tracing

st hugepages nr-4 open "sysctl vm.nr_hugepages=4"
sysctl -w vm.nr_hugepages=4; fact "grep -E '^(HugePages_Total|HugePages_Surp|Hugetlb)' /proc/meminfo; cat /proc/sys/vm/nr_overcommit_hugepages"; as plain fork_huge
st hugepages overcommit-4 open "vm.nr_hugepages=0, vm.nr_overcommit_hugepages=4"
sysctl -w vm.nr_hugepages=0 vm.nr_overcommit_hugepages=4; fact "grep -E '^(HugePages_Total|HugePages_Surp|Hugetlb)' /proc/meminfo; cat /proc/sys/vm/nr_overcommit_hugepages"; as plain fork_huge
sysctl -w vm.nr_overcommit_hugepages=0; st hugepages both-0 shut "both 0"; as plain fork_huge

# --- ext4: which options are on, seen by what a file of an ordinary account does
X='import os,sys;p=sys.argv[1]+"/f";f=os.open(p,os.O_RDWR|os.O_CREAT|os.O_TRUNC);os.write(f,b"x"*40);os.fsync(f)
for i in range(6): os.pwrite(f,b"y"*4096,4096*(i+4)); os.fsync(f)
os.close(f);g=os.open(sys.argv[1]+"/s",os.O_RDWR|os.O_CREAT);os.write(g,b"tiny");os.close(g)
try: os.setxattr(p,"user.big",b"z"*12000);print("big attribute kept")
except OSError as e: print("big attribute refused",e.errno)'
e4() { d=$1; chmod 777 $d; echo "$X" > $D/x.py; b=$(basename $(findmnt -no SOURCE $d)); printf 'A|plain|write, fsync and set an attribute on %s|in|' $d; runuser -u plain -- python3 $D/x.py $d 2>&1 | tr '\n' ' '; echo
 fact "dumpe2fs -h /dev/$b 2>/dev/null | grep -E '^(Filesystem features|Journal (device|features)|Default mount)'; findmnt -no OPTIONS $d; grep -E 'data=' /proc/fs/ext4/$b/options; lsattr $d/f $d/s"
 fact "head -4 /proc/fs/ext4/$b/fc_info"; }
M="-q -F -b 4096"
st ext4-fast-commit default shut "mkfs.ext4 as Debian does it"
img e0; mkfs.ext4 $M /var/tmp/e0.img; mount -o loop /var/tmp/e0.img /mnt/a; e4 /mnt/a
st ext4-inline-data default shut "same disk"; st ext4-special default shut "same disk"
as plain run chattr -e /mnt/a/f + run chattr +j /mnt/a/f; as root run chattr +j /mnt/a/s; fact "lsattr /mnt/a/f /mnt/a/s; grep data= /proc/fs/ext4/loop0/options"
umount /mnt/a
st ext4-fast-commit on open "mkfs.ext4 -O fast_commit"
img e1; mkfs.ext4 $M -O fast_commit /var/tmp/e1.img; mount -o loop /var/tmp/e1.img /mnt/a; e4 /mnt/a
st ext4-fast-commit hidden-second-disk open "the root disk is plain, the option is on another disk that is mounted"; fact "dumpe2fs -h /dev/vda 2>/dev/null | grep -c fast_commit; for b in \$(findmnt -nrt ext4 -o SOURCE | sort -u); do echo \$b \$(dumpe2fs -h \$b 2>/dev/null | grep -c fast_commit); done"
umount /mnt/a
st ext4-inline-data on open "mkfs.ext4 -O inline_data"
img e2; mkfs.ext4 $M -O inline_data /var/tmp/e2.img; mount -o loop /var/tmp/e2.img /mnt/a; e4 /mnt/a; umount /mnt/a
st ext4-special bigalloc open "mkfs.ext4 -O bigalloc"
img e3; mkfs.ext4 $M -O bigalloc /var/tmp/e3.img; mount -o loop /var/tmp/e3.img /mnt/a; e4 /mnt/a; as plain run chattr -e /mnt/a/f; umount /mnt/a
st ext4-special ea-inode open "mkfs.ext4 -O ea_inode"
img e4; mkfs.ext4 $M -O ea_inode /var/tmp/e4.img; mount -o loop /var/tmp/e4.img /mnt/a; e4 /mnt/a; umount /mnt/a
st ext4-special data-journal open "mount -o data=journal"
img e5; mkfs.ext4 $M /var/tmp/e5.img; mount -o loop,data=journal /var/tmp/e5.img /mnt/a; e4 /mnt/a; umount /mnt/a
st ext4-special outer-journal open "the journal on a second disk"
img e6; img e7; mkfs.ext4 $M -O journal_dev /var/tmp/e7.img; L=$(losetup -f --show /var/tmp/e7.img); mkfs.ext4 $M -J device=$L /var/tmp/e6.img; mount -o loop /var/tmp/e6.img /mnt/a; e4 /mnt/a; umount /mnt/a; losetup -d $L

# --- other kinds of disks
for t in btrfs xfs; do command -v mkfs.$t >/dev/null || continue
st disk-type-mounted $t open "root mounts a $t disk"
img $t 320; mkfs.$t -q -f /var/tmp/$t.img || mkfs.$t -q /var/tmp/$t.img; mount -o loop /var/tmp/$t.img /mnt/b && chmod 777 /mnt/b
fact "awk '{print \$3}' /proc/mounts | sort -u | tr '\n' ' '"; as plain run touch /mnt/b/x + run cp --reflink=auto /etc/passwd /mnt/b/y
umount /mnt/b; done
st disk-type-mounted fstab-user open "nothing mounted, but /etc/fstab has a line with the option user"
modprobe btrfs 2>/dev/null; L=$(losetup -f --show /var/tmp/btrfs.img 2>/dev/null || losetup -f --show /var/tmp/xfs.img); T=$(blkid -o value -s TYPE $L); cp /etc/fstab $D/fstab; echo "$L /mnt/c $T noauto,user 0 0" >> /etc/fstab
fact "grep -cE '^[^ ]+ /mnt/c' /proc/mounts; awk '\$1!~/^#/{print \$3,\$4}' /etc/fstab"
as plain run mount /mnt/c + run umount /mnt/c; cp $D/fstab /etc/fstab
st disk-type-mounted fstab-without-user shut "the same disk, no line in /etc/fstab"
as plain run mount $L /mnt/c + run losetup -f; as lab run mount $L /mnt/c; as box mount $T $L /mnt/c
st disk-type-mounted other-namespace open "mounted by a service or a container in its own view of the disks"
unshare -m --propagation private sh -c "mount $L /mnt/c && chmod 777 /mnt/c; sleep 40" & sleep 3; P=$(pgrep -f 'sleep 40' | tail -1)
fact "awk '{print \$3}' /proc/1/mounts | grep -cx $T; cat /proc/[0-9]*/mounts 2>/dev/null | awk '{print \$3}' | sort | uniq -c | grep -w $T"
as plain ls /proc/$P/root/mnt/c; kill $P; wait; losetup -d $L

# --- network disks: a server and a client on this machine
if command -v exportfs >/dev/null; then
st storage-server nfsd-loaded-only shut "modprobe nfsd, no server started"
modprobe nfsd; fact "grep -E '^nfsd ' /proc/modules | cut -d' ' -f1; cat /proc/fs/nfsd/threads; ss -Hltn | awk '{print \$4}'"
as plain run python3 -c "import socket;socket.create_connection(('127.0.0.1',2049),3)" + genlcmd nfsd 2 + open /proc/fs/nfsd/threads
st storage-server nfsd open "an NFS server runs"
mkdir -p /srv/x; chmod 777 /srv/x; echo '/srv/x 127.0.0.1(rw,insecure,no_subtree_check,fsid=0)' > /etc/exports; systemctl start rpcbind nfs-server 2>&1 | tail -1; sleep 2
fact "cat /proc/fs/nfsd/threads; ss -Hltn | awk '{print \$4}'"
as plain run python3 -c "import socket;socket.create_connection(('127.0.0.1',2049),3)"
st network-disk nfs open "root mounts an NFS disk"
mount -t nfs -o vers=4.2 127.0.0.1:/ /mnt/a; fact "awk '{print \$3}' /proc/mounts | sort -u | tr '\n' ' '"; as plain run touch /mnt/a/f + ls /mnt/a; umount /mnt/a
st network-disk nfs-on-demand open "a line in /etc/fstab with x-systemd.automount: mounted only when somebody looks"
echo '127.0.0.1:/ /mnt/a nfs4 noauto,x-systemd.automount 0 0' >> /etc/fstab; systemctl daemon-reload; systemctl start mnt-a.automount
fact "awk '\$2==\"/mnt/a\"{print \$3}' /proc/mounts; awk '\$1!~/^#/{print \$3,\$4}' /etc/fstab"; as plain ls /mnt/a; fact "awk '\$2==\"/mnt/a\"{print \$3}' /proc/mounts"
systemctl stop mnt-a.automount mnt-a.mount; cp $D/fstab /etc/fstab; systemctl daemon-reload; systemctl stop nfs-server
st network-disk none shut "taken away again"; fact "awk '{print \$3}' /proc/mounts | grep -cE '^(nfs|cifs|smb3|9p|ceph|afs)'"; as plain run mount -t nfs 127.0.0.1:/ /mnt/a; as plain --ns mount nfs 127.0.0.1:/ /mnt/a addr=127.0.0.1; as box mount nfs 127.0.0.1:/ /mnt/a addr=127.0.0.1
[ -e /sbin/mount.nfs ] && fact "stat -L -c '%a %U %n' /sbin/mount.nfs /sbin/mount.cifs /bin/mount /usr/bin/fusermount3"
fi
if command -v ksmbd.mountd >/dev/null; then
st storage-server ksmbd-loaded-only shut "modprobe ksmbd, no server started"
modprobe ksmbd; fact "grep -E '^ksmbd ' /proc/modules | cut -d' ' -f1; ls /sys/class/ksmbd-control; cat /sys/class/ksmbd-control/stats; ss -Hltn | awk '{print \$4}'"
as plain run python3 -c "import socket;socket.create_connection(('127.0.0.1',445),3)" + write /sys/class/ksmbd-control/kill_server hard + genl SMBD_GENL + genlcmd SMBD_GENL 1
as plain --ns genlcmd SMBD_GENL 1
st storage-server ksmbd open "the SMB server of the kernel runs"
mkdir -p /etc/ksmbd; printf '[global]\n netbios name = AP\n map to guest = bad user\n[x]\n path = /srv/x\n guest ok = yes\n read only = no\n' > /etc/ksmbd/ksmbd.conf; mkdir -p /srv/x; chmod 777 /srv/x; ksmbd.mountd 2>&1 | tail -1; sleep 4
fact "ss -Hltnp | awk '{print \$4,\$6}'"; as plain run python3 -c "import socket;socket.create_connection(('127.0.0.1',445),3)"
st network-disk cifs open "root mounts a Windows share"
mount -t cifs -o guest,vers=3.1.1 //127.0.0.1/x /mnt/a; fact "awk '{print \$3}' /proc/mounts | sort -u | tr '\n' ' '"; as plain ls /mnt/a + run touch /mnt/a/z; umount /mnt/a; ksmbd.control -s >/dev/null 2>&1; sleep 1
fi
for m in target_core_mod iscsi_target_mod nvmet nvmet_tcp tipc rds rds_tcp; do modprobe $m 2>&1 | head -1; done; mount -t configfs c /sys/kernel/config 2>/dev/null
st storage-server target-loaded-only shut "the parts for iSCSI and NVMe disks loaded, nothing given out"
fact "grep -E '^(target_core_mod|iscsi_target_mod|nvmet|nvmet_tcp) ' /proc/modules | cut -d' ' -f1; ls /sys/kernel/config/target /sys/kernel/config/nvmet/ports /sys/kernel/config/nvmet/subsystems; ss -Hltn | awk '{print \$4}'"
as plain run python3 -c "import socket;socket.create_connection(('127.0.0.1',3260),3)" + run python3 -c "import socket;socket.create_connection(('127.0.0.1',4420),3)" + run mkdir /sys/kernel/config/nvmet/ports/9
st storage-server iscsi open "an iSCSI disk server set up"
q=/sys/kernel/config/target/iscsi/iqn.2026-12.ap:x/tpgt_1; mkdir -p $q/np/127.0.0.1:3260; echo 1 > $q/enable; fact "ls /sys/kernel/config/target/iscsi; ss -Hltnp | awk '{print \$4,\$6}'"; as plain run python3 -c "import socket;socket.create_connection(('127.0.0.1',3260),3)"
echo 0 > $q/enable; rmdir $q/np/127.0.0.1:3260 $q /sys/kernel/config/target/iscsi/iqn.2026-12.ap:x
st storage-server nvme-tcp open "an NVMe disk server set up"
p=/sys/kernel/config/nvmet/ports/1; mkdir $p; echo ipv4 > $p/addr_adrfam; echo tcp > $p/addr_trtype; echo 4420 > $p/addr_trsvcid; echo 127.0.0.1 > $p/addr_traddr; s=/sys/kernel/config/nvmet/subsystems/ap; mkdir $s; echo 1 > $s/attr_allow_any_host; ln -s $s $p/subsystems/ap
fact "ls /sys/kernel/config/nvmet/ports; ss -Hltnp | awk '{print \$4,\$6}'"; as plain run python3 -c "import socket;socket.create_connection(('127.0.0.1',4420),3)"
st network-disk nvme-over-tcp open "a disk of another machine attached with NVMe over TCP"
truncate -s 16M /var/tmp/n.img; mkdir $s/namespaces/1; echo -n /var/tmp/n.img > $s/namespaces/1/device_path; echo 1 > $s/namespaces/1/enable; modprobe nvme-tcp; fact "ls -l /dev/nvme-fabrics"
as plain write /dev/nvme-fabrics transport=tcp,traddr=127.0.0.1,trsvcid=4420,nqn=ap; as root write /dev/nvme-fabrics transport=tcp,traddr=127.0.0.1,trsvcid=4420,nqn=ap; sleep 4
fact "for n in /sys/class/nvme/*; do echo \$(basename \$n) \$(cat \$n/transport); done; awk '{print \$3}' /proc/mounts | grep -c nvme; ls -l /dev/nvme*"
for n in /sys/class/nvme/*; do echo 1 > $n/delete_controller; done 2>/dev/null
st cluster-network loaded open "modprobe tipc and rds by root"
fact "grep -E '^(tipc|rds|rds_tcp) ' /proc/modules | cut -d' ' -f1"; as plain sock 30 4 + sock 30 1 + sock 21 5 + genl TIPCv2; as box sock 30 4 + sock 21 5; as plain --ns genlcmd TIPCv2 3

# --- devices that need no hardware
st wifi-card hwsim open "modprobe mac80211_hwsim radios=1: a radio made of software"
modprobe mac80211_hwsim radios=1; sleep 2; fact "ls /sys/class/ieee80211; grep -E '^(mac80211|mac80211_hwsim) ' /proc/modules | cut -d' ' -f1"
as plain genlcmd nl80211 1 0 dump + genlcmd nl80211 5 0 dump + there '/sys/class/ieee80211/*'; as plain --ns genlcmd MAC80211_HWSIM 4 1
st wifi-card moved-away open "the radio given to a container: gone from /sys/class/ieee80211 of the machine"
if command -v iw >/dev/null; then unshare -n sleep 60 & sleep 2; P=$(pgrep -fx 'sleep 60'); iw phy $(ls /sys/class/ieee80211 | head -1) set netns $P; sleep 2
fact "ls /sys/class/ieee80211 | wc -l; grep -E '^mac80211 ' /proc/modules | cut -d' ' -f1,3; nsenter -t $P -n iw phy | head -1"; kill $P; fi
st bluetooth-adapter vhci open "root holds /dev/vhci open: an adapter made of software"
modprobe hci_vhci; ls -l /dev/vhci | cut -c1-24; (exec 7<>/dev/vhci; printf '\377\000' >&7; sleep 25) & sleep 4; fact "ls /sys/class/bluetooth"; as plain bt hci + there '/sys/class/bluetooth/*'; as plain open /dev/vhci; as lab open /dev/vhci; wait
st sound-card dummy open "modprobe snd-dummy: a card made of software"
modprobe snd-dummy; sleep 3; fact "cat /proc/asound/cards; ls -l /dev/snd | awk '{print \$1,\$4,\$NF}'"; as lab open /dev/snd/pcmC0D0p w + ioc /dev/snd/controlC0 0x81785501 376; as plain open /dev/snd/pcmC0D0p w + open /dev/snd/controlC0
st usb-gadget dummy open "modprobe dummy_hcd: a machine that can act as a USB device"
modprobe dummy_hcd; sleep 2; fact "ls /sys/class/udc; grep -E '^(udc_core|libcomposite|dummy_hcd) ' /proc/modules | cut -d' ' -f1"; modprobe g_serial; sleep 4; fact "ls -l /dev/ttyACM* /dev/ttyGS*"; as plain open /dev/ttyGS0 + open /dev/ttyACM0; as plain --ns mount functionfs x; as plain run mkdir /sys/kernel/config/usb_gadget/x
st usb-gadget usbip open "modprobe usbip-vudc: the same over the network"; rmmod g_serial dummy_hcd; modprobe usbip-vudc; fact "ls /sys/class/udc"; rmmod usbip-vudc
st wpan-card hwsim open "modprobe mac802154_hwsim: a radio made of software"
modprobe mac802154_hwsim; modprobe ieee802154_socket; sleep 1; fact "ls /sys/class/ieee802154; ls /sys/class/net | grep wpan"; as plain sock 36 2 + sock 36 3
st rdma-card rxe open "rdma link add: an RDMA card made of software by root"
ip link add apd type dummy; ip link set apd up; modprobe rdma_rxe; as root rdmanew rxe apd; sleep 3; fact "ls /sys/class/infiniband; ls -l /dev/infiniband"; as plain rdmanew rxe lo + open /dev/infiniband/uverbs0; as plain --ns rdmanew rxe lo; as box rdmanew rxe lo
st md-raid loaded shut "modprobe raid1, nothing set up"; modprobe raid1; fact "cat /proc/mdstat; ls /dev/md* /sys/block | grep md"; as plain there '/dev/md*'
echo "F|parts loaded in this run|$(NEW)"
