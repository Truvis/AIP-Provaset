# Doors that the first two parts left open: who can have which part loaded, what stops it, and the settings for networks, io_uring and MPTCP.
NEW() { mods | comm -13 $D/m0 - | tr '\n' ' '; }
mods > $D/m0
fact "find /dev -maxdepth 2 \( -type c -o -type b \) -exec stat -c '%f %G %t %T %n' {} + | sort -k5 | tr '\n' ';'"
fact "id plain; id lab"
fact "cut -d' ' -f1 /proc/modules | sort | tr '\n' ' '"

st part-loads-by-itself knock open "two ordinary accounts ask for everything that the kernel can load by itself: sockets, netlink, devices, file systems, links, filters, ciphers, lines, formats"
runuser -u plain -- timeout 700 python3 -SsE $D/knock.py /lib/modules/$(uname -r)/modules.alias 2>&1 | tail -4 | sed 's/^/A|plain|knock|in|/'
echo "F|loaded after plain|$(NEW)"; mods > $D/m1
runuser -u lab -- timeout 300 python3 -SsE $D/knock.py /lib/modules/$(uname -r)/modules.alias nodes 2>&1 | tail -4 | sed 's/^/A|lab|knock nodes|in|/'
echo "F|loaded after lab|$(mods | comm -13 $D/m1 - | tr '\n' ' ')"

drop() { for m in "$@"; do modprobe -r $m 2>/dev/null; done; }
drop sctp_diag xt_sctp sctp l2tp_ip6 l2tp_ip l2tp_ppp l2tp_eth l2tp_core can_raw can_bcm can_isotp can_j1939 can_gw can
for w in "install-false:install sctp /bin/false:shut" "install-true:install sctp /bin/true:shut" "blacklist-only:blacklist sctp:shut" "nothing::open"; do
 n=${w%%:*}; r=${w#*:}; s=${r##*:}; r=${r%:*}
 [ -n "$r" ] && echo "$r" > /etc/modprobe.d/ap.conf || rm -f /etc/modprobe.d/ap.conf
 st part-blocked sctp-$n $s "modprobe.d: ${r:-no line}"; drop sctp; fact "grep -c '^sctp ' /proc/modules"
 as plain sock 2 1 132 + sock 2 5 132 + sock 10 1 132 + module sctp; as plain --ns sock 2 1 132
done
st part-blocked blacklist-by-name open "blacklist xt_mark: the firewall asks for the part by its own name"
echo 'blacklist xt_mark' > /etc/modprobe.d/ap.conf; drop xt_mark; fact "grep -c '^xt_mark ' /proc/modules"
as plain --ns run iptables-nft -A INPUT -m mark --mark 1 -j ACCEPT + run iptables-legacy -A INPUT -m mark --mark 1 -j ACCEPT; as plain module xt_mark
st part-blocked install-can shut "modprobe.d: install can /bin/false"
echo 'install can /bin/false' > /etc/modprobe.d/ap.conf; drop can_raw can_bcm can_isotp can_j1939 can_gw can; as plain sock 29 3 1 + sock 29 2 2 + module can + module can_raw
st part-blocked install-l2tp shut "modprobe.d: install l2tp_core /bin/false"
echo 'install l2tp_core /bin/false' > /etc/modprobe.d/ap.conf; drop l2tp_ip6 l2tp_ip l2tp_ppp l2tp_eth l2tp_core; as plain sock 2 2 115 + genl l2tp + module l2tp_core + module l2tp_ip
st part-blocked can-and-l2tp open "the lines taken away"; rm -f /etc/modprobe.d/ap.conf; as plain sock 29 3 1 + sock 2 2 115 + module can + module l2tp_core

for w in "clone-1-max:1:1000:open" "clone-0:0:1000:shut" "max-0:1:0:shut"; do IFS=: read n a b s <<X
$w
X
 st own-networks-for-accounts $n $s "kernel.unprivileged_userns_clone=$a, user.max_user_namespaces=$b"
 sysctl -q -w kernel.unprivileged_userns_clone=$a 2>/dev/null; sysctl -q -w user.max_user_namespaces=$b
 fact "cat /proc/sys/kernel/unprivileged_userns_clone /proc/sys/user/max_user_namespaces"
 as plain --ns newlink dummy + sock 16 3 12 + subsys 10; as plain run unshare -Urn true + run unshare -n true + run ip link add apx type dummy
 as box sock 2 3 255 + run unshare -Urn true + run unshare -n true
done
st own-networks-for-accounts container-with-rights open "clone=0, and a container got CAP_NET_ADMIN"
sysctl -q -w user.max_user_namespaces=1000; sysctl -q -w kernel.unprivileged_userns_clone=0 2>/dev/null; B0=$BOX; BOX=$BOX,net_admin; as box newlink dummy apz + subsys 10; BOX=$B0; ip link del apz 2>/dev/null
sysctl -q -w kernel.unprivileged_userns_clone=1 2>/dev/null

for v in 0 1 2; do [ $v = 0 ] && s=open || s=shut; st iouring-for-accounts value-$v $s "kernel.io_uring_disabled=$v"; sysctl -q -w kernel.io_uring_disabled=$v; fact "cat /proc/sys/kernel/io_uring_disabled"; as plain iouring; as plain --ns iouring; as box iouring; as root iouring; done; sysctl -q -w kernel.io_uring_disabled=0
for v in 1 0; do [ $v = 1 ] && s=open || s=shut; st mptcp-on value-$v $s "net.mptcp.enabled=$v"; sysctl -q -w net.mptcp.enabled=$v; fact "cat /proc/sys/net/mptcp/enabled"; as plain sock 2 1 262; as plain --ns sock 2 1 262; as box sock 2 1 262; done

X0='import os,sys;f=os.open(sys.argv[1]+"/f",os.O_RDWR|os.O_CREAT);[os.pwrite(f,b"y"*4096,4096*i*3) for i in range(20)];os.fsync(f);os.close(f);print("written")'
for o in default ^extent,^64bit; do [ $o = default ] && s=shut || s=open; st ext4-no-extents $o $s "mkfs.ext4 ${o#default}"; rm -f /var/tmp/n.img; truncate -s 64M /var/tmp/n.img; if [ $o = default ]; then mkfs.ext4 -q -F /var/tmp/n.img; else mkfs.ext4 -q -F -O $o /var/tmp/n.img; fi; mkdir -p /mnt/n; mount -o loop /var/tmp/n.img /mnt/n; chmod 777 /mnt/n
 fact "dumpe2fs -h /var/tmp/n.img 2>/dev/null | grep 'Filesystem features'"; runuser -u plain -- python3 -c "$X0" /mnt/n | sed 's/^/A|plain|write a file with holes|in|/'; fact "lsattr /mnt/n/f; filefrag -v /mnt/n/f | tail -2"; umount /mnt/n; done

st gpio-chip sim open "modprobe gpio-sim, two lines made by root"
modprobe gpio-sim; mount -t configfs c /sys/kernel/config 2>/dev/null; g=/sys/kernel/config/gpio-sim/ap; mkdir -p $g/b && echo 2 > $g/b/num_lines && echo 1 > $g/live; sleep 1
fact "ls -l /dev/gpiochip*; ls /sys/bus/gpio/devices"; as plain there '/dev/gpiochip*' + open /dev/gpiochip0 r; as root open /dev/gpiochip0 r; echo 0 > $g/live; rmdir $g/b $g
st trace-files instance-shut shut "the folder shut for others, one instance given to an account"
mkdir /sys/kernel/tracing/instances/ap; chown -R lab /sys/kernel/tracing/instances/ap; fact "stat -c '%a %U %n' /sys/kernel/tracing /sys/kernel/tracing/instances/ap"; as lab ls /sys/kernel/tracing/instances/ap; rmdir /sys/kernel/tracing/instances/ap
st part-blocked loading-off shut "kernel.modules_disabled=1"; drop sctp; sysctl -q -w kernel.modules_disabled=1; fact "cat /proc/sys/kernel/modules_disabled"; as plain sock 2 1 132 + module sctp; as root run modprobe sctp
