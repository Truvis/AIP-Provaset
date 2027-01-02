# Ways into a flaw that two readers of 6.12.124-1 found beside the one that was known: FUSE without a space of users, TLS that is
# loaded already, IPv6 in a network of its own, folders of the host, a VRF, and the load balancer of the kernel.
USERNS() { sysctl -q -w kernel.unprivileged_userns_clone=$1; fact "cat /proc/sys/kernel/unprivileged_userns_clone"; }
fact "stat -c '%a %U %n' /usr/bin/fusermount3; stat -c '%a %n' /dev/fuse"
st fuse-tools-installed userns-open open "accounts may make a space of users"; USERNS 1; as plain --ns fuse; as plain fuse
st fuse-tools-installed userns-shut-tools-there open "kernel.unprivileged_userns_clone=0, and fuse3 is installed"; USERNS 0; as plain --ns fuse; as plain fuse + fusermount /tmp/apf
st fuse-tools-installed userns-shut-no-tools shut "kernel.unprivileged_userns_clone=0, and the tools are taken away"; mv /usr/bin/fusermount3 /root/fm3; as plain --ns fuse; as plain fuse + fusermount /tmp/apf; as box fuse; as root fuse; mv /root/fm3 /usr/bin/fusermount3

modprobe -r bonding tls 2>/dev/null
st parts-that-only-root-loads tls-not-loaded shut "kernel.unprivileged_userns_clone=0, and the part tls is not loaded"; fact "grep -c '^tls ' /proc/modules"; as plain ulp tls + module tls; as box ulp tls; as plain --ns ulp tls; as plain run ip link add apb type bond + module tls
st parts-that-only-root-loads tls-loaded open "kernel.unprivileged_userns_clone=0, and root has made a bond: it brings tls with it"; ip link add apb type bond; fact "grep -E '^(tls|bonding) ' /proc/modules | cut -d' ' -f1"; as plain ulp tls; as box ulp tls; ip link del apb; modprobe -r bonding tls
st parts-that-only-root-loads tls-by-an-account open "kernel.unprivileged_userns_clone=1, and nobody has loaded tls"; USERNS 1; fact "grep -c '^tls ' /proc/modules"; as plain --ns run ip link add apb type bond + module tls; as plain ulp tls; modprobe -r bonding tls

for v in 0 1; do [ $v = 0 ] && s=open || s=shut; st ipv6-on value-$v $s "net.ipv6.conf.all.disable_ipv6=$v, and no own networks for accounts"; USERNS 0; sysctl -q -w net.ipv6.conf.all.disable_ipv6=$v; sleep 1; fact "cat /proc/sys/net/ipv6/conf/all/disable_ipv6 /proc/sys/net/ipv6/conf/lo/disable_ipv6"; as plain ipv6; as plain --ns ipv6; as root ipv6; done
st ipv6-on own-network open "net.ipv6.conf.all.disable_ipv6=1, and accounts may make a network of their own"; USERNS 1; as plain ipv6; as plain --ns ipv6; sysctl -q -w net.ipv6.conf.all.disable_ipv6=0

st vrf-set-up none shut "nothing set up"; USERNS 0; fact "grep -c '^vrf ' /proc/modules"; as plain run ip link add apv type vrf table 10 + module vrf
st vrf-set-up by-an-account shut "an account makes one in a network of its own: the part is loaded, and the network of the machine has none"; USERNS 1; as plain --ns run ip link add apv type vrf table 10; fact "grep -E '^vrf ' /proc/modules | cut -d' ' -f1; ip -br link show type vrf"; modprobe -r vrf
st vrf-set-up by-root open "root makes one"; ip link add apv type vrf table 10; fact "grep -E '^vrf ' /proc/modules | cut -d' ' -f1; ip -br link show type vrf | cut -d' ' -f1"; ip link del apv

st load-balancer-set-up none shut "the part is not loaded"; fact "cat /proc/net/ip_vs; grep -c '^ip_vs ' /proc/modules"
st load-balancer-set-up loaded shut "the part is loaded, and there is no service"; modprobe ip_vs; fact "cat /proc/net/ip_vs"
python3 -c "
import socket
s=socket.create_server(('127.0.0.1',2222))
while 1: c=s.accept()[0]; c.sendall(b'hello'); c.close()" & P=$!; sleep 1
Q="import socket;print(socket.create_connection(('127.0.0.1',81),5).recv(8))"
as plain run python3 -c "$Q"
st load-balancer-set-up service open "root sets up a service: what an account sends goes through it"; ipvsadm -A -t 127.0.0.1:81 -s rr; ipvsadm -a -t 127.0.0.1:81 -r 127.0.0.1:2222 -m; fact "cat /proc/net/ip_vs"; as plain run python3 -c "$Q"; fact "ipvsadm -Ln --stats | tail -1"; ipvsadm -C; kill $P

st folders-of-the-host none shut "the host gives a folder, and nobody has mounted it"; fact "awk '{print \$3}' /proc/mounts | grep -c virtiofs; ls /sys/bus/virtio/drivers/virtiofs 2>/dev/null"; as plain mount virtiofs apfs /mnt; as plain --ns mount virtiofs apfs /mnt; as box mount virtiofs apfs /mnt; as lab run mount -t virtiofs apfs /mnt
st folders-of-the-host mounted open "root has mounted it"; mkdir -p /mnt/v; as root run mount -t virtiofs apfs /mnt/v; fact "awk '{print \$3}' /proc/mounts | grep -c virtiofs"; as plain run touch /mnt/v/f + ls /mnt/v; umount /mnt/v
