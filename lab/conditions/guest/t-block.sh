# What keeps a part from being loaded, on a machine where nobody has asked for it yet.
fact "cat /proc/cmdline; cut -d' ' -f1 /proc/modules | grep -cE '^(sctp|can|xt_u32)$'"
T() { as plain sock 2 1 132 + sock 2 5 132 + sock 10 1 132; as plain --ns sock 2 1 132; as box sock 2 1 132; as plain module sctp; }
for w in "install-false:install sctp /bin/false" "install-true:install sctp /bin/true" "blacklist-other-name:blacklist sctp"; do
 echo "${w#*:}" > /etc/modprobe.d/ap.conf; st part-blocked sctp-${w%%:*} shut "modprobe.d: ${w#*:}"; T; done
st part-blocked sctp-by-name open "blacklist sctp, and root asks for it by its own name"; as root run modprobe sctp + module sctp
I="env XTABLES_LOCKFILE=/tmp/xl iptables-legacy -A INPUT -m u32 --u32 0=0 -j ACCEPT"
st part-blocked u32-blacklist-own-name open "blacklist xt_u32: the firewall asks for it by its own name, for an account in a space of its own"
echo 'blacklist xt_u32' > /etc/modprobe.d/ap.conf; rm -f /tmp/xl; as plain --ns run $I; as plain module xt_u32
st part-blocked can-nothing-before shut "install can /bin/false"; echo 'install can /bin/false' > /etc/modprobe.d/ap.conf; as plain sock 29 3 1 + module can
st part-blocked loading-off shut "kernel.modules_disabled=1, no line in modprobe.d"; rm -f /etc/modprobe.d/ap.conf; sysctl -q -w kernel.modules_disabled=1; fact "cat /proc/sys/kernel/modules_disabled"
as plain sock 29 3 1 + sock 2 2 115 + module can + module l2tp_core; as root run modprobe can + write /proc/sys/kernel/modules_disabled 0
