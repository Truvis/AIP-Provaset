# A program of BPF that root has loaded: what accounts do goes through it, and the kernel lists it for everybody.
P="python3 -c \"import socket;print(socket.socket(2,2).sendto(b'x',('127.0.0.1',9)),'byte sent')\""
L="awk '\$4==\"[bpf]\"{print \$3}' /proc/kallsyms | sort | uniq -c"
sh -c "$L" > $D/k0; fact "cat /proc/sys/kernel/unprivileged_bpf_disabled /proc/sys/net/core/bpf_jit_harden /proc/sys/net/core/bpf_jit_kallsyms"
st programs-of-bpf-loaded none shut "only those of systemd"; fact "cat $D/k0"; fact "runuser -u plain -- sh -c \"grep -c 'bpf_prog_' /proc/kallsyms\""; echo "A|plain|send a packet|in|$(runuser -u plain -- sh -c "$P" 2>&1 | tail -1)"; as plain bpfprog
st programs-of-bpf-loaded root open "root attaches a program to the group of every process"; fact "python3 $D/rootbpf.py on"; sh -c "$L" > $D/k1; fact "diff $D/k0 $D/k1"; fact "runuser -u plain -- grep -c ap_watch /proc/kallsyms"; fact "ls -l /proc/[0-9]*/fd 2>/dev/null | grep -c 'bpf-prog'; cat /proc/sys/kernel/unprivileged_bpf_disabled"
echo "A|plain|send a packet|no|$(runuser -u plain -- sh -c "$P" 2>&1 | tail -1)"; echo "A|box|send a packet|no|$(sh -c "$P" 2>&1 | tail -1)"
st programs-of-bpf-loaded taken-away shut "the program is taken away"; fact "python3 $D/rootbpf.py off"; sleep 2; sh -c "$L" > $D/k2; fact "diff $D/k0 $D/k2 && echo as before"; echo "A|plain|send a packet|in|$(runuser -u plain -- sh -c "$P" 2>&1 | tail -1)"
