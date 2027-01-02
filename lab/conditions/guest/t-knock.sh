# Two ordinary accounts ask for everything that the kernel can load by itself. What is loaded afterwards is what an account can have loaded.
NEW() { mods | comm -13 $D/m0 - | tr '\n' ' '; }
fact "find /dev -maxdepth 2 \( -type c -o -type b \) -exec stat -c '%f %G %t %T %n' {} + | sort -k5 | tr '\n' ';'"
fact "id plain; id lab"
fact "cut -d' ' -f1 /proc/modules | sort | tr '\n' ' '"
st part-loads-by-itself knock open "sockets, netlink, devices, file systems, links, filters, ciphers, lines, formats, also in a space of its own"
A=$(ls /lib/modules/*/modules.alias | tail -1)
for p in nodes sockets ciphers lines ns-disks ns-links ns-nft ns-xt ns-sockets; do mods > $D/m0; t0=$(date +%s)
 o=$(runuser -u plain -- timeout 500 python3 -SsE $D/knock.py $A $p 2>&1 | tail -2 | tr '\n' ' '); echo "A|plain|knock $p|in|$o $(( $(date +%s)-t0 )) s"; echo "F|loaded by plain with $p|$(NEW)"; done
mods > $D/m0; o=$(runuser -u lab -- timeout 300 python3 -SsE $D/knock.py $A nodes 2>&1 | tail -2); echo "A|lab|knock nodes|in|$o"; echo "F|loaded by lab with nodes|$(NEW)"
