#!/bin/bash
# run.sh <guest> <test> [more qemu arguments]: starts a fresh copy of the guest, runs guest/t-<test>.sh in it, keeps out/<guest>-<test>.txt
# AP_APPEND adds to the kernel command line, AP_MEM sets the memory (MB), AP_VGA the screen, AP_NAME another name for the result.
cd "$(dirname "$0")"; g=$1; t=$2; shift 2; n=${AP_NAME:-$t}; o=out/$g-$n; mkdir -p out; rm -f $o.*
tar -C guest -cf $o.tar .; : > $o.txt; chmod 666 $o.txt
start=$(date +%s)
docker run --rm -i --name provaset-ap-vm-$g-$n --network none --cpus 2 -v "$PWD:/l" provaset-ap-tools nice -n 15 bash -c "
 cp /l/out/$g-$n.tar /tmp/t.tar; exec qemu-system-x86_64 -name ap -m ${AP_MEM:-1536} -smp 2 -accel tcg,thread=multi -no-reboot -display none -vga ${AP_VGA:-std} \
 -kernel /l/images/$g.vmlinuz -initrd /l/images/$g.initrd -append 'root=LABEL=aproot rw console=ttyS0 quiet systemd.show_status=0 net.ifnames=0 aptest=$t ${AP_APPEND:-}' \
 -drive file=/l/images/$g.qcow2,if=virtio,snapshot=on -drive file=/tmp/t.tar,format=raw,if=virtio,readonly=on \
 -serial file:/l/$o.console -serial file:/l/$o.txt -monitor unix:/tmp/mon,server,nowait -nodefaults -device virtio-net-pci,netdev=n0 -netdev user,id=n0,restrict=on $*" &
p=$!; seen=0
while kill -0 $p 2>/dev/null; do
  c=$(grep -c '^HOST|' $o.txt); while [ "$seen" -lt "$c" ]; do seen=$((seen+1)); q=$(grep '^HOST|' $o.txt | sed -n "${seen}p" | cut -d'|' -f2-); echo "host does: $q"; echo "$q" | docker exec -i provaset-ap-vm-$g-$n socat - UNIX-CONNECT:/tmp/mon >> $o.mon 2>&1; done
  sleep 1; [ $(( $(date +%s)-start )) -gt ${AP_LIMIT:-900} ] && { echo TIME; docker kill provaset-ap-vm-$g-$n >/dev/null; }
done; rm -f $o.tar
echo "$g $n: $(( $(date +%s)-start )) s, $(grep -c '^A|' $o.txt) answers, $(grep -c '^@@' $o.txt) states, $(tail -1 $o.txt)"
