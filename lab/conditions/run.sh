#!/bin/bash
# run.sh <directory of build.sh> <part> <file for the answers>: starts a fresh copy of the guest, runs guest/t-<part>.sh in it as root,
# and keeps what came back. The guest has no network, and nothing of it stays. Without /dev/kvm it takes ten times as long.
set -uo pipefail
cd "$(dirname "$0")" || exit 2
images=$(cd "$1" && pwd); part=$2; out=$3; mkdir -p "$(dirname "$out")"; touch "$out"; out=$(cd "$(dirname "$out")" && pwd)/$(basename "$out")
test=$part; more=; memory=1536; screen=std; processor=max; words=; before=true
case $part in
  block-start) test=block; words='module_blacklist=sctp' ;;
  devices) words='security=selinux selinux=1 memmap=128M!1G'; memory=2560; screen=vmware; processor=max,-svm,-vmx
    before='truncate -s 64M /tmp/nvme.img'; more='-drive file=/tmp/nvme.img,if=none,id=nv,format=raw -device nvme,drive=nv,serial=ap -device qemu-xhci,id=x' ;;
  usb) more='-device qemu-xhci,id=x -audiodev none,id=a0' ;;
  ways) before='mkdir -p /tmp/folder && chmod 777 /tmp/folder && (/usr/libexec/virtiofsd --socket-path=/tmp/vfs --shared-dir /tmp/folder --sandbox none >/tmp/vfs.log 2>&1 &) && sleep 2'
    more='-object memory-backend-memfd,id=mem,size=1536M,share=on -numa node,memdev=mem -chardev socket,id=vfs,path=/tmp/vfs -device vhost-user-fs-pci,chardev=vfs,tag=apfs' ;;
esac
[ -f "guest/t-$test.sh" ] || { echo "no part $part" >&2; exit 2; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT; chmod 755 "$work"
tar -C guest -cf "$work/t.tar" .; : > "$work/out"; : > "$work/console"; chmod 666 "$work/out" "$work/console"
kvm=(); [ -w /dev/kvm ] && kvm=(--device /dev/kvm)
name=provaset-cond-vm-$part; docker rm -f "$name" >/dev/null 2>&1 || true
start=$SECONDS
docker run -d --name "$name" "${kvm[@]}" --network none -v "$images:/i:ro" -v "$work:/w" provaset-cond-tools nice -n 15 bash -c "$before
 exec qemu-system-x86_64 -name ap -m $memory -smp 2 -cpu $processor -accel kvm -accel tcg,thread=multi -no-reboot -nodefaults -display none -vga $screen \
 -kernel /i/vmlinuz -initrd /i/initrd -append 'root=LABEL=aproot rw console=ttyS0 quiet systemd.show_status=0 net.ifnames=0 aptest=$test $words' \
 -drive file=/i/guest.qcow2,if=virtio,snapshot=on -drive file=/w/t.tar,format=raw,if=virtio,readonly=on \
 -serial file:/w/console -serial file:/w/out -monitor unix:/tmp/mon,server,nowait -device virtio-net-pci,netdev=n0 -netdev user,id=n0,restrict=on $more" >/dev/null || exit 2
seen=0
while [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ]; do
  # What only the host can do: a plug. The guest asks for it in a line of its answers.
  there=$(grep -a -c '^HOST|' "$work/out")
  while [ "$seen" -lt "$there" ]; do
    seen=$((seen + 1)); ask=$(grep -a '^HOST|' "$work/out" | sed -n "${seen}p" | cut -d'|' -f2-)
    echo "$ask" | docker exec -i "$name" socat - UNIX-CONNECT:/tmp/mon >/dev/null
  done
  sleep 1
  [ $((SECONDS - start)) -gt "${COND_LIMIT:-2400}" ] && { echo "$part: no end after $((SECONDS - start)) seconds" >&2; docker kill "$name" >/dev/null; }
done
docker logs --tail 20 "$name" >&2; docker rm "$name" >/dev/null
tr -d '\000' < "$work/out" > "$out"
echo "$part: $((SECONDS - start)) s, $(grep -a -c '^@@' "$out") states, $(grep -a -c '^A|' "$out") answers, $(grep -a '^END|' "$out")"
if ! grep -a -q '^END|' "$out"; then tail -c 3000 "$work/console" >&2; exit 1; fi
