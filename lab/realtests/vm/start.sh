#!/bin/bash
# start.sh <guest>-<kernel> <private key>: starts a fresh copy of a guest in a container and
# prints the address. ssh answers there on port 2222, for root and for the account scan.
# debian12-old, debian12-new, debian13-new. RT_VM_DIR has what build.sh made.
set -e
cd "$(dirname "$0")"
dir=${RT_VM_DIR:-$PWD/images}; g=${1%-*}; k=${1#*-}; n=provaset-rt-vm-$1
[ -f "$dir/$g.qcow2" ] || ./build.sh "$g" "$dir" >&2
docker rm -f "$n" >/dev/null 2>&1 || true
# Ten times as fast where the computer lets a container use its virtualisation, as GitHub's do.
kvm=; [ -w /dev/kvm ] && kvm="--device /dev/kvm"
docker run -d --name "$n" $kvm --cpus 2 -v "$dir:/i:ro" provaset-rt-tools sh -c "echo '$(cat "$2.pub")' > /tmp/key.img; truncate -s 4096 /tmp/key.img
 exec nice -n 15 qemu-system-x86_64 -m 1024 -smp 2 -accel kvm -accel tcg,thread=multi -display none -vga none -nodefaults -kernel /i/$g-$k.vmlinuz -initrd /i/$g-$k.initrd \
 -append 'root=LABEL=rtroot rw console=ttyS0 quiet net.ifnames=0 audit=1 audit_backlog_limit=8192' -drive file=/i/$g.qcow2,if=virtio,snapshot=on -drive file=/tmp/key.img,format=raw,if=virtio,readonly=on \
 -serial stdio -device virtio-net-pci,netdev=n0 -netdev user,id=n0,restrict=on,hostfwd=tcp::2222-:22" >/dev/null
a=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$n")
for _ in $(seq 1 240); do
  if ssh -F none -i "$2" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 -o LogLevel=ERROR "root@$a" 'systemctl is-system-running --wait >/dev/null 2>&1; uname -r' >&2 2>/dev/null; then echo "$a"; exit 0; fi
  sleep 2
done
echo "the guest $1 did not start" >&2; docker logs --tail 30 "$n" >&2; exit 1
