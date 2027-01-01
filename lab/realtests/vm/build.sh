#!/bin/bash
# build.sh <debian12|debian13> <directory>: makes the disk and the kernels of a guest, about
# 300 MB. Nothing in it is a secret, and it starts only inside of a container.
set -e
cd "$(dirname "$0")"
g=$1; out=$2; mkdir -p "$out"
nice -n 15 docker build -q -t provaset-rt-tools -f tools.Dockerfile . >/dev/null
nice -n 15 docker build -q -t "provaset-rt-guest-$g" -f "$g.Dockerfile" . >/dev/null
docker rm -f "provaset-rt-x-$g" >/dev/null 2>&1 || true
docker create --name "provaset-rt-x-$g" "provaset-rt-guest-$g" true >/dev/null
docker export "provaset-rt-x-$g" | nice -n 15 docker run --rm -i --name "provaset-rt-mk-$g" -v "$out:/i" provaset-rt-tools bash -c "
 set -e; mkdir /r; tar -C /r -xf -; rm -f /r/.dockerenv; : > /r/etc/resolv.conf; echo rt-$g > /r/etc/hostname
 for f in /r/keep/*; do cp \$f /i/$g-\$(basename \$f); done; rm -rf /r/keep
 s=\$((\$(du -sm /r | cut -f1)*13/10+200)); mkfs.ext4 -q -L rtroot -d /r /tmp/x.img \${s}M; qemu-img convert -c -O qcow2 -o compression_type=zstd /tmp/x.img /i/$g.qcow2"
docker rm "provaset-rt-x-$g" >/dev/null
docker rmi "provaset-rt-guest-$g" >/dev/null
ls -la "$out"
