#!/bin/bash
# build.sh <guest>: makes images/<guest>.qcow2, .vmlinuz, .initrd from <guest>/Dockerfile and the kernel packages in ../dl
set -e
cd "$(dirname "$0")"; g=$1; t=images/tmp-$g; rm -rf "$t"; mkdir -p "$t/ctx" images
cp "$g/Dockerfile" common-guest.sh "$t/ctx/"
case $g in
 debian13) ln ../dl/linux-image-6.12.122+deb13-amd64_6.12.122-1_amd64.deb "$t/ctx/linux-image.deb";;
 ubuntu2404) ln ../dl/linux-*6.8.0-163*.deb "$t/ctx/";;
 alma9) ln ../dl/kernel-*741.38.1*.rpm "$t/ctx/";;
esac
nice -n 15 docker build -q -t provaset-ap-guest-$g "$t/ctx"; rm -rf "$t/ctx"
docker rm -f provaset-ap-x-$g >/dev/null 2>&1 || true
docker create --name provaset-ap-x-$g provaset-ap-guest-$g true >/dev/null
nice -n 15 docker run --rm -i --name provaset-ap-mk-$g -v "$PWD/images:/i" provaset-ap-tools bash -c "
 set -e; mkdir /r; tar -C /r -xf -; rm -f /r/.dockerenv; : > /r/etc/resolv.conf; echo ap-$g > /r/etc/hostname
 cp -L \$(ls /r/boot/vmlinuz-* | tail -1) /i/$g.vmlinuz; cp \$(ls /r/boot/initr* | tail -1) /i/$g.initrd; cp \$(ls /r/boot/config-* | tail -1) /i/$g.config
 m=\$(ls -d /r/usr/lib/modules/* /r/lib/modules/* 2>/dev/null | tail -1); mkdir -p /i/$g.modules; cp \$m/modules.{alias,dep,builtin,softdep,devname} /i/$g.modules/; (cd /r; cat etc/modprobe.d/*.conf usr/lib/modprobe.d/*.conf 2>/dev/null) > /i/$g.modules/modprobe.conf || true
 rm -rf /r/boot/*; s=\$((\$(du -sm /r | cut -f1)*13/10+300)); mkfs.ext4 -q -L aproot -d /r /tmp/x.img \${s}M; qemu-img convert -c -O qcow2 -o compression_type=zstd /tmp/x.img /i/$g.qcow2" < <(docker export provaset-ap-x-$g)
docker rm provaset-ap-x-$g >/dev/null; docker rmi provaset-ap-guest-$g >/dev/null; rm -rf "$t"; ls -la images
