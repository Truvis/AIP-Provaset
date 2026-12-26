#!/bin/bash
# build2.sh ubuntu2404|alma9: as build.sh, but without a docker image in between (saves room on the disk)
set -e
cd "$(dirname "$0")"; g=$1; t=images/tmp-$g; rm -rf "$t"; mkdir -p "$t"; cp common-guest.sh $g/setup.sh "$t/"
case $g in ubuntu2404) b=ubuntu:24.04; ln ../dl/linux-*6.8.0-163*.deb "$t/";; alma9) b=almalinux:9; ln ../dl/kernel-*741.38.1*.rpm "$t/";; esac
docker rm -f provaset-ap-x-$g >/dev/null 2>&1 || true
cp /root/.ccr/ca-bundle.crt "$t/ca.crt" 2>/dev/null || true
nice -n 15 docker run --name provaset-ap-x-$g -v "$PWD/$t:/ctx:ro" $b sh /ctx/setup.sh
nice -n 15 docker run --rm -i --name provaset-ap-mk-$g -v "$PWD/images:/i" provaset-ap-tools bash -c "
 set -e; mkdir /r; tar -C /r --exclude=ctx -xf -; rm -f /r/.dockerenv; : > /r/etc/resolv.conf; echo ap-$g > /r/etc/hostname
 cp -L \$(ls /r/boot/vmlinuz-* | tail -1) /i/$g.vmlinuz; cp \$(ls /r/boot/initrd* | tail -1) /i/$g.initrd; cp \$(ls /r/boot/config-* | tail -1) /i/$g.config
 m=\$(ls -d /r/usr/lib/modules/*/kernel | tail -1); m=\${m%/kernel}; mkdir -p /i/$g.modules; cp \$m/modules.{alias,dep,builtin,softdep,devname} /i/$g.modules/; (cd /r; cat etc/modprobe.d/*.conf usr/lib/modprobe.d/*.conf 2>/dev/null) > /i/$g.modules/modprobe.conf || true
 rm -rf /r/boot/*; s=\$((\$(du -sm /r | cut -f1)*13/10+300)); mkfs.ext4 -q -L aproot -d /r /tmp/x.img \${s}M; qemu-img convert -c -O qcow2 -o compression_type=zstd /tmp/x.img /i/$g.qcow2" < <(docker export provaset-ap-x-$g)
docker rm provaset-ap-x-$g >/dev/null; rm -rf "$t"; ls -la images; df -h / | tail -1
