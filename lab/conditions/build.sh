#!/bin/bash
# build.sh <build of the kernel> <directory>: makes the disk, the kernel and the first disk in memory of a guest, about 700 MB.
# Nothing in it is a secret, and it starts only inside of a container without a network.
set -euo pipefail
cd "$(dirname "$0")"
build=$1; out=$2; mkdir -p "$out"; out=$(cd "$out" && pwd)
[[ $build =~ ^[0-9.]+-[0-9]+$ ]] || { echo "no build of the kernel: $build" >&2; exit 2; }
context=$(mktemp -d); trap 'rm -rf "$context"' EXIT
cp guest-setup.sh "$context/"
nice -n 15 docker build -q -t provaset-cond-tools - < tools.Dockerfile >/dev/null
nice -n 15 docker build -q -t provaset-cond-guest --build-arg "BUILD=$build" -f debian13.Dockerfile "$context" >/dev/null
docker rm -f provaset-cond-x >/dev/null 2>&1 || true
docker create --name provaset-cond-x provaset-cond-guest true >/dev/null
# shellcheck disable=SC2016 # the variables are those of the shell inside
docker export provaset-cond-x | nice -n 15 docker run --rm -i --name provaset-cond-mk -v "$out:/i" provaset-cond-tools bash -c '
 set -e; mkdir /r; tar -C /r -xf -; rm -f /r/.dockerenv; : > /r/etc/resolv.conf; echo ap-debian13 > /r/etc/hostname
 cp -L /r/boot/vmlinuz-* /i/vmlinuz; cp /r/boot/initrd.img-* /i/initrd; cp /r/boot/config-* /i/config; rm -rf /r/boot/*
 s=$(($(du -sm /r | cut -f1)*13/10+300)); mkfs.ext4 -q -L aproot -d /r /tmp/x.img ${s}M; qemu-img convert -O qcow2 /tmp/x.img /i/guest.qcow2'
docker rm provaset-cond-x >/dev/null
docker rmi provaset-cond-guest >/dev/null
ls -la "$out"
