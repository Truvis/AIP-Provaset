#!/bin/bash
# Lab build driver: records wall time and exit status per image.
S=/tmp/claude-0/s/972188543131/scratchpad/gap-02-19-validation-lab-and-benchmark-estate
L=$S/logs/build_times.tsv
: > $L
b() { # name, context, args...
  name=$1; ctx=$2; shift 2
  t0=$(date +%s.%N)
  docker build --network host -t "lab/$name" "$@" "$S/lab/$ctx" > "$S/logs/build_$name.log" 2>&1
  rc=$?
  t1=$(date +%s.%N)
  printf '%s\t%s\t%.1f\n' "$name" "$rc" "$(echo "$t1 - $t0" | bc)" >> $L
}
# CVE-2024-6387
b ssh-vuln   debsnap --build-arg BASE=debian:bookworm-20240612-slim --build-arg SNAP=20240620T000000Z --build-arg PKGS="openssh-server=1:9.2p1-2+deb12u2 openssh-client=1:9.2p1-2+deb12u2 openssh-sftp-server=1:9.2p1-2+deb12u2"
b ssh-fixed  debsnap --build-arg BASE=debian:bookworm-20240612-slim --build-arg SNAP=20240705T000000Z --build-arg PKGS="openssh-server=1:9.2p1-2+deb12u3 openssh-client=1:9.2p1-2+deb12u3 openssh-sftp-server=1:9.2p1-2+deb12u3"
b ssh-vuln-lgt0 ssh-toggle --build-arg BASE=lab/ssh-vuln
# CVE-2024-47176
b cups-vuln  debsnap --build-arg BASE=debian:bookworm-20240904-slim --build-arg SNAP=20240920T000000Z --build-arg PKGS="cups-browsed=1.28.17-3 cups-daemon"
b cups-fixed debsnap --build-arg BASE=debian:bookworm-20240904-slim --build-arg SNAP=20241010T000000Z --build-arg PKGS="cups-browsed=1.28.17-3+deb12u1 cups-daemon"
b cups-vuln-off cups-toggle --build-arg BASE=lab/cups-vuln
# CVE-2021-23017 (official upstream images, vulnerable 1.20.0, fixed 1.20.1)
b nginx-vuln-on  nginx-on --build-arg BASE=nginx:1.20.0
b nginx-fixed-on nginx-on --build-arg BASE=nginx:1.20.1
# feature off twin is the unmodified upstream image (no resolver directive in default config)
t0=$(date +%s.%N); docker pull nginx:1.20.0 > $S/logs/build_nginx-vuln-off.log 2>&1; rc=$?; docker tag nginx:1.20.0 lab/nginx-vuln-off; t1=$(date +%s.%N)
printf '%s\t%s\t%.1f\n' nginx-vuln-off "$rc" "$(echo "$t1 - $t0" | bc)" >> $L
# backport-patched twin: Debian bullseye nginx 1.18.0-6.1 (upstream range says vulnerable, Debian patched)
b nginx-backport debsnap --build-arg BASE=debian:bullseye-20211011-slim --build-arg SUITE=bullseye --build-arg SNAP=20211015T000000Z --build-arg PKGS="nginx-light=1.18.0-6.1"
cat $L
