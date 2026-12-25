#!/bin/bash
# private mount namespace: same path strings, traversable for uid 1000
S=/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-newcomer
exec unshare -m bash -c '
mount --bind '$S'/nr /mnt
mount -t tmpfs -o mode=0755 tmpfs /tmp/claude-0
mkdir -p '$S'/nr
mount --bind /mnt '$S'/nr
umount /mnt
cd '$S'/nr/vscan
exec setpriv --reuid 1000 --regid 1000 --groups 996 env -i PATH="$PATH" HOME='$S'/nr/home TMPDIR='$S'/nr/tmp GOMODCACHE='$S'/nr/gomod GOCACHE='$S'/nr/gocache HTTPS_PROXY="$HTTPS_PROXY" NO_PROXY="$NO_PROXY" SSL_CERT_FILE='$S'/nr/ca.crt PIP_CERT='$S'/nr/ca.crt bash "$@"
' nonroot "$@"
