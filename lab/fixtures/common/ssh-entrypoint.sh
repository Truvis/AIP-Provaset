#!/bin/sh
# Entry point of the OpenSSH fixtures.
# Host keys are created at first start, never at build time, so no private key
# is stored in an image layer. sshd then runs in the foreground and logs to
# the container log.
set -eu
mkdir -p /run/sshd
ssh-keygen -A >/dev/null
exec /usr/sbin/sshd -D -e
