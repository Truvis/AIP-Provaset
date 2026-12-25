#!/bin/sh
# Host keys are created at first start, never at build time, so no private key
# is stored in an image layer. The server detaches, as it does when somebody
# starts it by hand.
set -eu
mkdir -p /run/sshd
ssh-keygen -A >/dev/null
/usr/sbin/sshd-mgmt -p 2222
exec sleep infinity
