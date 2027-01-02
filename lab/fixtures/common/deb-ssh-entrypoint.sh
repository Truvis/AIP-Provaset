#!/bin/sh
# Entry point of the Debian fixtures that say how sshd is started.
#
# LAB_START:
#   run    sshd in the foreground
#   none   sshd does not run. Host keys exist, as after an installation, and
#          /run/sshd does not, because only the unit makes it
# Host keys are made at start, so no private key is stored in an image layer.
set -eu
if [ -x /usr/sbin/sshd ]; then ssh-keygen -A >/dev/null; fi
if [ "${LAB_START:-run}" = run ]; then
    mkdir -p /run/sshd
    exec /usr/sbin/sshd -D -e
fi
exec sleep infinity
