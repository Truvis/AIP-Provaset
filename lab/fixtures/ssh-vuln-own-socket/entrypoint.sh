#!/bin/sh
# Host keys are created at first start, never at build time, so no private key
# is stored in an image layer. systemd then takes over as PID 1.
set -eu
ssh-keygen -A >/dev/null
exec /sbin/init
