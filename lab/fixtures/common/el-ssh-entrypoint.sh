#!/bin/sh
# Entry point of the RHEL OpenSSH fixtures.
#
# LAB_START says how sshd is started:
#   unit     what sshd.service does, without systemd: the environment files
#            the unit names, in their order, then its ExecStart line. The unit
#            is read here and not copied, so the options are the packaged ones
#   systemd  systemd as PID 1 (needs a privileged container)
# Host keys are made at start, so no private key is stored in an image layer.
set -e
if [ "${LAB_START:-unit}" = systemd ]; then
    export container=docker
    exec /sbin/init
fi
unit=/usr/lib/systemd/system/sshd.service
for type in rsa ecdsa ed25519; do
    /usr/libexec/openssh/sshd-keygen "$type"
done
for file in $(sed -n 's/^EnvironmentFile=-\{0,1\}//p' "$unit"); do
    if [ -r "$file" ]; then . "$file"; fi
done
command=$(sed -n 's/^ExecStart=//p' "$unit")
eval "exec $command"
