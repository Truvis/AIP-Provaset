#!/bin/sh
# Starts sshd, waits until it answers, and only then writes the workaround. The
# pause is there because the start of a process and the time of a file are
# compared in whole seconds.
set -eu
mkdir -p /run/sshd
ssh-keygen -A >/dev/null
/usr/sbin/sshd
until ss -H -lnt | grep -q ':22 '; do sleep 1; done
sleep 3
cp /usr/local/share/lab/00-lab-logingracetime.conf /etc/ssh/sshd_config.d/00-lab-logingracetime.conf
touch /run/lab-late
exec sleep infinity
