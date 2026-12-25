#!/bin/sh
# Entry point of the telnetd fixtures.
#
# LAB_START says who starts telnetd:
#   inetd         the packaged init script of inetutils-inetd
#   inetd-other   inetutils-inetd with /etc/my-inetd.conf on its command line
#   xinetd        the packaged init script of xinetd
#   systemd       systemd as PID 1, for a socket unit (privileged container)
#   none          nobody
# Each of them only listens. telnetd itself starts when somebody connects, and
# nothing in the lab does.
set -eu
case ${LAB_START:-none} in
    inetd) /etc/init.d/inetutils-inetd start ;;
    inetd-other) /usr/sbin/inetutils-inetd /etc/my-inetd.conf ;;
    xinetd) /etc/init.d/xinetd start ;;
    systemd)
        export container=docker
        exec /sbin/init
        ;;
    none) ;;
    *)
        echo "unknown LAB_START: $LAB_START" >&2
        exit 2
        ;;
esac
# The shell stays and waits, so that it reaps the parents of the daemons.
while :; do
    sleep 3600 &
    wait "$!"
done
