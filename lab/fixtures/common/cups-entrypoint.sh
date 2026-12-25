#!/bin/sh
# Entry point of the cups-browsed fixtures that run without systemd.
#
# Starts cupsd, then cups-browsed in the foreground the way its unit file
# does. Builds that have nothing to listen for (the fixed package and the
# feature-off configuration, without Avahi) let cups-browsed exit. The
# container then stays up so its files and sockets can still be inspected.
# The shell waits for the child, so an exited cups-browsed is reaped and does
# not linger as a zombie in the process list.
log=/var/log/lab-cups-browsed.log
trap 'exit 0' TERM INT

mkdir -p /run/cups
/usr/sbin/cupsd
i=0
while [ ! -S /run/cups/cups.sock ] && [ "$i" -lt 50 ]; do
    sleep 0.1
    i=$((i + 1))
done

/usr/sbin/cups-browsed >>"$log" 2>&1 &
wait "$!"
echo "cups-browsed exited with status $?" >>"$log"

while :; do
    sleep 3600 &
    wait "$!"
done
