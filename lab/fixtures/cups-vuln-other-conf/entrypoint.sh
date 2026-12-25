#!/bin/sh
# Starts cupsd and then cups-browsed with a file of its own, as a drop-in of the
# unit would. The rest is common/cups-entrypoint.sh.
trap 'exit 0' TERM INT

mkdir -p /run/cups
/usr/sbin/cupsd
i=0
while [ ! -S /run/cups/cups.sock ] && [ "$i" -lt 50 ]; do
    sleep 0.1
    i=$((i + 1))
done

/usr/sbin/cups-browsed -c /etc/cups/cups-browsed-office.conf >>/var/log/lab-cups-browsed.log 2>&1 &
wait "$!"

while :; do
    sleep 3600 &
    wait "$!"
done
