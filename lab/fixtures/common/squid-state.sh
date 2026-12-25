#!/bin/sh
# Puts a Squid fixture into its state during the image build.
#
# usage: squid-state.sh <place> [rules file]
#
#   packaged       packaged configuration, unchanged
#   rules          squid.conf is the rules file
#   appended       packaged configuration with "email_err_data off" as last line
#   conf-d-off     packaged squid.conf, the setting is off in a conf.d file
#   conf-d-on      off in squid.conf, on in a conf.d file that is read later
#   unit-drop-in   off in squid.conf, a drop-in of the unit names another file
#   sysconfig      off in squid.conf, /etc/sysconfig/squid names another file
#   changed        Squid starts without the setting, then the file gets off
#   main-0640      off in squid.conf, which only root and the group can read
#   no-proxy       no proxy is installed
#
# Environment: LAB_START is the command that starts Squid in the background,
# LAB_GROUP the group of the packaged squid.conf.
#
# No client connects to any of these proxies.
set -eu

place=$1
rules=${2:-}
main=/etc/squid/squid.conf
other=/srv/proxy/squid.conf
lab=/usr/local/lib/lab
squid=${LAB_START:-/usr/sbin/squid -sYC}

mkdir -p "$lab"
start() { printf '%s\n' "$@" > "$lab/start"; }

# A field that can hold a secret. No report may show the value.
marker='cachemgr_passwd lab-marker-secret offline_toggle'
short='visible_hostname lab
http_port 3128
http_access deny all'

case $place in
    packaged)
        start "$squid"
        ;;
    rules)
        { cat "$rules"; echo "$marker"; } > "$main"
        start "$squid"
        ;;
    appended)
        echo 'email_err_data off' >> "$main"
        start "$squid"
        ;;
    conf-d-off)
        echo 'email_err_data off' > /etc/squid/conf.d/local.conf
        start "$squid"
        ;;
    conf-d-on)
        printf '%s\n' "$short" 'email_err_data off' 'include /etc/squid/conf.d/*.conf' > "$main"
        # The packaged file there uses an ACL of the packaged squid.conf.
        rm /etc/squid/conf.d/debian.conf
        printf '%s\n' 'email_err_data on' "$marker" > /etc/squid/conf.d/local.conf
        start "$squid"
        ;;
    unit-drop-in)
        printf '%s\n' "$short" 'email_err_data off' > "$main"
        mkdir -p /srv/proxy /etc/systemd/system/squid.service.d
        printf '%s\n' "$short" "$marker" > "$other"
        printf '%s\n' '[Service]' 'ExecStart=' "ExecStart=/usr/sbin/squid --foreground -sYC -f $other" \
            > /etc/systemd/system/squid.service.d/override.conf
        start "$squid -f $other"
        ;;
    sysconfig)
        printf '%s\n' "$short" 'email_err_data off' > "$main"
        printf '%s\n' "$short" "$marker" > /etc/squid/lab.conf
        chgrp squid /etc/squid/lab.conf && chmod 0640 /etc/squid/lab.conf
        printf '%s\n' 'SQUID_OPTS=""' 'SQUID_CONF="/etc/squid/lab.conf"' > /etc/sysconfig/squid
        start "$squid -f /etc/squid/lab.conf"
        ;;
    changed)
        printf '%s\n' "$short" "$marker" > "$lab/before.conf"
        printf '%s\n' "$short" "$marker" 'email_err_data off' > "$main"
        cp "$main" "$lab/after.conf"
        # Squid reads the file before the command returns to the shell.
        start "cat $lab/before.conf > $main" "$squid" \
              "until grep -q 'Accepting HTTP' /var/log/squid/cache.log 2>/dev/null; do sleep 0.2; done" \
              "cat $lab/after.conf > $main"
        ;;
    main-0640)
        printf '%s\n' "$short" "$marker" 'email_err_data off' > "$main"
        chgrp "${LAB_GROUP:-proxy}" "$main" && chmod 0640 "$main"
        start "$squid"
        ;;
    no-proxy)
        ;;
    *)
        echo "squid-state.sh: unknown place $place" >&2
        exit 2
        ;;
esac
