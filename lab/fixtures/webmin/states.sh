#!/bin/sh
# Puts one state of CVE-2019-15107 into the image (build time only).
#
# usage: states.sh <state>
#
# The names are the ids of content/dossiers/CVE-2019-15107/states.yaml, or
# close to them. The installer has written "passwd_mode=0".
#
# userdb is a real setting of Webmin that holds the password of a database
# account. Its value here is a marker. It must not show up in a report, and
# lab/e2e.py searches for it.
set -eu
conf=/etc/webmin/miniserv.conf

test "$(grep -c passwd_mode "$conf")" = 1
grep -qx 'passwd_mode=0' "$conf"
echo 'userdb=mysql://webmin:lab-marker-secret@db.lab.invalid/webmin' >> "$conf"

without() { sed -i '/passwd_mode/d' "$conf"; }
# Every further line of the state, in printf notation.
lines() { without; printf "$1" >> "$conf"; }

case $1 in
    default) ;;
    on)                    lines 'passwd_mode=2\n' ;;
    allow)                 lines 'passwd_mode=1\n' ;;
    line-removed)          without ;;
    # Webmin compares the value as a number.
    leading-zero)          lines 'passwd_mode=02\n' ;;
    decimal)               lines 'passwd_mode=2.0\n' ;;
    semicolon)             lines 'passwd_mode=2;\n' ;;
    comment-after)         lines 'passwd_mode=2 # note\n' ;;
    blank-and-return)      lines 'passwd_mode= 2\r\n' ;;
    # The last line wins.
    twice-on-last)         lines 'passwd_mode=0\npasswd_mode=2\n' ;;
    twice-off-last)        lines 'passwd_mode=2\npasswd_mode=0\n' ;;
    # Webmin does not know the key in upper case.
    upper-case-second)     lines 'passwd_mode=2\nPASSWD_MODE=0\n' ;;
    file-missing)          rm "$conf" ;;
    # Found by the breaker: the altered script also serves another configuration.
    # A second instance with a directory of its own.
    second-instance)
        without
        cp -a /etc/webmin /etc/webmin-b
        sed -i -e 's|/etc/webmin|/etc/webmin-b|g' -e 's|^port=.*|port=10001|' -e 's|^listen=.*|listen=10001|' \
            /etc/webmin-b/miniserv.conf /etc/webmin-b/start
        sed -i 's|^passwd_file=|passwd_mode=2\n&|' /etc/webmin-b/miniserv.conf
        ;;
    # The start script names another file.
    other-file-in-start)
        sed 's/^passwd_mode=0$/passwd_mode=2/' "$conf" > /etc/webmin/public.conf
        chmod 0600 /etc/webmin/public.conf
        without
        sed -i "s|$conf|/etc/webmin/public.conf|" /etc/webmin/start
        ;;
    # What is left of an installation that no package manager knows, as after
    # an installation from the tar archive.
    no-package-entry)      rpm -e --justdb --nodeps --noscripts webmin ;;
    *)
        echo "unknown state: $1" >&2
        exit 2
        ;;
esac
