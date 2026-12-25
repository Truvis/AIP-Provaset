#!/bin/sh
# Puts one state of CVE-2026-123158 into the image (build time only).
#
# usage: states.sh <state>
#
# The names are the ids of content/dossiers/CVE-2026-123158/states.yaml, or
# close to them. "lab-marker" is the account with the password hash. Its name
# must not show up in a report, and lab/e2e.py searches for it.
set -eu
main=/etc/ssh/sshd_config
dropin=/etc/ssh/sshd_config.d/10-local.conf
conf=/etc/conf.d/sshd

# Put a line in front of the packaged main file, above its Include.
first() { printf '%s\n' "$1" | cat - "$main" > /tmp/new && cat /tmp/new > "$main" && rm /tmp/new; }
# Replace the only active Include line of the packaged file.
instead_of_include() {
    test "$(grep -c '^Include ' "$main")" = 1
    printf '%s\n' "$1" > /tmp/new
    sed -i -e '/^Include /{r /tmp/new' -e 'd}' "$main"
    rm /tmp/new
}
last() { printf '%s\n' "$1" >> "$main"; }

case $1 in
    default | service-off) ;;

    # The first value wins, and the drop-in is read before the rest of the main file.
    set-yes-over-no)
        echo 'PasswordAuthentication yes' > "$dropin"
        last 'PasswordAuthentication no'
        ;;
    off-in-main-file)
        first 'PasswordAuthentication no'
        ;;
    off-no-include)
        instead_of_include 'PasswordAuthentication no'
        ;;
    match-in-dropin)
        printf '%s\n' 'PasswordAuthentication no' 'Match User lab-marker' '    PasswordAuthentication yes' > "$dropin"
        ;;
    match-in-main-file)
        first 'PasswordAuthentication no'
        last "$(printf 'Match Address 192.0.2.0/24\n    PasswordAuthentication yes')"
        ;;
    match-all)
        first 'PasswordAuthentication no'
        last "$(printf 'Match all\n    PasswordAuthentication yes')"
        ;;
    include-from-elsewhere)
        mkdir /etc/ssh/site
        echo 'PasswordAuthentication yes' > /etc/ssh/site/a.conf
        instead_of_include "$(printf 'Include /etc/ssh/site/*.conf\nPasswordAuthentication no')"
        ;;
    command-line-on)
        first 'PasswordAuthentication no'
        echo 'command_args="-o PasswordAuthentication=yes"' >> "$conf"
        ;;
    other-config-file)
        cp "$main" /etc/ssh/public_sshd_config
        first 'PasswordAuthentication no'
        echo 'cfgfile="/etc/ssh/public_sshd_config"' >> "$conf"
        ;;
    usepam-yes-without-pam-build)
        echo 'UsePAM yes' > "$dropin"
        ;;
    # Keyword in upper case, a tab, quotes, the value in upper case, a comment.
    spelling-off)
        instead_of_include "$(printf 'PASSWORDAUTHENTICATION\t"NO" # closed by the lab')"
        ;;
    # kv keeps the last value of a key, sshd the first one.
    set-twice)
        instead_of_include 'PasswordAuthentication yes'
        last 'PasswordAuthentication no'
        ;;
    authentication-methods)
        echo 'AuthenticationMethods publickey' > "$dropin"
        ;;
    # Only root can read the file that switches password logins on.
    unreadable-dropin)
        echo 'PasswordAuthentication yes' > "$dropin"
        chmod 0600 "$dropin"
        last 'PasswordAuthentication no'
        ;;
    *)
        echo "unknown state: $1" >&2
        exit 2
        ;;
esac
