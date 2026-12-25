#!/bin/sh
# Puts one state of CVE-2026-123158 with the PAM or Kerberos build into the
# image (build time only).
#
# usage: states.sh <state>
#
# The names are the ids of content/dossiers/CVE-2026-123158/states.yaml, or
# close to them.
set -eu
main=/etc/ssh/sshd_config
dropin=/etc/ssh/sshd_config.d/10-local.conf
conf=/etc/conf.d/sshd

case $1 in
    usepam-yes)
        echo 'UsePAM yes' > "$dropin"
        ;;
    # UsePAM is not set, which means "no" for this build.
    usepam-not-set)
        echo 'SSHD_BINARY="/usr/sbin/sshd.pam"' >> "$conf"
        ;;
    # The init script of Alpine 3.21 looks for "UsePAM yes" at the start of a
    # line, in this spelling. sshd itself accepts any case.
    usepam-lower-case)
        printf '%s\n' 'usepam yes' | cat - "$main" > /tmp/new && cat /tmp/new > "$main" && rm /tmp/new
        ;;
    gssapi)
        echo 'GSSAPIAuthentication yes' > "$dropin"
        ;;
    *)
        echo "unknown state: $1" >&2
        exit 2
        ;;
esac
