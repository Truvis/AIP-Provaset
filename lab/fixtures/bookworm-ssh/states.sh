#!/bin/sh
# Puts one state of CVE-2023-48795 on Debian 12 into the image (build time only).
#
# usage: states.sh <state>
#
# The names are the ids of content/dossiers/CVE-2023-48795/states.yaml, or
# close to them. The strict lists are the ones Red Hat gives for RHEL 7.
set -eu
case $1 in
    default) ;;
    set-chacha-only)
        echo 'Ciphers chacha20-poly1305@openssh.com' > /etc/ssh/sshd_config.d/10-local.conf
        ;;
    strict)
        printf '%s\n' \
            'Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com' \
            'MACs umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512' \
            > /etc/ssh/sshd_config.d/10-strict.conf
        ;;
    # What "systemctl disable ssh" does.
    disabled)
        rm /etc/systemd/system/multi-user.target.wants/ssh.service /etc/systemd/system/sshd.service
        update-rc.d ssh disable
        ;;
    *)
        echo "unknown state: $1" >&2
        exit 2
        ;;
esac
