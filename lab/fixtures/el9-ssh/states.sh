#!/bin/sh
# Puts one state of CVE-2023-48795 on RHEL 9 into the image (build time only).
#
# usage: states.sh <state>
#
# The names are the ids of content/dossiers/CVE-2023-48795/states.yaml, or
# close to them. The strict lists are the ones Red Hat gives for RHEL 7.
set -eu
umask 077
strict='Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com
MACs umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512'
# Read before 50-redhat.conf, which includes the crypto policy.
dropin=/etc/ssh/sshd_config.d/00-strict.conf

case $1 in
    default) ;;
    strict)
        printf '%s\n' "$strict" > "$dropin"
        ;;
    lines-at-the-end)
        printf '%s\n' "$strict" >> /etc/ssh/sshd_config
        ;;
    options-on-command-line)
        printf '%s\n' "$strict" > "$dropin"
        echo 'OPTIONS="-oCiphers=chacha20-poly1305@openssh.com"' >> /etc/sysconfig/sshd
        ;;
    unit-dropin)
        printf '%s\n' "$strict" > "$dropin"
        umask 022
        mkdir -p /etc/systemd/system/sshd.service.d
        printf '%s\n' '[Service]' 'ExecStart=' \
            'ExecStart=/usr/sbin/sshd -D -oCiphers=chacha20-poly1305@openssh.com $OPTIONS' \
            > /etc/systemd/system/sshd.service.d/local.conf
        # systemd runs in a privileged container here. These units would
        # change settings of the machine that runs the lab.
        systemctl mask systemd-sysctl.service systemd-modules-load.service systemd-binfmt.service \
            systemd-udevd.service systemd-udev-trigger.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
            systemd-random-seed.service systemd-pstore.service proc-sys-fs-binfmt_misc.automount \
            dev-hugepages.mount sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount \
            sys-fs-fuse-connections.mount systemd-logind.service getty.target console-getty.service 2>/dev/null
        ;;
    relative-plus)
        printf '%s\n' 'Ciphers +aes128-cbc' 'MACs hmac-sha2-256' > "$dropin"
        ;;
    relative-minus)
        printf '%s\n' 'Ciphers -chacha20-poly1305@openssh.com' 'MACs -*-etm@openssh.com' > "$dropin"
        ;;
    etm-with-ctr-only)
        printf '%s\n' 'Ciphers aes256-ctr' 'MACs hmac-sha2-256-etm@openssh.com' > "$dropin"
        ;;
    *)
        echo "unknown state: $1" >&2
        exit 2
        ;;
esac
