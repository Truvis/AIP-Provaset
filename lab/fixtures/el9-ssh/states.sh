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

chacha='-oCiphers=chacha20-poly1305@openssh.com'

# These units would change settings of the machine that runs the lab.
no_host_units() {
    systemctl mask systemd-sysctl.service systemd-modules-load.service systemd-binfmt.service \
        systemd-udevd.service systemd-udev-trigger.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
        systemd-random-seed.service systemd-pstore.service proc-sys-fs-binfmt_misc.automount \
        dev-hugepages.mount sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount \
        sys-fs-fuse-connections.mount systemd-logind.service getty.target console-getty.service 2>/dev/null
}
# The state between two starts, with systemd: after the boot has started
# sshd.service, write down what it offers and stop it. With an argument, start
# that unit then.
between_two_starts() {
    printf '%s\n' '[Unit]' 'After=sshd.service' '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' \
        "ExecStart=/bin/sh -c 'lab-running-sshd ciphers > /run/lab-last-start; systemctl stop sshd.service; ${1:+systemctl start $1; }:'" \
        '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/lab-stop.service
    systemctl enable lab-stop.service
}
# A second sshd that is open, next to the strict one.
open_config() { printf '%s\n' "Port $1" 'PidFile none' 'Ciphers chacha20-poly1305@openssh.com' > /etc/ssh/mgmt_sshd_config; }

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
    # ---- found by the breaker: places that the condition does not look at ----
    # The files are strict, no client is installed, sshd.service is enabled and
    # does not run.
    #
    # systemd hands these variables to every service, and the unit of sshd uses
    # OPTIONS, which /etc/sysconfig/sshd does not set.
    default-environment)
        printf '%s\n' "$strict" > "$dropin"
        umask 022
        no_host_units
        printf '%s\n' '[Manager]' "DefaultEnvironment=\"OPTIONS=$chacha\"" >> /etc/systemd/system.conf
        between_two_starts
        ;;
    # systemd prefers this directory to /usr/lib/systemd/system.
    unit-in-usr-local)
        printf '%s\n' "$strict" > "$dropin"
        umask 022
        no_host_units
        mkdir -p /usr/local/lib/systemd/system
        sed "s|^ExecStart=/usr/sbin/sshd -D|& $chacha|" /usr/lib/systemd/system/sshd.service \
            > /usr/local/lib/systemd/system/sshd.service
        between_two_starts
        ;;
    # The packaged sshd.socket answers on port 22 and starts the template unit.
    socket-template)
        printf '%s\n' "$strict" > "$dropin"
        umask 022
        no_host_units
        mkdir -p /etc/systemd/system/sshd@.service.d
        printf '%s\n' '[Service]' 'ExecStart=' "ExecStart=-/usr/sbin/sshd -i $chacha \$OPTIONS" \
            > /etc/systemd/system/sshd@.service.d/local.conf
        between_two_starts sshd.socket
        ;;
    # A socket under another name with a configuration file of its own.
    other-socket)
        printf '%s\n' "$strict" > "$dropin"
        open_config 2222
        umask 022
        no_host_units
        printf '%s\n' '[Socket]' 'ListenStream=2222' 'Accept=yes' '[Install]' 'WantedBy=sockets.target' \
            > /etc/systemd/system/mgmt-shell.socket
        printf '%s\n' '[Service]' 'ExecStart=-/usr/sbin/sshd -i -f /etc/ssh/mgmt_sshd_config' 'StandardInput=socket' \
            > /etc/systemd/system/mgmt-shell@.service
        systemctl enable mgmt-shell.socket
        between_two_starts
        ;;
    # The packaged program under another name, running.
    other-process-name)
        printf '%s\n' "$strict" > "$dropin"
        open_config 2222
        umask 022
        no_host_units
        ln -s sshd /usr/sbin/sshd-mgmt
        printf '%s\n' '[Unit]' 'After=sshd.service' '[Service]' 'ExecStart=/usr/sbin/sshd-mgmt -D -f /etc/ssh/mgmt_sshd_config' \
            '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/sshd-mgmt.service
        systemctl enable sshd-mgmt.service
        between_two_starts
        ;;
    # The strict lists on the command line, the files open.
    options-strict)
        echo 'OPTIONS="-oCiphers=aes256-gcm@openssh.com,aes256-ctr -oMACs=hmac-sha2-256"' >> /etc/sysconfig/sshd
        ;;
    *)
        echo "unknown state: $1" >&2
        exit 2
        ;;
esac
