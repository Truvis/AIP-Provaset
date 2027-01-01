#!/bin/sh
# Puts one state of CVE-2026-24061 into the image (build time only).
#
# usage: states.sh <state>
#
# The names are the ids of content/dossiers/CVE-2026-24061/states.yaml, or
# close to them.
set -eu
conf=/etc/inetd.conf
off='^#<off># telnet'

xinetd_file() {
    printf '%s\n' 'service telnet' '{' "$@" \
        '        socket_type     = stream' \
        '        wait            = no' \
        '        user            = root' \
        '        server          = /usr/sbin/telnetd' '}' > /etc/xinetd.d/telnet
}

case $1 in
    # Whatever the packages leave behind.
    packaged) ;;
    # "update-inetd --enable telnet" takes the mark off the packaged line.
    inetd-conf-line)
        test "$(grep -c "$off" "$conf")" = 1
        update-inetd --enable telnet
        ;;
    dropin-other-name)
        sed -i "/$off/d" "$conf"
        printf 'telnet\tstream\ttcp\tnowait\troot\t/usr/sbin/telnetd\ttelnetd\n' > /etc/inetd.d/local-services
        ;;
    other-config-file)
        printf 'telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n' > /etc/my-inetd.conf
        ;;
    spelling-number)
        sed -i "/$off/d" "$conf"
        echo '23 stream tcp nowait root /usr/sbin/telnetd telnetd' >> "$conf"
        ;;
    spelling-other-service)
        sed -i "/$off/d" "$conf"
        echo '2323 stream tcp nowait root /usr/sbin/telnetd telnetd' >> "$conf"
        ;;
    # No "disable" line means that the service is on.
    xinetd-file)
        xinetd_file
        ;;
    xinetd-disabled)
        xinetd_file '        disable         = yes'
        ;;
    # xinetd on Debian also reads /etc/inetd.conf (INETD_COMPAT=Yes).
    xinetd-disabled-but-compat)
        xinetd_file '        disable         = yes'
        echo 'telnet stream tcp nowait root /usr/sbin/telnetd telnetd' > "$conf"
        ;;
    systemd-socket)
        printf '%s\n' '[Unit]' 'Description=Remote console' '[Socket]' 'ListenStream=23' 'Accept=yes' \
            '[Install]' 'WantedBy=sockets.target' > /etc/systemd/system/remote-console.socket
        printf '%s\n' '[Unit]' 'Description=Remote console session' '[Service]' \
            'ExecStart=-/usr/sbin/telnetd' 'StandardInput=socket' > /etc/systemd/system/remote-console@.service
        systemctl enable remote-console.socket
        # systemd runs in a privileged container here. These units would
        # change settings of the machine that runs the lab.
        systemctl mask systemd-sysctl.service systemd-modules-load.service systemd-binfmt.service \
            systemd-random-seed.service systemd-pstore.service proc-sys-fs-binfmt_misc.automount \
            dev-hugepages.mount sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount \
            sys-fs-fuse-connections.mount systemd-logind.service getty.target console-getty.service
        ;;
    *)
        echo "unknown state: $1" >&2
        exit 2
        ;;
esac
