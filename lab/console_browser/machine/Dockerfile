# A Debian 12 of June 2024 the way it runs as a server: systemd, sudo, an
# account of its administrator, and an OpenSSH server with CVE-2024-6387. An
# update of a package starts its service again, as on a real machine.
#
# It needs a privileged container:
#   docker run -d --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock <image>
#
# Build context is lab/fixtures:
#   docker build -f lab/console_browser/machine/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20240620T000000Z
ARG OPENSSH_VERSION=1:9.2p1-2+deb12u2

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "openssh-server=$OPENSSH_VERSION" "openssh-client=$OPENSSH_VERSION" "openssh-sftp-server=$OPENSSH_VERSION" \
        systemd systemd-sysv dbus sudo iproute2 procps ca-certificates \
 && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub \
 && useradd --create-home --shell /bin/bash admin \
 && echo 'admin ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/admin \
 && printf '[Unit]\nBefore=ssh.service\n[Service]\nType=oneshot\nExecStart=/usr/bin/ssh-keygen -A\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/host-keys.service \
 && systemctl enable host-keys.service \
 && systemctl mask systemd-udevd.service getty.target console-getty.service \
 && rm -f /usr/sbin/policy-rc.d \
 && printf 'deb http://deb.debian.org/debian bookworm main\ndeb http://deb.debian.org/debian bookworm-updates main\ndeb http://deb.debian.org/debian-security bookworm-security main\n' > /etc/apt/sources.list

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
