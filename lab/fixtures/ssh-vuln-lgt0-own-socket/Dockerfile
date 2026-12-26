# ssh-vuln-lgt0-own-socket: the packaged server has the workaround, and a second
# one does not.
#
# Same package as ssh-vuln (openssh 1:9.2p1-2+deb12u2, affected by
# CVE-2024-6387), with systemd as PID 1. ssh.service runs with LoginGraceTime 0
# from a drop-in file, as in ssh-vuln-lgt0. mgmt-login.socket listens on port
# 2222 and starts "sshd -i -o LoginGraceTime=60" for each connection. "sshd -T"
# knows only the first of the two.
#
# It needs a privileged container:
#   docker run -d --privileged --tmpfs /run --tmpfs /run/lock <image>
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/ssh-vuln-lgt0-own-socket/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20240620T000000Z
ARG OPENSSH_VERSION=1:9.2p1-2+deb12u2

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "openssh-server=$OPENSSH_VERSION" \
        "openssh-client=$OPENSSH_VERSION" \
        "openssh-sftp-server=$OPENSSH_VERSION" \
        systemd systemd-sysv dbus \
        iproute2 procps \
 && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub \
 && useradd --create-home --shell /bin/sh labscan

COPY --chmod=0644 ssh-vuln-lgt0/00-lab-logingracetime.conf /etc/ssh/sshd_config.d/00-lab-logingracetime.conf

COPY --chmod=0644 ssh-vuln-lgt0-own-socket/mgmt-login.socket ssh-vuln-lgt0-own-socket/mgmt-login@.service /etc/systemd/system/
RUN systemctl enable mgmt-login.socket

COPY --chmod=0755 ssh-vuln-own-socket/entrypoint.sh /usr/local/sbin/lab-entrypoint

ENV container=docker
EXPOSE 22 2222
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/local/sbin/lab-entrypoint"]
