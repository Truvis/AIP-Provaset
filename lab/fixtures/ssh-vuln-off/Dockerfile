# ssh-vuln-off: the ssh-vuln fixture with the server switched off.
#
# Same package as ssh-vuln (openssh 1:9.2p1-2+deb12u2, affected by
# CVE-2024-6387), default configuration. The unit is disabled the way
# "systemctl disable ssh" does it: the enablement links and the SysV start
# links are removed, the unit file stays. No sshd process runs.
#
# Live, everything the condition reads is false, so the host is affected and
# not exposed. Offline nobody can say whether an sshd was started by hand, so
# the answer has to be "unknown" and not "not exposed".
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/ssh-vuln-off/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20240620T000000Z
ARG OPENSSH_VERSION=1:9.2p1-2+deb12u2

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "openssh-server=$OPENSSH_VERSION" \
        "openssh-client=$OPENSSH_VERSION" \
        "openssh-sftp-server=$OPENSSH_VERSION" \
        iproute2 procps \
 && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub \
 && useradd --create-home --shell /bin/sh labscan

RUN rm /etc/systemd/system/multi-user.target.wants/ssh.service \
       /etc/systemd/system/sshd.service \
 && update-rc.d ssh disable

ENTRYPOINT ["sleep", "infinity"]
